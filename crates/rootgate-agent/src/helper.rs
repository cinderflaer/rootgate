use std::collections::HashMap;
use std::io::{BufRead, BufReader, Write};
use std::net::Shutdown;
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::process::{Child, ChildStdin, Command, Stdio};
use std::ptr;
use std::sync::atomic::{compiler_fence, AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

pub const CONSENT_CHALLENGE_PREFIX: &str = "ROOTGATE_CONSENT_V1:";
pub const CONSENT_RESPONSE_PREFIX: &str = "CONSENT_OK:";

const SOCKET_HELPER_PATH: &str = "/run/polkit/agent-helper.socket";
const LEGACY_HELPER_PATHS: &[&str] = &[
    "/run/wrappers/bin/polkit-agent-helper-1",
    "/usr/lib/polkit-1/polkit-agent-helper-1",
    "/usr/libexec/polkit-1/polkit-agent-helper-1",
    "/usr/lib/policykit-1/polkit-agent-helper-1",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HelperEvent {
    /// PAM requested rootgate one-time consent challenge with validated hex nonce.
    ConsentChallenge(String),
    /// PAM requested a user prompt (e.g. password fallback when pam_rootgate is not active).
    Prompt { message: String, echo: bool },
    Error(String),
    Info(String),
    Success,
    Failure,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HelperOutcome {
    Success,
    Cancelled,
    Failure(Option<String>),
}

type AbortHook = Box<dyn FnOnce() + Send>;

/// Thread-safe cancellation handle that both flags cancellation and immediately
/// aborts any blocked socket read or child process.
#[derive(Clone, Default)]
pub struct CancelHandle {
    cancelled: Arc<AtomicBool>,
    abort_fn: Arc<Mutex<Option<AbortHook>>>,
}

impl CancelHandle {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn is_cancelled(&self) -> bool {
        self.cancelled.load(Ordering::SeqCst)
    }

    pub fn cancel(&self) {
        self.cancelled.store(true, Ordering::SeqCst);
        if let Ok(mut guard) = self.abort_fn.lock() {
            if let Some(f) = guard.take() {
                f();
            }
        }
    }

    fn set_abort_hook<F: FnOnce() + Send + 'static>(&self, f: F) {
        if self.is_cancelled() {
            f();
            return;
        }
        if let Ok(mut guard) = self.abort_fn.lock() {
            if self.is_cancelled() {
                drop(guard);
                f();
            } else {
                *guard = Some(Box::new(f));
            }
        }
    }
}

/// Volatile-zeroizes the contents of a `String` before clearing it.
pub fn zeroize_string(s: &mut String) {
    let bytes = unsafe { s.as_bytes_mut() };
    for b in bytes.iter_mut() {
        unsafe { ptr::write_volatile(b, 0) };
    }
    compiler_fence(Ordering::SeqCst);
    s.clear();
}

/// Validates that a PAM consent nonce contains only lowercase hex chars within safe bounds.
pub fn is_valid_nonce(nonce: &str) -> bool {
    (16..=128).contains(&nonce.len())
        && nonce
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Unescapes GLib/Polkit `\xHH` and `\\` sequences emitted by `polkit-agent-helper-1`.
pub fn unescape_polkit_line(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\' && i + 1 < bytes.len() {
            match bytes[i + 1] {
                b'\\' => {
                    out.push(b'\\');
                    i += 2;
                    continue;
                }
                b'n' => {
                    out.push(b'\n');
                    i += 2;
                    continue;
                }
                b't' => {
                    out.push(b'\t');
                    i += 2;
                    continue;
                }
                b'x' if i + 3 < bytes.len() => {
                    if let (Some(hi), Some(lo)) = (hex_nibble(bytes[i + 2]), hex_nibble(bytes[i + 3]))
                    {
                        out.push((hi << 4) | lo);
                        i += 4;
                        continue;
                    }
                }
                _ => {}
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

pub fn parse_helper_line(raw: &str) -> Option<HelperEvent> {
    let line = raw.trim_end_matches(&['\r', '\n'][..]);
    if line == "SUCCESS" {
        return Some(HelperEvent::Success);
    }
    if line == "FAILURE" {
        return Some(HelperEvent::Failure);
    }
    if let Some(rest) = line.strip_prefix("PAM_PROMPT_ECHO_OFF") {
        let msg = unescape_polkit_line(rest.trim());
        if let Some(nonce) = msg.strip_prefix(CONSENT_CHALLENGE_PREFIX) {
            if is_valid_nonce(nonce) {
                return Some(HelperEvent::ConsentChallenge(nonce.to_string()));
            }
        }
        return Some(HelperEvent::Prompt {
            message: if msg.is_empty() {
                "Password:".to_string()
            } else {
                msg
            },
            echo: false,
        });
    }
    if let Some(rest) = line.strip_prefix("PAM_PROMPT_ECHO_ON") {
        let msg = unescape_polkit_line(rest.trim());
        return Some(HelperEvent::Prompt {
            message: if msg.is_empty() {
                "Input:".to_string()
            } else {
                msg
            },
            echo: true,
        });
    }
    if let Some(rest) = line.strip_prefix("PAM_ERROR_MSG") {
        return Some(HelperEvent::Error(unescape_polkit_line(rest.trim())));
    }
    if let Some(rest) = line.strip_prefix("PAM_TEXT_INFO") {
        return Some(HelperEvent::Info(unescape_polkit_line(rest.trim())));
    }
    None
}

enum HelperTransport {
    Socket {
        reader: BufReader<UnixStream>,
        writer: UnixStream,
    },
    Process {
        child: Child,
        reader: BufReader<std::process::ChildStdout>,
        writer: ChildStdin,
    },
}

impl HelperTransport {
    fn connect(username: &str, cookie: &str, cancel: &CancelHandle) -> Result<Self, String> {
        if username.contains('\n') || username.contains('\r') || username.is_empty() {
            return Err("invalid target username".to_string());
        }
        if cookie.contains('\n') || cookie.contains('\r') || cookie.is_empty() {
            return Err("invalid polkit cookie".to_string());
        }

        // Primary: modern systemd socket-activated polkit-agent-helper.
        if Path::new(SOCKET_HELPER_PATH).exists() {
            let mut stream = UnixStream::connect(SOCKET_HELPER_PATH)
                .map_err(|e| format!("failed to connect to {SOCKET_HELPER_PATH}: {e}"))?;
            let _ = stream.set_read_timeout(Some(Duration::from_secs(120)));
            let _ = stream.set_write_timeout(Some(Duration::from_secs(10)));

            let abort_stream = stream
                .try_clone()
                .map_err(|e| format!("failed to clone polkit helper socket: {e}"))?;
            cancel.set_abort_hook(move || {
                let _ = abort_stream.shutdown(Shutdown::Both);
            });

            writeln!(stream, "{username}")
                .and_then(|_| writeln!(stream, "{cookie}"))
                .and_then(|_| stream.flush())
                .map_err(|e| format!("failed to send polkit socket handshake: {e}"))?;

            let reader_stream = stream
                .try_clone()
                .map_err(|e| format!("failed to clone polkit helper socket: {e}"))?;
            return Ok(Self::Socket {
                reader: BufReader::new(reader_stream),
                writer: stream,
            });
        }

        // Fallback: legacy setuid polkit-agent-helper-1 binary.
        let helper_path = LEGACY_HELPER_PATHS
            .iter()
            .copied()
            .find(|p| Path::new(p).exists())
            .ok_or_else(|| {
                format!(
                    "neither {SOCKET_HELPER_PATH} nor any polkit-agent-helper-1 binary was found"
                )
            })?;

        let mut child = Command::new(helper_path)
            .arg(username)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|e| format!("failed to spawn {helper_path}: {e}"))?;

        let child_pid = child.id() as libc::pid_t;
        cancel.set_abort_hook(move || {
            if child_pid > 1 {
                unsafe {
                    libc::kill(child_pid, libc::SIGKILL);
                }
            }
        });

        let mut stdin = child
            .stdin
            .take()
            .ok_or_else(|| "polkit helper missing stdin".to_string())?;
        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| "polkit helper missing stdout".to_string())?;

        writeln!(stdin, "{cookie}")
            .and_then(|_| stdin.flush())
            .map_err(|e| format!("failed to send cookie to {helper_path}: {e}"))?;

        Ok(Self::Process {
            child,
            reader: BufReader::new(stdout),
            writer: stdin,
        })
    }

    fn read_line(&mut self, buf: &mut String) -> std::io::Result<usize> {
        buf.clear();
        match self {
            Self::Socket { reader, .. } => reader.read_line(buf),
            Self::Process { reader, .. } => reader.read_line(buf),
        }
    }

    fn write_response(&mut self, value: &str) -> std::io::Result<()> {
        let mut sanitized = value.replace(['\r', '\n'], "");
        let res = match self {
            Self::Socket { writer, .. } => {
                writeln!(writer, "{sanitized}").and_then(|_| writer.flush())
            }
            Self::Process { writer, .. } => {
                writeln!(writer, "{sanitized}").and_then(|_| writer.flush())
            }
        };
        zeroize_string(&mut sanitized);
        res
    }
}

impl Drop for HelperTransport {
    fn drop(&mut self) {
        match self {
            Self::Socket { writer, .. } => {
                let _ = writer.shutdown(Shutdown::Both);
            }
            Self::Process { child, .. } => {
                let _ = child.kill();
                let _ = child.wait();
            }
        }
    }
}

/// Runs a Polkit helper authentication exchange after the user has explicitly clicked Allow.
///
/// Respects `cancel` before every response write so a concurrent Deny / CancelAuthentication
/// can never approve PAM after dismissal.
pub fn run_helper_session<FPrompt, FStatus>(
    username: &str,
    cookie: &str,
    cancel: &CancelHandle,
    mut on_prompt: FPrompt,
    mut on_status: FStatus,
) -> Result<HelperOutcome, String>
where
    FPrompt: FnMut(&str, bool) -> Option<String>,
    FStatus: FnMut(&str, bool),
{
    if cancel.is_cancelled() {
        return Ok(HelperOutcome::Cancelled);
    }

    let mut transport = HelperTransport::connect(username, cookie, cancel)?;
    let mut line = String::new();
    let mut last_error: Option<String> = None;

    loop {
        if cancel.is_cancelled() {
            return Ok(HelperOutcome::Cancelled);
        }

        let n = match transport.read_line(&mut line) {
            Ok(n) => n,
            Err(e) => {
                if cancel.is_cancelled() {
                    return Ok(HelperOutcome::Cancelled);
                }
                return Err(format!("error reading from polkit helper: {e}"));
            }
        };

        if cancel.is_cancelled() {
            return Ok(HelperOutcome::Cancelled);
        }

        if n == 0 {
            return Ok(HelperOutcome::Failure(
                last_error.or_else(|| Some("Polkit helper closed unexpectedly".to_string())),
            ));
        }

        let Some(event) = parse_helper_line(&line) else {
            continue;
        };

        match event {
            HelperEvent::ConsentChallenge(nonce) => {
                if cancel.is_cancelled() {
                    return Ok(HelperOutcome::Cancelled);
                }
                let mut response = format!("{CONSENT_RESPONSE_PREFIX}{nonce}");
                let res = transport.write_response(&response);
                zeroize_string(&mut response);
                if let Err(e) = res {
                    if cancel.is_cancelled() {
                        return Ok(HelperOutcome::Cancelled);
                    }
                    return Err(format!("failed to send consent response: {e}"));
                }
            }
            HelperEvent::Prompt { message, echo } => match on_prompt(&message, echo) {
                Some(mut answer) => {
                    if cancel.is_cancelled() {
                        zeroize_string(&mut answer);
                        return Ok(HelperOutcome::Cancelled);
                    }
                    let res = transport.write_response(&answer);
                    zeroize_string(&mut answer);
                    if let Err(e) = res {
                        if cancel.is_cancelled() {
                            return Ok(HelperOutcome::Cancelled);
                        }
                        return Err(format!("failed to send PAM response: {e}"));
                    }
                }
                None => {
                    return Ok(HelperOutcome::Cancelled);
                }
            },
            HelperEvent::Error(msg) => {
                on_status(&msg, true);
                last_error = Some(msg);
            }
            HelperEvent::Info(msg) => {
                on_status(&msg, false);
            }
            HelperEvent::Success => return Ok(HelperOutcome::Success),
            HelperEvent::Failure => return Ok(HelperOutcome::Failure(last_error)),
        }
    }
}

/// Extracts the most informative command/program summary from Polkit `details`.
pub fn extract_command_summary(details: &HashMap<String, String>) -> Option<String> {
    for key in ["command_line", "program", "polkit.program", "unit"] {
        if let Some(val) = details.get(key).map(|s| s.trim()).filter(|s| !s.is_empty()) {
            return Some(val.to_string());
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_consent_challenge_and_rejects_malformed_nonce() {
        let valid = "PAM_PROMPT_ECHO_OFF ROOTGATE_CONSENT_V1:0123456789abcdef0123456789abcdef\n";
        assert_eq!(
            parse_helper_line(valid),
            Some(HelperEvent::ConsentChallenge(
                "0123456789abcdef0123456789abcdef".to_string()
            ))
        );

        let bad_short = "PAM_PROMPT_ECHO_OFF ROOTGATE_CONSENT_V1:abcd\n";
        assert!(matches!(
            parse_helper_line(bad_short),
            Some(HelperEvent::Prompt { echo: false, .. })
        ));

        let bad_chars = "PAM_PROMPT_ECHO_OFF ROOTGATE_CONSENT_V1:0123456789abcdefXYZ!\n";
        assert!(matches!(
            parse_helper_line(bad_chars),
            Some(HelperEvent::Prompt { echo: false, .. })
        ));
    }

    #[test]
    fn parses_standard_pam_lines() {
        assert_eq!(parse_helper_line("SUCCESS\n"), Some(HelperEvent::Success));
        assert_eq!(parse_helper_line("FAILURE\r\n"), Some(HelperEvent::Failure));
        assert_eq!(
            parse_helper_line("PAM_PROMPT_ECHO_OFF Password: \n"),
            Some(HelperEvent::Prompt {
                message: "Password:".to_string(),
                echo: false
            })
        );
        assert_eq!(
            parse_helper_line("PAM_ERROR_MSG Authentication\\x20failed\n"),
            Some(HelperEvent::Error("Authentication failed".to_string()))
        );
    }

    #[test]
    fn extracts_command_from_details() {
        let mut details = HashMap::new();
        details.insert("program".into(), "/usr/bin/gparted".into());
        assert_eq!(
            extract_command_summary(&details),
            Some("/usr/bin/gparted".to_string())
        );
        details.insert("command_line".into(), "/usr/bin/gparted /dev/nvme0n1".into());
        assert_eq!(
            extract_command_summary(&details),
            Some("/usr/bin/gparted /dev/nvme0n1".to_string())
        );
    }

    #[test]
    fn cancel_handle_triggers_abort_hook_once() {
        let handle = CancelHandle::new();
        let hits = Arc::new(AtomicBool::new(false));
        let hits_c = hits.clone();
        handle.set_abort_hook(move || hits_c.store(true, Ordering::SeqCst));
        assert!(!handle.is_cancelled());
        handle.cancel();
        assert!(handle.is_cancelled());
        assert!(hits.load(Ordering::SeqCst));
    }
}
