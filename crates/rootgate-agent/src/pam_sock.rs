use std::fs::{self, File, OpenOptions};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::{oneshot, Semaphore};

use crate::helper::{is_valid_nonce, zeroize_string, CONSENT_RESPONSE_PREFIX};
use crate::polkit::{AuthDecision, AuthKind, AuthRequest, UiCommand};

const SOCKET_PROTOCOL_HEADER: &str = "ROOTGATE_PAM_V1";
const SOCKET_DENIED_RESPONSE: &str = "DENIED";
const MAX_REQUEST_BYTES: usize = 4096;
const MAX_CONCURRENT_PAM_CLIENTS: usize = 16;

static NEXT_PAM_COOKIE_ID: AtomicU64 = AtomicU64::new(1);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PamSocketRequest {
    pub service: String,
    pub user: String,
    pub command: Option<String>,
    pub nonce: String,
}

pub fn parse_pam_socket_request(raw: &str) -> Result<PamSocketRequest, &'static str> {
    let mut lines = raw.lines();
    let header = lines
        .next()
        .map(str::trim)
        .ok_or("empty PAM socket request")?;
    if header != SOCKET_PROTOCOL_HEADER {
        return Err("unsupported PAM socket protocol header");
    }

    let mut service = None;
    let mut user = None;
    let mut command = None;
    let mut nonce = None;

    for line in lines {
        let trimmed = line.trim_end_matches('\r');
        if trimmed.is_empty() {
            break;
        }
        if let Some(v) = trimmed.strip_prefix("service=") {
            service = Some(v.trim().to_string());
        } else if let Some(v) = trimmed.strip_prefix("user=") {
            user = Some(v.trim().to_string());
        } else if let Some(v) = trimmed.strip_prefix("command=") {
            let cmd = v.trim();
            if !cmd.is_empty() {
                command = Some(cmd.to_string());
            }
        } else if let Some(v) = trimmed.strip_prefix("nonce=") {
            nonce = Some(v.trim().to_string());
        }
    }

    let service = service
        .filter(|s| !s.is_empty())
        .ok_or("missing service field")?;
    let user = user.filter(|s| !s.is_empty()).ok_or("missing user field")?;
    let nonce = nonce
        .filter(|n| is_valid_nonce(n))
        .ok_or("missing or invalid nonce")?;

    Ok(PamSocketRequest {
        service,
        user,
        command,
        nonce,
    })
}

fn prepare_socket_path() -> Result<(PathBuf, File), String> {
    let uid = unsafe { libc::getuid() };
    let runtime_dir = std::env::var("XDG_RUNTIME_DIR")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(format!("/run/user/{uid}")));

    let rg_dir = runtime_dir.join("rootgate");
    if rg_dir.exists() {
        let meta = fs::symlink_metadata(&rg_dir)
            .map_err(|e| format!("failed to stat {}: {e}", rg_dir.display()))?;
        if !meta.file_type().is_dir() || meta.uid() != uid {
            return Err(format!("{} is not a user-owned directory", rg_dir.display()));
        }
        fs::set_permissions(&rg_dir, fs::Permissions::from_mode(0o700))
            .map_err(|e| format!("failed to chmod {}: {e}", rg_dir.display()))?;
    } else {
        let mut builder = fs::DirBuilder::new();
        builder.mode(0o700);
        builder
            .create(&rg_dir)
            .map_err(|e| format!("failed to create {}: {e}", rg_dir.display()))?;
    }

    // Acquire an exclusive non-blocking lock so a second daemon instance cannot unlink
    // the active instance's pam.sock.
    let lock_path = rg_dir.join("pam.lock");
    let lock_file = OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(&lock_path)
        .map_err(|e| format!("failed to open {}: {e}", lock_path.display()))?;

    let lock_rc = unsafe { libc::flock(lock_file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
    if lock_rc != 0 {
        return Err("another rootgate-agent instance already owns pam.sock".to_string());
    }

    let sock_path = rg_dir.join("pam.sock");
    if let Ok(meta) = fs::symlink_metadata(&sock_path) {
        if meta.file_type().is_socket() {
            let _ = fs::remove_file(&sock_path);
        } else {
            return Err(format!(
                "refusing to overwrite non-socket path {}",
                sock_path.display()
            ));
        }
    }

    Ok((sock_path, lock_file))
}

async fn handle_client(
    stream: UnixStream,
    ui_tx: async_channel::Sender<UiCommand>,
    _permit: tokio::sync::OwnedSemaphorePermit,
) {
    let (read_half, mut write_half) = stream.into_split();
    let mut reader = BufReader::new(read_half);
    let mut raw = String::new();

    let read_res = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let mut line = String::new();
            let n = reader.read_line(&mut line).await?;
            if n == 0 {
                break;
            }
            if raw.len() + n > MAX_REQUEST_BYTES {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "request too large",
                ));
            }
            let is_blank = line.trim().is_empty();
            raw.push_str(&line);
            if is_blank {
                break;
            }
        }
        Ok::<(), std::io::Error>(())
    })
    .await;

    let parsed = match read_res {
        Ok(Ok(())) => parse_pam_socket_request(&raw),
        _ => {
            zeroize_string(&mut raw);
            return;
        }
    };
    zeroize_string(&mut raw);

    let Ok(mut parsed) = parsed else {
        return;
    };

    let cookie_id = NEXT_PAM_COOKIE_ID.fetch_add(1, Ordering::Relaxed);
    let cookie = format!("pam:{cookie_id}");
    let message = if parsed.service == "sudo" {
        "A terminal command requested administrator privileges.".to_string()
    } else {
        format!(
            "PAM service '{}' requested administrator privileges.",
            parsed.service
        )
    };

    let request = AuthRequest {
        kind: AuthKind::DirectPam {
            service: parsed.service.clone(),
        },
        action_id: format!("pam.{}", parsed.service),
        message,
        command: parsed.command.take(),
        cookie: cookie.clone(),
        target_user: parsed.user.clone(),
    };

    let (completion_tx, completion_rx) = oneshot::channel();
    if ui_tx
        .send(UiCommand::BeginAuth {
            request,
            completion: completion_tx,
        })
        .await
        .is_err()
    {
        zeroize_string(&mut parsed.nonce);
        return;
    }

    // Watch the socket for peer EOF (e.g. Ctrl+C in terminal) while waiting on user click.
    let wait_eof = async {
        let mut buf = [0u8; 64];
        loop {
            match reader.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(_) => continue,
            }
        }
    };

    tokio::select! {
        decision = completion_rx => {
            match decision {
                Ok(AuthDecision::Approved) => {
                    let mut reply = format!("{CONSENT_RESPONSE_PREFIX}{}\n", parsed.nonce);
                    let _ = write_half.write_all(reply.as_bytes()).await;
                    let _ = write_half.flush().await;
                    zeroize_string(&mut reply);
                }
                Ok(AuthDecision::UserDenied(_)) => {
                    let _ = write_half.write_all(format!("{SOCKET_DENIED_RESPONSE}\n").as_bytes()).await;
                    let _ = write_half.flush().await;
                }
                // On agent shutdown/abort/dropped channel, close without writing DENIED so
                // pam_rootgate returns PAM_IGNORE and falls back cleanly to pam_unix.
                Ok(AuthDecision::Aborted(_)) | Err(_) => {}
            }
        }
        _ = wait_eof => {
            let _ = ui_tx.send(UiCommand::CancelAuth { cookie }).await;
        }
    }

    zeroize_string(&mut parsed.nonce);
}

struct SocketCleanup {
    sock_path: PathBuf,
    _lock_file: File,
}

impl Drop for SocketCleanup {
    fn drop(&mut self) {
        cleanup_socket_file(&self.sock_path);
    }
}

fn cleanup_socket_file(path: &Path) {
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_socket() {
            let _ = fs::remove_file(path);
        }
    }
}

pub async fn run_pam_socket_server(
    ui_tx: async_channel::Sender<UiCommand>,
    mut shutdown_rx: oneshot::Receiver<()>,
) -> Result<(), String> {
    let (sock_path, lock_file) = prepare_socket_path()?;
    let listener = UnixListener::bind(&sock_path)
        .map_err(|e| format!("failed to bind {}: {e}", sock_path.display()))?;
    fs::set_permissions(&sock_path, fs::Permissions::from_mode(0o600))
        .map_err(|e| format!("failed to chmod {}: {e}", sock_path.display()))?;

    let _cleanup = SocketCleanup {
        sock_path: sock_path.clone(),
        _lock_file: lock_file,
    };
    let sem = Arc::new(Semaphore::new(MAX_CONCURRENT_PAM_CLIENTS));

    eprintln!(
        "rootgate-agent: listening for PAM consent requests at {}",
        sock_path.display()
    );

    loop {
        tokio::select! {
            _ = &mut shutdown_rx => {
                break;
            }
            accepted = listener.accept() => {
                match accepted {
                    Ok((stream, _)) => {
                        // Reject non-root peers immediately before spawning any task.
                        let Ok(cred) = stream.peer_cred() else {
                            continue;
                        };
                        if cred.uid() != 0 {
                            continue;
                        }
                        let Ok(permit) = sem.clone().try_acquire_owned() else {
                            continue;
                        };
                        let tx = ui_tx.clone();
                        tokio::spawn(handle_client(stream, tx, permit));
                    }
                    Err(e) => {
                        eprintln!("rootgate-agent: pam.sock accept error: {e}");
                        tokio::time::sleep(Duration::from_millis(50)).await;
                    }
                }
            }
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_valid_sudo_request() {
        let raw = "ROOTGATE_PAM_V1\nservice=sudo\nuser=cinder\ncommand=sudo gparted /dev/nvme0n1\nnonce=0123456789abcdef0123456789abcdef\n\n";
        let req = parse_pam_socket_request(raw).unwrap();
        assert_eq!(req.service, "sudo");
        assert_eq!(req.user, "cinder");
        assert_eq!(req.command.as_deref(), Some("sudo gparted /dev/nvme0n1"));
        assert_eq!(req.nonce, "0123456789abcdef0123456789abcdef");
    }

    #[test]
    fn rejects_invalid_header_or_nonce() {
        let bad_hdr = "BAD_HDR\nservice=sudo\nuser=cinder\nnonce=0123456789abcdef0123456789abcdef\n\n";
        assert!(parse_pam_socket_request(bad_hdr).is_err());

        let bad_nonce = "ROOTGATE_PAM_V1\nservice=sudo\nuser=cinder\nnonce=short\n\n";
        assert!(parse_pam_socket_request(bad_nonce).is_err());
    }
}
