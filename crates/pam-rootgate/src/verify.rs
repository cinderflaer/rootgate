use std::ffi::{CString, OsStr};
use std::fs;
use std::io::Read;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::PathBuf;
use std::ptr;
use std::sync::atomic::{compiler_fence, Ordering};

pub const CONSENT_CHALLENGE_PREFIX: &str = "ROOTGATE_CONSENT_V1:";
pub const CONSENT_RESPONSE_PREFIX: &str = "CONSENT_OK:";
pub const SOCKET_PROTOCOL_HEADER: &str = "ROOTGATE_PAM_V1";
pub const SOCKET_DENIED_RESPONSE: &str = "DENIED";

const MAX_ENVIRON_BYTES: usize = 256 * 1024;
const MAX_STATUS_BYTES: usize = 64 * 1024;
const MAX_CGROUP_BYTES: usize = 16 * 1024;
const MAX_SESSION_BYTES: usize = 16 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthMode {
    /// Polkit PAM conversation mode (`PAM_PROMPT_ECHO_OFF` over polkit-agent-helper).
    Conv,
    /// Direct root->agent Unix socket mode (`/run/user/<uid>/rootgate/pam.sock`, e.g. for `sudo`).
    Socket,
}

/// RAII wrapper that volatile-zeroizes sensitive byte buffers on drop.
pub struct SecretBuf(Vec<u8>);

impl SecretBuf {
    pub fn from_vec(v: Vec<u8>) -> Self {
        Self(v)
    }

    pub fn from_string(s: String) -> Self {
        Self(s.into_bytes())
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

impl Drop for SecretBuf {
    fn drop(&mut self) {
        volatile_zero_bytes(&mut self.0);
    }
}

pub fn volatile_zero_bytes(buf: &mut [u8]) {
    for b in buf.iter_mut() {
        unsafe { ptr::write_volatile(b, 0) };
    }
    compiler_fence(Ordering::SeqCst);
}

/// Environment variables that must never be non-empty in the trusted agent process.
const FORBIDDEN_ENV_VARS: &[&[u8]] = &[
    b"LD_PRELOAD",
    b"LD_AUDIT",
    b"GLIBC_TUNABLES",
    b"DBUS_SYSTEM_BUS_ADDRESS",
    b"GTK_MODULES",
    b"GTK4_MODULES",
    b"GTK_IM_MODULE_FILE",
    b"GCONV_PATH",
    b"HOSTALIASES",
    b"MESA_LOADER_DRIVER_OVERRIDE",
];

/// Path-list environment variables whose entries must only reside under immutable root-managed
/// store/system/driver prefixes (NixOS store/driver paths and standard FHS system paths).
const RESTRICTED_PATH_ENV_VARS: &[&[u8]] = &[
    b"LD_LIBRARY_PATH",
    b"GIO_EXTRA_MODULES",
    b"GIO_MODULE_DIR",
    b"GDK_PIXBUF_MODULE_FILE",
    b"GTK_PATH",
    b"VK_ICD_FILENAMES",
    b"VK_DRIVER_FILES",
    b"VK_LAYER_PATH",
    b"LIBGL_DRIVERS_PATH",
];

const TRUSTED_PATH_PREFIXES: &[&[u8]] = &[
    b"/nix/store/",
    b"/run/opengl-driver/",
    b"/run/current-system/sw/",
    b"/usr/lib/",
    b"/usr/lib64/",
    b"/usr/share/",
    b"/lib/",
    b"/lib64/",
    b"/etc/vulkan/",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PamConfig {
    pub mode: AuthMode,
    pub agent_exe: PathBuf,
    pub allowed_group: String,
    pub allowed_services: Vec<String>,
    pub cgroup_suffix: Option<String>,
    pub debug: bool,
}

fn has_invalid_token_chars(s: &str) -> bool {
    s.is_empty()
        || s.bytes()
            .any(|b| b.is_ascii_whitespace() || b.is_ascii_control() || b == b'/')
}

impl PamConfig {
    pub fn parse<'a>(args: impl IntoIterator<Item = &'a str>) -> Result<Self, &'static str> {
        let mut mode = AuthMode::Conv;
        let mut agent_exe: Option<PathBuf> = None;
        let mut allowed_group = "wheel".to_string();
        let mut allowed_services = vec!["polkit-1".to_string()];
        let mut cgroup_suffix: Option<String> = None;
        let mut debug = false;

        for raw in args {
            let arg = raw.trim();
            if arg.is_empty() {
                continue;
            }
            if arg == "debug" {
                debug = true;
            } else if let Some(val) = arg.strip_prefix("mode=") {
                mode = match val {
                    "conv" => AuthMode::Conv,
                    "socket" => AuthMode::Socket,
                    _ => return Err("mode must be 'conv' or 'socket'"),
                };
            } else if let Some(val) = arg.strip_prefix("agent_exe=") {
                if val.is_empty()
                    || !val.starts_with('/')
                    || val.bytes().any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
                {
                    return Err("agent_exe must be an absolute path without whitespace");
                }
                agent_exe = Some(PathBuf::from(val));
            } else if let Some(val) = arg.strip_prefix("group=") {
                if has_invalid_token_chars(val) {
                    return Err("invalid group name");
                }
                allowed_group = val.to_string();
            } else if let Some(val) = arg.strip_prefix("service=") {
                let parsed: Vec<String> = val
                    .split(',')
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(ToString::to_string)
                    .collect();
                if parsed.is_empty() || parsed.iter().any(|s| has_invalid_token_chars(s)) {
                    return Err("invalid service list");
                }
                allowed_services = parsed;
            } else if let Some(val) = arg.strip_prefix("cgroup_suffix=") {
                if val.is_empty()
                    || !val.starts_with('/')
                    || val.bytes().any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
                {
                    return Err("invalid cgroup_suffix");
                }
                cgroup_suffix = Some(val.to_string());
            } else {
                return Err("unknown pam_rootgate option");
            }
        }

        let agent_exe = agent_exe.ok_or("missing required agent_exe option")?;
        Ok(Self {
            mode,
            agent_exe,
            allowed_group,
            allowed_services,
            cgroup_suffix,
            debug,
        })
    }

    pub fn allows_service(&self, service: &str) -> bool {
        self.allowed_services.iter().any(|s| s == service)
    }
}

pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff: u8 = 0;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

pub fn encode_hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

pub fn expected_response(nonce_hex: &str) -> String {
    format!("{CONSENT_RESPONSE_PREFIX}{nonce_hex}")
}

fn path_entry_is_trusted(entry: &[u8]) -> bool {
    // Reject empty entries: in glibc ld.so an empty LD_LIBRARY_PATH entry searches CWD (`.`).
    if entry.is_empty() || entry.contains(&b';') {
        return false;
    }
    if entry.split(|&b| b == b'/').any(|seg| seg == b"..") {
        return false;
    }
    TRUSTED_PATH_PREFIXES
        .iter()
        .any(|prefix| entry.starts_with(prefix))
}

pub fn environ_is_clean(raw_environ: &[u8]) -> bool {
    for entry in raw_environ.split(|&b| b == 0) {
        if entry.is_empty() {
            continue;
        }
        let Some(eq_idx) = entry.iter().position(|&b| b == b'=') else {
            continue;
        };
        let key = &entry[..eq_idx];
        let val = &entry[eq_idx + 1..];
        if val.is_empty() {
            continue;
        }

        if FORBIDDEN_ENV_VARS.contains(&key) {
            return false;
        }

        if key == b"GDK_BACKEND" && val != b"wayland" {
            return false;
        }

        if RESTRICTED_PATH_ENV_VARS.contains(&key) {
            // glibc ld.so treats both ':' and ';' as separators in LD_LIBRARY_PATH.
            for part in val.split(|&b| b == b':' || b == b';') {
                if !path_entry_is_trusted(part) {
                    return false;
                }
            }
        }
    }
    true
}

pub fn status_matches_uid_and_untraced(raw_status: &str, expected_uid: libc::uid_t) -> bool {
    let mut tracer_ok = false;
    let mut uid_ok = false;

    for line in raw_status.lines() {
        if let Some(rest) = line.strip_prefix("TracerPid:") {
            tracer_ok = rest.trim() == "0";
        } else if let Some(rest) = line.strip_prefix("Uid:") {
            let mut cols = rest.split_whitespace();
            if let (Some(real), Some(eff)) = (cols.next(), cols.next()) {
                let target = expected_uid.to_string();
                uid_ok = real == target && eff == target;
            }
        }
    }

    tracer_ok && uid_ok
}

pub fn cgroup_matches_suffix(raw_cgroup: &str, required_suffix: &str) -> bool {
    for line in raw_cgroup.lines() {
        if let Some(path) = line.splitn(3, ':').nth(2) {
            if path.ends_with(required_suffix) {
                return true;
            }
        }
    }
    false
}

/// Validates systemd-logind session file contents (`/run/systemd/sessions/<id>`):
/// must be a local (`REMOTE=0`), active (`ACTIVE=1` or `STATE=active`) graphical session
/// (`TYPE=wayland` or `TYPE=x11`) belonging to `expected_uid` (`UID=<uid>`).
/// Prevents SSH or background TTY `sudo` from popping the local desktop overlay, and binds
/// `sudo` (which calls `setuid(0)` before PAM) back to the kernel-tracked session owner.
pub fn session_is_local_active_graphical(raw_session: &str, expected_uid: libc::uid_t) -> bool {
    let mut uid_ok = false;
    let mut remote_ok = false;
    let mut active_ok = false;
    let mut graphical_ok = false;
    let expected_uid_str = expected_uid.to_string();

    for line in raw_session.lines() {
        let trimmed = line.trim();
        if let Some(v) = trimmed.strip_prefix("UID=") {
            uid_ok = v == expected_uid_str;
        } else if let Some(v) = trimmed.strip_prefix("REMOTE=") {
            remote_ok = v == "0" || v == "no";
        } else if let Some(v) = trimmed.strip_prefix("ACTIVE=") {
            if v == "1" || v == "yes" {
                active_ok = true;
            }
        } else if let Some(v) = trimmed.strip_prefix("STATE=") {
            if v == "active" {
                active_ok = true;
            }
        } else if let Some(v) = trimmed.strip_prefix("TYPE=") {
            graphical_ok = v == "wayland" || v == "x11";
        }
    }

    uid_ok && remote_ok && active_ok && graphical_ok
}

/// Validates whether a systemd-logind session file represents a local `systemd --user`
/// manager session (`CLASS=manager`, `REMOTE=0`, `UID=<expected_uid>`). Terminals launched via
/// `systemd --user` (e.g. KDE Plasma 6, GNOME, Hyprland+uwsm, `foot --server`) run inside this
/// session rather than directly in the login session.
pub fn session_is_local_user_manager(raw_session: &str, expected_uid: libc::uid_t) -> bool {
    let mut uid_ok = false;
    let mut remote_ok = false;
    let mut manager_class = false;
    let expected_uid_str = expected_uid.to_string();

    for line in raw_session.lines() {
        let trimmed = line.trim();
        if let Some(v) = trimmed.strip_prefix("UID=") {
            uid_ok = v == expected_uid_str;
        } else if let Some(v) = trimmed.strip_prefix("REMOTE=") {
            remote_ok = v == "0" || v == "no";
        } else if let Some(v) = trimmed.strip_prefix("CLASS=") {
            manager_class = v == "manager" || v == "manager-early";
        }
    }

    uid_ok && remote_ok && manager_class
}

/// Extracts `DISPLAY=<session_id>` from `/run/systemd/users/<uid>`.
pub fn extract_user_display_session(raw_user: &str) -> Option<String> {
    for line in raw_user.lines() {
        let trimmed = line.trim();
        if let Some(v) = trimmed.strip_prefix("DISPLAY=") {
            if !v.is_empty() && v.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_') {
                return Some(v.to_string());
            }
        }
    }
    None
}

fn cgroup_belongs_to_user_manager(raw_cgroup: &str, expected_uid: libc::uid_t) -> bool {
    let prefix = format!("/user.slice/user-{expected_uid}.slice/user@{expected_uid}.service/");
    raw_cgroup.lines().any(|line| {
        line.splitn(3, ':')
            .nth(2)
            .is_some_and(|path| path.starts_with(&prefix))
    })
}

fn read_systemd_session(sid: &str) -> Result<String, &'static str> {
    if sid.is_empty() || !sid.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_') {
        return Err("invalid systemd session id");
    }
    let path = PathBuf::from(format!("/run/systemd/sessions/{sid}"));
    let mut session_buf = String::new();
    fs::File::open(&path)
        .map_err(|_| "cannot open systemd session metadata")?
        .take(MAX_SESSION_BYTES as u64)
        .read_to_string(&mut session_buf)
        .map_err(|_| "cannot read systemd session metadata")?;
    Ok(session_buf)
}

fn verify_user_display_is_local_active_graphical(expected_uid: libc::uid_t) -> Result<(), &'static str> {
    let user_path = PathBuf::from(format!("/run/systemd/users/{expected_uid}"));
    let mut user_buf = String::new();
    fs::File::open(&user_path)
        .map_err(|_| "cannot open systemd user metadata")?
        .take(MAX_SESSION_BYTES as u64)
        .read_to_string(&mut user_buf)
        .map_err(|_| "cannot read systemd user metadata")?;

    let display_sid =
        extract_user_display_session(&user_buf).ok_or("user has no active display session")?;
    let display_buf = read_systemd_session(&display_sid)?;
    if session_is_local_active_graphical(&display_buf, expected_uid) {
        Ok(())
    } else {
        Err("user display session is not a local active graphical session")
    }
}

pub fn verify_local_graphical_session(expected_uid: libc::uid_t) -> Result<(), &'static str> {
    let mut sid_raw = String::new();
    fs::File::open("/proc/self/sessionid")
        .map_err(|_| "cannot open /proc/self/sessionid")?
        .take(64)
        .read_to_string(&mut sid_raw)
        .map_err(|_| "cannot read /proc/self/sessionid")?;

    let sid = sid_raw.trim();
    // 4294967295 (u32::MAX) means unset audit session ID (e.g. processes spawned by systemd --user
    // on kernels/configs without a manager audit session). Only allow fallback if this process is
    // strictly inside `user@<expected_uid>.service`.
    if sid.is_empty() || sid == "4294967295" || !sid.bytes().all(|b| b.is_ascii_digit()) {
        let mut cgroup_buf = String::new();
        fs::File::open("/proc/self/cgroup")
            .map_err(|_| "no active login session id")?
            .take(MAX_CGROUP_BYTES as u64)
            .read_to_string(&mut cgroup_buf)
            .map_err(|_| "no active login session id")?;
        if cgroup_belongs_to_user_manager(&cgroup_buf, expected_uid) {
            return verify_user_display_is_local_active_graphical(expected_uid);
        }
        return Err("no active login session id");
    }

    let session_buf = read_systemd_session(sid)?;
    if session_is_local_active_graphical(&session_buf, expected_uid) {
        return Ok(());
    }

    // Modern systemd puts `systemd --user` apps (KDE Plasma 6, GNOME, Hyprland+uwsm, foot-server)
    // in a local `CLASS=manager` session. Bind it to the user's active local graphical display.
    if session_is_local_user_manager(&session_buf, expected_uid) {
        return verify_user_display_is_local_active_graphical(expected_uid);
    }

    Err("caller session is not a local active graphical session for this user")
}

pub fn verify_binary_metadata(meta: &fs::Metadata) -> Result<(), &'static str> {
    if !meta.is_file() {
        return Err("agent_exe is not a regular file");
    }
    if meta.uid() != 0 {
        return Err("agent_exe must be owned by root");
    }
    if (meta.mode() & 0o022) != 0 {
        return Err("agent_exe must not be group- or world-writable");
    }
    Ok(())
}

/// Pinned `/proc/<pid>` directory fd preventing PID-reuse TOCTOU across checks.
pub struct PinnedAgentProc {
    dir_fd: OwnedFd,
    expected_dev: u64,
    expected_ino: u64,
    expected_uid: libc::uid_t,
}

impl PinnedAgentProc {
    fn open_at_bounded(&self, rel_name: &str, max_bytes: usize) -> Result<Vec<u8>, &'static str> {
        let name = CString::new(rel_name).map_err(|_| "invalid proc filename")?;
        let fd = unsafe {
            libc::openat(
                self.dir_fd.as_raw_fd(),
                name.as_ptr(),
                libc::O_RDONLY | libc::O_CLOEXEC | libc::O_NOFOLLOW,
            )
        };
        if fd < 0 {
            return Err("failed to openat proc entry");
        }
        let file = unsafe { fs::File::from_raw_fd(fd) };
        let mut buf = Vec::new();
        file.take((max_bytes + 1) as u64)
            .read_to_end(&mut buf)
            .map_err(|_| "failed to read proc entry")?;
        if buf.len() > max_bytes {
            return Err("proc entry exceeded safety limit");
        }
        Ok(buf)
    }

    fn readlink_exe(&self) -> Result<PathBuf, &'static str> {
        let mut buf = vec![0u8; 4096];
        let n = unsafe {
            libc::readlinkat(
                self.dir_fd.as_raw_fd(),
                c"exe".as_ptr(),
                buf.as_mut_ptr().cast::<libc::c_char>(),
                buf.len(),
            )
        };
        if n <= 0 || (n as usize) >= buf.len() {
            return Err("readlinkat exe failed");
        }
        buf.truncate(n as usize);
        Ok(PathBuf::from(OsStr::from_bytes(&buf)))
    }

    fn stat_exe(&self) -> Result<(u64, u64), &'static str> {
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        let rc = unsafe { libc::fstatat(self.dir_fd.as_raw_fd(), c"exe".as_ptr(), &mut st, 0) };
        if rc != 0 {
            return Err("fstatat exe failed");
        }
        Ok((st.st_dev, st.st_ino))
    }

    /// Re-verifies process liveness, executable inode, UID, and `TracerPid == 0`
    /// after PAM conversation completes.
    pub fn reverify_post_challenge(&self) -> Result<(), &'static str> {
        let (dev, ino) = self.stat_exe()?;
        if dev != self.expected_dev || ino != self.expected_ino {
            return Err("caller executable changed during challenge");
        }
        let status_bytes = self.open_at_bounded("status", MAX_STATUS_BYTES)?;
        let status_str =
            std::str::from_utf8(&status_bytes).map_err(|_| "non-utf8 caller proc status")?;
        if !status_matches_uid_and_untraced(status_str, self.expected_uid) {
            return Err("caller process integrity failed post-challenge");
        }
        Ok(())
    }
}

pub fn verify_agent_process(
    pid: libc::pid_t,
    caller_uid: libc::uid_t,
    cfg: &PamConfig,
) -> Result<PinnedAgentProc, &'static str> {
    if pid <= 1 {
        return Err("invalid caller pid");
    }

    let canonical_expected =
        fs::canonicalize(&cfg.agent_exe).map_err(|_| "cannot canonicalize agent_exe")?;
    let expected_meta =
        fs::metadata(&canonical_expected).map_err(|_| "cannot stat agent_exe")?;
    verify_binary_metadata(&expected_meta)?;

    let proc_path = CString::new(format!("/proc/{pid}")).map_err(|_| "invalid proc path")?;
    let raw_dir_fd = unsafe {
        libc::open(
            proc_path.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
        )
    };
    if raw_dir_fd < 0 {
        return Err("cannot open caller /proc directory");
    }
    let dir_fd = unsafe { OwnedFd::from_raw_fd(raw_dir_fd) };

    let pinned = PinnedAgentProc {
        dir_fd,
        expected_dev: expected_meta.dev(),
        expected_ino: expected_meta.ino(),
        expected_uid: caller_uid,
    };

    let actual_link = pinned.readlink_exe()?;
    if actual_link != canonical_expected {
        return Err("caller executable path mismatch");
    }

    let (actual_dev, actual_ino) = pinned.stat_exe()?;
    if actual_dev != pinned.expected_dev || actual_ino != pinned.expected_ino {
        return Err("caller executable inode mismatch");
    }

    let status_bytes = pinned.open_at_bounded("status", MAX_STATUS_BYTES)?;
    let status_str =
        std::str::from_utf8(&status_bytes).map_err(|_| "non-utf8 caller proc status")?;
    if !status_matches_uid_and_untraced(status_str, caller_uid) {
        return Err("caller process uid mismatch or being traced");
    }

    let env_bytes = pinned.open_at_bounded("environ", MAX_ENVIRON_BYTES)?;
    if !environ_is_clean(&env_bytes) {
        return Err("caller process has untrusted environment variables");
    }

    if let Some(required_suffix) = &cfg.cgroup_suffix {
        let cgroup_bytes = pinned.open_at_bounded("cgroup", MAX_CGROUP_BYTES)?;
        let cgroup_str =
            std::str::from_utf8(&cgroup_bytes).map_err(|_| "non-utf8 caller cgroup")?;
        if !cgroup_matches_suffix(cgroup_str, required_suffix) {
            return Err("caller process is not in required systemd cgroup");
        }
    }

    Ok(pinned)
}

pub fn sanitize_single_line(input: &str, max_len: usize) -> String {
    let mut out = String::with_capacity(input.len().min(max_len));
    let mut truncated = false;
    for ch in input.chars() {
        let replacement = if ch.is_control() { ' ' } else { ch };
        if out.len() + replacement.len_utf8() > max_len {
            truncated = true;
            break;
        }
        out.push(replacement);
    }
    let trimmed = out.trim().to_string();
    if truncated {
        format!("{trimmed} [truncated]")
    } else {
        trimmed
    }
}

/// Formats `/proc/self/cmdline` safely by discarding untrusted caller-controlled `argv[0]`
/// (preventing `argv[0]` padding spoofing) and prefixing with the verified PAM service name.
pub fn format_cmdline_args(service: &str, raw_cmdline: &[u8]) -> String {
    let args: Vec<String> = raw_cmdline
        .split(|&b| b == 0)
        .skip(1) // discard untrusted argv[0]
        .filter(|s| !s.is_empty())
        .map(|s| String::from_utf8_lossy(s).into_owned())
        .collect();
    let combined = if args.is_empty() {
        service.to_string()
    } else {
        format!("{service} {}", args.join(" "))
    };
    sanitize_single_line(&combined, 512)
}

pub fn read_self_cmdline(service: &str) -> String {
    let Ok(file) = fs::File::open("/proc/self/cmdline") else {
        return sanitize_single_line(service, 64);
    };
    let mut raw = Vec::new();
    if file.take(4096).read_to_end(&mut raw).is_err() {
        return sanitize_single_line(service, 64);
    }
    format_cmdline_args(service, &raw)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_valid_config() {
        let cfg = PamConfig::parse([
            "mode=socket",
            "agent_exe=/run/current-system/sw/bin/rootgate-agent",
            "group=wheel",
            "service=polkit-1,sudo",
            "cgroup_suffix=/rootgate-agent.service",
            "debug",
        ])
        .unwrap();

        assert_eq!(cfg.mode, AuthMode::Socket);
        assert_eq!(
            cfg.agent_exe,
            PathBuf::from("/run/current-system/sw/bin/rootgate-agent")
        );
        assert_eq!(cfg.allowed_group, "wheel");
        assert_eq!(
            cfg.cgroup_suffix.as_deref(),
            Some("/rootgate-agent.service")
        );
        assert!(cfg.allows_service("polkit-1"));
        assert!(cfg.allows_service("sudo"));
        assert!(!cfg.allows_service("login"));
        assert!(cfg.debug);
    }

    #[test]
    fn rejects_invalid_config_options() {
        assert!(PamConfig::parse(["group=wheel"]).is_err());
        assert!(PamConfig::parse(["agent_exe=relative/path"]).is_err());
        assert!(PamConfig::parse(["agent_exe=/bin/foo", "group=wheel bad"]).is_err());
        assert!(PamConfig::parse(["agent_exe=/bin/foo", "cgroup_suffix=relative"]).is_err());
        assert!(PamConfig::parse(["agent_exe=/bin/foo", "mode=invalid"]).is_err());
        assert!(PamConfig::parse(["agent_exe=/bin/foo", "unknown=1"]).is_err());
    }

    #[test]
    fn constant_time_eq_works() {
        assert!(constant_time_eq(b"CONSENT_OK:abcd", b"CONSENT_OK:abcd"));
        assert!(!constant_time_eq(b"CONSENT_OK:abcd", b"CONSENT_OK:abce"));
        assert!(!constant_time_eq(b"short", b"longer"));
    }

    #[test]
    fn environ_checker_enforces_trusted_paths_and_blocks_cwd_and_injection() {
        let clean = b"PATH=/usr/bin\0GDK_BACKEND=wayland\0LD_LIBRARY_PATH=/run/opengl-driver/lib:/nix/store/abc-lib/lib\0LD_PRELOAD=\0";
        assert!(environ_is_clean(clean));

        // Standard FHS / Arch Linux system prefixes must also be accepted.
        let clean_fhs = b"GDK_BACKEND=wayland\0VK_ICD_FILENAMES=/usr/share/vulkan/icd.d/radeon_icd.x86_64.json\0LIBGL_DRIVERS_PATH=/usr/lib/dri\0GIO_EXTRA_MODULES=/usr/lib/gio/modules\0";
        assert!(environ_is_clean(clean_fhs));

        // Empty entry in LD_LIBRARY_PATH triggers CWD lookup in glibc ld.so and must be rejected.
        assert!(!environ_is_clean(b"LD_LIBRARY_PATH=:/nix/store/abc/lib\0"));
        assert!(!environ_is_clean(b"LD_LIBRARY_PATH=/nix/store/abc/lib:\0"));
        assert!(!environ_is_clean(b"LD_LIBRARY_PATH=/nix/store/a::/nix/store/b\0"));

        assert!(!environ_is_clean(b"LD_PRELOAD=/tmp/evil.so\0"));
        assert!(!environ_is_clean(b"LD_LIBRARY_PATH=/tmp/evil\0"));
        assert!(!environ_is_clean(b"LD_LIBRARY_PATH=/nix/store/../tmp/evil\0"));
        assert!(!environ_is_clean(b"LD_LIBRARY_PATH=/usr/lib/../tmp/evil\0"));
        assert!(!environ_is_clean(b"LD_LIBRARY_PATH=/usr/lib/;/tmp/evil\0"));
        assert!(!environ_is_clean(b"LD_LIBRARY_PATH=/usr/lib/;\0"));
        assert!(!environ_is_clean(b"DBUS_SYSTEM_BUS_ADDRESS=unix:path=/tmp/fake\0"));
        assert!(!environ_is_clean(b"GDK_BACKEND=broadway\0"));
        assert!(!environ_is_clean(b"GTK4_MODULES=evil\0"));
        assert!(!environ_is_clean(b"GIO_EXTRA_MODULES=/home/user/evil\0"));
    }

    #[test]
    fn status_cgroup_and_session_checks() {
        let ok_status = "Name:\trootgate-agent\nTracerPid:\t0\nUid:\t1000\t1000\t1000\t1000\n";
        assert!(status_matches_uid_and_untraced(ok_status, 1000));
        assert!(!status_matches_uid_and_untraced(ok_status, 1001));

        let traced = "Name:\trootgate-agent\nTracerPid:\t4242\nUid:\t1000\t1000\t1000\t1000\n";
        assert!(!status_matches_uid_and_untraced(traced, 1000));

        let cg = "0::/user.slice/user-1000.slice/user@1000.service/app.slice/rootgate-agent.service\n";
        assert!(cgroup_matches_suffix(cg, "/rootgate-agent.service"));
        assert!(!cgroup_matches_suffix(cg, "/other.service"));
        assert!(cgroup_belongs_to_user_manager(cg, 1000));
        assert!(!cgroup_belongs_to_user_manager(cg, 1001));

        let wayland_session = "UID=1000\nACTIVE=1\nSTATE=active\nREMOTE=0\nTYPE=wayland\nCLASS=user\n";
        assert!(session_is_local_active_graphical(wayland_session, 1000));
        assert!(!session_is_local_active_graphical(wayland_session, 1001));

        let manager_session = "UID=1000\nACTIVE=1\nSTATE=active\nREMOTE=0\nTYPE=unspecified\nCLASS=manager\n";
        assert!(!session_is_local_active_graphical(manager_session, 1000));
        assert!(session_is_local_user_manager(manager_session, 1000));
        assert!(!session_is_local_user_manager(manager_session, 1001));

        let user_meta = "NAME=arch\nSTATE=active\nDISPLAY=1\nSESSIONS=2 1\n";
        assert_eq!(extract_user_display_session(user_meta).as_deref(), Some("1"));
        assert_eq!(extract_user_display_session("NAME=arch\nDISPLAY=\n"), None);

        let ssh_session = "UID=1000\nACTIVE=1\nSTATE=active\nREMOTE=1\nTYPE=tty\nCLASS=user\n";
        assert!(!session_is_local_active_graphical(ssh_session, 1000));
        assert!(!session_is_local_user_manager(ssh_session, 1000));

        let vt_tty = "UID=1000\nACTIVE=1\nSTATE=active\nREMOTE=0\nTYPE=tty\nCLASS=user\n";
        assert!(!session_is_local_active_graphical(vt_tty, 1000));
        assert!(!session_is_local_user_manager(vt_tty, 1000));
    }

    #[test]
    fn cmdline_formatting_ignores_spoofed_argv0_and_marks_truncation() {
        let mut spoofed = vec![b'A'; 600];
        spoofed.push(0);
        spoofed.extend_from_slice(b"sh\0-c\0id\0");
        assert_eq!(format_cmdline_args("sudo", &spoofed), "sudo sh -c id");

        let mut huge = b"sudo\0".to_vec();
        huge.extend_from_slice(&vec![b'x'; 700]);
        let formatted = format_cmdline_args("sudo", &huge);
        assert!(formatted.ends_with(" [truncated]"));
    }
}
