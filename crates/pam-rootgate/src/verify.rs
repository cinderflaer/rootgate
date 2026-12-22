use std::ffi::{CString, OsStr};
use std::fs;
use std::io::Read;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::PathBuf;

pub const CONSENT_CHALLENGE_PREFIX: &str = "ROOTGATE_CONSENT_V1:";
pub const CONSENT_RESPONSE_PREFIX: &str = "CONSENT_OK:";

const MAX_ENVIRON_BYTES: usize = 256 * 1024;
const MAX_STATUS_BYTES: usize = 64 * 1024;
const MAX_CGROUP_BYTES: usize = 16 * 1024;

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
/// store/driver prefixes (`/nix/store/`, `/run/opengl-driver/`, `/run/current-system/sw/`).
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
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PamConfig {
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
    if entry.is_empty() {
        return true;
    }
    // Reject path traversal components.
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
            for part in val.split(|&b| b == b':') {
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
            // Format: Real Effective Saved Filesystem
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
        // cgroup v2 line: "0::/user.slice/.../rootgate-agent.service"
        if let Some(path) = line.splitn(3, ':').nth(2) {
            if path.ends_with(required_suffix) {
                return true;
            }
        }
    }
    false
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_valid_config() {
        let cfg = PamConfig::parse([
            "agent_exe=/run/current-system/sw/bin/rootgate-agent",
            "group=wheel",
            "service=polkit-1,sudo",
            "cgroup_suffix=/rootgate-agent.service",
            "debug",
        ])
        .unwrap();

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
        assert!(PamConfig::parse(["agent_exe=/bin/foo", "unknown=1"]).is_err());
    }

    #[test]
    fn constant_time_eq_works() {
        assert!(constant_time_eq(b"CONSENT_OK:abcd", b"CONSENT_OK:abcd"));
        assert!(!constant_time_eq(b"CONSENT_OK:abcd", b"CONSENT_OK:abce"));
        assert!(!constant_time_eq(b"short", b"longer"));
    }

    #[test]
    fn environ_checker_enforces_trusted_paths_and_blocks_injection() {
        let clean = b"PATH=/usr/bin\0GDK_BACKEND=wayland\0LD_LIBRARY_PATH=/run/opengl-driver/lib:/nix/store/abc-lib/lib\0LD_PRELOAD=\0";
        assert!(environ_is_clean(clean));

        assert!(!environ_is_clean(b"LD_PRELOAD=/tmp/evil.so\0"));
        assert!(!environ_is_clean(b"LD_LIBRARY_PATH=/tmp/evil\0"));
        assert!(!environ_is_clean(b"LD_LIBRARY_PATH=/nix/store/../tmp/evil\0"));
        assert!(!environ_is_clean(b"DBUS_SYSTEM_BUS_ADDRESS=unix:path=/tmp/fake\0"));
        assert!(!environ_is_clean(b"GDK_BACKEND=broadway\0"));
        assert!(!environ_is_clean(b"GTK4_MODULES=evil\0"));
        assert!(!environ_is_clean(b"GIO_EXTRA_MODULES=/home/user/evil\0"));
    }

    #[test]
    fn status_and_cgroup_checks() {
        let ok_status = "Name:\trootgate-agent\nTracerPid:\t0\nUid:\t1000\t1000\t1000\t1000\n";
        assert!(status_matches_uid_and_untraced(ok_status, 1000));
        assert!(!status_matches_uid_and_untraced(ok_status, 1001));

        let traced = "Name:\trootgate-agent\nTracerPid:\t4242\nUid:\t1000\t1000\t1000\t1000\n";
        assert!(!status_matches_uid_and_untraced(traced, 1000));

        let cg = "0::/user.slice/user-1000.slice/user@1000.service/app.slice/rootgate-agent.service\n";
        assert!(cgroup_matches_suffix(cg, "/rootgate-agent.service"));
        assert!(!cgroup_matches_suffix(cg, "/other.service"));
    }
}
