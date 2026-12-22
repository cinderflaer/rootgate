//! PAM module (`pam_rootgate.so`) for one-time click-to-approve elevation consent.
//!
//! Supports two modes:
//! - `mode=conv` (default, for `/etc/pam.d/polkit-1`): verifies Polkit's agent-helper peer
//!   process and runs a nonce challenge over `PAM_CONV`.
//! - `mode=socket` (for `/etc/pam.d/sudo`): verifies local active graphical session + `O_NOFOLLOW`
//!   dirfd-pinned `/run/user/<uid>/rootgate/pam.sock`, authenticates the `rootgate-agent` peer via
//!   `SO_PEERCRED` + `/proc/<pid>`, requests interactive Allow/Deny consent, and returns
//!   `PAM_SUCCESS` (Allow), `PAM_AUTH_ERR` (explicit user Deny), or `PAM_IGNORE` (SSH/TTY/headless
//!   or unavailable agent -> clean fallback to `pam_unix`).

pub mod verify;

use std::ffi::{CStr, CString};
use std::io::{BufRead, BufReader, Read, Write};
use std::mem;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::raw::{c_char, c_int, c_void};
use std::os::unix::net::UnixStream;
use std::ptr;
use std::sync::atomic::{compiler_fence, Ordering};
use std::time::Duration;

use verify::{
    constant_time_eq, encode_hex_lower, expected_response, read_self_cmdline, sanitize_single_line,
    verify_agent_process, verify_local_graphical_session, volatile_zero_bytes, AuthMode, PamConfig,
    SecretBuf, CONSENT_CHALLENGE_PREFIX, SOCKET_DENIED_RESPONSE, SOCKET_PROTOCOL_HEADER,
};

const PAM_SUCCESS: c_int = 0;
const PAM_MAXTRIES: c_int = 11;
const PAM_IGNORE: c_int = 25;

const PAM_SERVICE: c_int = 1;
const PAM_USER: c_int = 2;
const PAM_RHOST: c_int = 4;
const PAM_CONV: c_int = 5;
const PAM_RUSER: c_int = 8;
const PAM_PROMPT_ECHO_OFF: c_int = 1;

#[repr(C)]
pub struct PamHandle {
    _private: [u8; 0],
}

#[repr(C)]
struct PamMessage {
    msg_style: c_int,
    msg: *const c_char,
}

#[repr(C)]
struct PamResponse {
    resp: *mut c_char,
    resp_retcode: c_int,
}

type PamConvFn = unsafe extern "C" fn(
    num_msg: c_int,
    msg: *mut *const PamMessage,
    resp: *mut *mut PamResponse,
    appdata_ptr: *mut c_void,
) -> c_int;

#[repr(C)]
struct PamConv {
    conv: Option<PamConvFn>,
    appdata_ptr: *mut c_void,
}

#[link(name = "pam")]
extern "C" {
    fn pam_get_item(
        pamh: *const PamHandle,
        item_type: c_int,
        item: *mut *const c_void,
    ) -> c_int;
}

#[derive(Debug, Clone, Copy)]
struct CallerCreds {
    pid: libc::pid_t,
    uid: libc::uid_t,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PamOutcome {
    Allow,
    Deny,
}

fn peer_creds_for_fd(fd: i32) -> Option<CallerCreds> {
    let mut ucred = libc::ucred {
        pid: 0,
        uid: 0,
        gid: 0,
    };
    let mut len = mem::size_of::<libc::ucred>() as libc::socklen_t;
    let rc = unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&mut ucred as *mut libc::ucred).cast::<c_void>(),
            &mut len,
        )
    };
    if rc == 0 && len as usize == mem::size_of::<libc::ucred>() && ucred.pid > 1 {
        Some(CallerCreds {
            pid: ucred.pid,
            uid: ucred.uid,
        })
    } else {
        None
    }
}

fn identify_polkit_caller() -> Result<CallerCreds, &'static str> {
    if let Some(creds) = peer_creds_for_fd(libc::STDIN_FILENO) {
        return Ok(creds);
    }

    // Fallback path: legacy setuid polkit-agent-helper-1 spawned over a pipe.
    let mut st: libc::stat = unsafe { mem::zeroed() };
    if unsafe { libc::fstat(libc::STDIN_FILENO, &mut st) } == 0
        && (st.st_mode & libc::S_IFMT) == libc::S_IFIFO
    {
        let ppid = unsafe { libc::getppid() };
        let ruid = unsafe { libc::getuid() };
        if ppid > 1 {
            return Ok(CallerCreds {
                pid: ppid,
                uid: ruid,
            });
        }
    }

    Err("unable to identify authenticated peer process")
}

fn get_pam_string_item(pamh: *const PamHandle, item_type: c_int) -> Result<String, &'static str> {
    let mut ptr_val: *const c_void = ptr::null();
    let rc = unsafe { pam_get_item(pamh, item_type, &mut ptr_val) };
    if rc != PAM_SUCCESS || ptr_val.is_null() {
        return Err("pam_get_item failed");
    }
    let cstr = unsafe { CStr::from_ptr(ptr_val.cast::<c_char>()) };
    cstr.to_str()
        .map(ToString::to_string)
        .map_err(|_| "pam item is not valid utf-8")
}

fn pam_rhost_is_local(pamh: *const PamHandle) -> bool {
    let mut ptr_val: *const c_void = ptr::null();
    let rc = unsafe { pam_get_item(pamh, PAM_RHOST, &mut ptr_val) };
    if rc != PAM_SUCCESS || ptr_val.is_null() {
        return true;
    }
    let cstr = unsafe { CStr::from_ptr(ptr_val.cast::<c_char>()) };
    let Ok(rhost) = cstr.to_str() else {
        return false;
    };
    if rhost.is_empty() || rhost == "localhost" {
        return true;
    }
    let mut host_buf = [0u8; 256];
    let rc = unsafe { libc::gethostname(host_buf.as_mut_ptr().cast::<c_char>(), host_buf.len()) };
    if rc != 0 {
        return false;
    }
    let nul_pos = host_buf.iter().position(|&b| b == 0).unwrap_or(host_buf.len());
    std::str::from_utf8(&host_buf[..nul_pos])
        .map(|local| local == rhost)
        .unwrap_or(false)
}

fn verify_user_and_group(
    caller_uid: libc::uid_t,
    pam_user: &str,
    allowed_group: &str,
) -> Result<String, &'static str> {
    let mut pwd: libc::passwd = unsafe { mem::zeroed() };
    let mut pwd_buf = vec![0u8; 4096];
    let mut pwd_res: *mut libc::passwd = ptr::null_mut();
    let rc = unsafe {
        libc::getpwuid_r(
            caller_uid,
            &mut pwd,
            pwd_buf.as_mut_ptr().cast::<c_char>(),
            pwd_buf.len(),
            &mut pwd_res,
        )
    };
    if rc != 0 || pwd_res.is_null() || pwd.pw_name.is_null() {
        return Err("failed to resolve caller uid");
    }
    let caller_name_cstr = unsafe { CStr::from_ptr(pwd.pw_name) };
    let caller_name = caller_name_cstr
        .to_str()
        .map_err(|_| "caller username not utf-8")?
        .to_string();

    if pam_user != caller_name && pam_user != "root" {
        return Err("pam_user does not match caller or root");
    }

    let group_cstr = CString::new(allowed_group).map_err(|_| "invalid group name")?;
    let mut grp: libc::group = unsafe { mem::zeroed() };
    let mut grp_buf_len = 8192usize;
    let target_gid = loop {
        let mut grp_buf = vec![0u8; grp_buf_len];
        let mut grp_res: *mut libc::group = ptr::null_mut();
        let rc = unsafe {
            libc::getgrnam_r(
                group_cstr.as_ptr(),
                &mut grp,
                grp_buf.as_mut_ptr().cast::<c_char>(),
                grp_buf.len(),
                &mut grp_res,
            )
        };
        if rc == libc::ERANGE && grp_buf_len < 1024 * 1024 {
            grp_buf_len *= 2;
            continue;
        }
        if rc != 0 || grp_res.is_null() {
            return Err("allowed group not found");
        }
        break grp.gr_gid;
    };

    let mut ngroups: c_int = 32;
    let mut groups: Vec<libc::gid_t> = vec![0; ngroups as usize];
    let rc =
        unsafe { libc::getgrouplist(pwd.pw_name, pwd.pw_gid, groups.as_mut_ptr(), &mut ngroups) };
    if rc < 0 {
        if ngroups <= 0 || ngroups > 4096 {
            return Err("unreasonable group count");
        }
        groups.resize(ngroups as usize, 0);
        let rc2 = unsafe {
            libc::getgrouplist(pwd.pw_name, pwd.pw_gid, groups.as_mut_ptr(), &mut ngroups)
        };
        if rc2 < 0 {
            return Err("getgrouplist failed");
        }
    }
    groups.truncate(ngroups.max(0) as usize);

    if groups.contains(&target_gid) {
        Ok(caller_name)
    } else {
        Err("caller is not a member of allowed group")
    }
}

fn fill_random(buf: &mut [u8]) -> Result<(), &'static str> {
    let mut filled = 0;
    while filled < buf.len() {
        let rc = unsafe {
            libc::getrandom(
                buf[filled..].as_mut_ptr().cast::<c_void>(),
                buf.len() - filled,
                0,
            )
        };
        if rc < 0 {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            return Err("getrandom failed");
        }
        if rc == 0 {
            return Err("getrandom returned zero bytes");
        }
        filled += rc as usize;
    }
    Ok(())
}

fn run_conv_consent_challenge(pamh: *const PamHandle) -> Result<(), &'static str> {
    let mut conv_ptr: *const c_void = ptr::null();
    let rc = unsafe { pam_get_item(pamh, PAM_CONV, &mut conv_ptr) };
    if rc != PAM_SUCCESS || conv_ptr.is_null() {
        return Err("missing PAM_CONV");
    }
    let conv = unsafe { &*conv_ptr.cast::<PamConv>() };
    let conv_fn = conv.conv.ok_or("null PAM_CONV callback")?;

    let mut nonce_raw = [0u8; 24];
    fill_random(&mut nonce_raw)?;
    let nonce_hex = encode_hex_lower(&nonce_raw);
    volatile_zero_bytes(&mut nonce_raw);

    let prompt_buf = SecretBuf::from_string(format!("{CONSENT_CHALLENGE_PREFIX}{nonce_hex}\0"));
    let expected = SecretBuf::from_string(expected_response(&nonce_hex));
    drop(SecretBuf::from_string(nonce_hex));

    let msg = PamMessage {
        msg_style: PAM_PROMPT_ECHO_OFF,
        msg: prompt_buf.as_bytes().as_ptr().cast::<c_char>(),
    };
    let mut msg_ptr: *const PamMessage = &msg;
    let mut resp_ptr: *mut PamResponse = ptr::null_mut();

    let conv_rc = unsafe { conv_fn(1, &mut msg_ptr, &mut resp_ptr, conv.appdata_ptr) };
    if conv_rc != PAM_SUCCESS || resp_ptr.is_null() {
        return Err("PAM conversation failed");
    }

    let matched = unsafe {
        let resp = &*resp_ptr;
        let ok = if !resp.resp.is_null() {
            let bytes = CStr::from_ptr(resp.resp).to_bytes();
            let eq = constant_time_eq(bytes, expected.as_bytes());
            let raw = resp.resp.cast::<u8>();
            for i in 0..bytes.len() {
                ptr::write_volatile(raw.add(i), 0);
            }
            compiler_fence(Ordering::SeqCst);
            libc::free(resp.resp.cast::<c_void>());
            eq
        } else {
            false
        };
        libc::free(resp_ptr.cast::<c_void>());
        ok
    };

    if matched {
        Ok(())
    } else {
        Err("consent challenge response mismatch")
    }
}

/// Opens `/run/user/<caller_uid>/rootgate/pam.sock` without following symlinks at any component
/// using `O_DIRECTORY | O_NOFOLLOW` dirfds and `O_PATH | O_NOFOLLOW` on the socket inode, then
/// connects through `/proc/self/fd/<sock_fd>` to eliminate symlink/TOCTOU races.
fn connect_pinned_agent_socket(caller_uid: libc::uid_t) -> Result<UnixStream, &'static str> {
    let run_user_path =
        CString::new(format!("/run/user/{caller_uid}")).map_err(|_| "invalid runtime path")?;
    let run_user_fd = unsafe {
        libc::open(
            run_user_path.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if run_user_fd < 0 {
        return Err("user runtime dir missing");
    }
    let run_user_fd = unsafe { OwnedFd::from_raw_fd(run_user_fd) };

    let mut st: libc::stat = unsafe { mem::zeroed() };
    if unsafe { libc::fstat(run_user_fd.as_raw_fd(), &mut st) } != 0
        || (st.st_mode & libc::S_IFMT) != libc::S_IFDIR
        || st.st_uid != caller_uid
        || (st.st_mode & 0o022) != 0
    {
        return Err("user runtime dir has unsafe ownership or mode");
    }

    let rg_fd = unsafe {
        libc::openat(
            run_user_fd.as_raw_fd(),
            c"rootgate".as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if rg_fd < 0 {
        return Err("rootgate runtime dir missing");
    }
    let rg_fd = unsafe { OwnedFd::from_raw_fd(rg_fd) };

    if unsafe { libc::fstat(rg_fd.as_raw_fd(), &mut st) } != 0
        || (st.st_mode & libc::S_IFMT) != libc::S_IFDIR
        || st.st_uid != caller_uid
        || (st.st_mode & 0o077) != 0
    {
        return Err("rootgate runtime dir must be 0700 owned by caller");
    }

    let sock_path_fd = unsafe {
        libc::openat(
            rg_fd.as_raw_fd(),
            c"pam.sock".as_ptr(),
            libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if sock_path_fd < 0 {
        return Err("rootgate pam.sock not running");
    }
    let sock_path_fd = unsafe { OwnedFd::from_raw_fd(sock_path_fd) };

    if unsafe { libc::fstat(sock_path_fd.as_raw_fd(), &mut st) } != 0
        || (st.st_mode & libc::S_IFMT) != libc::S_IFSOCK
        || st.st_uid != caller_uid
    {
        return Err("rootgate pam.sock is not a caller-owned unix socket");
    }

    let proc_fd_path = format!("/proc/self/fd/{}", sock_path_fd.as_raw_fd());
    UnixStream::connect(&proc_fd_path).map_err(|_| "failed to connect to pinned pam.sock")
}

fn lookup_uid_for_username(username: &str) -> Result<libc::uid_t, &'static str> {
    let name_cstr = CString::new(username).map_err(|_| "invalid username")?;
    let mut pwd: libc::passwd = unsafe { mem::zeroed() };
    let mut pwd_buf = vec![0u8; 4096];
    let mut pwd_res: *mut libc::passwd = ptr::null_mut();
    let rc = unsafe {
        libc::getpwnam_r(
            name_cstr.as_ptr(),
            &mut pwd,
            pwd_buf.as_mut_ptr().cast::<c_char>(),
            pwd_buf.len(),
            &mut pwd_res,
        )
    };
    if rc != 0 || pwd_res.is_null() {
        return Err("failed to resolve username to uid");
    }
    Ok(pwd.pw_uid)
}

/// Resolves the invoking desktop user's UID in `mode=socket`.
///
/// `sudo` calls `setresuid(0, 0, 0)` before `pam_authenticate`, so `getuid()` is 0.
/// In that case we resolve `PAM_RUSER` (falling back to `PAM_USER`) and bind it against
/// the kernel-tracked systemd session owner (`UID=<uid>` in `/run/systemd/sessions/<sid>`).
fn resolve_socket_caller_uid(
    pamh: *const PamHandle,
    pam_user: &str,
) -> Result<libc::uid_t, &'static str> {
    let ruid = unsafe { libc::getuid() };
    if ruid != 0 {
        return Ok(ruid);
    }

    let ruser = get_pam_string_item(pamh, PAM_RUSER).ok();
    let candidate = ruser
        .as_deref()
        .filter(|s| !s.is_empty())
        .unwrap_or(pam_user);
    let uid = lookup_uid_for_username(candidate)?;
    if uid == 0 {
        return Err("root caller does not use desktop socket consent");
    }
    Ok(uid)
}

fn run_socket_consent(
    pamh: *const PamHandle,
    service: &str,
    pam_user: &str,
    cfg: &PamConfig,
) -> Result<PamOutcome, &'static str> {
    if !pam_rhost_is_local(pamh) {
        return Err("remote PAM_RHOST session not permitted for local GUI consent");
    }

    let caller_uid = resolve_socket_caller_uid(pamh, pam_user)?;
    verify_local_graphical_session(caller_uid)?;

    let caller_name = verify_user_and_group(caller_uid, pam_user, &cfg.allowed_group)?;
    let mut stream = connect_pinned_agent_socket(caller_uid)?;

    let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
    let _ = stream.set_read_timeout(Some(Duration::from_secs(120)));

    let peer = peer_creds_for_fd(stream.as_raw_fd()).ok_or("missing SO_PEERCRED on pam.sock")?;
    if peer.uid != caller_uid {
        return Err("pam.sock peer uid mismatch");
    }

    let pinned = verify_agent_process(peer.pid, caller_uid, cfg)?;

    let mut nonce_raw = [0u8; 24];
    fill_random(&mut nonce_raw)?;
    let nonce_hex = encode_hex_lower(&nonce_raw);
    volatile_zero_bytes(&mut nonce_raw);

    let expected = SecretBuf::from_string(expected_response(&nonce_hex));
    let cmdline = read_self_cmdline(service);
    let safe_service = sanitize_single_line(service, 64);
    let safe_user = sanitize_single_line(&caller_name, 64);

    let payload = SecretBuf::from_string(format!(
        "{SOCKET_PROTOCOL_HEADER}\nservice={safe_service}\nuser={safe_user}\ncommand={cmdline}\nnonce={nonce_hex}\n\n"
    ));
    drop(SecretBuf::from_string(nonce_hex));

    stream
        .write_all(payload.as_bytes())
        .and_then(|_| stream.flush())
        .map_err(|_| "failed to write consent request to pam.sock")?;
    drop(payload);

    let mut reader = BufReader::new(stream.take(256));
    let mut line = String::new();
    let n = reader
        .read_line(&mut line)
        .map_err(|_| "failed to read consent response from pam.sock")?;
    let line_guard = SecretBuf::from_string(line);
    if n == 0 {
        return Err("pam.sock closed without response");
    }

    let trimmed = std::str::from_utf8(line_guard.as_bytes())
        .map_err(|_| "non-utf8 consent response")?
        .trim_end_matches(&['\r', '\n'][..]);

    if constant_time_eq(trimmed.as_bytes(), expected.as_bytes()) {
        pinned.reverify_post_challenge()?;
        Ok(PamOutcome::Allow)
    } else if trimmed == SOCKET_DENIED_RESPONSE {
        Ok(PamOutcome::Deny)
    } else {
        Err("unexpected consent response from pam.sock")
    }
}

fn authenticate_impl(
    pamh: *const PamHandle,
    argc: c_int,
    argv: *const *const c_char,
) -> Result<PamOutcome, &'static str> {
    if pamh.is_null() {
        return Err("null pam handle");
    }
    if argc < 0 || (argc > 0 && argv.is_null()) {
        return Err("invalid pam argv");
    }
    let argc_usize = argc as usize;
    if argc_usize > (isize::MAX as usize) / mem::size_of::<*const c_char>() {
        return Err("pam argc overflow");
    }

    let raw_args = if argc_usize == 0 {
        &[][..]
    } else {
        unsafe { std::slice::from_raw_parts(argv, argc_usize) }
    };

    let mut arg_strings = Vec::with_capacity(raw_args.len());
    for &p in raw_args {
        if p.is_null() {
            return Err("null pam arg entry");
        }
        let s = unsafe { CStr::from_ptr(p) }
            .to_str()
            .map_err(|_| "non-utf8 pam arg")?;
        arg_strings.push(s);
    }

    let cfg = PamConfig::parse(arg_strings)?;
    let log_err = |err: &'static str| -> Result<PamOutcome, &'static str> {
        if cfg.debug {
            eprintln!("pam_rootgate: ignored ({err})");
        }
        Err(err)
    };

    let service = match get_pam_string_item(pamh, PAM_SERVICE) {
        Ok(s) => s,
        Err(e) => return log_err(e),
    };
    if !cfg.allows_service(&service) {
        return log_err("PAM service not permitted");
    }

    let pam_user = match get_pam_string_item(pamh, PAM_USER) {
        Ok(u) => u,
        Err(e) => return log_err(e),
    };

    match cfg.mode {
        AuthMode::Socket => match run_socket_consent(pamh, &service, &pam_user, &cfg) {
            Ok(outcome) => {
                if cfg.debug {
                    eprintln!("pam_rootgate: socket outcome={outcome:?} for service '{service}'");
                }
                Ok(outcome)
            }
            Err(e) => log_err(e),
        },
        AuthMode::Conv => {
            let caller = match identify_polkit_caller() {
                Ok(c) => c,
                Err(e) => return log_err(e),
            };
            let pinned = match verify_agent_process(caller.pid, caller.uid, &cfg) {
                Ok(p) => p,
                Err(e) => return log_err(e),
            };
            if let Err(e) = verify_user_and_group(caller.uid, &pam_user, &cfg.allowed_group) {
                return log_err(e);
            }
            if let Err(e) = run_conv_consent_challenge(pamh) {
                return log_err(e);
            }
            if let Err(e) = pinned.reverify_post_challenge() {
                return log_err(e);
            }
            if cfg.debug {
                eprintln!("pam_rootgate: consent verified for service '{service}'");
            }
            Ok(PamOutcome::Allow)
        }
    }
}

/// PAM authentication entrypoint (`auth`).
///
/// # Safety
/// Must be called by Linux-PAM with a valid `pamh` handle and `argv` pointing to
/// `argc` NUL-terminated C strings (or `argc == 0`).
#[no_mangle]
pub unsafe extern "C" fn pam_sm_authenticate(
    pamh: *mut PamHandle,
    _flags: c_int,
    argc: c_int,
    argv: *const *const c_char,
) -> c_int {
    let result = std::panic::catch_unwind(|| authenticate_impl(pamh, argc, argv));
    match result {
        Ok(Ok(PamOutcome::Allow)) => PAM_SUCCESS,
        Ok(Ok(PamOutcome::Deny)) => PAM_MAXTRIES,
        Ok(Err(_)) | Err(_) => PAM_IGNORE,
    }
}

/// PAM credential entrypoint (`auth`).
///
/// # Safety
/// Must follow the Linux-PAM `pam_sm_setcred` C ABI contract.
#[no_mangle]
pub unsafe extern "C" fn pam_sm_setcred(
    _pamh: *mut PamHandle,
    _flags: c_int,
    _argc: c_int,
    _argv: *const *const c_char,
) -> c_int {
    PAM_IGNORE
}
