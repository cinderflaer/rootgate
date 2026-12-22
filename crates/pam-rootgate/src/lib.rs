//! PAM module (`pam_rootgate.so`) for one-time click-to-approve Polkit consent.
//!
//! Designed to be configured as `auth sufficient pam_rootgate.so agent_exe=/abs/path`
//! ahead of `pam_unix.so` in `/etc/pam.d/polkit-1`. Any verification failure returns
//! `PAM_IGNORE` so PAM falls back safely to standard password authentication.

pub mod verify;

use std::ffi::{CStr, CString};
use std::mem;
use std::os::raw::{c_char, c_int, c_void};
use std::ptr;
use std::sync::atomic::{compiler_fence, Ordering};

use verify::{
    constant_time_eq, encode_hex_lower, expected_response, verify_agent_process, PamConfig,
    CONSENT_CHALLENGE_PREFIX,
};

const PAM_SUCCESS: c_int = 0;
const PAM_IGNORE: c_int = 25;

const PAM_SERVICE: c_int = 1;
const PAM_USER: c_int = 2;
const PAM_CONV: c_int = 5;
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

fn identify_caller() -> Result<CallerCreds, &'static str> {
    // Primary path: modern Polkit (125+) uses systemd socket activation
    // (/run/polkit/agent-helper.socket) with the accepted Unix socket on STDIN_FILENO.
    let mut ucred = libc::ucred {
        pid: 0,
        uid: 0,
        gid: 0,
    };
    let mut len = mem::size_of::<libc::ucred>() as libc::socklen_t;
    let rc = unsafe {
        libc::getsockopt(
            libc::STDIN_FILENO,
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&mut ucred as *mut libc::ucred).cast::<c_void>(),
            &mut len,
        )
    };
    if rc == 0 && len as usize == mem::size_of::<libc::ucred>() && ucred.pid > 1 {
        return Ok(CallerCreds {
            pid: ucred.pid,
            uid: ucred.uid,
        });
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

fn verify_user_and_group(
    caller_uid: libc::uid_t,
    pam_user: &str,
    allowed_group: &str,
) -> Result<(), &'static str> {
    // Look up caller passwd entry.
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
        .map_err(|_| "caller username not utf-8")?;

    // Only permit authenticating as oneself or root (when authorized in allowed_group).
    if pam_user != caller_name && pam_user != "root" {
        return Err("pam_user does not match caller or root");
    }

    // Look up allowed_group gid (growing buffer on ERANGE for large groups).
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

    // Fetch supplementary groups for caller.
    let mut ngroups: c_int = 32;
    let mut groups: Vec<libc::gid_t> = vec![0; ngroups as usize];
    let rc = unsafe {
        libc::getgrouplist(
            pwd.pw_name,
            pwd.pw_gid,
            groups.as_mut_ptr(),
            &mut ngroups,
        )
    };
    if rc < 0 {
        if ngroups <= 0 || ngroups > 4096 {
            return Err("unreasonable group count");
        }
        groups.resize(ngroups as usize, 0);
        let rc2 = unsafe {
            libc::getgrouplist(
                pwd.pw_name,
                pwd.pw_gid,
                groups.as_mut_ptr(),
                &mut ngroups,
            )
        };
        if rc2 < 0 {
            return Err("getgrouplist failed");
        }
    }
    groups.truncate(ngroups.max(0) as usize);

    if groups.contains(&target_gid) {
        Ok(())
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

fn run_consent_challenge(pamh: *const PamHandle) -> Result<(), &'static str> {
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
    let prompt_str = format!("{CONSENT_CHALLENGE_PREFIX}{nonce_hex}");
    let prompt_cstr = CString::new(prompt_str).map_err(|_| "prompt cstring error")?;

    let msg = PamMessage {
        msg_style: PAM_PROMPT_ECHO_OFF,
        msg: prompt_cstr.as_ptr(),
    };
    let mut msg_ptr: *const PamMessage = &msg;
    let mut resp_ptr: *mut PamResponse = ptr::null_mut();

    let conv_rc = unsafe { conv_fn(1, &mut msg_ptr, &mut resp_ptr, conv.appdata_ptr) };
    if conv_rc != PAM_SUCCESS || resp_ptr.is_null() {
        return Err("PAM conversation failed");
    }

    let expected = expected_response(&nonce_hex);
    let matched = unsafe {
        let resp = &*resp_ptr;
        let ok = if !resp.resp.is_null() {
            let bytes = CStr::from_ptr(resp.resp).to_bytes();
            let eq = constant_time_eq(bytes, expected.as_bytes());
            // Volatile zeroize response buffer before freeing to prevent dead-store elimination.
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

fn authenticate_impl(
    pamh: *const PamHandle,
    argc: c_int,
    argv: *const *const c_char,
) -> Result<(), &'static str> {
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
    let log_err = |err: &'static str| -> Result<(), &'static str> {
        if cfg.debug {
            eprintln!("pam_rootgate: rejected ({err})");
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
    let caller = match identify_caller() {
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
    if let Err(e) = run_consent_challenge(pamh) {
        return log_err(e);
    }
    if let Err(e) = pinned.reverify_post_challenge() {
        return log_err(e);
    }
    if cfg.debug {
        eprintln!("pam_rootgate: consent verified for service '{service}'");
    }
    Ok(())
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
        Ok(Ok(())) => PAM_SUCCESS,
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
