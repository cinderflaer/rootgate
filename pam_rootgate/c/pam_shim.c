#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <limits.h>
#include <pwd.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/random.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/types.h>
#include <sys/un.h>
#include <unistd.h>

/* Linux-PAM C ABI declarations (header-free, matches Linux-PAM 1.x ABI). */
#define RG_PAM_SUCCESS         0
#define RG_PAM_MAXTRIES        11
#define RG_PAM_IGNORE          25
#define RG_PAM_PROMPT_ECHO_OFF 1

struct rg_pam_message {
    int msg_style;
    const char *msg;
};

struct rg_pam_response {
    char *resp;
    int resp_retcode;
};

typedef int (*rg_pam_conv_fn)(
    int num_msg,
    const struct rg_pam_message **msg,
    struct rg_pam_response **resp,
    void *appdata_ptr
);

struct rg_pam_conv {
    rg_pam_conv_fn conv;
    void *appdata_ptr;
};

extern int pam_get_item(const void *pamh, int item_type, const void **item);

/* Blood exported entrypoint (returns 1=Allow, 2=Deny, 0/other=Ignore/Trap). */
extern int32_t rg_pam_authenticate_blood(const void *pamh, int32_t argc, const void *argv);

static void volatile_zero(void *ptr, size_t len) {
    volatile unsigned char *p = (volatile unsigned char *)ptr;
    for (size_t i = 0; i < len; i++) {
        p[i] = 0;
    }
    __atomic_signal_fence(__ATOMIC_SEQ_CST);
}

void rg_pam_volatile_zero(uint8_t *ptr, size_t len) {
    if (ptr != NULL && len > 0) {
        volatile_zero(ptr, len);
    }
}

/* Fail-closed C trampoline invoked by Blood's @export("pam_sm_authenticate").
 * Maps Blood trap unwind (0) and any error to PAM_IGNORE (25). */
int32_t rg_pam_dispatch_authenticate(const void *pamh, int32_t flags, int32_t argc, const void *argv) {
    (void)flags;
    int32_t rc = rg_pam_authenticate_blood(pamh, argc, argv);
    if (rc == 1) {
        return RG_PAM_SUCCESS;
    }
    if (rc == 2) {
        return RG_PAM_MAXTRIES;
    }
    return RG_PAM_IGNORE;
}

/* Copy argv[idx] into out buffer. Returns length, or -1 on error/null/overflow. */
int64_t rg_pam_argv_at(const void *argv_raw, int32_t argc, int32_t idx, uint8_t *out, size_t cap) {
    if (argv_raw == NULL || argc < 0 || idx < 0 || idx >= argc) {
        return -1;
    }
    const char *const *argv = (const char *const *)argv_raw;
    const char *s = argv[idx];
    if (s == NULL) {
        return -1;
    }
    size_t len = strlen(s);
    if (len > cap) {
        return -1;
    }
    if (len > 0 && out != NULL) {
        memcpy(out, s, len);
    }
    return (int64_t)len;
}

/* Fetch a PAM string item via pam_get_item. Returns len, -2 if NULL/absent, -1 on error. */
int64_t rg_pam_get_string_item(const void *pamh, int32_t item_type, uint8_t *out, size_t cap) {
    if (pamh == NULL) {
        return -1;
    }
    const void *val = NULL;
    int rc = pam_get_item(pamh, item_type, &val);
    if (rc != RG_PAM_SUCCESS || val == NULL) {
        return -2;
    }
    const char *s = (const char *)val;
    size_t len = strlen(s);
    if (len > cap) {
        return -1;
    }
    if (len > 0 && out != NULL) {
        memcpy(out, s, len);
    }
    return (int64_t)len;
}

/* Run PAM_CONV with PAM_PROMPT_ECHO_OFF and zeroize/free PAM's response immediately. */
int64_t rg_pam_run_conv_prompt(
    const void *pamh,
    const uint8_t *prompt_ptr,
    size_t prompt_len,
    uint8_t *resp_out,
    size_t resp_cap
) {
    if (pamh == NULL || prompt_ptr == NULL) {
        return -1;
    }
    const void *conv_ptr = NULL;
    int rc = pam_get_item(pamh, 5 /* PAM_CONV */, &conv_ptr);
    if (rc != RG_PAM_SUCCESS || conv_ptr == NULL) {
        return -1;
    }
    const struct rg_pam_conv *conv = (const struct rg_pam_conv *)conv_ptr;
    if (conv->conv == NULL) {
        return -1;
    }

    char *prompt_c = (char *)malloc(prompt_len + 1);
    if (prompt_c == NULL) {
        return -1;
    }
    memcpy(prompt_c, prompt_ptr, prompt_len);
    prompt_c[prompt_len] = '\0';

    struct rg_pam_message msg;
    msg.msg_style = RG_PAM_PROMPT_ECHO_OFF;
    msg.msg = prompt_c;
    const struct rg_pam_message *msg_ptr = &msg;
    struct rg_pam_response *resp_ptr = NULL;

    int conv_rc = conv->conv(1, &msg_ptr, &resp_ptr, conv->appdata_ptr);
    volatile_zero(prompt_c, prompt_len + 1);
    free(prompt_c);

    if (conv_rc != RG_PAM_SUCCESS || resp_ptr == NULL) {
        if (resp_ptr != NULL) {
            free(resp_ptr);
        }
        return -1;
    }

    int64_t out_len = -1;
    if (resp_ptr->resp != NULL) {
        size_t rlen = strlen(resp_ptr->resp);
        if (rlen <= resp_cap && (rlen == 0 || resp_out != NULL)) {
            if (rlen > 0) {
                memcpy(resp_out, resp_ptr->resp, rlen);
            }
            out_len = (int64_t)rlen;
        }
        volatile_zero(resp_ptr->resp, rlen);
        free(resp_ptr->resp);
    }
    free(resp_ptr);
    return out_len;
}

int32_t rg_pam_peer_creds(int32_t fd, int32_t *out_pid, uint32_t *out_uid) {
    struct ucred uc;
    memset(&uc, 0, sizeof(uc));
    socklen_t len = (socklen_t)sizeof(uc);
    if (getsockopt(fd, SOL_SOCKET, SO_PEERCRED, &uc, &len) == 0
        && len == (socklen_t)sizeof(uc)
        && uc.pid > 1) {
        *out_pid = (int32_t)uc.pid;
        *out_uid = (uint32_t)uc.uid;
        return 0;
    }
    return -1;
}

int32_t rg_pam_stdin_fifo_parent(int32_t *out_pid, uint32_t *out_uid) {
    struct stat st;
    memset(&st, 0, sizeof(st));
    if (fstat(STDIN_FILENO, &st) == 0 && S_ISFIFO(st.st_mode)) {
        pid_t ppid = getppid();
        uid_t ruid = getuid();
        if (ppid > 1) {
            *out_pid = (int32_t)ppid;
            *out_uid = (uint32_t)ruid;
            return 0;
        }
    }
    return -1;
}

uint32_t rg_pam_getuid(void) {
    return (uint32_t)getuid();
}

int64_t rg_pam_gethostname(uint8_t *out, size_t cap) {
    if (out == NULL || cap < 2) {
        return -1;
    }
    char buf[256];
    memset(buf, 0, sizeof(buf));
    if (gethostname(buf, sizeof(buf)) != 0) {
        return -1;
    }
    buf[sizeof(buf) - 1] = '\0';
    size_t len = strlen(buf);
    if (len > cap) {
        return -1;
    }
    memcpy(out, buf, len);
    return (int64_t)len;
}

/* Resolves caller UID -> username + verifies membership in allowed_group.
 * Copies username into out_name (returns length) or -1 on error/non-member. */
int64_t rg_pam_verify_user_group(
    uint32_t caller_uid,
    const uint8_t *group_ptr,
    size_t group_len,
    uint8_t *out_name,
    size_t out_cap
) {
    if (group_ptr == NULL || group_len == 0 || group_len >= 256) {
        return -1;
    }

    struct passwd pwd;
    struct passwd *pwd_res = NULL;
    char pwd_buf[4096];
    if (getpwuid_r((uid_t)caller_uid, &pwd, pwd_buf, sizeof(pwd_buf), &pwd_res) != 0
        || pwd_res == NULL || pwd.pw_name == NULL) {
        return -1;
    }

    char group_c[256];
    memcpy(group_c, group_ptr, group_len);
    group_c[group_len] = '\0';

    struct group grp;
    struct group *grp_res = NULL;
    size_t grp_buf_len = 8192;
    gid_t target_gid = 0;
    int found_grp = 0;
    while (grp_buf_len <= 1024 * 1024) {
        char *grp_buf = (char *)malloc(grp_buf_len);
        if (grp_buf == NULL) {
            return -1;
        }
        int grc = getgrnam_r(group_c, &grp, grp_buf, grp_buf_len, &grp_res);
        if (grc == ERANGE) {
            free(grp_buf);
            grp_buf_len *= 2;
            continue;
        }
        if (grc == 0 && grp_res != NULL) {
            target_gid = grp.gr_gid;
            found_grp = 1;
        }
        free(grp_buf);
        break;
    }
    if (!found_grp) {
        return -1;
    }

    int ngroups = 32;
    gid_t *groups = (gid_t *)calloc((size_t)ngroups, sizeof(gid_t));
    if (groups == NULL) {
        return -1;
    }
    int rc = getgrouplist(pwd.pw_name, pwd.pw_gid, groups, &ngroups);
    if (rc < 0) {
        if (ngroups <= 0 || ngroups > 4096) {
            free(groups);
            return -1;
        }
        gid_t *grown = (gid_t *)realloc(groups, (size_t)ngroups * sizeof(gid_t));
        if (grown == NULL) {
            free(groups);
            return -1;
        }
        groups = grown;
        rc = getgrouplist(pwd.pw_name, pwd.pw_gid, groups, &ngroups);
        if (rc < 0) {
            free(groups);
            return -1;
        }
    }

    int member = 0;
    for (int i = 0; i < ngroups; i++) {
        if (groups[i] == target_gid) {
            member = 1;
            break;
        }
    }
    free(groups);
    if (!member) {
        return -1;
    }

    size_t nlen = strlen(pwd.pw_name);
    if (nlen > out_cap) {
        return -1;
    }
    if (nlen > 0 && out_name != NULL) {
        memcpy(out_name, pwd.pw_name, nlen);
    }
    return (int64_t)nlen;
}

int32_t rg_pam_lookup_uid(const uint8_t *name_ptr, size_t name_len, uint32_t *out_uid) {
    if (name_ptr == NULL || name_len == 0 || name_len >= 256) {
        return -1;
    }
    char name_c[256];
    memcpy(name_c, name_ptr, name_len);
    name_c[name_len] = '\0';

    struct passwd pwd;
    struct passwd *pwd_res = NULL;
    char pwd_buf[4096];
    if (getpwnam_r(name_c, &pwd, pwd_buf, sizeof(pwd_buf), &pwd_res) != 0 || pwd_res == NULL) {
        return -1;
    }
    *out_uid = (uint32_t)pwd.pw_uid;
    return 0;
}

int32_t rg_pam_getrandom(uint8_t *buf, size_t len) {
    size_t filled = 0;
    while (filled < len) {
        ssize_t rc = getrandom(buf + filled, len - filled, 0);
        if (rc < 0) {
            if (errno == EINTR) {
                continue;
            }
            return -1;
        }
        if (rc == 0) {
            return -1;
        }
        filled += (size_t)rc;
    }
    return 0;
}

/* Canonicalize path via realpath and stat it. Returns canonical path len or -1. */
int64_t rg_pam_canonicalize_and_stat(
    const uint8_t *path_ptr,
    size_t path_len,
    uint8_t *out_canon,
    size_t canon_cap,
    uint64_t *out_dev,
    uint64_t *out_ino,
    uint32_t *out_uid,
    uint32_t *out_mode,
    int32_t *out_is_file
) {
    if (path_ptr == NULL || path_len == 0 || path_len >= PATH_MAX) {
        return -1;
    }
    char raw[PATH_MAX];
    memcpy(raw, path_ptr, path_len);
    raw[path_len] = '\0';

    char resolved[PATH_MAX];
    if (realpath(raw, resolved) == NULL) {
        return -1;
    }
    struct stat st;
    if (stat(resolved, &st) != 0) {
        return -1;
    }
    size_t rlen = strlen(resolved);
    if (rlen > canon_cap) {
        return -1;
    }
    memcpy(out_canon, resolved, rlen);
    *out_dev = (uint64_t)st.st_dev;
    *out_ino = (uint64_t)st.st_ino;
    *out_uid = (uint32_t)st.st_uid;
    *out_mode = (uint32_t)st.st_mode;
    *out_is_file = S_ISREG(st.st_mode) ? 1 : 0;
    return (int64_t)rlen;
}

int32_t rg_pam_open_proc_dir(int32_t pid) {
    if (pid <= 1) {
        return -1;
    }
    char path[64];
    snprintf(path, sizeof(path), "/proc/%d", pid);
    return open(path, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
}

int32_t rg_pam_close_fd(int32_t fd) {
    if (fd >= 0) {
        return close(fd);
    }
    return 0;
}

int64_t rg_pam_readlink_exe(int32_t dir_fd, uint8_t *out, size_t cap) {
    ssize_t n = readlinkat(dir_fd, "exe", (char *)out, cap);
    if (n <= 0 || (size_t)n >= cap) {
        return -1;
    }
    return (int64_t)n;
}

int32_t rg_pam_stat_exe(int32_t dir_fd, uint64_t *out_dev, uint64_t *out_ino) {
    struct stat st;
    memset(&st, 0, sizeof(st));
    if (fstatat(dir_fd, "exe", &st, 0) != 0) {
        return -1;
    }
    *out_dev = (uint64_t)st.st_dev;
    *out_ino = (uint64_t)st.st_ino;
    return 0;
}

int64_t rg_pam_read_proc_at(int32_t dir_fd, const uint8_t *name_ptr, size_t name_len, uint8_t *out, size_t max_bytes) {
    if (name_ptr == NULL || name_len == 0 || name_len >= 64) {
        return -1;
    }
    char name_c[64];
    memcpy(name_c, name_ptr, name_len);
    name_c[name_len] = '\0';

    int fd = openat(dir_fd, name_c, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0) {
        return -1;
    }
    size_t total = 0;
    for (;;) {
        uint8_t extra;
        uint8_t *dst = (total < max_bytes) ? (out + total) : &extra;
        size_t want = (total < max_bytes) ? (max_bytes - total) : 1;
        ssize_t n = read(fd, dst, want);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            close(fd);
            return -1;
        }
        if (n == 0) {
            break;
        }
        if (total >= max_bytes) {
            close(fd);
            return -1; /* exceeded safety limit */
        }
        total += (size_t)n;
    }
    close(fd);
    return (int64_t)total;
}

int64_t rg_pam_read_file_bounded(const uint8_t *path_ptr, size_t path_len, uint8_t *out, size_t max_bytes) {
    if (path_ptr == NULL || path_len == 0 || path_len >= PATH_MAX) {
        return -1;
    }
    char path_c[PATH_MAX];
    memcpy(path_c, path_ptr, path_len);
    path_c[path_len] = '\0';

    int fd = open(path_c, O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        return -1;
    }
    size_t total = 0;
    while (total < max_bytes) {
        ssize_t n = read(fd, out + total, max_bytes - total);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            close(fd);
            return -1;
        }
        if (n == 0) {
            break;
        }
        total += (size_t)n;
    }
    close(fd);
    return (int64_t)total;
}

/* Opens /run/user/<uid>/rootgate/pam.sock via O_DIRECTORY|O_NOFOLLOW dirfds + O_PATH|O_NOFOLLOW,
 * verifies ownership/modes, and connects via /proc/self/fd/<sock_fd>. Returns connected fd or -1. */
int32_t rg_pam_connect_pinned_socket(uint32_t caller_uid) {
    char run_user_path[64];
    snprintf(run_user_path, sizeof(run_user_path), "/run/user/%u", caller_uid);

    int run_fd = open(run_user_path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (run_fd < 0) {
        return -1;
    }
    struct stat st;
    if (fstat(run_fd, &st) != 0 || !S_ISDIR(st.st_mode)
        || st.st_uid != (uid_t)caller_uid || (st.st_mode & 0022) != 0) {
        close(run_fd);
        return -1;
    }

    int rg_fd = openat(run_fd, "rootgate", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    close(run_fd);
    if (rg_fd < 0) {
        return -1;
    }
    if (fstat(rg_fd, &st) != 0 || !S_ISDIR(st.st_mode)
        || st.st_uid != (uid_t)caller_uid || (st.st_mode & 0077) != 0) {
        close(rg_fd);
        return -1;
    }

    int sock_path_fd = openat(rg_fd, "pam.sock", O_PATH | O_NOFOLLOW | O_CLOEXEC);
    close(rg_fd);
    if (sock_path_fd < 0) {
        return -1;
    }
    if (fstat(sock_path_fd, &st) != 0 || !S_ISSOCK(st.st_mode)
        || st.st_uid != (uid_t)caller_uid) {
        close(sock_path_fd);
        return -1;
    }

    int sock = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (sock < 0) {
        close(sock_path_fd);
        return -1;
    }

    struct timeval wtv;
    wtv.tv_sec = 5;
    wtv.tv_usec = 0;
    setsockopt(sock, SOL_SOCKET, SO_SNDTIMEO, &wtv, sizeof(wtv));

    struct timeval rtv;
    rtv.tv_sec = 120;
    rtv.tv_usec = 0;
    setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, &rtv, sizeof(rtv));

    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    snprintf(addr.sun_path, sizeof(addr.sun_path), "/proc/self/fd/%d", sock_path_fd);

    int rc = connect(sock, (struct sockaddr *)&addr, sizeof(addr));
    close(sock_path_fd);
    if (rc != 0) {
        close(sock);
        return -1;
    }
    return sock;
}

int32_t rg_pam_write_all(int32_t fd, const uint8_t *buf, size_t len) {
    size_t sent = 0;
    while (sent < len) {
        ssize_t n = write(fd, buf + sent, len - sent);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            return -1;
        }
        if (n == 0) {
            return -1;
        }
        sent += (size_t)n;
    }
    return 0;
}

/* Reads up to one line (stopping at '\n' or cap). Returns bytes read, 0 on EOF, -1 on error. */
int64_t rg_pam_read_line(int32_t fd, uint8_t *buf, size_t cap) {
    size_t total = 0;
    while (total < cap) {
        uint8_t ch = 0;
        ssize_t n = read(fd, &ch, 1);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            return -1;
        }
        if (n == 0) {
            break;
        }
        buf[total++] = ch;
        if (ch == '\n') {
            break;
        }
    }
    return (int64_t)total;
}

void rg_pam_log_stderr(const uint8_t *msg, size_t len) {
    if (msg != NULL && len > 0) {
        ssize_t _ = write(STDERR_FILENO, msg, len);
        (void)_;
    }
}
