#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <poll.h>
#include <pthread.h>
#include <pwd.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/types.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static void volatile_zero_mem(void *ptr, size_t len) {
    volatile unsigned char *p = (volatile unsigned char *)ptr;
    for (size_t i = 0; i < len; i++) {
        p[i] = 0;
    }
    __atomic_signal_fence(__ATOMIC_SEQ_CST);
}

void rg_sys_volatile_zero(uint8_t *ptr, size_t len) {
    if (ptr != NULL && len > 0) {
        volatile_zero_mem(ptr, len);
    }
}

void rg_sys_harden_process(void) {
    (void)prctl(PR_SET_DUMPABLE, 0, 0, 0, 0);
}

uint32_t rg_sys_getuid(void) {
    return (uint32_t)getuid();
}

uint64_t rg_sys_monotonic_ms(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        return 0;
    }
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000L);
}

int64_t rg_sys_lookup_username(uint32_t uid, uint8_t *out, size_t cap) {
    struct passwd pwd;
    struct passwd *res = NULL;
    char buf[4096];
    if (getpwuid_r((uid_t)uid, &pwd, buf, sizeof(buf), &res) != 0 || res == NULL || pwd.pw_name == NULL) {
        return -1;
    }
    size_t n = strlen(pwd.pw_name);
    if (n > cap) {
        return -1;
    }
    if (n > 0 && out != NULL) {
        memcpy(out, pwd.pw_name, n);
    }
    return (int64_t)n;
}

int32_t rg_sys_path_exists(const uint8_t *path, size_t len) {
    if (path == NULL || len == 0 || len >= PATH_MAX) {
        return 0;
    }
    char cpath[PATH_MAX];
    memcpy(cpath, path, len);
    cpath[len] = '\0';
    return access(cpath, F_OK) == 0 ? 1 : 0;
}

/* Signal self-pipe for SIGINT / SIGTERM */
static int g_sig_pipe[2] = { -1, -1 };

static void handle_term_signal(int sig) {
    (void)sig;
    if (g_sig_pipe[1] >= 0) {
        uint8_t b = 1;
        ssize_t _ = write(g_sig_pipe[1], &b, 1);
        (void)_;
    }
}

int32_t rg_sys_install_signals(void) {
    if (g_sig_pipe[0] >= 0) {
        return g_sig_pipe[0];
    }
    if (pipe2(g_sig_pipe, O_CLOEXEC | O_NONBLOCK) != 0) {
        return -1;
    }
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = handle_term_signal;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = SA_RESTART;
    (void)sigaction(SIGINT, &sa, NULL);
    (void)sigaction(SIGTERM, &sa, NULL);
    (void)signal(SIGPIPE, SIG_IGN);
    return g_sig_pipe[0];
}

int32_t rg_sys_pipe_create(int32_t *out_r, int32_t *out_w) {
    int fds[2];
    if (pipe2(fds, O_CLOEXEC | O_NONBLOCK) != 0) {
        return -1;
    }
    *out_r = fds[0];
    *out_w = fds[1];
    return 0;
}

void rg_sys_pipe_wake(int32_t write_fd) {
    if (write_fd >= 0) {
        uint8_t b = 1;
        ssize_t _ = write(write_fd, &b, 1);
        (void)_;
    }
}

/* Unix sockets */
int32_t rg_sys_unix_connect(const uint8_t *path, size_t len, int32_t rtimeout_ms, int32_t wtimeout_ms) {
    if (path == NULL || len == 0 || len >= sizeof(((struct sockaddr_un *)0)->sun_path)) {
        return -1;
    }
    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) {
        return -1;
    }
    if (rtimeout_ms > 0) {
        struct timeval tv;
        tv.tv_sec = rtimeout_ms / 1000;
        tv.tv_usec = (rtimeout_ms % 1000) * 1000;
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    }
    if (wtimeout_ms > 0) {
        struct timeval tv;
        tv.tv_sec = wtimeout_ms / 1000;
        tv.tv_usec = (wtimeout_ms % 1000) * 1000;
        setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
    }
    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    memcpy(addr.sun_path, path, len);
    addr.sun_path[len] = '\0';
    if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        close(fd);
        return -1;
    }
    return fd;
}

int32_t rg_sys_bind_pam_socket(
    const uint8_t *dir_ptr,
    size_t dir_len,
    const uint8_t *lock_ptr,
    size_t lock_len,
    const uint8_t *sock_ptr,
    size_t sock_len,
    int32_t *out_lock_fd
) {
    if (dir_len == 0 || dir_len >= PATH_MAX || lock_len == 0 || lock_len >= PATH_MAX
        || sock_len == 0 || sock_len >= sizeof(((struct sockaddr_un *)0)->sun_path)) {
        return -1;
    }
    char dir_c[PATH_MAX], lock_c[PATH_MAX], sock_c[PATH_MAX];
    memcpy(dir_c, dir_ptr, dir_len); dir_c[dir_len] = '\0';
    memcpy(lock_c, lock_ptr, lock_len); lock_c[lock_len] = '\0';
    memcpy(sock_c, sock_ptr, sock_len); sock_c[sock_len] = '\0';

    uid_t uid = getuid();
    struct stat st;
    if (lstat(dir_c, &st) == 0) {
        if (!S_ISDIR(st.st_mode) || st.st_uid != uid) {
            return -2;
        }
        if (chmod(dir_c, 0700) != 0) {
            return -3;
        }
    } else {
        if (mkdir(dir_c, 0700) != 0 && errno != EEXIST) {
            return -4;
        }
    }

    int lock_fd = open(lock_c, O_CREAT | O_RDWR | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (lock_fd < 0) {
        return -5;
    }
    if (flock(lock_fd, LOCK_EX | LOCK_NB) != 0) {
        close(lock_fd);
        return -6;
    }

    if (lstat(sock_c, &st) == 0) {
        if (S_ISSOCK(st.st_mode)) {
            (void)unlink(sock_c);
        } else {
            close(lock_fd);
            return -7;
        }
    }

    int lfd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
    if (lfd < 0) {
        close(lock_fd);
        return -8;
    }
    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    memcpy(addr.sun_path, sock_c, sock_len + 1);
    if (bind(lfd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        close(lfd);
        close(lock_fd);
        return -9;
    }
    if (chmod(sock_c, 0600) != 0) {
        unlink(sock_c);
        close(lfd);
        close(lock_fd);
        return -10;
    }
    if (listen(lfd, 16) != 0) {
        unlink(sock_c);
        close(lfd);
        close(lock_fd);
        return -11;
    }

    *out_lock_fd = lock_fd;
    return lfd;
}

void rg_sys_cleanup_pam_socket(const uint8_t *sock_ptr, size_t sock_len, int32_t listen_fd, int32_t lock_fd) {
    if (listen_fd >= 0) {
        close(listen_fd);
    }
    if (sock_ptr != NULL && sock_len > 0 && sock_len < PATH_MAX) {
        char sock_c[PATH_MAX];
        memcpy(sock_c, sock_ptr, sock_len);
        sock_c[sock_len] = '\0';
        struct stat st;
        if (lstat(sock_c, &st) == 0 && S_ISSOCK(st.st_mode)) {
            (void)unlink(sock_c);
        }
    }
    if (lock_fd >= 0) {
        close(lock_fd);
    }
}

/* Waits for either incoming connection on listen_fd or shutdown on shutdown_fd.
 * Returns accepted fd >= 0, -2 on shutdown, -1 on error. */
int32_t rg_sys_unix_accept(int32_t listen_fd, int32_t shutdown_fd, uint32_t *out_peer_uid) {
    for (;;) {
        struct pollfd fds[2];
        fds[0].fd = listen_fd;
        fds[0].events = POLLIN;
        fds[0].revents = 0;
        fds[1].fd = shutdown_fd;
        fds[1].events = POLLIN;
        fds[1].revents = 0;
        int rc = poll(fds, shutdown_fd >= 0 ? 2 : 1, -1);
        if (rc < 0) {
            if (errno == EINTR) {
                continue;
            }
            return -1;
        }
        if (shutdown_fd >= 0 && (fds[1].revents & (POLLIN | POLLHUP | POLLERR))) {
            return -2;
        }
        if (fds[0].revents & POLLIN) {
            int cfd = accept4(listen_fd, NULL, NULL, SOCK_CLOEXEC);
            if (cfd < 0) {
                if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) {
                    continue;
                }
                return -1;
            }
            struct ucred uc;
            memset(&uc, 0, sizeof(uc));
            socklen_t len = sizeof(uc);
            if (getsockopt(cfd, SOL_SOCKET, SO_PEERCRED, &uc, &len) != 0 || len != sizeof(uc)) {
                close(cfd);
                continue;
            }
            *out_peer_uid = (uint32_t)uc.uid;
            return cfd;
        }
    }
}

int32_t rg_sys_poll_two(int32_t fd1, int32_t fd2, int32_t timeout_ms) {
    struct pollfd fds[2];
    nfds_t n = 0;
    if (fd1 >= 0) {
        fds[n].fd = fd1;
        fds[n].events = POLLIN;
        fds[n].revents = 0;
        n++;
    }
    if (fd2 >= 0) {
        fds[n].fd = fd2;
        fds[n].events = POLLIN;
        fds[n].revents = 0;
        n++;
    }
    if (n == 0) {
        return 0;
    }
    for (;;) {
        int rc = poll(fds, n, timeout_ms);
        if (rc < 0) {
            if (errno == EINTR) {
                continue;
            }
            return -1;
        }
        if (rc == 0) {
            return 0;
        }
        int32_t mask = 0;
        nfds_t idx = 0;
        if (fd1 >= 0) {
            if (fds[idx].revents & (POLLIN | POLLHUP | POLLERR | POLLNVAL)) {
                mask |= 1;
            }
            idx++;
        }
        if (fd2 >= 0) {
            if (fds[idx].revents & (POLLIN | POLLHUP | POLLERR | POLLNVAL)) {
                mask |= 2;
            }
        }
        return mask;
    }
}

int32_t rg_sys_write_all(int32_t fd, const uint8_t *buf, size_t len) {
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

int32_t rg_sys_read_exact(int32_t fd, uint8_t *buf, size_t len) {
    size_t got = 0;
    while (got < len) {
        ssize_t n = read(fd, buf + got, len - got);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            return -1;
        }
        if (n == 0) {
            return 0; /* EOF */
        }
        got += (size_t)n;
    }
    return 1;
}

int64_t rg_sys_read_line(int32_t fd, uint8_t *buf, size_t cap, int32_t timeout_ms) {
    size_t total = 0;
    uint64_t deadline_ms = (timeout_ms >= 0) ? (rg_sys_monotonic_ms() + (uint64_t)timeout_ms) : 0;
    while (total < cap) {
        if (timeout_ms >= 0) {
            uint64_t now = rg_sys_monotonic_ms();
            if (now > deadline_ms || (now == deadline_ms && timeout_ms > 0)) {
                return -1;
            }
            int rem = (timeout_ms == 0) ? 0 : (int)(deadline_ms - now);
            struct pollfd pfd;
            pfd.fd = fd;
            pfd.events = POLLIN;
            pfd.revents = 0;
            int prc = poll(&pfd, 1, rem);
            if (prc <= 0) {
                if (prc < 0 && errno == EINTR) {
                    continue;
                }
                return -1;
            }
        }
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

void rg_sys_shutdown_fd(int32_t fd) {
    if (fd >= 0) {
        (void)shutdown(fd, SHUT_RDWR);
    }
}

void rg_sys_close_fd(int32_t fd) {
    if (fd >= 0) {
        (void)close(fd);
    }
}

/* Spawn legacy setuid polkit-agent-helper-1 */
int32_t rg_sys_spawn_helper(
    const uint8_t *path_ptr,
    size_t path_len,
    const uint8_t *user_ptr,
    size_t user_len,
    int32_t *out_stdin_fd,
    int32_t *out_stdout_fd,
    int32_t *out_pid
) {
    if (path_len == 0 || path_len >= PATH_MAX || user_len == 0 || user_len >= 256) {
        return -1;
    }
    char path_c[PATH_MAX];
    char user_c[256];
    memcpy(path_c, path_ptr, path_len); path_c[path_len] = '\0';
    memcpy(user_c, user_ptr, user_len); user_c[user_len] = '\0';

    int in_pipe[2], out_pipe[2];
    if (pipe2(in_pipe, O_CLOEXEC) != 0) {
        return -1;
    }
    if (pipe2(out_pipe, O_CLOEXEC) != 0) {
        close(in_pipe[0]); close(in_pipe[1]);
        return -1;
    }

    pid_t pid = fork();
    if (pid < 0) {
        close(in_pipe[0]); close(in_pipe[1]);
        close(out_pipe[0]); close(out_pipe[1]);
        return -1;
    }
    if (pid == 0) {
        dup2(in_pipe[0], STDIN_FILENO);
        dup2(out_pipe[1], STDOUT_FILENO);
        int devnull = open("/dev/null", O_WRONLY);
        if (devnull >= 0) {
            dup2(devnull, STDERR_FILENO);
            close(devnull);
        }
        close(in_pipe[0]); close(in_pipe[1]);
        close(out_pipe[0]); close(out_pipe[1]);
        char *argv_exec[3] = { path_c, user_c, NULL };
        execv(path_c, argv_exec);
        _exit(127);
    }

    close(in_pipe[0]);
    close(out_pipe[1]);
    *out_stdin_fd = in_pipe[1];
    *out_stdout_fd = out_pipe[0];
    *out_pid = (int32_t)pid;
    return 0;
}

void rg_sys_kill_reap(int32_t pid) {
    if (pid > 1) {
        (void)kill((pid_t)pid, SIGKILL);
        int status = 0;
        while (waitpid((pid_t)pid, &status, 0) < 0 && errno == EINTR) {}
    }
}

/* ============================================================================
 * Thread-safe event hub, completion tickets, prompt reply slot, and cancel handle
 * ============================================================================ */

/* Event kinds delivered to the Blood Coordinator Thread:
 * 1 = BeginAuth (Polkit or DirectPam)
 * 2 = CancelAuth (cookie)
 * 3 = UiAllow (prompt_id)
 * 4 = UiDeny (prompt_id)
 * 5 = UiSubmitInput (prompt_id, text)
 * 6 = HelperPrompt (prompt_id, message, echo_flag)
 * 7 = HelperStatus (prompt_id, message, is_error_flag)
 * 8 = HelperDone (prompt_id, outcome_code: 0=Success,1=Cancelled,2=Failure,3=Err, text)
 * 9 = Quit (exit_code)
 */
typedef struct RgEventNode {
    int32_t kind;
    uint64_t id;
    int32_t flag;
    int32_t aux;
    char *s1;
    char *s2;
    char *s3;
    char *s4;
    char *s5;
    struct RgEventNode *next;
} RgEventNode;

static pthread_mutex_t g_ev_mu = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t g_ev_cv = PTHREAD_COND_INITIALIZER;
static RgEventNode *g_ev_head = NULL;
static RgEventNode *g_ev_tail = NULL;

static char *dup_bytes(const uint8_t *p, size_t n) {
    char *s = (char *)malloc(n + 1);
    if (!s) return NULL;
    if (n > 0 && p != NULL) memcpy(s, p, n);
    s[n] = '\0';
    return s;
}

static void zero_free_str(char *s) {
    if (s != NULL) {
        volatile_zero_mem(s, strlen(s));
        free(s);
    }
}

void rg_sys_ev_push_full(
    int32_t kind,
    uint64_t id,
    int32_t flag,
    int32_t aux,
    const uint8_t *s1, size_t n1,
    const uint8_t *s2, size_t n2,
    const uint8_t *s3, size_t n3,
    const uint8_t *s4, size_t n4,
    const uint8_t *s5, size_t n5
) {
    RgEventNode *node = (RgEventNode *)calloc(1, sizeof(RgEventNode));
    if (!node) return;
    node->kind = kind;
    node->id = id;
    node->flag = flag;
    node->aux = aux;
    node->s1 = dup_bytes(s1, n1);
    node->s2 = dup_bytes(s2, n2);
    node->s3 = dup_bytes(s3, n3);
    node->s4 = dup_bytes(s4, n4);
    node->s5 = dup_bytes(s5, n5);

    pthread_mutex_lock(&g_ev_mu);
    if (g_ev_tail) {
        g_ev_tail->next = node;
    } else {
        g_ev_head = node;
    }
    g_ev_tail = node;
    pthread_cond_signal(&g_ev_cv);
    pthread_mutex_unlock(&g_ev_mu);
}

/* Helper called from gtk_ui_shim.c on GTK main thread */
void rg_sys_push_ui_event_c(int32_t kind, uint64_t prompt_id, const char *text) {
    size_t len = text ? strlen(text) : 0;
    rg_sys_ev_push_full(kind, prompt_id, 0, 0,
        (const uint8_t *)text, len,
        NULL, 0, NULL, 0, NULL, 0, NULL, 0);
}

/* Pops next event (blocks until available), stores strings into thread-local slot for Blood to read. */
static __thread RgEventNode *g_popped_ev = NULL;

int32_t rg_sys_ev_pop(uint64_t *out_id, int32_t *out_flag, int32_t *out_aux) {
    if (g_popped_ev != NULL) {
        zero_free_str(g_popped_ev->s1);
        zero_free_str(g_popped_ev->s2);
        zero_free_str(g_popped_ev->s3);
        zero_free_str(g_popped_ev->s4);
        zero_free_str(g_popped_ev->s5);
        free(g_popped_ev);
        g_popped_ev = NULL;
    }

    pthread_mutex_lock(&g_ev_mu);
    while (g_ev_head == NULL) {
        pthread_cond_wait(&g_ev_cv, &g_ev_mu);
    }
    RgEventNode *node = g_ev_head;
    g_ev_head = node->next;
    if (g_ev_head == NULL) {
        g_ev_tail = NULL;
    }
    pthread_mutex_unlock(&g_ev_mu);

    g_popped_ev = node;
    *out_id = node->id;
    *out_flag = node->flag;
    *out_aux = node->aux;
    return node->kind;
}

int64_t rg_sys_ev_str(int32_t slot, uint8_t *out, size_t cap) {
    if (g_popped_ev == NULL) return 0;
    const char *src = NULL;
    switch (slot) {
        case 1: src = g_popped_ev->s1; break;
        case 2: src = g_popped_ev->s2; break;
        case 3: src = g_popped_ev->s3; break;
        case 4: src = g_popped_ev->s4; break;
        case 5: src = g_popped_ev->s5; break;
        default: return 0;
    }
    if (!src) return 0;
    size_t len = strlen(src);
    if (len > cap) len = cap;
    if (len > 0 && out != NULL) memcpy(out, src, len);
    return (int64_t)len;
}

void rg_sys_ev_clear_secret(int32_t slot) {
    if (g_popped_ev == NULL) return;
    if (slot == 1 && g_popped_ev->s1 != NULL) {
        zero_free_str(g_popped_ev->s1);
        g_popped_ev->s1 = NULL;
    }
}

/* Completion tickets for BeginAuth callers (D-Bus Polkit & PAM socket clients) */
#define MAX_TICKETS 64
typedef struct RgTicket {
    int in_use;
    uint64_t id;
    int resolved;
    int32_t decision; /* 1=Approved, 2=UserDenied, 3=Aborted */
    char reason[256];
    int wake_r;
    int wake_w;
} RgTicket;

static pthread_mutex_t g_tk_mu = PTHREAD_MUTEX_INITIALIZER;
static uint64_t g_next_ticket_id = 1;
static RgTicket g_tickets[MAX_TICKETS];

uint64_t rg_sys_ticket_create(void) {
    pthread_mutex_lock(&g_tk_mu);
    int slot = -1;
    for (int i = 0; i < MAX_TICKETS; i++) {
        if (!g_tickets[i].in_use) { slot = i; break; }
    }
    if (slot < 0) {
        pthread_mutex_unlock(&g_tk_mu);
        return 0;
    }
    int fds[2];
    if (pipe2(fds, O_CLOEXEC | O_NONBLOCK) != 0) {
        pthread_mutex_unlock(&g_tk_mu);
        return 0;
    }
    uint64_t id = g_next_ticket_id++;
    g_tickets[slot].in_use = 1;
    g_tickets[slot].id = id;
    g_tickets[slot].resolved = 0;
    g_tickets[slot].decision = 3;
    g_tickets[slot].reason[0] = '\0';
    g_tickets[slot].wake_r = fds[0];
    g_tickets[slot].wake_w = fds[1];
    pthread_mutex_unlock(&g_tk_mu);
    return id;
}

void rg_sys_ticket_resolve(uint64_t id, int32_t decision, const uint8_t *reason, size_t rlen) {
    pthread_mutex_lock(&g_tk_mu);
    for (int i = 0; i < MAX_TICKETS; i++) {
        if (g_tickets[i].in_use && g_tickets[i].id == id) {
            if (!g_tickets[i].resolved) {
                g_tickets[i].resolved = 1;
                g_tickets[i].decision = decision;
                size_t cp = rlen < 255 ? rlen : 255;
                if (cp > 0 && reason != NULL) memcpy(g_tickets[i].reason, reason, cp);
                g_tickets[i].reason[cp] = '\0';
                uint8_t b = 1;
                ssize_t _ = write(g_tickets[i].wake_w, &b, 1);
                (void)_;
            }
            break;
        }
    }
    pthread_mutex_unlock(&g_tk_mu);
}

/* Waits until ticket resolves OR peer_eof_fd hits EOF/readable-EOF OR cancel_fd triggers.
 * Returns: 1=Approved, 2=UserDenied, 3=Aborted, 4=PeerEOF, 5=CancelFd */
int32_t rg_sys_ticket_wait(uint64_t id, int32_t peer_eof_fd, int32_t cancel_fd, uint8_t *out_reason, size_t cap, int64_t *out_rlen) {
    int wake_r = -1;
    pthread_mutex_lock(&g_tk_mu);
    for (int i = 0; i < MAX_TICKETS; i++) {
        if (g_tickets[i].in_use && g_tickets[i].id == id) {
            wake_r = g_tickets[i].wake_r;
            break;
        }
    }
    pthread_mutex_unlock(&g_tk_mu);
    if (wake_r < 0) {
        *out_rlen = 0;
        return 3;
    }

    for (;;) {
        struct pollfd fds[3];
        nfds_t n = 0;
        fds[n].fd = wake_r; fds[n].events = POLLIN; fds[n].revents = 0; n++;
        int idx_peer = -1, idx_cancel = -1;
        if (peer_eof_fd >= 0) {
            idx_peer = (int)n;
            fds[n].fd = peer_eof_fd; fds[n].events = POLLIN; fds[n].revents = 0; n++;
        }
        if (cancel_fd >= 0) {
            idx_cancel = (int)n;
            fds[n].fd = cancel_fd; fds[n].events = POLLIN; fds[n].revents = 0; n++;
        }
        int rc = poll(fds, n, -1);
        if (rc < 0) {
            if (errno == EINTR) continue;
            *out_rlen = 0;
            return 3;
        }
        if (fds[0].revents & (POLLIN | POLLHUP | POLLERR)) {
            int32_t dec = 3;
            pthread_mutex_lock(&g_tk_mu);
            for (int i = 0; i < MAX_TICKETS; i++) {
                if (g_tickets[i].in_use && g_tickets[i].id == id) {
                    dec = g_tickets[i].decision;
                    size_t rl = strlen(g_tickets[i].reason);
                    if (rl > cap) rl = cap;
                    if (rl > 0 && out_reason != NULL) memcpy(out_reason, g_tickets[i].reason, rl);
                    *out_rlen = (int64_t)rl;
                    break;
                }
            }
            pthread_mutex_unlock(&g_tk_mu);
            return dec;
        }
        if (idx_cancel >= 0 && (fds[idx_cancel].revents & (POLLIN | POLLHUP | POLLERR))) {
            *out_rlen = 0;
            return 5;
        }
        if (idx_peer >= 0 && (fds[idx_peer].revents & (POLLIN | POLLHUP | POLLERR))) {
            uint8_t discard[64];
            ssize_t rn = recv(peer_eof_fd, discard, sizeof(discard), MSG_DONTWAIT);
            if (rn <= 0 && (rn == 0 || (errno != EAGAIN && errno != EWOULDBLOCK))) {
                *out_rlen = 0;
                return 4;
            }
        }
    }
}

void rg_sys_ticket_free(uint64_t id) {
    pthread_mutex_lock(&g_tk_mu);
    for (int i = 0; i < MAX_TICKETS; i++) {
        if (g_tickets[i].in_use && g_tickets[i].id == id) {
            if (g_tickets[i].wake_r >= 0) close(g_tickets[i].wake_r);
            if (g_tickets[i].wake_w >= 0) close(g_tickets[i].wake_w);
            g_tickets[i].in_use = 0;
            break;
        }
    }
    pthread_mutex_unlock(&g_tk_mu);
}

/* Cancel handles + password prompt reply channels for Polkit helper worker threads */
#define MAX_CANCELS 32
typedef struct RgCancelSlot {
    int in_use;
    uint64_t id;
    int cancelled;
    int abort_fd;
    int abort_pid;
    int prompt_ready;
    int prompt_has_value;
    char *prompt_value;
    pthread_cond_t cv;
} RgCancelSlot;

static pthread_mutex_t g_cn_mu = PTHREAD_MUTEX_INITIALIZER;
static uint64_t g_next_cancel_id = 1;
static RgCancelSlot g_cancels[MAX_CANCELS];

uint64_t rg_sys_cancel_create(void) {
    pthread_mutex_lock(&g_cn_mu);
    int slot = -1;
    for (int i = 0; i < MAX_CANCELS; i++) {
        if (!g_cancels[i].in_use) { slot = i; break; }
    }
    if (slot < 0) {
        pthread_mutex_unlock(&g_cn_mu);
        return 0;
    }
    uint64_t id = g_next_cancel_id++;
    g_cancels[slot].in_use = 1;
    g_cancels[slot].id = id;
    g_cancels[slot].cancelled = 0;
    g_cancels[slot].abort_fd = -1;
    g_cancels[slot].abort_pid = -1;
    g_cancels[slot].prompt_ready = 0;
    g_cancels[slot].prompt_has_value = 0;
    g_cancels[slot].prompt_value = NULL;
    pthread_cond_init(&g_cancels[slot].cv, NULL);
    pthread_mutex_unlock(&g_cn_mu);
    return id;
}

int32_t rg_sys_cancel_is_set(uint64_t id) {
    int res = 1;
    pthread_mutex_lock(&g_cn_mu);
    for (int i = 0; i < MAX_CANCELS; i++) {
        if (g_cancels[i].in_use && g_cancels[i].id == id) {
            res = g_cancels[i].cancelled;
            break;
        }
    }
    pthread_mutex_unlock(&g_cn_mu);
    return res;
}

void rg_sys_cancel_bind_fd(uint64_t id, int32_t fd) {
    int do_shutdown = 0;
    pthread_mutex_lock(&g_cn_mu);
    for (int i = 0; i < MAX_CANCELS; i++) {
        if (g_cancels[i].in_use && g_cancels[i].id == id) {
            if (g_cancels[i].cancelled) {
                do_shutdown = 1;
            } else {
                g_cancels[i].abort_fd = fd;
            }
            break;
        }
    }
    pthread_mutex_unlock(&g_cn_mu);
    if (do_shutdown && fd >= 0) {
        (void)shutdown(fd, SHUT_RDWR);
    }
}

void rg_sys_cancel_bind_pid(uint64_t id, int32_t pid) {
    int do_kill = 0;
    pthread_mutex_lock(&g_cn_mu);
    for (int i = 0; i < MAX_CANCELS; i++) {
        if (g_cancels[i].in_use && g_cancels[i].id == id) {
            if (g_cancels[i].cancelled) {
                do_kill = 1;
            } else {
                g_cancels[i].abort_pid = pid;
            }
            break;
        }
    }
    pthread_mutex_unlock(&g_cn_mu);
    if (do_kill && pid > 1) {
        (void)kill((pid_t)pid, SIGKILL);
    }
}

void rg_sys_cancel_unbind_fd(uint64_t id) {
    pthread_mutex_lock(&g_cn_mu);
    for (int i = 0; i < MAX_CANCELS; i++) {
        if (g_cancels[i].in_use && g_cancels[i].id == id) {
            g_cancels[i].abort_fd = -1;
            break;
        }
    }
    pthread_mutex_unlock(&g_cn_mu);
}

void rg_sys_cancel_unbind_pid(uint64_t id) {
    pthread_mutex_lock(&g_cn_mu);
    for (int i = 0; i < MAX_CANCELS; i++) {
        if (g_cancels[i].in_use && g_cancels[i].id == id) {
            g_cancels[i].abort_pid = -1;
            break;
        }
    }
    pthread_mutex_unlock(&g_cn_mu);
}

void rg_sys_cancel_trigger(uint64_t id) {
    int afd = -1;
    int apid = -1;
    pthread_mutex_lock(&g_cn_mu);
    for (int i = 0; i < MAX_CANCELS; i++) {
        if (g_cancels[i].in_use && g_cancels[i].id == id) {
            g_cancels[i].cancelled = 1;
            afd = g_cancels[i].abort_fd;
            apid = g_cancels[i].abort_pid;
            g_cancels[i].abort_fd = -1;
            g_cancels[i].abort_pid = -1;
            g_cancels[i].prompt_ready = 1;
            g_cancels[i].prompt_has_value = 0;
            pthread_cond_broadcast(&g_cancels[i].cv);
            break;
        }
    }
    pthread_mutex_unlock(&g_cn_mu);
    if (afd >= 0) (void)shutdown(afd, SHUT_RDWR);
    if (apid > 1) (void)kill((pid_t)apid, SIGKILL);
}

void rg_sys_cancel_supply_prompt(uint64_t id, int32_t has_val, const uint8_t *val, size_t vlen) {
    pthread_mutex_lock(&g_cn_mu);
    for (int i = 0; i < MAX_CANCELS; i++) {
        if (g_cancels[i].in_use && g_cancels[i].id == id) {
            zero_free_str(g_cancels[i].prompt_value);
            g_cancels[i].prompt_value = (has_val != 0) ? dup_bytes(val, vlen) : NULL;
            g_cancels[i].prompt_has_value = (has_val != 0 && g_cancels[i].prompt_value != NULL) ? 1 : 0;
            g_cancels[i].prompt_ready = 1;
            pthread_cond_broadcast(&g_cancels[i].cv);
            break;
        }
    }
    pthread_mutex_unlock(&g_cn_mu);
}

/* Blocks helper worker thread until Coordinator supplies password or cancels.
 * Returns length >= 0 if value supplied, or -1 if cancelled. */
int64_t rg_sys_cancel_wait_prompt(uint64_t id, uint8_t *out, size_t cap) {
    pthread_mutex_lock(&g_cn_mu);
    int slot = -1;
    for (int i = 0; i < MAX_CANCELS; i++) {
        if (g_cancels[i].in_use && g_cancels[i].id == id) {
            slot = i;
            break;
        }
    }
    if (slot < 0) {
        pthread_mutex_unlock(&g_cn_mu);
        return -1;
    }
    while (!g_cancels[slot].cancelled && !g_cancels[slot].prompt_ready) {
        pthread_cond_wait(&g_cancels[slot].cv, &g_cn_mu);
    }
    int64_t res = -1;
    if (!g_cancels[slot].cancelled && g_cancels[slot].prompt_has_value && g_cancels[slot].prompt_value != NULL) {
        size_t len = strlen(g_cancels[slot].prompt_value);
        if (len > cap) len = cap;
        if (len > 0 && out != NULL) memcpy(out, g_cancels[slot].prompt_value, len);
        res = (int64_t)len;
    }
    zero_free_str(g_cancels[slot].prompt_value);
    g_cancels[slot].prompt_value = NULL;
    g_cancels[slot].prompt_ready = 0;
    g_cancels[slot].prompt_has_value = 0;
    pthread_mutex_unlock(&g_cn_mu);
    return res;
}

void rg_sys_cancel_free(uint64_t id) {
    pthread_mutex_lock(&g_cn_mu);
    for (int i = 0; i < MAX_CANCELS; i++) {
        if (g_cancels[i].in_use && g_cancels[i].id == id) {
            zero_free_str(g_cancels[i].prompt_value);
            g_cancels[i].prompt_value = NULL;
            pthread_cond_destroy(&g_cancels[i].cv);
            g_cancels[i].in_use = 0;
            break;
        }
    }
    pthread_mutex_unlock(&g_cn_mu);
}

/* File read + stderr print helpers for worker threads */
int64_t rg_sys_read_file(const uint8_t *path, size_t path_len, uint8_t *out, size_t max_bytes) {
    if (path == NULL || path_len == 0 || path_len >= PATH_MAX) return -1;
    char cpath[PATH_MAX];
    memcpy(cpath, path, path_len);
    cpath[path_len] = '\0';
    int fd = open(cpath, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return -1;
    size_t total = 0;
    while (total < max_bytes) {
        ssize_t n = read(fd, out + total, max_bytes - total);
        if (n < 0) {
            if (errno == EINTR) continue;
            close(fd);
            return -1;
        }
        if (n == 0) break;
        total += (size_t)n;
    }
    close(fd);
    return (int64_t)total;
}

void rg_sys_eprintln(const uint8_t *msg, size_t len) {
    if (msg != NULL && len > 0) {
        ssize_t _ = write(STDERR_FILENO, msg, len);
        (void)_;
    }
    uint8_t nl = '\n';
    ssize_t _2 = write(STDERR_FILENO, &nl, 1);
    (void)_2;
}

/* Dedicated OS worker thread pool (prevents fixed-width executor starvation on low-core hosts). */
extern int32_t rg_blood_thread_main(int32_t kind, uint64_t u1, uint64_t u2, int32_t i1, int32_t i2);

#define MAX_THREADS 64
typedef struct RgThreadSlot {
    int in_use;
    uint64_t handle;
    pthread_t tid;
    int done;
    int32_t exit_code;
    int32_t kind;
    uint64_t u1;
    uint64_t u2;
    int32_t i1;
    int32_t i2;
    char *s1;
    char *s2;
    char *s3;
    char *s4;
    char *res_str;
} RgThreadSlot;

static pthread_mutex_t g_th_mu = PTHREAD_MUTEX_INITIALIZER;
static uint64_t g_next_th_handle = 1;
static RgThreadSlot g_threads[MAX_THREADS];
static __thread RgThreadSlot *tls_my_slot = NULL;

static void *rg_thread_trampoline(void *arg) {
    RgThreadSlot *slot = (RgThreadSlot *)arg;
    tls_my_slot = slot;
    int32_t rc = rg_blood_thread_main(slot->kind, slot->u1, slot->u2, slot->i1, slot->i2);
    pthread_mutex_lock(&g_th_mu);
    slot->exit_code = rc;
    slot->done = 1;
    pthread_mutex_unlock(&g_th_mu);
    return NULL;
}

uint64_t rg_sys_thread_spawn(
    int32_t kind,
    uint64_t u1,
    uint64_t u2,
    int32_t i1,
    int32_t i2,
    const uint8_t *s1, size_t n1,
    const uint8_t *s2, size_t n2,
    const uint8_t *s3, size_t n3,
    const uint8_t *s4, size_t n4
) {
    pthread_mutex_lock(&g_th_mu);
    int idx = -1;
    for (int i = 0; i < MAX_THREADS; i++) {
        if (!g_threads[i].in_use) { idx = i; break; }
    }
    if (idx < 0) {
        pthread_mutex_unlock(&g_th_mu);
        return 0;
    }
    RgThreadSlot *slot = &g_threads[idx];
    memset(slot, 0, sizeof(*slot));
    slot->in_use = 1;
    slot->handle = g_next_th_handle++;
    slot->kind = kind;
    slot->u1 = u1;
    slot->u2 = u2;
    slot->i1 = i1;
    slot->i2 = i2;
    slot->s1 = dup_bytes(s1, n1);
    slot->s2 = dup_bytes(s2, n2);
    slot->s3 = dup_bytes(s3, n3);
    slot->s4 = dup_bytes(s4, n4);
    uint64_t h = slot->handle;
    int rc = pthread_create(&slot->tid, NULL, rg_thread_trampoline, slot);
    if (rc != 0) {
        zero_free_str(slot->s1); zero_free_str(slot->s2);
        zero_free_str(slot->s3); zero_free_str(slot->s4);
        slot->in_use = 0;
        pthread_mutex_unlock(&g_th_mu);
        return 0;
    }
    pthread_mutex_unlock(&g_th_mu);
    return h;
}

int64_t rg_sys_thread_arg_str(int32_t idx, uint8_t *out, size_t cap) {
    if (!tls_my_slot) return 0;
    const char *src = NULL;
    switch (idx) {
        case 1: src = tls_my_slot->s1; break;
        case 2: src = tls_my_slot->s2; break;
        case 3: src = tls_my_slot->s3; break;
        case 4: src = tls_my_slot->s4; break;
        default: return 0;
    }
    if (!src) return 0;
    size_t len = strlen(src);
    if (len > cap) len = cap;
    if (len > 0 && out != NULL) memcpy(out, src, len);
    return (int64_t)len;
}

void rg_sys_thread_set_result_str(const uint8_t *s, size_t n) {
    if (!tls_my_slot) return;
    pthread_mutex_lock(&g_th_mu);
    free(tls_my_slot->res_str);
    tls_my_slot->res_str = dup_bytes(s, n);
    pthread_mutex_unlock(&g_th_mu);
}

int32_t rg_sys_thread_is_done(uint64_t handle) {
    int done = 1;
    pthread_mutex_lock(&g_th_mu);
    for (int i = 0; i < MAX_THREADS; i++) {
        if (g_threads[i].in_use && g_threads[i].handle == handle) {
            done = g_threads[i].done;
            break;
        }
    }
    pthread_mutex_unlock(&g_th_mu);
    return done;
}

int32_t rg_sys_thread_join(uint64_t handle, uint8_t *out_res, size_t res_cap, int64_t *out_rlen) {
    pthread_t tid;
    int idx = -1;
    pthread_mutex_lock(&g_th_mu);
    for (int i = 0; i < MAX_THREADS; i++) {
        if (g_threads[i].in_use && g_threads[i].handle == handle) {
            tid = g_threads[i].tid;
            idx = i;
            break;
        }
    }
    pthread_mutex_unlock(&g_th_mu);
    if (idx < 0) {
        if (out_rlen) *out_rlen = 0;
        return 0;
    }
    (void)pthread_join(tid, NULL);

    pthread_mutex_lock(&g_th_mu);
    RgThreadSlot *slot = &g_threads[idx];
    int32_t code = slot->exit_code;
    if (slot->res_str && out_res && res_cap > 0) {
        size_t rl = strlen(slot->res_str);
        if (rl > res_cap) rl = res_cap;
        memcpy(out_res, slot->res_str, rl);
        if (out_rlen) *out_rlen = (int64_t)rl;
    } else if (out_rlen) {
        *out_rlen = 0;
    }
    zero_free_str(slot->s1); zero_free_str(slot->s2);
    zero_free_str(slot->s3); zero_free_str(slot->s4);
    free(slot->res_str);
    slot->in_use = 0;
    pthread_mutex_unlock(&g_th_mu);
    return code;
}
