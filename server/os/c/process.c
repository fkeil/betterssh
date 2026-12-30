/* Processes of the server itself: starting them, who they are, and when they end. */
#include "os.h"
#include <grp.h>
#include <limits.h>
#include <pwd.h>
#include <shadow.h>
#include <stdio.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>

void bssh_old_limits(void);

static void woken(int s) { (void)s; }

/* What this process may change of its limits for itself, but not for what it starts. */
static const int own[] = {RLIMIT_CORE, RLIMIT_MEMLOCK, RLIMIT_NOFILE};
enum { OWN = sizeof own / sizeof own[0] };
static struct rlimit old[OWN];
static int kept;
void bssh_os_keep_limits(void) {
    for (int i = 0; i < OWN; i++) getrlimit(own[i], &old[i]);
    kept = 1;
}
void bssh_old_limits(void) { for (int i = 0; kept && i < OWN; i++) setrlimit(own[i], &old[i]); }

/* First of all, but Blood's own start has already opened /dev/null for what was closed of 0 to 2. SIGCHLD arrives only inside bssh_os_poll, which it ends, so none is missed. */
void bssh_os_begin(void) {
    bssh_os_keep_limits();
    /* As sshd: whatever starts it, nobody else writes to the files it makes. */
    umask(umask(077) | 022);
    struct sigaction ignore = {.sa_handler = SIG_IGN}, wake = {.sa_handler = woken};
    sigset_t set;
    sigaction(SIGPIPE, &ignore, NULL);
    sigaction(SIGCHLD, &wake, NULL);
    sigemptyset(&set);
    sigaddset(&set, SIGCHLD);
    sigprocmask(SIG_BLOCK, &set, NULL);
}
void bssh_plain_signals(void) {
    struct sigaction plain = {.sa_handler = SIG_DFL};
    sigset_t none;
    for (int s = 1; s < NSIG; s++) sigaction(s, &plain, NULL);
    sigemptyset(&none);
    sigprocmask(SIG_SETMASK, &none, NULL);
}
/* `fds` from descriptor 3 up, and no others. 0 if that fails. */
int bssh_place(const int32_t *fds, size_t n) {
    int up[16];
    if (n > 16) return 0;
    /* First out of the way, so that none is overwritten before it has moved. */
    for (size_t i = 0; i < n; i++)
        if ((up[i] = fcntl(fds[i], F_DUPFD, 32)) < 0) return 0;
    for (size_t i = 0; i < n; i++)
        if (dup2(up[i], 3 + (int)i) < 0) return 0;
    return close_range(3 + (unsigned)n, ~0u, 0) == 0;
}
/* This program once more, as `bssh-server ROLE`, with `fds` from descriptor 3 up and nothing else of this process. If that fails, the
   log says why, because its parent sees only that it has ended. */
int32_t bssh_os_spawn(const uint8_t *role, size_t rn, const int32_t *fds, size_t n) {
    char name[32];
    char *argv[] = {"bssh-server", name, NULL};
    char *envp[] = {"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin", NULL};
    if (!text(name, sizeof name, role, rn)) return GONE;
    pid_t pid = fork();
    if (pid != 0) return pid < 0 ? GONE : pid;
    bssh_plain_signals();
    bssh_old_limits();
    int null = bssh_place(fds, n) ? open("/dev/null", O_RDWR) : -1;
    if (null >= 0 && dup2(null, 0) == 0 && dup2(null, 1) == 1) {
        close(null);
        execve("/proc/self/exe", argv, envp);
    }
    dprintf(2, "bssh-server %s cannot start: %s\n", name, strerror(errno));
    _exit(127);
}
/* What it writes to stderr from now on is lost: nobody who controls a process may write into the log. */
void bssh_os_be_silent(void) {
    int null = open("/dev/null", O_WRONLY);
    if (null >= 0) { dup2(null, 2); if (null > 2) close(null); }
}
/* A child that has ended, with its exit code, or 256 and the signal. 0: none. */
int32_t bssh_os_reap(int32_t pid, int32_t *how) {
    int st;
    pid_t r = waitpid(pid, &st, WNOHANG);
    if (r <= 0) return 0;
    *how = WIFSIGNALED(st) ? 256 + WTERMSIG(st) : WEXITSTATUS(st);
    return r;
}
/* From now on SIGTERM ends not this process, but the child that it waits for, if there is one. */
static volatile sig_atomic_t child;
static void pass_on(int s) { if (child > 1) kill(child, s); }
void bssh_os_end_with_child(void) {
    struct sigaction a = {.sa_handler = pass_on};
    sigaction(SIGTERM, &a, NULL);
}
int32_t bssh_os_wait(int32_t pid) {
    int st;
    pid_t r;
    child = pid;
    while ((r = waitpid(pid, &st, 0)) < 0 && errno == EINTR) {}
    child = 0;
    return r < 0 ? 0 : WIFSIGNALED(st) ? 256 + WTERMSIG(st) : WEXITSTATUS(st);
}
void bssh_os_kill(int32_t pid, int32_t sig) { if (pid > 1) kill(pid, sig); }
void bssh_os_kill_group(int32_t pid, int32_t sig) { if (pid > 1) killpg(pid, sig); }
/* With this process its parent's end is the end, too. */
void bssh_os_follow_parent(int32_t sig) { prctl(PR_SET_PDEATHSIG, sig); }
void bssh_os_exit(int32_t code) { _exit(code); }
uint64_t bssh_os_ms(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (uint64_t)t.tv_sec * 1000 + (uint64_t)t.tv_nsec / 1000000;
}

uint32_t bssh_os_uid(void) { return geteuid(); }
static int64_t describe(const struct passwd *p, uint8_t *out, size_t n, uint32_t *ids) {
    const char *part[] = {p->pw_name, p->pw_dir, p->pw_shell && *p->pw_shell ? p->pw_shell : "/bin/sh"};
    size_t at = 0;
    for (int i = 0; i < 3; i++) {
        size_t l = strlen(part[i]) + 1;
        if (at + l > n) return GONE;
        memcpy(out + at, part[i], l);
        at += l;
    }
    ids[0] = p->pw_uid;
    ids[1] = p->pw_gid;
    return (int64_t)at;
}
/* Name, home and shell, each with a zero byte behind it; uid and gid. -2: no such account. */
int64_t bssh_os_account(const uint8_t *name, size_t nn, uint8_t *out, size_t n, uint32_t *ids, size_t in) {
    char s[256];
    if (in < 2 || nn == 0 || !text(s, sizeof s, name, nn)) return GONE;
    const struct passwd *p = getpwnam(s);
    return p ? describe(p, out, n, ids) : GONE;
}
int64_t bssh_os_account_of(uint32_t uid, uint8_t *out, size_t n, uint32_t *ids, size_t in) {
    const struct passwd *p = in < 2 ? NULL : getpwuid(uid);
    return p ? describe(p, out, n, ids) : GONE;
}
/* For servers that do not ask PAM, as OpenSSH's platform_locked_account. 1: the password is locked, as `passwd -l` does it.
   2: the day after which the account ends is over. */
int32_t bssh_os_is_closed(const uint8_t *name, size_t nn) {
    char s[256];
    if (!text(s, sizeof s, name, nn)) return 1;
    const struct spwd *p = getspnam(s);
    if (p && p->sp_expire != -1 && p->sp_expire < time(NULL) / 86400) return 2;
    const struct passwd *u = p ? NULL : getpwnam(s);
    const char *password = p ? p->sp_pwdp : u ? u->pw_passwd : NULL;
    return password && password[0] == '!';
}
/* The password's hash, as the system keeps it, and the day of its last change. Reading that file leaves pieces of it in the memory
   of the C library, also about other accounts, and this process may live long. So a child does it, which ends at once. */
int64_t bssh_os_password_record(const uint8_t *name, size_t nn, uint8_t *out, size_t on) {
    char s[256];
    int way[2];
    if (!text(s, sizeof s, name, nn) || pipe2(way, O_CLOEXEC) != 0) return GONE;
    pid_t pid = fork();
    if (pid == 0) {
        const struct spwd *p = getspnam(s);
        if (p && p->sp_pwdp) dprintf(way[1], "%s %ld", p->sp_pwdp, p->sp_lstchg);
        _exit(0);
    }
    close(way[1]);
    size_t n = 0;
    ssize_t r = 0;
    while (pid > 0 && n < on && ((r = read(way[0], out + n, on - n)) > 0 || (r < 0 && errno == EINTR))) if (r > 0) n += (size_t)r;
    close(way[0]);
    if (pid > 0) while (waitpid(pid, NULL, 0) < 0 && errno == EINTR) {}
    return pid < 0 || r < 0 || n == 0 || n == on ? GONE : (int64_t)n;
}
static int by_number(const void *a, const void *b) {
    gid_t x = *(const gid_t *)a, y = *(const gid_t *)b;
    return x < y ? -1 : x > y;
}
/* The groups besides the first: those of an account, or none for an empty name. True only if the system says afterwards that
   they are these. */
static int32_t take_groups(const char *name, uint32_t gid) {
    static gid_t want[NGROUPS_MAX], have[NGROUPS_MAX];
    int n = NGROUPS_MAX;
    if (*name ? getgrouplist(name, gid, want, &n) < 0 : (n = 0)) return 0;
    if (setgroups((size_t)n, want) != 0 || getgroups(NGROUPS_MAX, have) != n) return 0;
    qsort(want, (size_t)n, sizeof *want, by_number);
    qsort(have, (size_t)n, sizeof *have, by_number);
    return memcmp(want, have, (size_t)n * sizeof *want) == 0;
}
/* Becomes an account for good. `groups`: 0 none but `gid`, 1 those of the account, 2 those that this process has, because
   somebody else has set them for this account. */
int32_t bssh_os_become(const uint8_t *name, size_t nn, uint32_t uid, uint32_t gid, uint32_t groups) {
    uid_t r, e, x;
    gid_t gr, ge, gx;
    char s[256];
    if (nn == 0 || !text(s, sizeof s, name, nn) || groups > 2) return 0;
    if (groups < 2 && !take_groups(groups == 1 ? s : "", gid)) return 0;
    if (setresgid(gid, gid, gid) != 0 || setresuid(uid, uid, uid) != 0) return 0;
    if (getresuid(&r, &e, &x) != 0 || getresgid(&gr, &ge, &gx) != 0) return 0;
    if (r != uid || e != uid || x != uid || gr != gid || ge != gid || gx != gid) return 0;
    return uid == 0 || (setuid(0) != 0 && seteuid(0) != 0);
}
/* The groups of an account, for a process that stays root. */
int32_t bssh_os_join_groups(const uint8_t *name, size_t nn, uint32_t gid) {
    char s[256];
    return nn > 0 && text(s, sizeof s, name, nn) && setgid(gid) == 0 && take_groups(s, gid);
}
/* As many descriptors as the system lets this process have, and how many that are. */
uint32_t bssh_os_raise_files(void) {
    struct rlimit files;
    if (getrlimit(RLIMIT_NOFILE, &files) != 0) return INT32_MAX;
    files.rlim_cur = files.rlim_max;
    setrlimit(RLIMIT_NOFILE, &files);
    return files.rlim_cur < INT32_MAX ? (uint32_t)files.rlim_cur : INT32_MAX;
}

/* Keeps this process out of the swap space, if it may. Only without a limit: with one, a later allocation would fail. */
int32_t bssh_os_lock_memory(void) {
    struct rlimit all = {RLIM_INFINITY, RLIM_INFINITY};
    if (setrlimit(RLIMIT_MEMLOCK, &all) != 0) return 0;
    return mlockall(MCL_CURRENT | MCL_FUTURE | MCL_ONFAULT) == 0;
}

/* A file whose content nobody can change any more, for the other processes. */
int32_t bssh_os_store(const uint8_t *b, size_t n) {
    int fd = memfd_create("bssh", MFD_CLOEXEC | MFD_ALLOW_SEALING);
    if (fd < 0) return GONE;
    for (size_t at = 0; at < n;) {
        ssize_t r = write(fd, b + at, n - at);
        if (r < 0 && errno == EINTR) continue;
        if (r <= 0) { close(fd); return GONE; }
        at += (size_t)r;
    }
    if (fcntl(fd, F_ADD_SEALS, F_SEAL_SEAL | F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_WRITE) != 0) { close(fd); return GONE; }
    return fd;
}
/* The whole content. -2 if it is longer than `out`. */
int64_t bssh_os_load(int32_t fd, uint8_t *out, size_t n) {
    struct stat st;
    if (fstat(fd, &st) != 0) return GONE;
    if (!S_ISREG(st.st_mode) || (uint64_t)st.st_size > n) { errno = EFBIG; return GONE; }
    size_t at = 0;
    while (at < n) {
        ssize_t r = pread(fd, out + at, n - at, (off_t)at);
        if (r < 0 && errno == EINTR) continue;
        if (r < 0) return GONE;
        if (r == 0) break;
        at += (size_t)r;
    }
    return (int64_t)at;
}
/* A regular file, whoever may write to it. -1: there is none. -2: it cannot be read, or is longer than `out`. */
int64_t bssh_os_read_file(const uint8_t *path, size_t pn, uint8_t *out, size_t n) {
    char s[4096];
    if (!text(s, sizeof s, path, pn)) return GONE;
    int fd = open(s, O_RDONLY | O_CLOEXEC | O_NONBLOCK);
    if (fd < 0) return errno == ENOENT ? BLOCKED : GONE;
    int64_t r = bssh_os_load(fd, out, n);
    close(fd);
    return r;
}
int32_t bssh_os_is_directory(const uint8_t *path, size_t pn) {
    char s[4096];
    struct stat st;
    return text(s, sizeof s, path, pn) && stat(s, &st) == 0 && S_ISDIR(st.st_mode);
}
int32_t bssh_os_is_program(const uint8_t *path, size_t pn) {
    char s[4096];
    struct stat st;
    return text(s, sizeof s, path, pn) && stat(s, &st) == 0 && S_ISREG(st.st_mode) && (st.st_mode & 0111) != 0;
}
