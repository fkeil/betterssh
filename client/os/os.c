/* The operating system for the client: see os.blood. Nothing here knows about SSH, except for the table of terminal modes. For Windows
   there is windows.c. */
#define _GNU_SOURCE
#include "os.h"
#ifndef _WIN32
#include <errno.h>
#include <fcntl.h>
#include <ifaddrs.h>
#include <limits.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <pthread.h>
#include <pwd.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/ioctl.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <termios.h>
#include <time.h>
#include <unistd.h>
#ifdef __linux__
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <sys/timerfd.h>
#define CLOCK CLOCK_BOOTTIME
#else
#include <mach-o/dyld.h>
#include <net/route.h>
#define CLOCK CLOCK_MONOTONIC /* On macOS it goes on during sleep. */
#endif

/* The one terminal whose settings are changed at a time. Signal handlers use this too, so it changes only while they cannot run. */
static struct termios before, during;
static int terminal = -1;
static volatile sig_atomic_t changed;

static volatile sig_atomic_t catching, resized, ended, covered, canvas;
static int wake[2] = {-1, -1};

/* At once: waiting for the output would be for ever while Ctrl-S holds it, and a signal handler cannot be interrupted. */
static void put_back(void) {
    if (changed) tcsetattr(terminal, TCSANOW, &before);
    changed = 0;
}
static void change_again(void) {
    if (tcsetattr(terminal, TCSANOW, &during) == 0) changed = 1;
}
void bssh_os_restore(void) {
    sigset_t all, was;
    if (!changed) return;
    tcdrain(terminal); /* What is still on its way was meant for the terminal as it is now. A signal ends the wait. */
    sigfillset(&all);
    sigprocmask(SIG_BLOCK, &all, &was);
    put_back();
    sigprocmask(SIG_SETMASK, &was, NULL);
}
/* What bssh's own picture of the session has changed in the terminal, and its other screen (client/panel). */
static const char canvas_off[] = "\033[?2026l\033[?1002l\033[?1003l\033[?1006l\033[0m\033[?25h\033[?1049l";
static const char canvas_on[] = "\033[?1049h";
static void to_terminal(const char *text, size_t n) {
    int fd = open("/dev/tty", O_WRONLY | O_NOCTTY | O_CLOEXEC);
    if (fd < 0) return;
    if (write(fd, text, n) < 0) {}
    close(fd);
}
/* What bssh says while its picture stands would be written into the picture. It waits here until the session shows it in the shell's
   part, or until the picture goes. */
static char aside[16384];
static volatile size_t aside_len;
/* Not while a question of bssh's own has the screen: what is said then belongs to the question. */
static volatile sig_atomic_t asides_wait;
/* What was on the screen comes back, and what a question or the picture beside the panel has shown is gone. */
static void uncover(void) {
    if (canvas) {
        to_terminal(canvas_off, sizeof canvas_off - 1);
        /* Nobody will show it any more. */
        if (aside_len > 0) to_terminal(aside, aside_len);
        aside_len = 0;
    }
    if (!covered) return;
    covered = 0;
    to_terminal("\033[?1049l", 8);
}
/* After the program was stopped and goes on: the picture has its screen again, and is painted as after a new size. */
static void cover_again(void) {
    if (!canvas) return;
    to_terminal(canvas_on, sizeof canvas_on - 1);
    resized = 1;
    if (write(wake[1], "", 1) < 0) {}
}
/* However the program ends: the terminal is not left on the picture's screen, or without its settings. */
static void at_exit(void) {
    uncover();
    canvas = 0;
    put_back();
}
/* A crash: the terminal first, then whoever had the signal before, which may be Blood with its report. */
static const int CRASH[] = {SIGSEGV, SIGBUS, SIGABRT, SIGFPE, SIGILL};
enum { CRASHES = sizeof CRASH / sizeof *CRASH };
static struct sigaction crash_was[CRASHES];
static volatile sig_atomic_t crash_caught;
static void on_crash(int sig, siginfo_t *about, void *more) {
    at_exit();
    for (size_t i = 0; i < CRASHES; i++) {
        if (CRASH[i] != sig) continue;
        sigaction(sig, &crash_was[i], NULL);
        if (crash_was[i].sa_flags & SA_SIGINFO) { crash_was[i].sa_sigaction(sig, about, more); return; }
        if (crash_was[i].sa_handler != SIG_DFL && crash_was[i].sa_handler != SIG_IGN) { crash_was[i].sa_handler(sig); return; }
    }
    {
        sigset_t one;
        signal(sig, SIG_DFL);
        raise(sig);
        sigemptyset(&one);
        sigaddset(&one, sig);
        sigprocmask(SIG_UNBLOCK, &one, NULL);
    }
}
static void catch_crashes(void) {
    struct sigaction a;
    if (crash_caught) return;
    crash_caught = 1;
    memset(&a, 0, sizeof a);
    a.sa_sigaction = on_crash;
    a.sa_flags = SA_SIGINFO | SA_ONSTACK;
    sigfillset(&a.sa_mask);
    for (size_t i = 0; i < CRASHES; i++) sigaction(CRASH[i], &a, &crash_was[i]);
}
/* For the list of hosts, where the library that paints it has the terminal (client/cockpit/run.c). */
void bssh_os_crash_as_before(void) {
    if (!crash_caught) return;
    crash_caught = 0;
    for (size_t i = 0; i < CRASHES; i++) sigaction(CRASH[i], &crash_was[i], NULL);
}
void bssh_os_canvas(int32_t on) { canvas = on != 0; asides_wait = on == 1; }
int64_t bssh_os_aside(int32_t fd, const uint8_t *text, size_t n) {
    if (!canvas || !asides_wait || !isatty(fd)) return FAILED;
    if (n > sizeof aside - aside_len) n = sizeof aside - aside_len;
    memcpy(aside + aside_len, text, n);
    aside_len += n;
    return 0;
}
int64_t bssh_os_asides(uint8_t *out, size_t n) {
    size_t k = aside_len < n ? aside_len : n;
    memcpy(out, aside, k);
    memmove(aside, aside + k, aside_len - k);
    aside_len -= k;
    return (int64_t)k;
}
int32_t bssh_os_cover(int32_t on) {
    int was = covered;
    covered = on != 0;
    return was;
}
/* Puts the default action back and lets it happen, inside the handler. */
static void let_happen(int sig) {
    sigset_t one;
    signal(sig, SIG_DFL);
    raise(sig);
    sigemptyset(&one);
    sigaddset(&one, sig);
    sigprocmask(SIG_UNBLOCK, &one, NULL);
}
static void on_deadly(int sig) {
    int was = errno;
    if (catching) {
        ended = 1;
        if (write(wake[1], "", 1) < 0) {}
        errno = was;
        return;
    }
    uncover();
    put_back();
    let_happen(sig);
}
static void on_resize(int sig) {
    int was = errno;
    (void)sig;
    resized = 1;
    if (write(wake[1], "", 1) < 0) {}
    errno = was;
}
/* Ctrl-Z at a password prompt: the shell must not inherit a silent terminal. */
static void on_stop(int sig);
static void listen_for(int sig, void (*handler)(int)) {
    struct sigaction a, old;
    if (sigaction(sig, NULL, &old) == 0 && old.sa_handler == SIG_IGN) return; /* nohup */
    memset(&a, 0, sizeof a);
    a.sa_handler = handler;
    sigfillset(&a.sa_mask);
    sigaction(sig, &a, NULL);
}
static void on_stop(int sig) {
    int was = errno, again = changed;
    uncover();
    put_back();
    let_happen(sig);
    listen_for(sig, on_stop);
    if (again) change_again();
    cover_again();
    errno = was;
}

void bssh_os_start(void) {
    int fd;
    /* A socket that got number 1 would receive what is printed. */
    do fd = open("/dev/null", O_RDWR); while (fd >= 0 && fd < 3);
    if (fd >= 3) close(fd);
    signal(SIGPIPE, SIG_IGN);
    if (pipe(wake) == 0) {
        for (int i = 0; i < 2; i++) {
            fcntl(wake[i], F_SETFD, FD_CLOEXEC);
            fcntl(wake[i], F_SETFL, O_NONBLOCK);
        }
    }
    listen_for(SIGINT, on_deadly);
    listen_for(SIGTERM, on_deadly);
    listen_for(SIGHUP, on_deadly);
    listen_for(SIGQUIT, on_deadly);
    listen_for(SIGTSTP, on_stop);
    catch_crashes();
    atexit(at_exit);
}
void bssh_os_catch(void) {
    catching = 1;
    listen_for(SIGWINCH, on_resize);
}
int32_t bssh_os_ended(void) { return ended; }
int32_t bssh_os_resized(void) {
    int32_t was = resized;
    resized = 0;
    return was;
}

uint32_t bssh_os_uid(void) { return (uint32_t)getuid(); }
int64_t bssh_os_account(int32_t what, uint8_t *out, size_t n) {
    struct passwd *p = getpwuid(getuid());
    if (!p) return MISSING;
    const char *s = what == 0 ? p->pw_name : p->pw_dir;
    size_t len = strlen(s);
    if (len > n) return FAILED;
    memcpy(out, s, len);
    return (int64_t)len;
}

static int c_path(char *to, const uint8_t *path, size_t n) {
    if (n == 0 || n >= PATH_MAX || memchr(path, 0, n)) return 0;
    memcpy(to, path, n);
    to[n] = 0;
    return 1;
}
/* A plain file of this user's that nobody else may write to, and no link to one. Never waits, whatever there is instead. */
static int open_own(const char *p, int flags) {
    struct stat st;
    int fd = open(p, flags | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC | O_NOCTTY, 0600);
    if (fd < 0) return errno == ENOENT || errno == ENOTDIR ? MISSING : INSECURE;
    if (fstat(fd, &st) == 0 && S_ISREG(st.st_mode) && st.st_uid == getuid() && (st.st_mode & 022) == 0) return fd;
    close(fd);
    return INSECURE;
}
int64_t bssh_os_read_file(const uint8_t *path, size_t pn, int32_t checked, uint8_t *out, size_t n) {
    char p[PATH_MAX];
    struct stat st;
    size_t at = 0;
    if (!c_path(p, path, pn)) return MISSING;
    int fd = checked == 2 ? open_own(p, O_RDONLY) : open(p, O_RDONLY | O_CLOEXEC | O_NOCTTY);
    if (checked == 2 && fd < 0) return fd;
    if (fd < 0) return errno == ENOENT || errno == ENOTDIR ? MISSING : FAILED;
    if (fstat(fd, &st) != 0 || S_ISDIR(st.st_mode)) { close(fd); return FAILED; }
    if (checked && ((st.st_uid != 0 && st.st_uid != getuid()) || (st.st_mode & 022) != 0)) { close(fd); return INSECURE; }
    for (;;) {
        ssize_t r = at < n ? read(fd, out + at, n - at) : 0;
        if (r < 0 && errno == EINTR) continue;
        if (r < 0) { close(fd); return FAILED; }
        if (r == 0) break;
        at += (size_t)r;
    }
    close(fd);
    return (int64_t)at;
}
int64_t bssh_os_own_directory(const uint8_t *path, size_t pn, uint8_t *out, size_t n) {
    char p[PATH_MAX], real[PATH_MAX];
    struct stat st;
    if (!c_path(p, path, pn)) return MISSING;
    /* One that is there and cannot be looked at is not a missing one. */
    if (!realpath(p, real) || lstat(real, &st) != 0) return errno == ENOENT || errno == ENOTDIR ? MISSING : FAILED;
    if (!S_ISDIR(st.st_mode)) return FAILED;
    if (st.st_uid != getuid() || (st.st_mode & 022) != 0) return INSECURE;
    size_t len = strlen(real);
    if (len > n) return FAILED;
    memcpy(out, real, len);
    return (int64_t)len;
}
int64_t bssh_os_append(const uint8_t *path, size_t pn, const uint8_t *line, size_t n, int32_t own) {
    char p[PATH_MAX], last = '\n';
    if (!c_path(p, path, pn) || n == 0) return FAILED;
    int flags = O_RDWR | O_APPEND | O_CREAT;
    int fd = own ? open_own(p, flags) : open(p, flags | O_CLOEXEC | O_NOCTTY, 0644);
    if (fd < 0) return FAILED;
    /* Other copies of bssh wait here. ssh does not, but one write at the end never tears a line. */
    while (flock(fd, LOCK_EX) != 0 && errno == EINTR) {}
    off_t end = lseek(fd, 0, SEEK_END);
    if (end > 0 && pread(fd, &last, 1, end - 1) != 1) last = '\n';
    uint8_t *whole = malloc(n + 2);
    size_t at = 0;
    if (!whole) { close(fd); return FAILED; }
    if (last != '\n') whole[at++] = '\n';
    memcpy(whole + at, line, n);
    at += n;
    whole[at++] = '\n';
    size_t done = 0;
    while (done < at) {
        ssize_t r = write(fd, whole + done, at - done);
        if (r < 0 && errno == EINTR) continue;
        if (r <= 0) break;
        done += (size_t)r;
    }
    free(whole);
    /* Part of a line may mean something else. It goes, unless somebody else wrote after it. */
    struct stat st;
    int good = done == at;
    if (!good && done > 0 && fstat(fd, &st) == 0 && st.st_size == end + (off_t)done && ftruncate(fd, end) != 0) {}
    return close(fd) == 0 && good ? 0 : FAILED;
}
/* The name of a new file is safe on the disk once its directory is. */
static void sync_directory(char *path) {
    char *slash = strrchr(path, '/');
    if (!slash) return;
    slash[slash == path ? 1 : 0] = 0;
    int fd = open(path, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (fd < 0) return;
    if (fsync(fd) != 0) {}
    close(fd);
}
int64_t bssh_os_create_private(const uint8_t *path, size_t pn, const uint8_t *b, size_t n) {
    char p[PATH_MAX];
    size_t done = 0;
    if (!c_path(p, path, pn)) return FAILED;
    int fd = open(p, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOCTTY, 0600);
    if (fd < 0) return errno == EEXIST ? EXISTS : FAILED;
    while (done < n) {
        ssize_t r = write(fd, b + done, n - done);
        if (r < 0 && errno == EINTR) continue;
        if (r <= 0) break;
        done += (size_t)r;
    }
    int good = done == n && fsync(fd) == 0;
    if (close(fd) != 0 || !good) { unlink(p); return FAILED; }
    sync_directory(p);
    return 0;
}

int32_t bssh_os_open_log(const uint8_t *path, size_t pn) {
    char p[PATH_MAX];
    return c_path(p, path, pn) ? open(p, O_WRONLY | O_APPEND | O_CREAT | O_CLOEXEC | O_NOCTTY, 0644) : -1;
}

int32_t bssh_os_is_terminal(int32_t fd) { return isatty(fd) == 1; }
int32_t bssh_os_sits_here(void) { return isatty(1) == 1 && tcgetpgrp(0) >= 0 && tcgetpgrp(1) >= 0; }
int32_t bssh_os_open_terminal(void) { return open("/dev/tty", O_RDWR | O_CLOEXEC | O_NOCTTY); }
int32_t bssh_os_output(int32_t fd) {
    /* A second opening of the terminal has flags of its own; O_NONBLOCK on `fd` would reach every program that shares it. */
    char name[PATH_MAX];
    struct stat a, b;
    if (isatty(fd) != 1 || ttyname_r(fd, name, sizeof name) != 0) return fd;
    int own = open(name, O_WRONLY | O_NONBLOCK | O_NOCTTY | O_CLOEXEC);
    if (own < 0) return fd;
    if (fstat(fd, &a) == 0 && fstat(own, &b) == 0 && a.st_rdev == b.st_rdev && isatty(own) == 1) return own;
    close(own);
    return fd;
}
int32_t bssh_os_size(int32_t fd, uint32_t *out, size_t n) {
    struct winsize w;
    if (n != 4 || ioctl(fd, TIOCGWINSZ, &w) != 0) return FAILED;
    out[0] = w.ws_col; out[1] = w.ws_row; out[2] = w.ws_xpixel; out[3] = w.ws_ypixel;
    return 0;
}

static int change(int fd, int how, const struct termios *was, const struct termios *to) {
    terminal = fd;
    before = *was;
    during = *to;
    /* First, so that a signal in between puts back what is still there. */
    changed = 1;
    if (tcsetattr(fd, how, to) == 0) return 0;
    changed = 0;
    return FAILED;
}
int32_t bssh_os_raw(int32_t fd) {
    struct termios was, to;
    if (changed || tcgetattr(fd, &was) != 0) return FAILED;
    to = was;
    to.c_iflag |= IGNPAR;
    to.c_iflag &= ~(tcflag_t)(ISTRIP | INLCR | IGNCR | ICRNL | IXON | IXANY | IXOFF);
#ifdef IUCLC
    to.c_iflag &= ~(tcflag_t)IUCLC;
#endif
    to.c_lflag &= ~(tcflag_t)(ISIG | ICANON | ECHO | ECHOE | ECHOK | ECHONL | IEXTEN);
    to.c_oflag &= ~(tcflag_t)OPOST;
    to.c_cc[VMIN] = 1;
    to.c_cc[VTIME] = 0;
    return change(fd, TCSADRAIN, &was, &to);
}
int32_t bssh_os_quiet(int32_t fd) {
    struct termios was, to;
    if (changed || tcgetattr(fd, &was) != 0) return FAILED;
    to = was;
    to.c_lflag &= ~(tcflag_t)(ECHO | ECHOE | ECHOK | ECHONL);
    return change(fd, TCSAFLUSH, &was, &to);
}
void bssh_os_forget_typed(int32_t fd) { tcflush(fd, TCIFLUSH); }
/* --- bssh-ksm, the program that talks to Keeper --- */

static pid_t helper;

/* Where this program lies, without its name, and what `stat` says about it. */
static int own_place(char *dir, struct stat *own) {
#ifdef __APPLE__
    char raw_path[PATH_MAX];
    uint32_t n = sizeof raw_path;
    if (_NSGetExecutablePath(raw_path, &n) != 0 || !realpath(raw_path, dir)) return 0;
#else
    ssize_t n = readlink("/proc/self/exe", dir, PATH_MAX - 1);
    if (n <= 0) return 0;
    dir[n] = 0;
#endif
    /* After an update another file has this name, or none has. Linux still knows the one that runs. */
#ifdef __linux__
    if (stat("/proc/self/exe", own) != 0) return 0;
#else
    if (stat(dir, own) != 0) return 0;
#endif
    char *end = strrchr(dir, '/');
    if (!end) return 0;
    *end = 0;
    return 1;
}
/* The bssh-ksm in this directory, if nobody can change it who cannot change bssh itself: it gets secrets. What was looked at is what is started
   afterwards, so its name is used only once. A link would lead to a file that was not meant. */
static int open_helper(const char *dir, const struct stat *own, int32_t *why) {
    struct stat st;
#ifdef __linux__
    /* It is not read, so whoever may start it does not need to be able to read it, too. */
    const int how = O_PATH | O_CLOEXEC;
#else
    const int how = O_RDONLY | O_NONBLOCK | O_CLOEXEC;
#endif
    *why = MISSING;
    int d = open(dir, how | O_DIRECTORY);
    if (d < 0) return -1;
    int everybody = fstat(d, &st) != 0 || (st.st_mode & S_IWOTH), f = openat(d, "bssh-ksm", how | O_NOFOLLOW);
    int linked = f < 0 && errno == ELOOP;
    close(d);
    if (f < 0) { if (linked) *why = INSECURE; return -1; }
    int good = !everybody && fstat(f, &st) == 0 && S_ISREG(st.st_mode) && (st.st_uid == 0 || st.st_uid == getuid() || st.st_uid == own->st_uid) && !(st.st_mode & S_IWOTH) &&
        /* A package that was unpacked with umask 002 has a group that may write, and so may it to bssh. */
        (!(st.st_mode & S_IWGRP) || ((own->st_mode & S_IWGRP) && st.st_gid == own->st_gid));
    /* Away from 0 to 3, which the new process needs for something else. */
    int kept = good ? fcntl(f, F_DUPFD_CLOEXEC, 10) : -1;
    close(f);
    *why = good ? FAILED : INSECURE;
    return kept;
}
/* A system call for each: between fork and exec nothing else is allowed. */
static void close_others(unsigned from) {
#if defined(__linux__) && defined(SYS_close_range)
    if (syscall(SYS_close_range, from, ~0u, 0u) == 0) return;
#endif
    struct rlimit most;
    int n = getrlimit(RLIMIT_NOFILE, &most) == 0 && most.rlim_cur < 1048576 ? (int)most.rlim_cur : 1048576;
    for (int fd = (int)from; fd < n; fd++) close(fd);
}
int32_t bssh_os_helper_start(void) {
    char p[PATH_MAX], file[PATH_MAX + 16];
    char *const args[] = {file, NULL}, *const nothing[] = {NULL};
    struct sigaction usual;
    struct stat own;
    sigset_t all, was;
    int32_t why;
    int ends[2];
    if (helper) return FAILED;
    /* Only the one beside this program, wherever that was started from. */
    if (!own_place(p, &own) || snprintf(file, sizeof file, "%s/bssh-ksm", p) >= (int)sizeof file) return MISSING;
    int program = open_helper(p, &own, &why);
    if (program < 0) return why;
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, ends) != 0) { close(program); return FAILED; }
    for (int i = 0; i < 2; i++) fcntl(ends[i], F_SETFD, FD_CLOEXEC);
    fcntl(ends[0], F_SETFL, O_NONBLOCK);
    sigfillset(&all);
    pthread_sigmask(SIG_SETMASK, &all, &was);
    pid_t parent = getpid();
    helper = fork();
    if (helper == 0) {
        int none = open("/dev/null", O_RDWR);
        /* Away from the terminal: it cannot write there, and Ctrl+C is for bssh. */
        setsid();
        if (none < 0 || dup2(ends[1], 0) < 0 || dup2(ends[1], 1) < 0 || dup2(none, 2) < 0 || dup2(program, 3) < 0 || fcntl(3, F_SETFD, FD_CLOEXEC) < 0) _exit(127);
        close_others(4);
#ifdef __linux__
        prctl(PR_SET_PDEATHSIG, SIGKILL);
        if (getppid() != parent) _exit(127);
#else
        (void)parent;
#endif
        memset(&usual, 0, sizeof usual);
        usual.sa_handler = SIG_DFL;
        for (int i = 1; i < NSIG; i++) sigaction(i, &usual, NULL);
        sigemptyset(&all);
        sigprocmask(SIG_SETMASK, &all, NULL);
        /* Nothing of what somebody has set for bssh, or for Keeper's own programs. */
#ifdef __linux__
        fexecve(3, args, nothing);
#else
        /* macOS starts nothing without a name. Between the look and this somebody could only do what they could do to bssh as well. */
        execve(file, args, nothing);
#endif
        _exit(127);
    }
    pthread_sigmask(SIG_SETMASK, &was, NULL);
    close(ends[1]);
    close(program);
    if (helper < 0) { helper = 0; close(ends[0]); return FAILED; }
    return ends[0];
}
int32_t bssh_os_helper_finish(int32_t fd) {
    int status = 0;
    if (fd >= 0) close(fd);
    if (helper <= 0) return FAILED;
    /* If it is about to end it may do that by itself, so that somebody hears how. */
    for (int i = 0; i < 20; i++) {
        pid_t r = waitpid(helper, &status, WNOHANG);
        if (r == helper || (r < 0 && errno != EINTR)) { helper = 0; break; }
        nanosleep(&(struct timespec){.tv_nsec = 5000000}, NULL);
    }
    if (helper) {
        kill(helper, SIGKILL);
        while (waitpid(helper, &status, 0) < 0 && errno == EINTR) {}
        helper = 0;
        return 256 + SIGKILL;
    }
    return WIFEXITED(status) ? WEXITSTATUS(status) : 256 + WTERMSIG(status);
}

void bssh_os_suspend(void) {
    int again = changed;
    struct sigaction now, usual;
    sigset_t all, was;
    if (canvas) to_terminal(canvas_off, sizeof canvas_off - 1);
    bssh_os_restore();
    memset(&now, 0, sizeof now);
    now.sa_handler = SIG_DFL;
    sigaction(SIGTSTP, &now, &usual);
    kill(getpid(), SIGTSTP);
    sigaction(SIGTSTP, &usual, NULL);
    sigfillset(&all);
    sigprocmask(SIG_BLOCK, &all, &was);
    if (again) change_again();
    cover_again();
    sigprocmask(SIG_SETMASK, &was, NULL);
    resized = 1;
}

/* RFC 4254 section 8: a number, then four bytes; 0 ends the list. */
#ifdef _POSIX_VDISABLE
#define OFF_CHAR _POSIX_VDISABLE
#else
#define OFF_CHAR 0
#endif
/* In and out, in baud. cfgetispeed and cfgetospeed are other functions from glibc 2.42 on, and a program built there does not start with
   an older one. So the kernel is asked, which also knows speeds without a name. */
static void speeds_of(int fd, const struct termios *t, uint32_t *speeds) {
#ifdef __linux__
    struct { uint32_t flags[4]; uint8_t line, keys[19]; uint32_t speeds[2]; } k; /* struct termios2; its header does not go with termios.h */
    int known = ioctl(fd, _IOR('T', 0x2A, k), &k) == 0; /* TCGETS2 */
    (void)t;
    for (int i = 0; i < 2; i++) speeds[i] = known ? k.speeds[i] : 38400;
#else
    (void)fd;
    speeds[0] = (uint32_t)cfgetispeed(t);
    speeds[1] = (uint32_t)cfgetospeed(t);
#endif
}
int64_t bssh_os_modes(int32_t fd, uint8_t *out, size_t n) {
    struct termios t;
    uint32_t speeds[2];
    size_t at = 0;
    if (tcgetattr(fd, &t) != 0 || n < 512) return FAILED;
#define PUT(op, value) do { uint32_t v = (uint32_t)(value); out[at++] = (op); out[at++] = (uint8_t)(v >> 24); out[at++] = (uint8_t)(v >> 16); \
        out[at++] = (uint8_t)(v >> 8); out[at++] = (uint8_t)v; } while (0)
#define KEY(op, name) PUT(op, t.c_cc[name] == OFF_CHAR ? 255 : t.c_cc[name])
#define FLAG(op, field, name) PUT(op, (t.field & (name)) != 0)
    speeds_of(fd, &t, speeds);
    PUT(128, speeds[0]);
    PUT(129, speeds[1]);
    KEY(1, VINTR); KEY(2, VQUIT); KEY(3, VERASE); KEY(4, VKILL); KEY(5, VEOF); KEY(6, VEOL); KEY(7, VEOL2);
    KEY(8, VSTART); KEY(9, VSTOP); KEY(10, VSUSP);
#ifdef VDSUSP
    KEY(11, VDSUSP);
#endif
#ifdef VREPRINT
    KEY(12, VREPRINT);
#endif
#ifdef VWERASE
    KEY(13, VWERASE);
#endif
    KEY(14, VLNEXT);
#ifdef VSTATUS
    KEY(17, VSTATUS);
#endif
    KEY(18, VDISCARD);
    FLAG(30, c_iflag, IGNPAR); FLAG(31, c_iflag, PARMRK); FLAG(32, c_iflag, INPCK); FLAG(33, c_iflag, ISTRIP); FLAG(34, c_iflag, INLCR);
    FLAG(35, c_iflag, IGNCR); FLAG(36, c_iflag, ICRNL);
#ifdef IUCLC
    FLAG(37, c_iflag, IUCLC);
#endif
    FLAG(38, c_iflag, IXON); FLAG(39, c_iflag, IXANY); FLAG(40, c_iflag, IXOFF); FLAG(41, c_iflag, IMAXBEL);
#ifdef IUTF8
    FLAG(42, c_iflag, IUTF8);
#endif
    FLAG(50, c_lflag, ISIG); FLAG(51, c_lflag, ICANON);
#ifdef XCASE
    FLAG(52, c_lflag, XCASE);
#endif
    FLAG(53, c_lflag, ECHO); FLAG(54, c_lflag, ECHOE); FLAG(55, c_lflag, ECHOK); FLAG(56, c_lflag, ECHONL); FLAG(57, c_lflag, NOFLSH);
    FLAG(58, c_lflag, TOSTOP); FLAG(59, c_lflag, IEXTEN); FLAG(60, c_lflag, ECHOCTL); FLAG(61, c_lflag, ECHOKE); FLAG(62, c_lflag, PENDIN);
    FLAG(70, c_oflag, OPOST);
#ifdef OLCUC
    FLAG(71, c_oflag, OLCUC);
#endif
    FLAG(72, c_oflag, ONLCR); FLAG(73, c_oflag, OCRNL); FLAG(74, c_oflag, ONOCR); FLAG(75, c_oflag, ONLRET);
    /* The bits of CS7 are among those of CS8, and OpenSSH sets or clears each as it comes: so CS8 is first, and has both. */
    PUT(91, (t.c_cflag & CSIZE) == CS8); PUT(90, (t.c_cflag & CSIZE) == CS7 || (t.c_cflag & CSIZE) == CS8);
    FLAG(92, c_cflag, PARENB); FLAG(93, c_cflag, PARODD);
    out[at++] = 0;
    return (int64_t)at;
}

int64_t bssh_os_read(int32_t fd, uint8_t *out, size_t n) {
    if (n == 0) return AGAIN; /* read() would say 0, and that means the end here. */
    ssize_t r = read(fd, out, n);
    /* EIO: the other end of a pseudo-terminal is gone. */
    return r >= 0 ? r : errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR ? AGAIN : errno == EIO ? 0 : FAILED;
}
static int64_t lost[3]; /* What became of stdout and stderr. */
int64_t bssh_os_write(int32_t fd, const uint8_t *b, size_t n) {
#ifdef MSG_NOSIGNAL
    ssize_t r = send(fd, b, n, MSG_DONTWAIT | MSG_NOSIGNAL);
#else
    ssize_t r = send(fd, b, n, MSG_DONTWAIT);
#endif
    if (r < 0 && errno == ENOTSOCK) {
        /* A pipe that is ready takes 512 bytes at least, and on Linux 4096, without making anybody wait. */
        struct pollfd p = {.fd = fd, .events = POLLOUT};
        if (poll(&p, 1, 0) <= 0) return AGAIN; /* Not known to be ready is not ready. */
        r = write(fd, b, n < PIPE_BUF ? n : PIPE_BUF);
    }
    if (r >= 0) return r;
    if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) return AGAIN;
    if (fd == 1 || fd == 2) lost[fd] = GONE;
    return errno == EPIPE || errno == ECONNRESET ? GONE : FAILED;
}
/* Some file systems, those of a network above all, say only when a file is closed that there was no room for it. */
int64_t bssh_os_landed(int32_t fd) {
    if (fd != 1 && fd != 2) return 0;
    int twin = lost[fd] ? -1 : fcntl(fd, F_DUPFD_CLOEXEC, 3);
    if (twin >= 0 && close(twin) != 0 && errno != EINTR) lost[fd] = FAILED;
    return lost[fd];
}
void bssh_os_shut(int32_t fd) { shutdown(fd, SHUT_WR); }
void bssh_os_end_output(int32_t fd) {
    int none = open("/dev/null", O_WRONLY | O_CLOEXEC);
    bssh_os_landed(fd);
    shutdown(fd, SHUT_WR); /* It may be a socket that others hold as well. */
    if (none >= 0) { dup2(none, fd); close(none); }
}
void bssh_os_close(int32_t fd) { if (fd >= 0) close(fd); }
void bssh_os_cut(int32_t fd) {
    struct linger none = {.l_onoff = 1, .l_linger = 0};
    if (fd < 0) return;
    setsockopt(fd, SOL_SOCKET, SO_LINGER, &none, sizeof none);
    close(fd);
}

void bssh_os_finish(void) {}
int32_t bssh_os_agent(const uint8_t *path, size_t n) {
    struct sockaddr_un a = {.sun_family = AF_UNIX};
    if (n == 0 || n >= sizeof a.sun_path || memchr(path, 0, n)) return MISSING;
    memcpy(a.sun_path, path, n);
    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) return FAILED;
    fcntl(fd, F_SETFD, FD_CLOEXEC);
    if (connect(fd, (struct sockaddr *)&a, sizeof a) != 0) { close(fd); return MISSING; }
    fcntl(fd, F_SETFL, O_NONBLOCK);
    return fd;
}
int32_t bssh_os_display(const uint8_t *path, size_t n, int32_t abstract) {
    struct sockaddr_un a = {.sun_family = AF_UNIX};
    socklen_t length = sizeof a;
    uid_t uid;
    if (n == 0 || n + 1 >= sizeof a.sun_path || memchr(path, 0, n)) return MISSING;
#ifdef __linux__
    if (abstract) length = (socklen_t)(offsetof(struct sockaddr_un, sun_path) + 1 + n);
#else
    if (abstract) return MISSING;
#endif
    memcpy(a.sun_path + (abstract ? 1 : 0), path, n);
    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) return FAILED;
    fcntl(fd, F_SETFD, FD_CLOEXEC);
    /* One that hangs takes nobody more after a while, and nobody waits for that. */
    fcntl(fd, F_SETFL, O_NONBLOCK);
    if (connect(fd, (struct sockaddr *)&a, length) != 0) {
        /* A full queue has an owner too, who cannot be asked. */
        int full = abstract && errno == EAGAIN;
        close(fd);
        return full ? INSECURE : MISSING;
    }
#ifdef __linux__
    struct ucred who;
    socklen_t size = sizeof who;
    int bad = getsockopt(fd, SOL_SOCKET, SO_PEERCRED, &who, &size);
    uid = who.uid;
#else
    gid_t gid;
    int bad = getpeereid(fd, &uid, &gid);
#endif
    if (bad || (uid != 0 && uid != geteuid())) { close(fd); return INSECURE; }
    return fd;
}
int32_t bssh_os_local_server(const uint8_t *path, size_t pn, uint8_t *out, size_t n) {
#ifdef __linux__
    struct sockaddr_un a = {.sun_family = AF_UNIX};
    if (pn == 0 || pn >= sizeof a.sun_path || memchr(path, 0, pn)) return MISSING;
    memcpy(a.sun_path, path, pn);
    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) return FAILED;
    /* For the connection, too. */
    struct timeval most = {.tv_sec = 10};
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &most, sizeof most);
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &most, sizeof most);
    if (connect(fd, (struct sockaddr *)&a, sizeof a) != 0) {
        int why = errno;
        close(fd);
        return why == EAGAIN || why == EINTR ? FAILED : MISSING;
    }
    struct ucred who;
    socklen_t size = sizeof who;
    if (getsockopt(fd, SOL_SOCKET, SO_PEERCRED, &who, &size) != 0 || (who.uid != 0 && who.uid != geteuid())) { close(fd); return INSECURE; }
    for (size_t at = 0; at < n;) {
        ssize_t r = read(fd, out + at, n - at);
        if (r <= 0) { close(fd); return FAILED; }
        at += (size_t)r;
    }
    fcntl(fd, F_SETFL, O_NONBLOCK);
    return fd;
#else
    (void)path, (void)pn, (void)out, (void)n;
    return MISSING;
#endif
}

uint64_t bssh_os_now(void) {
    struct timespec t;
    clock_gettime(CLOCK, &t);
    return (uint64_t)t.tv_sec * 1000 + (uint64_t)t.tv_nsec / 1000000;
}
void bssh_os_poll(const int32_t *fds, size_t n, int32_t *events, size_t ne, int32_t ms) {
    static struct pollfd *p;
    static size_t room;
    char bin[64];
    /* Two more than the caller's. There are a few hundred with many -L options. */
    if (n + 2 > room) {
        struct pollfd *more = realloc(p, (n + 64) * sizeof *p);
        if (more) { p = more; room = n + 64; }
    }
    if (n + 2 > room || ne != n) { put_back(); abort(); }
    for (size_t i = 0; i < n; i++) {
        p[i].fd = events[i] ? fds[i] : -1;
        p[i].events = (short)((events[i] & 1 ? POLLIN : 0) | (events[i] & 2 ? POLLOUT : 0));
        p[i].revents = 0;
    }
    p[n] = (struct pollfd){.fd = wake[0], .events = POLLIN};
    /* The time of poll() stands still while the computer sleeps. */
    p[n + 1] = (struct pollfd){.fd = -1};
#ifdef __linux__
    static int timer = -1;
    if (ms >= 1000) {
        struct itimerspec at = {.it_value = {.tv_sec = ms / 1000, .tv_nsec = ms % 1000 * 1000000}};
        if (timer < 0) timer = timerfd_create(CLOCK_BOOTTIME, TFD_CLOEXEC | TFD_NONBLOCK);
        if (timer >= 0 && timerfd_settime(timer, 0, &at, NULL) == 0) p[n + 1] = (struct pollfd){.fd = timer, .events = POLLIN};
    }
#else
    if (ms > 5000) ms = 5000;
#endif
    int got = poll(p, (nfds_t)n + 2, ms);
    while (read(wake[0], bin, sizeof bin) > 0) {}
    for (size_t i = 0; i < n; i++) {
        short r = got > 0 ? p[i].revents : 0;
        /* An error or a hangup shows at the next read or write, so whoever waits is told. */
        int32_t ready = (r & ~POLLOUT ? 1 : 0) | (r & ~POLLIN ? 2 : 0);
        events[i] = ready & events[i];
    }
}
void bssh_os_tune(int32_t fd) {
    int on = 1;
    setsockopt(fd, SOL_SOCKET, SO_KEEPALIVE, &on, sizeof on);
    setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &on, sizeof on);
}

struct question { int to; char host[1]; };
static void *answer(void *arg) {
    struct question *q = arg;
    struct addrinfo want = {.ai_family = AF_UNSPEC, .ai_socktype = SOCK_STREAM}, *all = NULL;
    char text[4096], one[NI_MAXHOST];
    size_t at = 0;
    int e = getaddrinfo(q->host, NULL, &want, &all);
    if (e) at = (size_t)snprintf(text, sizeof text, "!%s\n", gai_strerror(e));
    for (struct addrinfo *a = all; a && at + sizeof one + 1 < sizeof text; a = a->ai_next) {
        if (getnameinfo(a->ai_addr, a->ai_addrlen, one, sizeof one, NULL, 0, NI_NUMERICHOST) == 0) at += (size_t)snprintf(text + at, sizeof text - at, "%s\n", one);
    }
    if (all) freeaddrinfo(all);
    /* It fits into the pipe. */
    if (write(q->to, text, at) < 0) {}
    close(q->to);
    free(q);
    return NULL;
}
int32_t bssh_os_look_up(const uint8_t *host, size_t n) {
    int ends[2];
    pthread_t t;
    sigset_t all, was;
    struct question *q = malloc(sizeof *q + n);
    if (!q || memchr(host, 0, n) || pipe(ends) != 0) { free(q); return FAILED; }
    for (int i = 0; i < 2; i++) fcntl(ends[i], F_SETFD, FD_CLOEXEC);
    fcntl(ends[0], F_SETFL, O_NONBLOCK);
    q->to = ends[1];
    memcpy(q->host, host, n);
    q->host[n] = 0;
    /* Signals are for the main thread. */
    sigfillset(&all);
    pthread_sigmask(SIG_SETMASK, &all, &was);
    int e = pthread_create(&t, NULL, answer, q);
    pthread_sigmask(SIG_SETMASK, &was, NULL);
    if (e) { close(ends[0]); close(ends[1]); free(q); return FAILED; }
    pthread_detach(t);
    return ends[0];
}

/* A sum over all addresses of this computer, in any order. `has`: whether `own` is among them. */
static uint64_t addresses(const struct sockaddr_storage *own, int *has) {
    struct ifaddrs *all;
    uint64_t sum = 0;
    *has = 1;
    if (getifaddrs(&all) != 0) return 0;
    *has = 0;
    for (struct ifaddrs *a = all; a; a = a->ifa_next) {
        if (!a->ifa_addr) continue;
        const uint8_t *b, *o;
        size_t n;
        if (a->ifa_addr->sa_family == AF_INET) {
            b = (const uint8_t *)&((struct sockaddr_in *)a->ifa_addr)->sin_addr; n = 4;
            o = (const uint8_t *)&((const struct sockaddr_in *)own)->sin_addr;
        } else if (a->ifa_addr->sa_family == AF_INET6) {
            b = (const uint8_t *)&((struct sockaddr_in6 *)a->ifa_addr)->sin6_addr; n = 16;
            o = (const uint8_t *)&((const struct sockaddr_in6 *)own)->sin6_addr;
        } else continue;
        uint64_t h = 1469598103934665603u;
        for (size_t i = 0; i < n; i++) h = (h ^ b[i]) * 1099511628211u;
        sum += h;
        /* An IPv4 connection of a socket for IPv6 has the address behind twelve other bytes. */
        const uint8_t *o6 = (const uint8_t *)&((const struct sockaddr_in6 *)own)->sin6_addr;
        if (own->ss_family == a->ifa_addr->sa_family ? memcmp(b, o, n) == 0 : own->ss_family == AF_INET6 && n == 4 && memcmp(b, o6 + 12, 4) == 0) *has = 1;
    }
    freeifaddrs(all);
    return sum;
}
static uint64_t network;
int32_t bssh_os_watch_network(void) {
    struct sockaddr_storage none = {0};
    int has;
    network = addresses(&none, &has);
#ifdef __linux__
    struct sockaddr_nl a = {.nl_family = AF_NETLINK, .nl_groups = RTMGRP_IPV4_IFADDR | RTMGRP_IPV6_IFADDR};
    int fd = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC | SOCK_NONBLOCK, NETLINK_ROUTE);
    if (fd >= 0 && bind(fd, (struct sockaddr *)&a, sizeof a) != 0) { close(fd); fd = -1; }
#else
    int fd = socket(PF_ROUTE, SOCK_RAW, 0);
    if (fd >= 0) { fcntl(fd, F_SETFD, FD_CLOEXEC); fcntl(fd, F_SETFL, O_NONBLOCK); }
#endif
    return fd;
}
int32_t bssh_os_network_changed(int32_t fd, int32_t s) {
    char bin[4096];
    struct sockaddr_storage own = {0};
    socklen_t n = sizeof own;
    int has = 1;
    while (recv(fd, bin, sizeof bin, 0) > 0) {}
    int known = s >= 0 && getsockname(s, (struct sockaddr *)&own, &n) == 0;
    uint64_t now = addresses(&own, &has);
    if (now == network) return 0;
    network = now;
    return known && !has ? 2 : 1;
}
/* The clipboard is the terminal's here: it gets what was selected as `OSC 52`. */
int64_t bssh_os_copy(const uint8_t *text, size_t n) { (void)text; (void)n; return FAILED; }
int64_t bssh_os_pasted(uint8_t *out, size_t n) { (void)out; (void)n; return FAILED; }
#endif
