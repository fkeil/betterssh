/* What a session runs for its user: programs with pipes or a terminal. */
#include "os.h"
#include <sys/ioctl.h>
#include <sys/prctl.h>
#include <sys/wait.h>
#include <termios.h>

void bssh_old_limits(void);

static uint32_t number(const uint8_t *b) { return (uint32_t)b[0] << 24 | (uint32_t)b[1] << 16 | (uint32_t)b[2] << 8 | b[3]; }

/* The numbers of RFC 4254 section 8, as in ttymodes.h of OpenSSH 10.2. */
static const struct { uint8_t op; int place; } keys[] = {
    {1, VINTR}, {2, VQUIT}, {3, VERASE}, {4, VKILL}, {5, VEOF}, {6, VEOL}, {7, VEOL2}, {8, VSTART}, {9, VSTOP}, {10, VSUSP},
    {12, VREPRINT}, {13, VWERASE}, {14, VLNEXT}, {18, VDISCARD},
};
/* Without 90 and 91, the size of a character: Linux keeps it at 8 bits for these terminals. */
static const struct { uint8_t op; char field; tcflag_t bit; } flags[] = {
    {30, 'i', IGNPAR}, {31, 'i', PARMRK}, {32, 'i', INPCK}, {33, 'i', ISTRIP}, {34, 'i', INLCR}, {35, 'i', IGNCR}, {36, 'i', ICRNL},
    {37, 'i', IUCLC}, {38, 'i', IXON}, {39, 'i', IXANY}, {40, 'i', IXOFF}, {41, 'i', IMAXBEL}, {42, 'i', IUTF8},
    {50, 'l', ISIG}, {51, 'l', ICANON}, {52, 'l', XCASE}, {53, 'l', ECHO}, {54, 'l', ECHOE}, {55, 'l', ECHOK}, {56, 'l', ECHONL},
    {57, 'l', NOFLSH}, {58, 'l', TOSTOP}, {59, 'l', IEXTEN}, {60, 'l', ECHOCTL}, {61, 'l', ECHOKE}, {62, 'l', PENDIN},
    {70, 'o', OPOST}, {71, 'o', OLCUC}, {72, 'o', ONLCR}, {73, 'o', OCRNL}, {74, 'o', ONOCR}, {75, 'o', ONLRET},
    {92, 'c', PARENB}, {93, 'c', PARODD},
};
static void set_modes(int fd, const uint8_t *m, size_t n) {
    struct termios t;
    if (tcgetattr(fd, &t) != 0) return;
    /* 128 and 129 are the speeds, which mean nothing here. From 160 on nobody knows how long an entry is. */
    for (size_t at = 0; at + 5 <= n && m[at] != 0 && m[at] < 160; at += 5) {
        uint32_t v = number(m + at + 1);
        for (size_t i = 0; i < sizeof keys / sizeof keys[0]; i++)
            if (keys[i].op == m[at]) t.c_cc[keys[i].place] = v == 255 ? _POSIX_VDISABLE : (cc_t)v;
        for (size_t i = 0; i < sizeof flags / sizeof flags[0]; i++) {
            if (flags[i].op != m[at]) continue;
            tcflag_t *f = flags[i].field == 'i' ? &t.c_iflag : flags[i].field == 'o' ? &t.c_oflag : flags[i].field == 'l' ? &t.c_lflag : &t.c_cflag;
            *f = v ? *f | flags[i].bit : *f & ~flags[i].bit;
        }
    }
    tcsetattr(fd, TCSANOW, &t);
}
void bssh_os_resize(int32_t fd, uint32_t cols, uint32_t rows, uint32_t width, uint32_t height) {
    struct winsize w = {(unsigned short)rows, (unsigned short)cols, (unsigned short)width, (unsigned short)height};
    ioctl(fd, TIOCSWINSZ, &w);
}
void bssh_os_repaint(int32_t fd) {
    pid_t front = tcgetpgrp(fd);
    if (front > 1) killpg(front, SIGWINCH);
}
/* A new terminal: its master, and the path of the other side in `name`. */
int32_t bssh_os_terminal(const uint8_t *modes, size_t mn, uint8_t *name, size_t nn) {
    int m = posix_openpt(O_RDWR | O_NOCTTY | O_CLOEXEC | O_NONBLOCK);
    if (m < 0) return GONE;
    if (grantpt(m) != 0 || unlockpt(m) != 0 || ptsname_r(m, (char *)name, nn) != 0) { close(m); return GONE; }
    int s = open((char *)name, O_RDWR | O_NOCTTY | O_CLOEXEC);
    if (s < 0) { close(m); return GONE; }
    set_modes(s, modes, mn);
    close(s);
    return m;
}
/* Splits `NAME\0NAME\0...` into a list with a NULL at the end. */
static char **split(const uint8_t *b, size_t n) {
    size_t count = 0, at = 0;
    if (n == 0 || b[n - 1] != 0) return NULL;
    for (size_t i = 0; i < n; i++) count += b[i] == 0;
    char **list = calloc(count + 1, sizeof *list);
    for (size_t i = 0; list && i < count; i++) {
        list[i] = (char *)b + at;
        at += strlen(list[i]) + 1;
    }
    return list;
}
/* For a new process before it runs its program, where only few functions are safe: `a`, `b` and the reason to stderr. */
static void complain(const char *a, const char *b) {
    const char *part[] = {a, b, ": ", strerrordesc_np(errno), "\n"};
    for (size_t i = 0; i < sizeof part / sizeof part[0]; i++)
        if (part[i] && write(2, part[i], strlen(part[i])) < 0) return;
}
/* In the new process, before the program: `xauth` reads `script`, which is short enough for a pipe. Without it the program finds the
   display, but not the cookie, so its failure only gets a line. */
static void run_xauth(const char *path, const uint8_t *script, size_t n, char **envp) {
    int p[2], status;
    char *argv[] = {"xauth", "-q", "-", NULL};
    if (n > 4096 || pipe(p) != 0) return;
    ssize_t written = write(p[1], script, n);
    close(p[1]);
    pid_t pid = written == (ssize_t)n ? fork() : -1;
    if (pid == 0) {
        if (dup2(p[0], 0) < 0) _exit(1);
        close(p[0]);
        execve(path, argv, envp);
        complain("", path);
        _exit(1);
    }
    close(p[0]);
    while (pid > 0 && waitpid(pid, &status, 0) < 0 && errno == EINTR) {}
}
/* Runs a program: `command` is its path and then its arguments, `env` the whole environment, each with a zero byte behind it.
   `tty` is a terminal's path, or empty for pipes, whose ends come back in `fds`: to the program, from it, and its stderr. For `xauth` and `script` see above. */
int32_t bssh_os_start(const uint8_t *command, size_t cn, const uint8_t *env, size_t en, const uint8_t *home, size_t hn,
                      const uint8_t *tty, size_t tn, const uint8_t *xauth, size_t xn, const uint8_t *script, size_t sn, int32_t *fds, size_t nf) {
    int in[2] = {-1, -1}, out[2] = {-1, -1}, err[2] = {-1, -1};
    char dir[4096], name[256], cookies[4096];
    if (nf != 3 || !text(cookies, sizeof cookies, xauth, xn) || !text(dir, sizeof dir, home, hn) || !text(name, sizeof name, tty, tn)) return GONE;
    char **argv = split(command, cn), **envp = split(env, en);
    pid_t pid = -1;
    /* Opened before the fork: as long as nobody has this side open, reading at the other says that all is over. */
    int s = tn > 0 ? open(name, O_RDWR | O_NOCTTY | O_CLOEXEC) : -1;
    int failed = tn > 0 ? s < 0 : pipe2(in, O_CLOEXEC) || pipe2(out, O_CLOEXEC) || pipe2(err, O_CLOEXEC);
    if (argv && envp && argv[0] && argv[1] && !failed) pid = fork();
    if (pid == 0) {
        bssh_plain_signals();
        setsid();
        prctl(PR_SET_PDEATHSIG, SIGHUP);
        if (tn > 0) {
            if (ioctl(s, TIOCSCTTY, 0) != 0) _exit(1);
            in[0] = out[1] = err[1] = s;
        }
        if (dup2(in[0], 0) < 0 || dup2(out[1], 1) < 0 || dup2(err[1], 2) < 0) _exit(1);
        if (!bssh_place(NULL, 0)) _exit(126);
        bssh_old_limits();
        if (chdir(dir) != 0) {
            complain("Could not chdir to home directory ", dir);
            if (chdir("/") != 0) _exit(1);
        }
        if (sn > 0) run_xauth(cookies, script, sn, envp);
        execve(argv[0], argv + 1, envp);
        complain("", argv[0]);
        _exit(1);
    }
    free(argv);
    free(envp);
    if (s >= 0) close(s);
    if (in[0] >= 0) close(in[0]);
    if (out[1] >= 0) close(out[1]);
    if (err[1] >= 0) close(err[1]);
    if (pid < 0) {
        if (in[1] >= 0) close(in[1]);
        if (out[0] >= 0) close(out[0]);
        if (err[0] >= 0) close(err[0]);
        return GONE;
    }
    fds[0] = in[1];
    fds[1] = out[0];
    fds[2] = err[0];
    for (int i = 0; i < 3; i++) if (fds[i] >= 0) fcntl(fds[i], F_SETFL, O_NONBLOCK);
    return pid;
}
