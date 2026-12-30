/* Sockets, processes and poll for the test driver. Every descriptor is non-blocking. -1: would block, -2: gone. */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <pty.h>
#include <signal.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <termios.h>
#include <time.h>
#include <unistd.h>

static int quiet(int fd) {
    if (fd >= 0) fcntl(fd, F_SETFL, fcntl(fd, F_GETFL) | O_NONBLOCK);
    return fd;
}
static struct sockaddr_in local(uint32_t port) {
    struct sockaddr_in a = {.sin_family = AF_INET, .sin_port = htons((uint16_t)port), .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    return a;
}
void drive_start(void) { signal(SIGPIPE, SIG_IGN); }
/* A long queue: the test server also connects to itself, and with a full one it would wait for itself. */
int32_t drive_listen(void) {
    struct sockaddr_in a = local(0);
    int s = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    return bind(s, (void *)&a, sizeof a) == 0 && listen(s, 500) == 0 ? s : -2;
}
int32_t drive_port(int32_t s) {
    struct sockaddr_in a;
    socklen_t n = sizeof a;
    return getsockname(s, (void *)&a, &n) == 0 ? ntohs(a.sin_port) : -2;
}
static int prompt(int s) {
    int on = 1;
    if (s >= 0) setsockopt(s, IPPROTO_TCP, TCP_NODELAY, &on, sizeof on);
    return quiet(s);
}
int32_t drive_accept(int32_t s) { return prompt(accept4(s, NULL, NULL, SOCK_CLOEXEC)); }
int32_t drive_connect(uint32_t port) {
    struct sockaddr_in a = local(port);
    int s = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (connect(s, (void *)&a, sizeof a) != 0) { close(s); return -2; }
    return prompt(s);
}
/* Runs `sh -c command`, or a login shell if it is empty, with pipes or a terminal. fds: to the child, from it, its stderr. */
int32_t drive_spawn(const uint8_t *command, size_t n, int32_t terminal, uint32_t cols, uint32_t rows, int32_t *fds, size_t nf) {
    int in[2], out[2], err[2], master = -1;
    char *text = strndup((const char *)command, n);
    pid_t pid;
    if (nf != 3) return -2;
    if (terminal) {
        struct winsize w = {.ws_col = (unsigned short)cols, .ws_row = (unsigned short)rows};
        pid = forkpty(&master, NULL, NULL, &w);
    } else {
        if (pipe2(in, O_CLOEXEC) || pipe2(out, O_CLOEXEC) || pipe2(err, O_CLOEXEC)) return -2;
        pid = fork();
    }
    if (pid == 0) {
        if (!terminal) { setsid(); dup2(in[0], 0); dup2(out[1], 1); dup2(err[1], 2); }
        signal(SIGPIPE, SIG_DFL);
        if (n) execl("/bin/sh", "sh", "-c", text, (char *)NULL);
        else execl("/bin/sh", "-sh", (char *)NULL);
        _exit(127);
    }
    free(text);
    if (terminal) {
        fcntl(master, F_SETFD, FD_CLOEXEC);
        fds[0] = quiet(master); fds[1] = quiet(fcntl(master, F_DUPFD_CLOEXEC, 0)); fds[2] = -1;
    } else {
        close(in[0]); close(out[1]); close(err[1]);
        fds[0] = quiet(in[1]); fds[1] = quiet(out[0]); fds[2] = quiet(err[0]);
    }
    return pid;
}
/* The exit code, or 256 and the signal; -1 while it runs. */
int32_t drive_wait(int32_t pid) {
    int st;
    pid_t r = waitpid(pid, &st, WNOHANG);
    if (r != pid) return -1;
    return WIFSIGNALED(st) ? 256 + WTERMSIG(st) : WEXITSTATUS(st);
}
void drive_kill(int32_t pid, int32_t sig) { kill(-pid, sig); }
void drive_size(int32_t fd, uint32_t cols, uint32_t rows) {
    struct winsize w = {.ws_col = (unsigned short)cols, .ws_row = (unsigned short)rows};
    ioctl(fd, TIOCSWINSZ, &w);
}
int64_t drive_read(int32_t fd, uint8_t *b, size_t n) {
    ssize_t r = read(fd, b, n);
    return r >= 0 ? r : errno == EAGAIN || errno == EINTR ? -1 : errno == EIO ? 0 : -2;
}
int64_t drive_write(int32_t fd, const uint8_t *b, size_t n) {
    ssize_t r = write(fd, b, n);
    return r >= 0 ? r : errno == EAGAIN || errno == EINTR ? -1 : -2;
}
void drive_close(int32_t fd) { if (fd >= 0) close(fd); }
int32_t drive_dup(int32_t fd) { return fcntl(fd, F_DUPFD_CLOEXEC, 0); }
void drive_shut(int32_t fd) { shutdown(fd, SHUT_WR); }
/* events: 1 read, 2 write; replaced by what is ready. */
void drive_poll(const int32_t *fds, size_t n, int32_t *events, size_t ne, int32_t ms) {
    struct pollfd p[256];
    if (n > 256 || ne != n) abort();
    for (size_t i = 0; i < n; i++) p[i] = (struct pollfd){.fd = events[i] ? fds[i] : -1, .events = (short)((events[i] & 1 ? POLLIN : 0) | (events[i] & 2 ? POLLOUT : 0))};
    poll(p, n, ms);
    for (size_t i = 0; i < n; i++) events[i] = (p[i].revents & ~POLLOUT ? 1 : 0) | (p[i].revents & ~POLLIN ? 2 : 0);
}
uint64_t drive_ms(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (uint64_t)t.tv_sec * 1000 + (uint64_t)t.tv_nsec / 1000000;
}
