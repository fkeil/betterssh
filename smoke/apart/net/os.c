/* Processes and channels for the check that runs client and server apart. Linux only, and only for checks. */
#define _GNU_SOURCE
#include <errno.h>
#include <poll.h>
#include <stdint.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

/* Two connected ends, the first one in the upper half. */
uint64_t apart_pair(void) {
    int fd[2];
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, fd) != 0) _exit(90);
    return (uint64_t)fd[0] << 32 | (uint32_t)fd[1];
}
int32_t apart_fork(void) { return (int32_t)fork(); }
/* In a new process: closes every channel that is not its own. Ends it after 20 s, whatever happens. */
void apart_begin(const int32_t *mine, size_t n) {
    for (int fd = 3; fd < 256; fd++) {
        size_t i = 0;
        while (i < n && mine[i] != fd) i++;
        if (i == n) close(fd);
    }
    alarm(20);
}
void apart_end(int32_t code) { _exit(code); }
/* The exit code, or 99 if a signal ended it. */
int32_t apart_wait(int32_t pid) {
    int status;
    while (waitpid(pid, &status, 0) < 0)
        if (errno != EINTR) return 98;
    return WIFEXITED(status) ? WEXITSTATUS(status) : 99;
}
/* The first channel with something to read or at its end, or -1 after `ms`. */
int32_t apart_ready(const int32_t *fds, size_t n, uint32_t ms) {
    struct pollfd p[8];
    if (n > 8) _exit(91);
    for (size_t i = 0; i < n; i++) p[i] = (struct pollfd){.fd = fds[i], .events = POLLIN};
    if (poll(p, (nfds_t)n, ms > 5000 ? 5000 : (int)ms) <= 0) return -1;
    for (size_t i = 0; i < n; i++)
        if (p[i].revents) return (int32_t)i;
    return -1;
}
/* 0 at the end. */
uint64_t apart_read(int32_t fd, uint8_t *out, size_t n) {
    ssize_t r;
    while ((r = read(fd, out, n)) < 0 && errno == EINTR) {}
    return r < 0 ? 0 : (uint64_t)r;
}
void apart_write(int32_t fd, const uint8_t *b, size_t n) {
    while (n > 0) {
        ssize_t r = send(fd, b, n, MSG_NOSIGNAL);
        if (r < 0 && errno == EINTR) continue;
        if (r <= 0) return; /* The reader is gone: it says so itself, or its end does. */
        b += r;
        n -= (size_t)r;
    }
}
void apart_shut(int32_t fd) { shutdown(fd, SHUT_RDWR); }
uint64_t apart_now(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (uint64_t)t.tv_sec * 1000 + (uint64_t)t.tv_nsec / 1000000;
}
