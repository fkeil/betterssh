/* Sockets: the network's, and the channels between the server's processes, where each message arrives whole or not at all. */
#include "os.h"
#include <arpa/inet.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <stdio.h>
#include <sys/socket.h>

#define MOST_FDS 8
#define MOST_POLLED 8192

int32_t bssh_os_pair(int32_t *fds, size_t n) {
    int two[2];
    if (n != 2 || socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC | SOCK_NONBLOCK, 0, two) != 0) return GONE;
    fds[0] = two[0];
    fds[1] = two[1];
    return 0;
}
/* One message, with copies of `fds`. The number of bytes, -1 or -2. */
int64_t bssh_os_send(int32_t fd, const uint8_t *b, size_t n, const int32_t *fds, size_t nf) {
    union { struct cmsghdr h; char room[CMSG_SPACE(MOST_FDS * sizeof(int))]; } c = {0};
    struct iovec v = {(void *)b, n};
    struct msghdr m = {.msg_iov = &v, .msg_iovlen = 1};
    if (n == 0 || nf > MOST_FDS) return GONE;
    if (nf > 0) {
        m.msg_control = &c;
        m.msg_controllen = CMSG_SPACE(nf * sizeof(int));
        struct cmsghdr *h = CMSG_FIRSTHDR(&m);
        h->cmsg_level = SOL_SOCKET;
        h->cmsg_type = SCM_RIGHTS;
        h->cmsg_len = CMSG_LEN(nf * sizeof(int));
        memcpy(CMSG_DATA(h), fds, nf * sizeof(int));
    }
    ssize_t r;
    while ((r = sendmsg(fd, &m, MSG_NOSIGNAL)) < 0 && errno == EINTR) {}
    if (r >= 0) return (size_t)r == n ? r : GONE;
    return errno == EAGAIN || errno == EWOULDBLOCK ? BLOCKED : GONE;
}
/* One message. All of `fds` is set, to -1 where none came; a message that is too long, or brings more descriptors than there
   is room for, ends the channel. If this process cannot hold as many as came, it gets the message and none of them. */
int64_t bssh_os_recv(int32_t fd, uint8_t *b, size_t n, int32_t *fds, size_t nf) {
    union { struct cmsghdr h; char room[CMSG_SPACE(MOST_FDS * sizeof(int))]; } c = {0};
    struct iovec v = {b, n};
    struct msghdr m = {.msg_iov = &v, .msg_iovlen = 1, .msg_control = &c, .msg_controllen = sizeof c};
    int got = 0, bad = 0;
    for (size_t i = 0; i < nf; i++) fds[i] = -1;
    ssize_t r;
    while ((r = recvmsg(fd, &m, MSG_CMSG_CLOEXEC)) < 0 && errno == EINTR) {}
    if (r < 0) return errno == EAGAIN || errno == EWOULDBLOCK ? BLOCKED : GONE;
    for (struct cmsghdr *h = CMSG_FIRSTHDR(&m); h; h = CMSG_NXTHDR(&m, h)) {
        if (h->cmsg_level != SOL_SOCKET || h->cmsg_type != SCM_RIGHTS) continue;
        size_t count = (h->cmsg_len - CMSG_LEN(0)) / sizeof(int);
        for (size_t i = 0; i < count; i++) {
            int one;
            memcpy(&one, CMSG_DATA(h) + i * sizeof(int), sizeof one);
            if ((size_t)got < nf) fds[got++] = one;
            else { close(one); bad = 1; }
        }
    }
    int good = r > 0 && !bad && !(m.msg_flags & MSG_TRUNC);
    if (good && !(m.msg_flags & MSG_CTRUNC)) return r;
    for (size_t i = 0; i < nf; i++) if (fds[i] >= 0) { close(fds[i]); fds[i] = -1; }
    return good ? r : GONE;
}
int64_t bssh_os_read(int32_t fd, uint8_t *b, size_t n) {
    ssize_t r = read(fd, b, n);
    /* EIO: a terminal that nobody holds open any more. */
    return r > 0 ? r : r < 0 && (errno == EAGAIN || errno == EINTR) ? BLOCKED : GONE;
}
int64_t bssh_os_write(int32_t fd, const uint8_t *b, size_t n) {
    ssize_t r = write(fd, b, n);
    return r >= 0 ? r : errno == EAGAIN || errno == EINTR ? BLOCKED : GONE;
}
/* It leaves the reason of an earlier failure as it is. */
void bssh_os_close(int32_t fd) {
    int why = errno;
    if (fd >= 0) close(fd);
    errno = why;
}
int32_t bssh_os_dup(int32_t fd) { return fcntl(fd, F_DUPFD_CLOEXEC, 0); }
/* No more bytes in this direction, whoever else has the socket. */
void bssh_os_shut(int32_t fd, int32_t both) { shutdown(fd, both ? SHUT_RDWR : SHUT_WR); }

/* events: 1 read, 2 write, 0 nothing; replaced by what is ready. A slot with -1 is skipped. Returns early when a child ends. */
int32_t bssh_os_poll(const int32_t *fds, size_t n, int32_t *events, size_t ne, int64_t ms) {
    static struct pollfd p[MOST_POLLED];
    struct timespec t = {ms / 1000, ms % 1000 * 1000000};
    sigset_t none;
    if (n > MOST_POLLED || ne != n) return GONE;
    sigemptyset(&none);
    for (size_t i = 0; i < n; i++)
        p[i] = (struct pollfd){.fd = events[i] ? fds[i] : -1, .events = (short)((events[i] & 1 ? POLLIN : 0) | (events[i] & 2 ? POLLOUT : 0))};
    int r = ppoll(p, n, ms < 0 ? NULL : &t, &none);
    for (size_t i = 0; i < n; i++) {
        int got = r > 0 ? p[i].revents : 0, asked = events[i];
        /* An error or the other side's end shows at whatever was asked for. */
        int over = got & (POLLERR | POLLHUP | POLLNVAL);
        events[i] = ((got & POLLIN) || over ? asked & 1 : 0) | ((got & POLLOUT) || over ? asked & 2 : 0);
    }
    return r < 0 && errno != EINTR ? GONE : 0;
}

int32_t bssh_os_listen(const uint8_t *address, size_t an, uint32_t port) {
    char host[128], service[16];
    struct addrinfo hints = {.ai_flags = AI_NUMERICHOST | AI_NUMERICSERV | AI_PASSIVE, .ai_socktype = SOCK_STREAM}, *a;
    int on = 1;
    snprintf(service, sizeof service, "%u", port);
    if (!text(host, sizeof host, address, an) || getaddrinfo(host, service, &hints, &a) != 0) { errno = EINVAL; return GONE; }
    int s = socket(a->ai_family, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
    int ok = s >= 0 && setsockopt(s, SOL_SOCKET, SO_REUSEADDR, &on, sizeof on) == 0 &&
             (a->ai_family != AF_INET6 || setsockopt(s, IPPROTO_IPV6, IPV6_V6ONLY, &on, sizeof on) == 0) &&
             bind(s, a->ai_addr, a->ai_addrlen) == 0 && listen(s, 128) == 0;
    freeaddrinfo(a);
    if (ok) return s;
    int why = errno;
    if (s >= 0) close(s);
    errno = why;
    return GONE;
}
static void prompt(int s) {
    int on = 1;
    setsockopt(s, IPPROTO_TCP, TCP_NODELAY, &on, sizeof on);
    setsockopt(s, SOL_SOCKET, SO_KEEPALIVE, &on, sizeof on);
}
/* -2: there is somebody, but this process or the system has no room for them now. */
int32_t bssh_os_accept(int32_t s) {
    int fd = accept4(s, NULL, NULL, SOCK_CLOEXEC | SOCK_NONBLOCK);
    if (fd < 0) return errno == EAGAIN || errno == EINTR || errno == ECONNABORTED ? BLOCKED : GONE;
    prompt(fd);
    return fd;
}
/* `address port` of the other side, or of this one. */
int64_t bssh_os_name(int32_t s, int32_t own, uint8_t *out, size_t n) {
    struct sockaddr_storage a;
    socklen_t l = sizeof a;
    char host[INET6_ADDRSTRLEN + 32], port[16];
    if ((own ? getsockname(s, (void *)&a, &l) : getpeername(s, (void *)&a, &l)) != 0) return GONE;
    if (getnameinfo((void *)&a, l, host, sizeof host, port, sizeof port, NI_NUMERICHOST | NI_NUMERICSERV) != 0) return GONE;
    host[strcspn(host, "%")] = 0;
    int r = snprintf((char *)out, n, "%s %s", host, port);
    return r > 0 && (size_t)r < n ? r : GONE;
}
/* Starts to connect to the address number `skip` of a host. -2: there is none, or it fails at once. -3: no such address at all. */
int32_t bssh_os_dial(const uint8_t *host, size_t hn, uint32_t port, uint32_t skip) {
    char h[1025], service[16];
    struct addrinfo hints = {.ai_flags = AI_NUMERICSERV, .ai_socktype = SOCK_STREAM}, *all, *a;
    snprintf(service, sizeof service, "%u", port);
    if (!text(h, sizeof h, host, hn) || getaddrinfo(h, service, &hints, &all) != 0) return -3;
    for (a = all; a && skip > 0; a = a->ai_next) skip--;
    int s = -3;
    if (a) {
        s = socket(a->ai_family, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
        if (s >= 0 && connect(s, a->ai_addr, a->ai_addrlen) != 0 && errno != EINPROGRESS) { close(s); s = GONE; }
        else if (s >= 0) prompt(s);
        else s = GONE;
    }
    freeaddrinfo(all);
    return s;
}
int32_t bssh_os_is_connected(int32_t s) {
    int e = 0;
    socklen_t l = sizeof e;
    return getsockopt(s, SOL_SOCKET, SO_ERROR, &e, &l) == 0 && e == 0;
}
/* The reason of the last call that failed. */
int64_t bssh_os_reason(uint8_t *out, size_t n) {
    int r = snprintf((char *)out, n, "%s", strerror(errno));
    return r > 0 && (size_t)r < n ? r : 0;
}
