/* Sockets: the network's, and the channels between the server's processes, where each message arrives whole or not at all. */
#include "os.h"
#include <arpa/inet.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <stdio.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>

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

/* Waits until one descriptor can be read (1) or written (2). 1: it can, 0: not in time. Other than bssh_os_poll it hears of no
   child, so it does not swallow the news of one either. Not `poll`: after a stop, or while the machine sleeps, the kernel goes on
   with that as another system call, for which bssh_os_confine ends the process. */
int32_t bssh_os_wait_for(int32_t fd, int32_t what, int64_t ms) {
    struct pollfd p = {.fd = fd, .events = what == 1 ? POLLIN : POLLOUT};
    struct timespec t = {ms / 1000, ms % 1000 * 1000000};
    return ppoll(&p, 1, ms < 0 ? NULL : &t, NULL) > 0;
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
/* An X11 display for programs of this machine: port 6000 + its number on 127.0.0.1 and ::1. Both must be free, or a program could
   end up at somebody else's. A machine without IPv6 has only the first. */
int32_t bssh_os_listen_x11(uint32_t from, int32_t *doors, size_t n) {
    if (n != 2) return GONE;
    for (uint32_t i = from; i < from + 1000 && 6000 + i <= 65535; i++) {
        doors[1] = -1;
        if ((doors[0] = bssh_os_listen((const uint8_t *)"127.0.0.1", 9, 6000 + i)) < 0) {
            if (errno == EADDRINUSE) continue;
            break;
        }
        if ((doors[1] = bssh_os_listen((const uint8_t *)"::1", 3, 6000 + i)) >= 0 || errno == EAFNOSUPPORT || errno == EADDRNOTAVAIL) return (int32_t)i;
        close(doors[0]);
        if (errno != EADDRINUSE) break;
    }
    doors[0] = doors[1] = -1;
    return GONE;
}
/* What waits in the kernel cannot be overtaken any more, not even by the echo of a key. */
void bssh_os_send_little(int32_t s) {
    int most = 65536;
    setsockopt(s, IPPROTO_TCP, TCP_NOTSENT_LOWAT, &most, sizeof most);
}
/* A socket for the programs of this machine. Everybody may connect; who may do what is decided for each connection. Its directory is
   made if it is missing, and must belong to root or to this account alone. What is left of a server that has ended is removed.
   -2 and EADDRINUSE: another server listens there. */
int32_t bssh_os_listen_local(const uint8_t *path, size_t pn) {
    struct sockaddr_un a = {.sun_family = AF_UNIX};
    char dir[sizeof a.sun_path];
    struct stat st;
    if (!text(a.sun_path, sizeof a.sun_path, path, pn) || a.sun_path[0] != '/') { errno = EINVAL; return GONE; }
    size_t l = (size_t)(strrchr(a.sun_path, '/') - a.sun_path);
    memcpy(dir, a.sun_path, l);
    dir[l] = 0;
    mode_t usual = umask(0);
    int made = mkdir(dir, 0755), s = -1, probe = -1, good = 0;
    (void)made;
    if (lstat(dir, &st) != 0) goto out;
    errno = EPERM;
    if (!S_ISDIR(st.st_mode) || (st.st_uid != 0 && st.st_uid != geteuid()) || (st.st_mode & 022)) goto out;
    if (lstat(a.sun_path, &st) == 0) {
        errno = EEXIST;
        if (!S_ISSOCK(st.st_mode) || (probe = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0)) < 0) goto out;
        if (connect(probe, (void *)&a, sizeof a) == 0 || errno == EAGAIN) { errno = EADDRINUSE; goto out; }
        if (errno != ECONNREFUSED || unlink(a.sun_path) != 0) goto out;
    }
    umask(0111);
    s = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
    good = s >= 0 && bind(s, (void *)&a, sizeof a) == 0 && listen(s, 16) == 0;
out:;
    int why = errno;
    umask(usual);
    if (probe >= 0) close(probe);
    if (!good && s >= 0) close(s);
    errno = why;
    return good ? s : GONE;
}
void bssh_os_remove_socket(const uint8_t *path, size_t pn) {
    char s[4096];
    struct stat st;
    if (text(s, sizeof s, path, pn) && lstat(s, &st) == 0 && S_ISSOCK(st.st_mode)) unlink(s);
}
/* A connection to that socket, and what the kernel says about the process that has made it: uid and pid. The pid is 0 if it is none
   of this process's world. Otherwise as bssh_os_accept. */
int32_t bssh_os_accept_local(int32_t s, uint32_t *who, size_t n) {
    struct ucred c;
    socklen_t l = sizeof c;
    int fd = accept4(s, NULL, NULL, SOCK_CLOEXEC | SOCK_NONBLOCK);
    if (fd < 0) return errno == EAGAIN || errno == EINTR || errno == ECONNABORTED ? BLOCKED : GONE;
    if (n != 2 || getsockopt(fd, SOL_SOCKET, SO_PEERCRED, &c, &l) != 0) { close(fd); return BLOCKED; }
    who[0] = c.uid;
    who[1] = c.pid > 0 ? (uint32_t)c.pid : 0;
    return fd;
}
#ifndef SO_PEERPIDFD
#define SO_PEERPIDFD 77
#endif
/* Whether the process that has made this connection is still there, so that its number was that of no other one until now. Linux before
   6.5 cannot say so, and then this is a yes. */
int32_t bssh_os_is_peer_there(int32_t fd) {
    int pidfd = -1;
    socklen_t l = sizeof pidfd;
    if (getsockopt(fd, SOL_SOCKET, SO_PEERPIDFD, &pidfd, &l) != 0) return errno == ENOPROTOOPT;
    struct pollfd p = {.fd = pidfd, .events = POLLIN};
    int over = poll(&p, 1, 0);
    close(pidfd);
    return over == 0;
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
/* The addresses of a host as numbers, each with a zero byte behind it, as many as fit. This may take long. */
int64_t bssh_os_addresses(const uint8_t *host, size_t hn, uint8_t *out, size_t n) {
    char h[1025], one[INET6_ADDRSTRLEN + 32];
    struct addrinfo hints = {.ai_socktype = SOCK_STREAM}, *all;
    size_t at = 0;
    if (!text(h, sizeof h, host, hn) || getaddrinfo(h, NULL, &hints, &all) != 0) return 0;
    for (struct addrinfo *a = all; a; a = a->ai_next) {
        if (getnameinfo(a->ai_addr, a->ai_addrlen, one, sizeof one, NULL, 0, NI_NUMERICHOST) != 0) continue;
        size_t l = strlen(one) + 1;
        if (at + l > n) break;
        memcpy(out + at, one, l);
        at += l;
    }
    freeaddrinfo(all);
    return (int64_t)at;
}
/* Starts to connect to a numeric address. -2: that fails at once. */
int32_t bssh_os_dial(const uint8_t *address, size_t an, uint32_t port) {
    char h[128], service[16];
    struct addrinfo hints = {.ai_flags = AI_NUMERICHOST | AI_NUMERICSERV, .ai_socktype = SOCK_STREAM}, *a;
    snprintf(service, sizeof service, "%u", port);
    if (!text(h, sizeof h, address, an) || getaddrinfo(h, service, &hints, &a) != 0) return GONE;
    int s = socket(a->ai_family, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
    if (s >= 0 && connect(s, a->ai_addr, a->ai_addrlen) != 0 && errno != EINPROGRESS) { close(s); s = GONE; }
    freeaddrinfo(a);
    if (s < 0) return GONE;
    prompt(s);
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
