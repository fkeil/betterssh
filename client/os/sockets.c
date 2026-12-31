/* TCP connections, the same on every system. Addresses are text. A result below zero is an errno with the sign changed. */
#define _GNU_SOURCE
#include "os.h"
#include <errno.h>
#include <string.h>
#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
typedef SOCKET sock;
#define NONE INVALID_SOCKET
/* The numbers of errno.h, which Blood has the texts for. */
static int32_t why(void) {
    int e = WSAGetLastError();
    switch (e) {
    case WSAEWOULDBLOCK: case WSAEINPROGRESS: return -EINPROGRESS;
    case WSAECONNREFUSED: return -ECONNREFUSED;
    case WSAETIMEDOUT: return -ETIMEDOUT;
    case WSAENETUNREACH: return -ENETUNREACH;
    case WSAEHOSTUNREACH: case WSAEHOSTDOWN: return -EHOSTUNREACH;
    case WSAENETDOWN: return -ENETDOWN;
    case WSAECONNRESET: return -ECONNRESET;
    case WSAECONNABORTED: return -ECONNABORTED;
    case WSAEADDRINUSE: return -EADDRINUSE;
    case WSAEADDRNOTAVAIL: return -EADDRNOTAVAIL;
    case WSAEACCES: return -EACCES;
    case WSAEAFNOSUPPORT: return -EAFNOSUPPORT;
    case WSAEMFILE: case WSAENOBUFS: return -ENOBUFS;
    default: return -EIO;
    }
}
static sock open_socket(int family) { return WSASocketW(family, SOCK_STREAM, IPPROTO_TCP, NULL, 0, WSA_FLAG_OVERLAPPED | WSA_FLAG_NO_HANDLE_INHERIT); }
static void never_wait(sock s) { u_long on = 1; ioctlsocket(s, FIONBIO, &on); }
#define close closesocket
/* On Windows "reuse" would let another program take the port over. */
#define REUSE SO_EXCLUSIVEADDRUSE
#else
#include <arpa/inet.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <sys/socket.h>
#include <unistd.h>
typedef int sock;
#define NONE (-1)
static int32_t why(void) { return -errno; }
static sock open_socket(int family) {
    sock s = socket(family, SOCK_STREAM, 0);
    if (s >= 0) fcntl(s, F_SETFD, FD_CLOEXEC);
    return s;
}
static void never_wait(sock s) { fcntl(s, F_SETFL, fcntl(s, F_GETFL) | O_NONBLOCK); }
#define REUSE SO_REUSEADDR
#endif

static socklen_t address(struct sockaddr_storage *a, const uint8_t *text, size_t n, uint32_t scope, uint16_t port) {
    char s[INET6_ADDRSTRLEN] = {0};
    struct sockaddr_in *v4 = (struct sockaddr_in *)a;
    struct sockaddr_in6 *v6 = (struct sockaddr_in6 *)a;
    memset(a, 0, sizeof *a);
    if (n >= sizeof s) return 0;
    memcpy(s, text, n);
    if (inet_pton(AF_INET, s, &v4->sin_addr) == 1) { v4->sin_family = AF_INET; v4->sin_port = htons(port); return sizeof *v4; }
    if (inet_pton(AF_INET6, s, &v6->sin6_addr) != 1) return 0;
    v6->sin6_family = AF_INET6;
    v6->sin6_port = htons(port);
    v6->sin6_scope_id = scope;
    return sizeof *v6;
}
static int32_t give_up(sock s) {
    int32_t e = why();
    close(s);
    return e;
}
int32_t bssh_os_connect(const uint8_t *to, size_t n, uint32_t scope, uint16_t port, const uint8_t *from, size_t fn) {
    struct sockaddr_storage a, own;
    socklen_t len = address(&a, to, n, scope, port), own_len = fn ? address(&own, from, fn, 0, 0) : 0;
    if (!len || (fn && !own_len)) return -EINVAL;
    sock s = open_socket(a.ss_family);
    if (s == NONE) return why();
    if (fn && bind(s, (struct sockaddr *)&own, own_len) != 0) return give_up(s);
    never_wait(s);
    if (connect(s, (struct sockaddr *)&a, len) != 0 && why() != -EINPROGRESS) return give_up(s);
    return (int32_t)s;
}
int32_t bssh_os_connected(int32_t fd) {
    int e = 0;
    socklen_t n = sizeof e;
    if (getsockopt((sock)fd, SOL_SOCKET, SO_ERROR, (void *)&e, &n) != 0) return why();
#ifdef _WIN32
    WSASetLastError(e);
    return e ? why() : 0;
#else
    return -e;
#endif
}
int32_t bssh_os_listen(const uint8_t *at, size_t n, uint32_t scope, uint16_t port) {
    struct sockaddr_storage a;
    int on = 1;
    socklen_t len = address(&a, at, n, scope, port);
    if (!len) return -EINVAL;
    sock s = open_socket(a.ss_family);
    if (s == NONE) return why();
    setsockopt(s, SOL_SOCKET, REUSE, (void *)&on, sizeof on);
    if (a.ss_family == AF_INET6) setsockopt(s, IPPROTO_IPV6, IPV6_V6ONLY, (void *)&on, sizeof on);
    if (bind(s, (struct sockaddr *)&a, len) != 0 || listen(s, 128) != 0) return give_up(s);
    never_wait(s);
    return (int32_t)s;
}
void bssh_os_send_little(int32_t fd) {
#ifdef TCP_NOTSENT_LOWAT
    int most = 65536;
    setsockopt((sock)fd, IPPROTO_TCP, TCP_NOTSENT_LOWAT, (void *)&most, sizeof most);
#else
    (void)fd;
#endif
}
int32_t bssh_os_accept(int32_t fd) {
    sock s = accept((sock)fd, NULL, NULL);
    if (s == NONE) return why();
#ifdef _WIN32
    SetHandleInformation((HANDLE)s, HANDLE_FLAG_INHERIT, 0);
#else
    fcntl(s, F_SETFD, FD_CLOEXEC);
#endif
    never_wait(s);
    return (int32_t)s;
}
