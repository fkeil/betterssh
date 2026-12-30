/* A second client with everything that the first one knows: a copy of the process, whose input and output are the two named pipes. */
#define _GNU_SOURCE
#include <fcntl.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

int32_t native_drive_fork(const uint8_t *in, size_t in_len, const uint8_t *out, size_t out_len) {
    char a[256], b[256];
    if (in_len >= sizeof a || out_len >= sizeof b) return -1;
    memcpy(a, in, in_len);
    memcpy(b, out, out_len);
    a[in_len] = b[out_len] = 0;
    pid_t pid = fork();
    if (pid != 0) return pid;
    int i = open(a, O_RDONLY), o = open(b, O_WRONLY);
    if (i < 0 || o < 0 || dup2(i, 0) < 0 || dup2(o, 1) < 0) _exit(1);
    close(i);
    close(o);
    fcntl(0, F_SETFL, O_NONBLOCK);
    return 0;
}
/* Connects to the socket for programs on the server itself, and reads the greeting, which has `n` bytes. -1: that does not come. */
int32_t native_drive_local(const uint8_t *path, size_t pn, uint8_t *out, size_t n) {
    struct sockaddr_un a = {.sun_family = AF_UNIX};
    size_t at = 0;
    ssize_t r;
    if (pn >= sizeof a.sun_path) return -1;
    memcpy(a.sun_path, path, pn);
    int s = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (s < 0 || connect(s, (void *)&a, sizeof a) != 0) return -1;
    while (at < n && (r = read(s, out + at, n - at)) > 0) at += (size_t)r;
    fcntl(s, F_SETFL, O_NONBLOCK);
    return at == n ? s : -1;
}
void native_drive_start(void) { fcntl(0, F_SETFL, O_NONBLOCK); }
