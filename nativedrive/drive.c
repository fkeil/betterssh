/* A second client with everything that the first one knows: a copy of the process, whose input and output are the two named pipes. */
#define _GNU_SOURCE
#include <fcntl.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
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
void native_drive_start(void) { fcntl(0, F_SETFL, O_NONBLOCK); }
