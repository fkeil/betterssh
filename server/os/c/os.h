/* What the parts share. A call that would block returns -1, one that cannot work any more -2. */
#ifndef BSSH_OS_H
#define BSSH_OS_H
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define BLOCKED (-1)
#define GONE (-2)

/* A C string from bytes; false if it does not fit or has a zero byte in it. */
static inline int text(char *out, size_t size, const uint8_t *b, size_t n) {
    if (n >= size || memchr(b, 0, n)) return 0;
    memcpy(out, b, n);
    out[n] = 0;
    return 1;
}
/* In a new process: descriptors 0 to 2 stay, `fds` come after them in this order, all others go. */
void bssh_place(const int32_t *fds, size_t n);
/* In a new process: signals as every program expects them. */
void bssh_plain_signals(void);
#endif
