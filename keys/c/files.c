/* Reads a file only if nobody else could have read or changed it. All checks are on the open
   descriptor, so the file cannot be swapped between check and read. */
#define _GNU_SOURCE
#include <stddef.h>
#include <stdint.h>

#define NOT_FOUND (-1)
#define IO (-2)
#define NOT_REGULAR (-3)
#define BAD_OWNER (-4)
#define BAD_MODE (-5)
#define TOO_LARGE (-6)
#define UNSUPPORTED (-7)

#ifdef _WIN32
/* Windows needs the ACL of the open handle (docs/vaults.md 5.2: GetSecurityInfo; owner is the user,
   Administrators or SYSTEM; no allow entry for anyone else; no NULL DACL). Until that exists every
   file is refused. */
int64_t bssh_file_private(const uint8_t *path, size_t pn, uint8_t *out, size_t on) {
    (void)path; (void)pn; (void)out; (void)on;
    return UNSUPPORTED;
}
int64_t bssh_file_trusted(const uint8_t *path, size_t pn, const uint8_t *home, size_t hn, uint32_t uid, uint8_t *out, size_t on) {
    (void)path; (void)pn; (void)home; (void)hn; (void)uid; (void)out; (void)on;
    return UNSUPPORTED;
}
#else
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static int c_path(char *to, const uint8_t *path, size_t n) {
    if (n == 0 || n >= PATH_MAX || memchr(path, 0, n)) return 0;
    memcpy(to, path, n);
    to[n] = 0;
    return 1;
}
/* O_NONBLOCK: opening a FIFO would otherwise wait for a writer. */
static int open_regular(const char *path, struct stat *st, int64_t *why) {
    int fd = open(path, O_RDONLY | O_NONBLOCK | O_NOCTTY | O_CLOEXEC);
    if (fd < 0) { *why = errno == ENOENT || errno == ENOTDIR ? NOT_FOUND : IO; return -1; }
    *why = fstat(fd, st) != 0 ? IO : S_ISREG(st->st_mode) ? 0 : NOT_REGULAR;
    if (*why == 0) return fd;
    close(fd);
    return -1;
}
/* Straight into the caller's buffer: stdio would keep a copy. */
static int64_t slurp(int fd, uint8_t *out, size_t on) {
    size_t at = 0;
    while (at < on) {
        ssize_t r = read(fd, out + at, on - at);
        if (r < 0 && errno == EINTR) continue;
        if (r < 0) return IO;
        if (r == 0) break;
        at += (size_t)r;
    }
    return (int64_t)at;
}

/* A private key. As OpenSSH's sshkey_perm_ok, and also refuses a file owned by some other user. */
int64_t bssh_file_private(const uint8_t *path, size_t pn, uint8_t *out, size_t on) {
    char p[PATH_MAX];
    struct stat st;
    int64_t r;
    if (!c_path(p, path, pn)) return NOT_FOUND;
    int fd = open_regular(p, &st, &r);
    if (fd < 0) return r;
    if (st.st_uid != geteuid() && st.st_uid != 0) r = BAD_OWNER;
    else if (st.st_uid == geteuid() && (st.st_mode & 077) != 0) r = BAD_MODE;
    else {
        r = slurp(fd, out, on);
        /* A full buffer may be a cut-off file. */
        if (r == (int64_t)on) r = TOO_LARGE;
    }
    close(fd);
    return r;
}

static int64_t trusted(const struct stat *st, uid_t uid) {
    return st->st_uid != uid && st->st_uid != 0 ? BAD_OWNER : (st->st_mode & 022) != 0 ? BAD_MODE : 0;
}
/* authorized_keys, as OpenSSH's safe_path: the file and each directory above it, up to the home
   directory or the root, belong to uid or root and nobody else can write to them. Returns at most
   `on` bytes. */
int64_t bssh_file_trusted(const uint8_t *path, size_t pn, const uint8_t *home, size_t hn, uint32_t uid,
                          uint8_t *out, size_t on) {
    char p[PATH_MAX], h[PATH_MAX];
    struct stat st, at;
    int64_t r;
    if (!c_path(p, path, pn)) return NOT_FOUND;
    int fd = open_regular(p, &st, &r);
    if (fd < 0) return r;
    char *real = realpath(p, NULL), *top = c_path(h, home, hn) ? realpath(h, NULL) : NULL;
    if (!real || stat(real, &at) != 0 || at.st_dev != st.st_dev || at.st_ino != st.st_ino) r = IO;
    else r = trusted(&st, uid);
    while (r == 0) {
        char *slash = strrchr(real, '/');
        slash[slash == real ? 1 : 0] = 0;
        if (stat(real, &at) != 0) r = IO;
        else r = trusted(&at, uid);
        if (strcmp(real, "/") == 0 || (top && strcmp(real, top) == 0)) break;
    }
    if (r == 0) r = slurp(fd, out, on);
    free(real);
    free(top);
    close(fd);
    return r;
}
#endif
