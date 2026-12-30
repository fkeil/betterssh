/* Changes to an account's authorized_keys (auth.md A6.4), by a process that is the account. Nothing here follows a link below the
   home directory, changes permissions, or puts a new file in the place of an old one. */
#include "os.h"
#include <limits.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <sys/uio.h>
#include <time.h>

/* Besides a descriptor. */
#define UNSAFE (-1)
#define FAILED (-2)
#define MISSING (-3)

/* As the login's check (keys/c/files.c, trusted): it is the account's or root's, and nobody else can write to it. */
static int is_safe(int fd, uid_t uid, int directory) {
    struct stat st;
    return fstat(fd, &st) == 0 && (st.st_uid == uid || st.st_uid == 0) && (st.st_mode & 022) == 0 &&
           (directory ? S_ISDIR(st.st_mode) : S_ISREG(st.st_mode));
}
static int why(void) { return errno == ELOOP || errno == ENOTDIR || errno == EISDIR ? UNSAFE : errno == ENOENT ? MISSING : FAILED; }

/* One directory further. What is missing is made only below the home directory. */
static int step(int dir, const char *name, int make) {
    int flags = O_PATH | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC, fd = openat(dir, name, flags);
    if (fd >= 0 || errno != ENOENT || !make) return fd;
    if (mkdirat(dir, name, 0700) != 0 && errno != EEXIST) return -1;
    return openat(dir, name, flags);
}
/* O_NONBLOCK: opening a FIFO would otherwise wait for the other side. */
static int last(int dir, const char *name, int make) {
    int flags = O_RDWR | O_NOFOLLOW | O_NONBLOCK | O_NOCTTY | O_CLOEXEC | (make ? O_APPEND : 0), fd = openat(dir, name, flags);
    if (fd >= 0 || errno != ENOENT || !make) return fd;
    fd = openat(dir, name, flags | O_CREAT | O_EXCL, 0600);
    return fd < 0 && errno == EEXIST ? openat(dir, name, flags) : fd;
}
/* Everybody who changes the file through this server waits for each other, at most 3 s. */
static int locked(int fd) {
    struct timespec nap = {0, 20000000};
    for (int i = 0; i < 150; i++) {
        if (flock(fd, LOCK_EX | LOCK_NB) == 0) return 1;
        if (errno != EWOULDBLOCK && errno != EINTR) return 0;
        nanosleep(&nap, NULL);
    }
    return 0;
}
static int is_at(int fd, int dir, const char *name) {
    struct stat a, b;
    return fstat(fd, &a) == 0 && fstatat(dir, name, &b, AT_SYMLINK_NOFOLLOW) == 0 && a.st_dev == b.st_dev && a.st_ino == b.st_ino;
}
static int open_last(int dir, const char *name, uid_t uid, int make, int alone) {
    for (int i = 0; i < 5; i++) {
        int fd = last(dir, name, make);
        if (fd < 0) return why();
        if (!is_safe(fd, uid, 0)) { close(fd); return UNSAFE; }
        if (!locked(fd) && alone) { close(fd); return FAILED; }
        /* An editor may have put another file there while this one waited for the lock. */
        if (is_at(fd, dir, name)) return fd;
        close(fd);
    }
    return FAILED;
}
/* The key file, open and locked. `use`: 1 to add to it: it is made if it is missing, with its directory, and every write goes to its end.
   0 to change it. 2 to change it even if somebody holds the lock for too long, which everybody can who may read the file: good
   only for bssh_os_change_key, which looks at what it replaces and moves nothing.
   Below the home directory each part of the path is looked at, otherwise each from the root. `bad`: how much of the path leads to
   what is unsafe. */
int32_t bssh_os_open_keys(const uint8_t *path, size_t pn, const uint8_t *home, size_t hn, uint32_t uid, int32_t use, uint32_t *bad, size_t bn) {
    int make = use == 1;
    char p[PATH_MAX], h[PATH_MAX];
    while (hn > 0 && home[hn - 1] == '/') hn--;
    if (bn < 1 || !text(p, sizeof p, path, pn) || !text(h, sizeof h, home, hn) || p[0] != '/') return FAILED;
    int inside = hn > 0 && strncmp(p, h, hn) == 0 && p[hn] == '/';
    size_t at = inside ? hn : 0;
    int dir = open(inside ? h : "/", O_PATH | O_DIRECTORY | O_CLOEXEC);
    if (dir < 0) return FAILED;
    *bad = (uint32_t)(inside ? at : 1);
    if (!is_safe(dir, uid, 1)) { close(dir); return UNSAFE; }
    for (;;) {
        while (p[at] == '/') at++;
        char *name = p + at, *end = strchrnul(name, '/');
        int more = *end != 0;
        *bad = (uint32_t)(end - p);
        *end = 0;
        int r = UNSAFE;
        if (*name && strcmp(name, "..") != 0 && strcmp(name, ".") != 0) {
            if (!more) {
                r = open_last(dir, name, uid, make, use != 2);
                close(dir);
                return r;
            }
            r = step(dir, name, make && inside);
            if (r < 0) r = why();
            else if (!is_safe(r, uid, 1)) { close(r); r = UNSAFE; }
        }
        close(dir);
        if (r < 0) return r;
        dir = r;
        at = (size_t)(end - p) + 1;
    }
}
/* Takes everything from `from` on away again, if nothing has come behind `to`. */
int32_t bssh_os_cut_keys(int32_t fd, uint64_t from, uint64_t to) {
    struct stat st;
    return fstat(fd, &st) == 0 && (uint64_t)st.st_size == to && ftruncate(fd, (off_t)from) == 0 && fsync(fd) == 0;
}
/* One line more, with a single write. A last line without its end gets one first. `span`: from where to where the file has grown. All
   of it is there afterwards, or nothing. */
int32_t bssh_os_add_key(int32_t fd, const uint8_t *line, size_t n, uint64_t *span, size_t sn) {
    struct stat st;
    char end = '\n';
    if (sn < 2 || n == 0 || fstat(fd, &st) != 0) return 0;
    if (st.st_size > 0 && pread(fd, &end, 1, st.st_size - 1) != 1) return 0;
    struct iovec parts[] = {{(void *)"\n", end == '\n' ? 0 : 1}, {(void *)line, n}};
    /* A limit for the size of files is an error like any other, not the end of this process. */
    signal(SIGXFSZ, SIG_IGN);
    ssize_t r = writev(fd, parts, 2);
    span[0] = (uint64_t)st.st_size;
    span[1] = span[0] + (r > 0 ? (uint64_t)r : 0);
    if (r == (ssize_t)(parts[0].iov_len + n) && fsync(fd) == 0) return 1;
    bssh_os_cut_keys(fd, span[0], span[1]);
    return 0;
}
/* Puts `now` in the place of `old`, which has the same length, if that is still there. */
int32_t bssh_os_change_key(int32_t fd, uint64_t at, const uint8_t *old, size_t on, const uint8_t *now, size_t nn) {
    uint8_t *seen = malloc(on);
    int good = seen && on == nn && pread(fd, seen, on, (off_t)at) == (ssize_t)on && memcmp(seen, old, on) == 0 &&
               pwrite(fd, now, nn, (off_t)at) == (ssize_t)nn && fsync(fd) == 0;
    free(seen);
    return good;
}
/* Whether this is still the file that the path leads to. */
int32_t bssh_os_is_file_at(int32_t fd, const uint8_t *path, size_t pn) {
    char p[PATH_MAX];
    return text(p, sizeof p, path, pn) && is_at(fd, AT_FDCWD, p);
}
