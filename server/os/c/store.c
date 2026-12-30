/* The directory with the second factors (auth.md A8.4), for processes that are root, or that run the server without it. Nothing here
   follows a link, and nothing that anybody else could have written is read. */
#include "os.h"
#include <dirent.h>
#include <grp.h>
#include <limits.h>
#include <stdio.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <time.h>

#define UNSAFE (-1)
#define FAILED (-2)
#define MISSING (-3)
/* The new content of a file, until it is whole. Accounts are numbers, so none has this name. */
#define NEW ".new"

/* Ours, and nobody else may even read it. */
static int is_ours(int fd, int directory) {
    struct stat st;
    return fstat(fd, &st) == 0 && st.st_uid == geteuid() && (st.st_mode & 077) == 0 && (directory ? S_ISDIR(st.st_mode) : S_ISREG(st.st_mode));
}
/* The directory. With `lock` it is everybody else's turn only when the descriptor is closed; whoever waits gives up after 5 s. */
int32_t bssh_os_open_store(const uint8_t *path, size_t pn, int32_t lock) {
    char p[PATH_MAX];
    struct timespec nap = {0, 10000000};
    if (!text(p, sizeof p, path, pn)) return FAILED;
    int fd = open(p, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) return errno == ENOENT ? MISSING : errno == ELOOP || errno == ENOTDIR ? UNSAFE : FAILED;
    if (!is_ours(fd, 1)) { close(fd); return UNSAFE; }
    for (int i = 0; lock && flock(fd, LOCK_EX | LOCK_NB) != 0; i++) {
        if (i == 500 || (errno != EWOULDBLOCK && errno != EINTR)) { close(fd); return FAILED; }
        nanosleep(&nap, NULL);
    }
    return fd;
}
/* All of a file in it. */
int64_t bssh_os_read_in(int32_t dir, const uint8_t *name, size_t nn, uint8_t *out, size_t n) {
    char s[NAME_MAX + 1];
    if (!text(s, sizeof s, name, nn)) return FAILED;
    int fd = openat(dir, s, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_NOCTTY | O_CLOEXEC);
    if (fd < 0) return errno == ENOENT ? MISSING : errno == ELOOP ? UNSAFE : FAILED;
    int64_t r = is_ours(fd, 0) ? 0 : UNSAFE;
    size_t at = 0;
    while (r == 0) {
        ssize_t k = read(fd, out + at, n - at);
        if (k < 0 && errno == EINTR) continue;
        if (k == 0) break;
        /* One that fills the buffer is longer than any of ours. */
        if (k < 0 || (at += (size_t)k) == n) r = FAILED;
    }
    close(fd);
    return r < 0 ? r : (int64_t)at;
}
/* The file has this content from now on, or, if anything goes wrong, the one it had. Only with the lock. */
int32_t bssh_os_write_in(int32_t dir, const uint8_t *name, size_t nn, const uint8_t *b, size_t n) {
    char s[NAME_MAX + 1];
    size_t at = 0;
    if (!text(s, sizeof s, name, nn) || (unlinkat(dir, NEW, 0) != 0 && errno != ENOENT)) return 0;
    int fd = openat(dir, NEW, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (fd < 0) return 0;
    /* A limit for the size of files is an error like any other, not the end of this process. */
    signal(SIGXFSZ, SIG_IGN);
    while (at < n) {
        ssize_t k = write(fd, b + at, n - at);
        if (k < 0 && errno == EINTR) continue;
        if (k <= 0) break;
        at += (size_t)k;
    }
    int good = at == n && fchmod(fd, 0600) == 0 && fsync(fd) == 0;
    close(fd);
    if (good && renameat(dir, NEW, dir, s) == 0) return fsync(dir) == 0;
    unlinkat(dir, NEW, 0);
    return 0;
}
/* It is gone afterwards. */
int32_t bssh_os_remove_in(int32_t dir, const uint8_t *name, size_t nn) {
    char s[NAME_MAX + 1];
    return text(s, sizeof s, name, nn) && (unlinkat(dir, s, 0) == 0 || errno == ENOENT) && fsync(dir) == 0;
}
/* The names in it, each with a zero byte behind it, as many as fit. */
int64_t bssh_os_names_in(int32_t dir, uint8_t *out, size_t n) {
    size_t at = 0;
    int fd = openat(dir, ".", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    DIR *d = fd < 0 ? NULL : fdopendir(fd);
    if (!d) { if (fd >= 0) close(fd); return FAILED; }
    for (struct dirent *e; (e = readdir(d));) {
        size_t l = strlen(e->d_name) + 1;
        if (e->d_name[0] == '.' || at + l > n) continue;
        memcpy(out + at, e->d_name, l);
        at += l;
    }
    closedir(d);
    return (int64_t)at;
}

/* The names of an account's groups, each with a zero byte behind it. Without all of them nobody can say what holds for it. A number
   without a name is a group that no setting can mean. */
int64_t bssh_os_group_names(const uint8_t *name, size_t nn, uint32_t gid, uint8_t *out, size_t n) {
    static gid_t all[NGROUPS_MAX];
    char s[256];
    int count = NGROUPS_MAX;
    size_t at = 0;
    if (!text(s, sizeof s, name, nn) || getgrouplist(s, gid, all, &count) < 0) return FAILED;
    for (int i = 0; i < count; i++) {
        errno = 0;
        const struct group *g = getgrgid(all[i]);
        if (!g && errno != 0 && errno != ENOENT && errno != ESRCH) return FAILED;
        if (!g) continue;
        size_t l = strlen(g->gr_name) + 1;
        if (at + l > n) return FAILED;
        memcpy(out + at, g->gr_name, l);
        at += l;
    }
    return (int64_t)at;
}
int32_t bssh_os_is_group(const uint8_t *name, size_t nn) {
    char s[256];
    return text(s, sizeof s, name, nn) && getgrnam(s) != NULL;
}
