/* What `bssh install` and `bssh update` need from the system (client/install.blood): the program's own place, files and links that are there as a
   whole or not at all, and on Windows the PATH and the list of installed apps. */
#define _GNU_SOURCE
#include "os.h"

/* What this program was built for. A release names its packages so. */
int64_t bssh_os_computer(uint8_t *out, size_t n) {
    static const char name[] =
#if defined(_WIN32)
        "windows-"
#elif defined(__APPLE__)
        "macos-"
#else
        "linux-"
#endif
#if defined(__aarch64__) || defined(_M_ARM64)
        "arm64";
#elif defined(__x86_64__) || defined(_M_X64)
        "x86_64";
#else
        "other";
#endif
    if (n < sizeof name - 1) return FAILED;
    for (size_t i = 0; i < sizeof name - 1; i++) out[i] = (uint8_t)name[i];
    return sizeof name - 1;
}

#ifndef _WIN32
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <limits.h>
#include <pwd.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>
#ifdef __APPLE__
#include <mach-o/dyld.h>
#else
#include <sys/xattr.h>
#endif

static int c_path(char *to, const uint8_t *path, size_t n) {
    if (n == 0 || n >= PATH_MAX || memchr(path, 0, n)) return 0;
    memcpy(to, path, n);
    to[n] = 0;
    return 1;
}
static int64_t failed(void) { return errno == ENOSPC || errno == EDQUOT || errno == EFBIG ? FULL : errno == EEXIST ? EXISTS : errno == ENOENT || errno == ENOTDIR ? MISSING : FAILED; }
static int own_path(char *to) {
#ifdef __APPLE__
    char raw[PATH_MAX];
    uint32_t n = sizeof raw;
    return _NSGetExecutablePath(raw, &n) == 0 && realpath(raw, to) != NULL;
#else
    ssize_t n = readlink("/proc/self/exe", to, PATH_MAX - 1);
    if (n <= 0) return 0;
    to[n] = 0;
    return 1;
#endif
}
int64_t bssh_os_program(uint8_t *out, size_t n) {
    char p[PATH_MAX];
    if (!own_path(p) || strlen(p) > n) return FAILED;
    memcpy(out, p, strlen(p));
    return (int64_t)strlen(p);
}
/* Whoever runs a program holds a lock on this file beside it, and not on the program: everybody who can read a file can hold a lock on it for as long
   as they like, and this one only its owner can open. */
static int beside(char *p) {
    static const char name[] = ".running";
    char *end = strrchr(p, '/');
    if (!end || (size_t)(end + 1 - p) + sizeof name > PATH_MAX) return 0;
    memcpy(end + 1, name, sizeof name);
    return 1;
}
/* The descriptor stays open on purpose. No program that bssh starts inherits it. */
void bssh_os_use_program(void) {
    char p[PATH_MAX];
    if (!own_path(p) || !beside(p)) return;
    int fd = open(p, O_RDONLY | O_CREAT | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC | O_NOCTTY, 0600);
    if (fd >= 0 && flock(fd, LOCK_SH | LOCK_NB) != 0) close(fd);
}
int32_t bssh_os_in_use(const uint8_t *path, size_t pn) {
    char p[PATH_MAX];
    if (!c_path(p, path, pn) || !beside(p)) return FAILED;
    int fd = open(p, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC | O_NOCTTY);
    if (fd < 0) return errno == ENOENT ? MISSING : FAILED;
    int used = flock(fd, LOCK_EX | LOCK_NB) != 0;
    close(fd);
    return used;
}
int64_t bssh_os_make_directory(const uint8_t *path, size_t pn, int32_t ours) {
    char p[PATH_MAX];
    struct stat st;
    if (!c_path(p, path, pn)) return FAILED;
    /* The umask can only take something away from that. */
    if (!ours) return mkdir(p, 0755) == 0 ? 0 : failed();
    if (mkdir(p, 0700) != 0) {
        int64_t why = failed();
        /* Nobody else has to get in, or could hold a lock there for ever. One that others could write to stays as it is, and the caller refuses it: who
           knows what they have put there. */
        if (why == EXISTS && stat(p, &st) == 0 && S_ISDIR(st.st_mode) && st.st_uid == getuid() && (st.st_mode & 022) == 0 && (st.st_mode & 077) != 0 && chmod(p, 0700) != 0) {}
        return why;
    }
    return chmod(p, 0700) == 0 ? 0 : FAILED;
}

/* Whether a group is this user's alone. Debian, Ubuntu, Fedora and others make a group for each user, with the name of the user and nobody else in it,
   and let the group write to every new file: that shares nothing. It is no such group if the list of users has somebody else in it. That list may not
   be complete, as with users that come from a server, so a group that only looks empty is one of which bssh is not sure. */
enum { ALONE, PERHAPS, SHARED };
static int who_is_in(gid_t g) {
    char name[256];
    const struct passwd *p = getpwuid(getuid());
    if (!p || strlen(p->pw_name) >= sizeof name) return PERHAPS;
    strcpy(name, p->pw_name);
    int r = p->pw_gid == g ? ALONE : PERHAPS;
    const struct group *about = getgrgid(g);
    if (!about) return PERHAPS;
    if (strcmp(about->gr_name, name) != 0) r = PERHAPS;
    for (char **m = about->gr_mem; m && *m; m++) if (strcmp(*m, name) != 0) return SHARED;
    setpwent();
    while ((p = getpwent())) if (p->pw_gid == g && p->pw_uid != getuid()) r = SHARED;
    endpwent();
    return r;
}
/* Why somebody else could put something into this directory, or NULL. `inside`: it is only on the way to one that is checked, too. */
static const char *open_to(const char *p, int inside) {
    struct stat st;
    if (stat(p, &st) != 0) return NULL;
    if (st.st_uid != getuid() && st.st_uid != 0) return "owner";
    /* As in /tmp: everybody can add something, and nobody can take away what is somebody else's. */
    if (inside && (st.st_mode & S_ISVTX)) return NULL;
    if (st.st_mode & S_IWOTH) return "others";
    if (!(st.st_mode & S_IWGRP)) return NULL;
#ifdef __linux__
    /* With a list of its own for who may do what, this bit is the most that anybody in there has. */
    if (getxattr(p, "system.posix_acl_access", NULL, 0) > 0) return "perhaps";
#endif
    if (st.st_uid == 0 && st.st_gid == 0) return NULL;
    int who = who_is_in(st.st_gid);
    return who == SHARED ? "others" : who == PERHAPS ? "perhaps" : NULL;
}
int64_t bssh_os_open_way(const uint8_t *home, size_t hn, const uint8_t *path, size_t pn, uint8_t *out, size_t n) {
    char h[PATH_MAX], p[PATH_MAX], real_home[PATH_MAX], real[PATH_MAX], worst[PATH_MAX + 16] = "";
    if (!c_path(h, home, hn) || !c_path(p, path, pn) || !realpath(h, real_home)) return FAILED;
    size_t whole = strlen(real_home);
    for (size_t at = hn + 1; at <= pn && worst[0] != 'o'; at++) {
        if (at < pn && p[at] != '/') continue;
        /* The next directory, wherever a link in there leads, and if that is elsewhere, everything above it as well. */
        char was = p[at];
        p[at] = 0;
        int there = realpath(p, real) != NULL;
        p[at] = was;
        if (!there) break;
        for (int inside = 0;; inside = 1) {
            size_t len = strlen(real);
            /* The home itself and what is above it: whoever can write there has everything of this user's anyway. */
            if (len <= 1 || (len <= whole && memcmp(real_home, real, len) == 0 && (real_home[len] == 0 || real_home[len] == '/'))) break;
            const char *why = open_to(real, inside);
            if (why && (worst[0] == 0 || *why == 'o')) snprintf(worst, sizeof worst, "%s %s", why, real);
            if (worst[0] == 'o') break;
            char *end = strrchr(real, '/');
            if (!end) break;
            *end = 0;
        }
    }
    size_t len = strlen(worst);
    if (len > n) return FAILED;
    memcpy(out, worst, len);
    return (int64_t)len;
}
static int sync_path(const char *p) {
    int fd = open(p, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (fd < 0) return 0;
    int good = fsync(fd) == 0;
    close(fd);
    return good;
}
int64_t bssh_os_put(const uint8_t *path, size_t pn, const uint8_t *b, size_t n, int32_t runs) {
    char p[PATH_MAX];
    size_t done = 0;
    if (!c_path(p, path, pn)) return FAILED;
    int fd = open(p, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOCTTY, 0600);
    if (fd < 0) return failed();
    while (done < n) {
        ssize_t r = write(fd, b + done, n - done);
        if (r < 0 && errno == EINTR) continue;
        if (r <= 0) break;
        done += (size_t)r;
    }
    int64_t why = done == n && fchmod(fd, runs ? 0755 : 0644) == 0 && fsync(fd) == 0 ? 0 : failed();
    if (close(fd) != 0 && why == 0) why = failed();
    if (why != 0) unlink(p);
    return why;
}
int64_t bssh_os_move(const uint8_t *path, size_t pn, const uint8_t *to, size_t tn) {
    char p[PATH_MAX], t[PATH_MAX];
    struct stat st;
    if (!c_path(p, path, pn) || !c_path(t, to, tn)) return FAILED;
    if (lstat(t, &st) == 0) return EXISTS;
    if (rename(p, t) != 0) return failed();
    char *end = strrchr(t, '/');
    if (end && end != t) { *end = 0; if (!sync_path(t)) {} }
    return 0;
}
int64_t bssh_os_pointed(const uint8_t *path, size_t pn, uint8_t *out, size_t n) {
    char p[PATH_MAX], to[PATH_MAX];
    if (!c_path(p, path, pn)) return FAILED;
    ssize_t len = readlink(p, to, sizeof to);
    if (len < 0) return errno == EINVAL ? EXISTS : failed();
    if ((size_t)len > n || len == (ssize_t)sizeof to) return FAILED;
    memcpy(out, to, (size_t)len);
    return len;
}
int64_t bssh_os_point(const uint8_t *path, size_t pn, const uint8_t *to, size_t tn) {
    char p[PATH_MAX], t[PATH_MAX], next[PATH_MAX + 40];
    struct stat st;
    if (!c_path(p, path, pn) || !c_path(t, to, tn)) return FAILED;
    if (lstat(p, &st) == 0 && !S_ISLNK(st.st_mode)) return EXISTS;
    /* A link cannot be changed, but another one can take its place in one step. */
    snprintf(next, sizeof next, "%s.new-%ld", p, (long)getpid());
    unlink(next);
    if (symlink(t, next) != 0) return failed();
    if (rename(next, p) != 0) { int64_t why = failed(); unlink(next); return why; }
    char *end = strrchr(p, '/');
    if (end && end != p) { *end = 0; if (!sync_path(p)) {} }
    return 0;
}
int64_t bssh_os_remove(const uint8_t *path, size_t pn) {
    char p[PATH_MAX];
    if (!c_path(p, path, pn)) return FAILED;
    return remove(p) == 0 ? 0 : errno == ENOTEMPTY ? EXISTS : failed();
}
int64_t bssh_os_start_behind(const uint8_t *program, size_t pn, const uint8_t *word, size_t wn, const uint8_t *flag, size_t fn) {
    char p[PATH_MAX], w[64], f[64];
    char *const args[] = {p, w, f, NULL};
    struct sigaction usual;
    sigset_t all, was;
    int status = 0;
    if (!c_path(p, program, pn) || wn >= sizeof w || fn >= sizeof f) return FAILED;
    memcpy(w, word, wn);
    w[wn] = 0;
    memcpy(f, flag, fn);
    f[fn] = 0;
    sigfillset(&all);
    pthread_sigmask(SIG_SETMASK, &all, &was);
    pid_t child = fork();
    if (child == 0) {
        /* A second one, so that it belongs to nobody here who would have to wait for it. */
        setsid();
        pid_t second = fork();
        if (second != 0) _exit(second < 0);
        int none = open("/dev/null", O_RDWR);
        if (none < 0 || dup2(none, 0) < 0 || dup2(none, 1) < 0 || dup2(none, 2) < 0 || chdir("/") != 0) _exit(127);
        /* Everything of bssh's own closes by itself. What bssh was given without that is nothing for a program that stays longer. */
        for (int fd = 3; fd < 256; fd++) close(fd);
        memset(&usual, 0, sizeof usual);
        usual.sa_handler = SIG_DFL;
        for (int i = 1; i < NSIG; i++) sigaction(i, &usual, NULL);
        if (nice(10) < 0) {}
        sigemptyset(&all);
        sigprocmask(SIG_SETMASK, &all, NULL);
        execv(p, args);
        _exit(127);
    }
    pthread_sigmask(SIG_SETMASK, &was, NULL);
    if (child < 0) return FAILED;
    while (waitpid(child, &status, 0) < 0 && errno == EINTR) {}
    return status == 0 ? 0 : FAILED;
}

/* Only Windows has these. */
int64_t bssh_os_user_path(int32_t what, const uint8_t *key, size_t kn, const uint8_t *dir, size_t dn) { (void)what, (void)key, (void)kn, (void)dir, (void)dn; return FAILED; }
int64_t bssh_os_note_app(const uint8_t *key, size_t kn, const uint8_t *name, size_t nn, const uint8_t *text, size_t tn, uint32_t number) {
    (void)key, (void)kn, (void)name, (void)nn, (void)text, (void)tn, (void)number;
    return FAILED;
}
int64_t bssh_os_forget_app(const uint8_t *key, size_t kn) { (void)key, (void)kn; return FAILED; }
int64_t bssh_os_remove_later(const uint8_t *path, size_t pn) { (void)path, (void)pn; return FAILED; }

#else
#include <windows.h>
#include <winioctl.h>
#include <sddl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#undef FAILED
#undef AGAIN
#include "os.h"
#define FAILED (-2)

#define LONG_PATH 32768
/* As in windows.c. */
#define THEY_READ 1
int32_t bssh_file_acl(void *file, int32_t others);
int32_t bssh_file_wide(const uint8_t *path, size_t n, wchar_t *to, size_t room);

static int64_t why_not(DWORD e) {
    switch (e) {
    case ERROR_FILE_NOT_FOUND: case ERROR_PATH_NOT_FOUND: return MISSING;
    case ERROR_FILE_EXISTS: case ERROR_ALREADY_EXISTS: case ERROR_DIR_NOT_EMPTY: return EXISTS;
    case ERROR_DISK_FULL: case ERROR_HANDLE_DISK_FULL: case ERROR_DISK_QUOTA_EXCEEDED: return FULL;
    /* Whoever has just seen a new file may still look at it, as a virus scanner does. */
    case ERROR_SHARING_VIOLATION: case ERROR_ACCESS_DENIED: case ERROR_LOCK_VIOLATION: return AGAIN;
    default: return FAILED;
    }
}
/* As UTF-8 with `/`. */
static int64_t narrow(const WCHAR *w, uint8_t *out, size_t n) {
    char text[4096 * 3];
    int len = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, w, -1, text, sizeof text, NULL, NULL) - 1;
    if (len <= 0 || (size_t)len > n) return FAILED;
    for (int i = 0; i < len; i++) out[i] = (uint8_t)(text[i] == '\\' ? '/' : text[i]);
    return len;
}
/* Free it. */
static WCHAR *wide_path(const uint8_t *path, size_t n) {
    WCHAR *w = malloc(LONG_PATH * sizeof *w);
    if (w && bssh_file_wide(path, n, w, LONG_PATH)) return w;
    free(w);
    return NULL;
}
static WCHAR *wide_text(const uint8_t *b, size_t n) {
    if (n > 65535 || memchr(b, 0, n)) return NULL;
    WCHAR *w = calloc(n + 1, sizeof *w);
    if (w && n > 0 && MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, (const char *)b, (int)n, w, (int)n) <= 0) { free(w); return NULL; }
    return w;
}
/* Windows' own functions want `\`, without \\?\ in front. */
static WCHAR *plain_path(const uint8_t *path, size_t n) {
    WCHAR *w = wide_text(path, n);
    for (WCHAR *c = w; c && *c; c++) if (*c == L'/') *c = L'\\';
    return w;
}

/* The path that was started may go through a link that leads elsewhere by now. This one does not. */
DWORD bssh_os_own_path(WCHAR *w, DWORD room) { return QueryFullProcessImageNameW(GetCurrentProcess(), 0, w, &room) ? room : 0; }
int64_t bssh_os_program(uint8_t *out, size_t n) {
    WCHAR w[4096];
    return bssh_os_own_path(w, 4096) ? narrow(w, out, n) : FAILED;
}
/* Windows itself lets nobody change a program that runs. */
void bssh_os_use_program(void) {}
int32_t bssh_os_in_use(const uint8_t *path, size_t pn) {
    WCHAR *w = wide_path(path, pn);
    if (!w) return FAILED;
    HANDLE f = CreateFileW(w, GENERIC_WRITE, 0, NULL, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, NULL);
    DWORD e = GetLastError();
    free(w);
    if (f != INVALID_HANDLE_VALUE) { CloseHandle(f); return 0; }
    return e == ERROR_FILE_NOT_FOUND || e == ERROR_PATH_NOT_FOUND ? MISSING : 1;
}
/* Only this user and the system, whatever the directory above hands down, and the same for everything in it. */
int64_t bssh_os_make_directory(const uint8_t *path, size_t pn, int32_t ours) {
    union { TOKEN_USER user; uint8_t room[256]; } me;
    SECURITY_ATTRIBUTES rule = {.nLength = sizeof rule};
    WCHAR *sid = NULL, text[600], *w = wide_path(path, pn);
    HANDLE token;
    DWORD n;
    int64_t r = FAILED;
    /* One of the user's, with the rules of the directory above. */
    if (w && !ours) { r = CreateDirectoryW(w, NULL) ? 0 : why_not(GetLastError()); free(w); return r; }
    if (!w || !OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) { free(w); return FAILED; }
    if (GetTokenInformation(token, TokenUser, &me, sizeof me, &n) && ConvertSidToStringSidW(me.user.User.Sid, &sid)) {
        swprintf(text, 600, L"O:%lsD:P(A;OICI;FA;;;%ls)(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)", sid, sid);
        if (ConvertStringSecurityDescriptorToSecurityDescriptorW(text, SDDL_REVISION_1, &rule.lpSecurityDescriptor, NULL)) {
            r = CreateDirectoryW(w, &rule) ? 0 : why_not(GetLastError());
            LocalFree(rule.lpSecurityDescriptor);
        }
        LocalFree(sid);
    }
    CloseHandle(token);
    free(w);
    return r;
}
/* Whoever is named in the rules of a directory may be a service or an administrator of the company, so nothing here is certain. */
int64_t bssh_os_open_way(const uint8_t *home, size_t hn, const uint8_t *path, size_t pn, uint8_t *out, size_t n) {
    static const char why[] = "perhaps ";
    (void)home;
    for (size_t at = hn + 1; at <= pn; at++) {
        if (at < pn && path[at] != '/') continue;
        WCHAR *w = wide_path(path, at);
        if (!w) return FAILED;
        HANDLE f = CreateFileW(w, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
        free(w);
        if (f == INVALID_HANDLE_VALUE) return 0;
        int bad = bssh_file_acl(f, THEY_READ) != 0;
        CloseHandle(f);
        if (!bad) continue;
        if (sizeof why - 1 + at > n) return FAILED;
        memcpy(out, why, sizeof why - 1);
        memcpy(out + sizeof why - 1, path, at);
        return (int64_t)(sizeof why - 1 + at);
    }
    return 0;
}
int64_t bssh_os_put(const uint8_t *path, size_t pn, const uint8_t *b, size_t n, int32_t runs) {
    WCHAR *w = wide_path(path, pn);
    size_t done = 0;
    (void)runs;
    if (!w) return FAILED;
    HANDLE f = CreateFileW(w, GENERIC_WRITE, 0, NULL, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, NULL);
    if (f == INVALID_HANDLE_VALUE) { int64_t why = why_not(GetLastError()); free(w); return why; }
    int64_t r = 0;
    while (r == 0 && done < n) {
        DWORD now = 0;
        if (!WriteFile(f, b + done, n - done > 1 << 24 ? 1 << 24 : (DWORD)(n - done), &now, NULL)) r = why_not(GetLastError());
        else if (now == 0) r = FULL;
        done += now;
    }
    if (r == 0 && !FlushFileBuffers(f)) r = why_not(GetLastError());
    CloseHandle(f);
    if (r != 0) DeleteFileW(w);
    free(w);
    return r;
}
int64_t bssh_os_move(const uint8_t *path, size_t pn, const uint8_t *to, size_t tn) {
    WCHAR *w = wide_path(path, pn), *t = wide_path(to, tn);
    /* Without a flag it takes the place of nothing. */
    int64_t r = w && t ? MoveFileExW(w, t, MOVEFILE_WRITE_THROUGH) ? 0 : why_not(GetLastError()) : FAILED;
    free(w);
    free(t);
    return r;
}

/* A junction: a directory that leads to another one, for which nobody needs to be an administrator. The one that Windows calls a symbolic link
   does need that. This is REPARSE_DATA_BUFFER, whose header belongs to the kit for drivers. */
struct junction { DWORD tag; WORD length, reserved, real_at, real_size, shown_at, shown_size; WCHAR text[8000]; };
#define JUNCTION_HEAD 8

static HANDLE open_junction(const WCHAR *w, DWORD access) {
    return CreateFileW(w, access, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS, NULL);
}
int64_t bssh_os_pointed(const uint8_t *path, size_t pn, uint8_t *out, size_t n) {
    static struct junction j;
    DWORD got = 0;
    WCHAR *w = wide_path(path, pn);
    if (!w) return FAILED;
    HANDLE f = open_junction(w, 0);
    int64_t r = f == INVALID_HANDLE_VALUE ? why_not(GetLastError()) : EXISTS;
    free(w);
    if (f == INVALID_HANDLE_VALUE) return r;
    memset(&j, 0, sizeof j);
    if (DeviceIoControl(f, FSCTL_GET_REPARSE_POINT, NULL, 0, &j, sizeof j - sizeof(WCHAR), &got, NULL) && j.tag == IO_REPARSE_TAG_MOUNT_POINT &&
        (size_t)j.real_at + j.real_size < sizeof j.text && j.real_size % 2 == 0 && j.real_at % 2 == 0) {
        WCHAR *real = j.text + j.real_at / 2;
        real[j.real_size / 2] = 0;
        r = narrow(wcsncmp(real, L"\\??\\", 4) == 0 ? real + 4 : real, out, n);
    }
    CloseHandle(f);
    return r;
}
int64_t bssh_os_point(const uint8_t *path, size_t pn, const uint8_t *to, size_t tn) {
    static struct junction j;
    DWORD got = 0;
    WCHAR *w = wide_path(path, pn), *t = plain_path(to, tn);
    size_t len = t ? wcslen(t) : 0;
    int64_t r = FAILED;
    if (w && t && len > 3 && len < 3900 && t[1] == L':') {
        memset(&j, 0, sizeof j);
        j.tag = IO_REPARSE_TAG_MOUNT_POINT;
        j.real_size = (WORD)((len + 4) * 2);
        j.shown_at = (WORD)(j.real_size + 2);
        j.shown_size = (WORD)(len * 2);
        memcpy(j.text, L"\\??\\", 8);
        memcpy(j.text + 4, t, len * 2);
        memcpy(j.text + j.shown_at / 2, t, len * 2);
        j.length = (WORD)(8 + j.shown_at + j.shown_size + 2);
        /* One that is there gets its new target in one step, also while programs run that were started through it. A new one is an empty directory for
           a moment, which nobody misses: there was nothing before. An empty one that was left behind is as good. */
        if (!CreateDirectoryW(w, NULL) && GetLastError() != ERROR_ALREADY_EXISTS) r = why_not(GetLastError());
        else {
            HANDLE f = open_junction(w, GENERIC_WRITE);
            if (f == INVALID_HANDLE_VALUE) r = why_not(GetLastError());
            else {
                r = DeviceIoControl(f, FSCTL_SET_REPARSE_POINT, &j, (DWORD)(JUNCTION_HEAD + j.length), NULL, 0, &got, NULL) ? 0 : GetLastError() == ERROR_REPARSE_TAG_MISMATCH ? EXISTS : why_not(GetLastError());
                if (r == 0 && !FlushFileBuffers(f)) {}
                CloseHandle(f);
            }
        }
    }
    free(w);
    free(t);
    return r;
}

int64_t bssh_os_remove(const uint8_t *path, size_t pn) {
    WCHAR *w = wide_path(path, pn);
    if (!w) return FAILED;
    DWORD a = GetFileAttributesW(w);
    /* Of a junction only itself goes, and not where it leads. */
    int64_t r = a != INVALID_FILE_ATTRIBUTES && (a & FILE_ATTRIBUTE_DIRECTORY ? RemoveDirectoryW(w) : DeleteFileW(w)) ? 0 : why_not(GetLastError());
    free(w);
    return r;
}
/* Nobody waits: a virus scanner may take its time before a program starts. */
static DWORD WINAPI start_it(void *arg) {
    STARTUPINFOW how = {.cb = sizeof how};
    PROCESS_INFORMATION child;
    WCHAR *program = arg, *line = program + LONG_PATH, system[MAX_PATH];
    const DWORD flags = CREATE_NO_WINDOW | CREATE_NEW_PROCESS_GROUP | BELOW_NORMAL_PRIORITY_CLASS;
    UINT n = GetSystemDirectoryW(system, MAX_PATH);
    /* A terminal or an SSH server may have bssh in a job that ends everything with it. Not every one lets a program leave. */
    if (n > 0 && n < MAX_PATH && (CreateProcessW(program, line, NULL, NULL, FALSE, flags | CREATE_BREAKAWAY_FROM_JOB, NULL, system, &how, &child) ||
        CreateProcessW(program, line, NULL, NULL, FALSE, flags, NULL, system, &how, &child))) {
        CloseHandle(child.hThread);
        CloseHandle(child.hProcess);
    }
    free(arg);
    return 0;
}
int64_t bssh_os_start_behind(const uint8_t *program, size_t pn, const uint8_t *word, size_t wn, const uint8_t *flag, size_t fn) {
    WCHAR *p = plain_path(program, pn), *w = wide_text(word, wn), *f = wide_text(flag, fn), *both = calloc(2 * LONG_PATH, sizeof *both);
    int64_t r = FAILED;
    if (p && w && f && both && wcslen(p) + wcslen(w) + wcslen(f) < LONG_PATH - 10) {
        wcscpy(both, p);
        swprintf(both + LONG_PATH, LONG_PATH, L"\"%ls\" %ls %ls", p, w, f);
        HANDLE t = CreateThread(NULL, 0, start_it, both, 0, NULL);
        if (t) { CloseHandle(t); both = NULL; r = 0; }
    }
    free(p); free(w); free(f); free(both);
    return r;
}

/* --- the registry of this user --- */

/* One directory of a PATH, as Windows understands it: without quotes, with its variables filled in, and with no `\` at the end. Free it. */
static WCHAR *meant(const WCHAR *from, size_t n) {
    WCHAR *raw = calloc(n + 1, sizeof *raw), *full = NULL;
    size_t at = 0;
    if (!raw) return NULL;
    for (size_t i = 0; i < n; i++) if (from[i] != L'"') raw[at++] = from[i];
    DWORD len = ExpandEnvironmentStringsW(raw, NULL, 0);
    if (len > 0 && (full = calloc(len + 1, sizeof *full))) ExpandEnvironmentStringsW(raw, full, len + 1);
    free(raw);
    if (!full) return NULL;
    for (WCHAR *c = full; *c; c++) if (*c == L'/') *c = L'\\';
    size_t from_at = 0, end = wcslen(full);
    while (from_at < end && full[from_at] == L' ') from_at++;
    while (end > from_at && (full[end - 1] == L'\\' || full[end - 1] == L' ')) end--;
    memmove(full, full + from_at, (end - from_at) * sizeof *full);
    full[end - from_at] = 0;
    return full;
}
/* The next entry of a PATH: from `at` to the `;` behind it or the end. A `;` in quotes belongs to a name. */
static size_t entry_end(const WCHAR *path, size_t at, int *open) {
    *open = 0;
    while (path[at] && (path[at] != L';' || *open)) { if (path[at] == L'"') *open = !*open; at++; }
    return at;
}
/* The value as it is, with nothing filled in. 0: there is none. Below zero: it is something that bssh does not touch. Free it. */
static int64_t read_path(HKEY key, WCHAR **text, DWORD *type) {
    DWORD n = 0;
    *text = NULL;
    *type = REG_EXPAND_SZ;
    LSTATUS e = RegQueryValueExW(key, L"Path", NULL, type, NULL, &n);
    if (e == ERROR_FILE_NOT_FOUND) { *type = REG_EXPAND_SZ; *text = calloc(1, sizeof **text); return *text ? 0 : FAILED; }
    if (e != ERROR_SUCCESS || (*type != REG_SZ && *type != REG_EXPAND_SZ) || n % 2 != 0 || n > 1 << 20) return FAILED;
    DWORD room = n + 64;
    if (!(*text = calloc(room / 2 + 1, sizeof **text))) return FAILED;
    n = room;
    if (RegQueryValueExW(key, L"Path", NULL, type, (BYTE *)*text, &n) != ERROR_SUCCESS || n % 2 != 0) return FAILED;
    /* Something behind the end would be lost. */
    for (size_t i = wcslen(*text); i < n / 2; i++) if ((*text)[i]) return FAILED;
    return 1;
}
int64_t bssh_os_user_path(int32_t what, const uint8_t *key, size_t kn, const uint8_t *dir, size_t dn) {
    WCHAR *k = wide_text(key, kn), *d = plain_path(dir, dn), *old = NULL, *next = NULL, *check = NULL, *want = NULL;
    HKEY h = NULL;
    DWORD type, again;
    int64_t r = FAILED;
    int found = 0, open = 0;
    if (!k || !d || !(want = meant(d, wcslen(d)))) goto end;
    LSTATUS e = what == 1 ? RegCreateKeyExW(HKEY_CURRENT_USER, k, 0, NULL, 0, KEY_READ | KEY_WRITE, NULL, &h, NULL) : RegOpenKeyExW(HKEY_CURRENT_USER, k, 0, KEY_READ | KEY_WRITE, &h);
    if (e != ERROR_SUCCESS) { h = NULL; r = what != 1 && e == ERROR_FILE_NOT_FOUND ? 0 : FAILED; goto end; }
    if (read_path(h, &old, &type) < 0) goto end;
    size_t len = wcslen(old), out = 0;
    if (!(next = calloc(len + wcslen(d) + 8, sizeof *next))) goto end;
    /* Everything else is copied as it is, letter by letter. */
    for (size_t at = 0; at <= len;) {
        size_t stop = entry_end(old, at, &open);
        WCHAR *one = meant(old + at, stop - at);
        if (!one) goto end;
        int same = CompareStringOrdinal(one, -1, want, -1, TRUE) == CSTR_EQUAL;
        free(one);
        if (same) {
            found = 1;
            /* With the `;` behind it, or without one there, with that in front. */
            if (!old[stop] && out > 0) next[--out] = 0;
        } else {
            memcpy(next + out, old + at, (stop - at + (old[stop] ? 1 : 0)) * sizeof *next);
            out += stop - at + (old[stop] ? 1 : 0);
        }
        at = stop + 1;
        if (!old[stop]) break;
    }
    if (what == 0) { r = found; goto end; }
    if ((what == 1) == (found != 0)) { r = 0; goto end; }
    if (what == 1) {
        const WCHAR *quote = wcschr(d, L';') ? L"\"" : L"";
        /* If the last quote was never closed, everything behind it is part of that name. */
        if (open) swprintf(next, len + wcslen(d) + 8, L"%ls%ls%ls;%ls", quote, d, quote, old);
        else if (len == 0) swprintf(next, wcslen(d) + 8, L"%ls%ls%ls", quote, d, quote);
        /* So that taking it away again leaves exactly what was there. */
        else if (old[len - 1] == L';') swprintf(next, len + wcslen(d) + 8, L"%ls%ls%ls%ls;", old, quote, d, quote);
        else swprintf(next, len + wcslen(d) + 8, L"%ls;%ls%ls%ls", old, quote, d, quote);
        /* No variable can be longer, and what is cut would be somebody else's. */
        if (wcslen(next) > 32000) { r = FULL; goto end; }
    }
    if (next[0] == 0) e = RegDeleteValueW(h, L"Path");
    else e = RegSetValueExW(h, L"Path", 0, type, (const BYTE *)next, (DWORD)((wcslen(next) + 1) * sizeof *next));
    if (e != ERROR_SUCCESS || read_path(h, &check, &again) < 0 || wcscmp(check, next) != 0 || (next[0] && again != type)) goto end;
    r = 1;
    /* Programs that are there learn of it, above all the desktop, from which new terminals get their PATH. */
    if (_wcsicmp(k, L"Environment") == 0) { DWORD_PTR said; SendMessageTimeoutW(HWND_BROADCAST, WM_SETTINGCHANGE, 0, (LPARAM)L"Environment", SMTO_ABORTIFHUNG, 1000, &said); }
end:
    if (h) RegCloseKey(h);
    free(k); free(d); free(old); free(next); free(check); free(want);
    return r;
}
int64_t bssh_os_note_app(const uint8_t *key, size_t kn, const uint8_t *name, size_t nn, const uint8_t *text, size_t tn, uint32_t number) {
    WCHAR *k = wide_text(key, kn), *what = wide_text(name, nn), *t = wide_text(text, tn);
    HKEY h = NULL;
    int64_t r = FAILED;
    if (k && what && t && RegCreateKeyExW(HKEY_CURRENT_USER, k, 0, NULL, 0, KEY_WRITE, NULL, &h, NULL) == ERROR_SUCCESS) {
        LSTATUS e = tn > 0 ? RegSetValueExW(h, what, 0, REG_SZ, (const BYTE *)t, (DWORD)((wcslen(t) + 1) * sizeof *t)) : RegSetValueExW(h, what, 0, REG_DWORD, (const BYTE *)&number, sizeof number);
        if (e == ERROR_SUCCESS) r = 0;
        RegCloseKey(h);
    }
    free(k); free(what); free(t);
    return r;
}
int64_t bssh_os_forget_app(const uint8_t *key, size_t kn) {
    WCHAR *k = wide_text(key, kn);
    if (!k || wcslen(k) < 4) { free(k); return FAILED; }
    LSTATUS e = RegDeleteTreeW(HKEY_CURRENT_USER, k);
    if (e == ERROR_SUCCESS) RegDeleteKeyExW(HKEY_CURRENT_USER, k, 0, 0);
    free(k);
    return e == ERROR_SUCCESS || e == ERROR_FILE_NOT_FOUND ? 0 : FAILED;
}

/* A program cannot delete itself while it runs. Windows' own shell does it afterwards, about a minute long. The path goes to it in a variable that
   is filled in at the very end: in the command itself some of its letters could mean something. */
int64_t bssh_os_remove_later(const uint8_t *path, size_t pn) {
    static const WCHAR what[] = L"cmd.exe /d /q /v:on /s /c \"for /l %i in (1,1,60) do (rmdir /s /q \"!BSSH_REMOVED!\" 2>nul & (if not exist \"!BSSH_REMOVED!\" exit) & ping -n 2 127.0.0.1 >nul)\"";
    STARTUPINFOW how = {.cb = sizeof how};
    PROCESS_INFORMATION child;
    WCHAR system[MAX_PATH], cmd[MAX_PATH + 16], line[512], *w = plain_path(path, pn);
    const DWORD flags = CREATE_NO_WINDOW | CREATE_NEW_PROCESS_GROUP;
    UINT n = GetSystemDirectoryW(system, MAX_PATH);
    int64_t r = FAILED;
    if (w && n > 0 && n < MAX_PATH && SetEnvironmentVariableW(L"BSSH_REMOVED", w)) {
        swprintf(cmd, MAX_PATH + 16, L"%ls\\cmd.exe", system);
        wcscpy(line, what);
        if (CreateProcessW(cmd, line, NULL, NULL, FALSE, flags | CREATE_BREAKAWAY_FROM_JOB, NULL, system, &how, &child) || CreateProcessW(cmd, line, NULL, NULL, FALSE, flags, NULL, system, &how, &child)) {
            CloseHandle(child.hThread);
            CloseHandle(child.hProcess);
            r = 0;
        }
        SetEnvironmentVariableW(L"BSSH_REMOVED", NULL);
    }
    free(w);
    return r;
}
#endif
