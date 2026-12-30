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
#include <windows.h>
#include <aclapi.h>
#include <string.h>
#include "files.h"

static BOOL is_one_of_us(PSID who, PSID user) {
    return EqualSid(who, user) || IsWellKnownSid(who, WinLocalSystemSid) || IsWellKnownSid(who, WinBuiltinAdministratorsSid) ||
           IsWellKnownSid(who, WinCreatorOwnerRightsSid);
}
/* The rule of Microsoft's OpenSSH: the owner is this user, SYSTEM or the Administrators, and nobody else may do more than `others`
   says. Only the open file counts, not its name. */
int32_t bssh_file_acl(void *file, int32_t others) {
    union { TOKEN_USER user; uint8_t room[256]; } me;
    HANDLE token;
    DWORD n;
    PSID owner = NULL;
    PACL list = NULL;
    PSECURITY_DESCRIPTOR all = NULL;
    int32_t r = 0;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) return IO;
    BOOL known = GetTokenInformation(token, TokenUser, &me, sizeof me, &n);
    CloseHandle(token);
    if (!known || GetSecurityInfo(file, GetFileType(file) == FILE_TYPE_PIPE ? SE_KERNEL_OBJECT : SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION, &owner, NULL, &list, NULL, &all) != ERROR_SUCCESS) return IO;
    if (!owner || !is_one_of_us(owner, me.user.User.Sid)) r = BAD_OWNER;
    else if (others == ANYBODY) {}
    else if (!list) r = BAD_MODE; /* Without a list everybody may do everything. */
    for (DWORD i = 0; r == 0 && others != ANYBODY && i < list->AceCount; i++) {
        ACCESS_ALLOWED_ACE *a;
        if (!GetAce(list, i, (void **)&a)) { r = IO; break; }
        BYTE type = a->Header.AceType;
        /* One that only things inside a directory get, and one that takes away. */
        if ((a->Header.AceFlags & INHERIT_ONLY_ACE) || type == ACCESS_DENIED_ACE_TYPE || type == ACCESS_DENIED_CALLBACK_ACE_TYPE) continue;
        if (type != ACCESS_ALLOWED_ACE_TYPE && type != ACCESS_ALLOWED_CALLBACK_ACE_TYPE) { r = BAD_MODE; break; }
        if (is_one_of_us((PSID)&a->SidStart, me.user.User.Sid)) continue;
        if (others == NOTHING || (a->Mask & ~(DWORD)(FILE_GENERIC_READ | FILE_GENERIC_EXECUTE | GENERIC_READ | GENERIC_EXECUTE)) != 0) r = BAD_MODE;
    }
    LocalFree(all);
    return r;
}

/* UTF-8 with either slash. Long ones need a form in which Windows changes nothing. */
int32_t bssh_file_wide(const uint8_t *path, size_t n, wchar_t *to, size_t room) {
    if (n == 0 || n > 32000 || memchr(path, 0, n)) return 0;
    if (n == 9 && memcmp(path, "/dev/null", 9) == 0) { path = (const uint8_t *)"NUL"; n = 3; }
    int len = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, (const char *)path, (int)n, to, (int)room - 1);
    if (len <= 0) return 0;
    to[len] = 0;
    for (int i = 0; i < len; i++) if (to[i] == L'/') to[i] = L'\\';
    if (len < 240 || wcsncmp(to, L"\\\\", 2) == 0) return 1;
    wchar_t full[32768];
    DWORD got = GetFullPathNameW(to, 32768, full, NULL);
    if (got == 0 || got + 5 > room) return 0;
    memcpy(to, L"\\\\?\\", 4 * sizeof *to);
    memcpy(to + 4, full, (got + 1) * sizeof *to);
    return 1;
}

/* A private key. As with ssh a link to it is fine: what counts is the file at its end. */
int64_t bssh_file_private(const uint8_t *path, size_t pn, uint8_t *out, size_t on) {
    wchar_t p[32768];
    BY_HANDLE_FILE_INFORMATION about;
    size_t at = 0;
    if (!bssh_file_wide(path, pn, p, 32768)) return NOT_FOUND;
    /* If it is a pipe, whoever made that cannot act as this user. */
    HANDLE f = CreateFileW(p, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL, OPEN_EXISTING,
                           FILE_FLAG_BACKUP_SEMANTICS | SECURITY_SQOS_PRESENT | SECURITY_ANONYMOUS, NULL);
    if (f == INVALID_HANDLE_VALUE) {
        DWORD e = GetLastError();
        return e == ERROR_FILE_NOT_FOUND || e == ERROR_PATH_NOT_FOUND || e == ERROR_INVALID_NAME || e == ERROR_BAD_PATHNAME ? NOT_FOUND : IO;
    }
    int64_t r = GetFileType(f) != FILE_TYPE_DISK || !GetFileInformationByHandle(f, &about) || (about.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)
        ? NOT_REGULAR : bssh_file_acl(f, NOTHING);
    while (r == 0 && at < on) {
        DWORD got = 0;
        if (!ReadFile(f, out + at, (DWORD)(on - at), &got, NULL)) r = IO;
        if (got == 0) break;
        at += got;
    }
    CloseHandle(f);
    /* A full buffer may be a cut-off file. */
    return r ? r : at == on ? TOO_LARGE : (int64_t)at;
}
/* authorized_keys are for the server, which does not run here. */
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
