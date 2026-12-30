/* The keychain of the system, for the logins of vaults: the Secret Service on Linux, through libsecret if that is there, and the Credential
   Manager on Windows. An entry has the service "bssh" and a name. There is none on macOS yet. */
#if !defined(_WIN32) && !defined(__APPLE__)
#define _GNU_SOURCE
#endif
#ifdef _WIN32
#include <winsock2.h>
#include <windows.h>
#include <wincred.h>
#undef FAILED
#endif
#include "os.h"
#include <openssl/crypto.h>
#include <stdlib.h>
#include <string.h>

/* What `start` can be asked for. */
enum { IS_THERE, GET, PUT, DROP };
#define LONGEST 2560

#if defined(__linux__)
#include <dlfcn.h>
#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <unistd.h>

/* As in libsecret's secret-schema.h, whose layout is a part of its interface. */
struct attribute { const char *name; int type; };
struct schema { const char *name; int flags; struct attribute attributes[32]; int reserved; void *more[7]; };
static const struct schema login = {.name = "bssh.VaultLogin", .flags = 0, .attributes = {{"service", 0}, {"account", 0}}};

typedef char *lookup_fn(const struct schema *, void *, void **, ...);
typedef int store_fn(const struct schema *, const char *, const char *, const char *, void *, void **, ...);
typedef int clear_fn(const struct schema *, void *, void **, ...);
typedef void free_fn(char *);
typedef void error_fn(void *);
static struct { lookup_fn *lookup; store_fn *store; clear_fn *clear; free_fn *free; error_fn *error_free; } lib;

struct job {
    int what, to;
    /* Whoever asked does not wait any more, or the thread is done. The second one of the two cleans up. */
    int left, done;
    int64_t result;
    char *got;
    char name[300], secret[LONGEST + 1];
};
static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
static struct job *now;

static int load(void) {
    static int state;
    if (state) return state > 0;
    state = -1;
    void *h = dlopen("libsecret-1.so.0", RTLD_NOW | RTLD_LOCAL | RTLD_NODELETE);
    if (!h) return 0;
    *(void **)&lib.lookup = dlsym(h, "secret_password_lookup_nonpageable_sync");
    *(void **)&lib.store = dlsym(h, "secret_password_store_sync");
    *(void **)&lib.clear = dlsym(h, "secret_password_clear_sync");
    *(void **)&lib.free = dlsym(h, "secret_password_free");
    *(void **)&lib.error_free = dlsym(h, "g_error_free");
    if (lib.lookup && lib.store && lib.clear && lib.free && lib.error_free) state = 1;
    return state > 0;
}
/* Without a session bus GLib would start one, and with it programs that nobody asked for. */
static int has_bus(void) {
    const char *bus = getenv("DBUS_SESSION_BUS_ADDRESS"), *run = getenv("XDG_RUNTIME_DIR"), *home = getenv("BSSH_TEST_HOME"), *test = getenv("BSSH_TEST_KEYCHAIN");
    char path[4096];
    /* The tests of bssh must never reach the keychain of whoever runs them. */
    if (home && *home) return bus && test && strcmp(bus, test) == 0;
    if (bus && *bus) return 1;
    return run && snprintf(path, sizeof path, "%s/bus", run) < (int)sizeof path && access(path, F_OK) == 0;
}
static void drop(struct job *j) {
    if (j->got) lib.free(j->got);
    OPENSSL_cleanse(j, sizeof *j);
    free(j);
}
static void *work(void *arg) {
    struct job *j = arg;
    void *error = NULL;
    char label[400];
    int64_t r = 0;
    snprintf(label, sizeof label, "Better SSH: %s", j->name);
    switch (j->what) {
    case IS_THERE:
    case GET:
        j->got = lib.lookup(&login, NULL, &error, "service", "bssh", "account", j->name, NULL);
        r = j->got ? (int64_t)strlen(j->got) : MISSING;
        break;
    case PUT:
        r = lib.store(&login, NULL, label, j->secret, NULL, &error, "service", "bssh", "account", j->name, NULL) ? 0 : FAILED;
        break;
    default:
        r = lib.clear(&login, NULL, &error, "service", "bssh", "account", j->name, NULL) ? 0 : MISSING;
    }
    if (error) { lib.error_free(error); r = GONE; }
    pthread_mutex_lock(&lock);
    j->result = r;
    j->done = 1;
    int left = j->left;
    close(j->to);
    pthread_mutex_unlock(&lock);
    if (left) drop(j);
    return NULL;
}
int32_t bssh_os_keychain_start(int32_t what, const uint8_t *name, size_t n, const uint8_t *secret, size_t sn) {
    int ends[2];
    pthread_t t;
    sigset_t all, was;
    if (now || n >= sizeof now->name || sn > LONGEST || memchr(name, 0, n) || (sn && memchr(secret, 0, sn)) || !has_bus() || !load()) return GONE;
    struct job *j = calloc(1, sizeof *j);
    if (!j || pipe(ends) != 0) { free(j); return FAILED; }
    for (int i = 0; i < 2; i++) fcntl(ends[i], F_SETFD, FD_CLOEXEC);
    fcntl(ends[0], F_SETFL, O_NONBLOCK);
    j->what = what;
    j->to = ends[1];
    memcpy(j->name, name, n);
    if (sn) memcpy(j->secret, secret, sn);
    sigfillset(&all);
    pthread_sigmask(SIG_SETMASK, &all, &was);
    int e = pthread_create(&t, NULL, work, j);
    pthread_sigmask(SIG_SETMASK, &was, NULL);
    if (e) { close(ends[0]); close(ends[1]); drop(j); return FAILED; }
    pthread_detach(t);
    now = j;
    return ends[0];
}
int64_t bssh_os_keychain_finish(int32_t fd, uint8_t *out, size_t cap) {
    struct job *j = now;
    int64_t r = AGAIN;
    if (!j || fd < 0) return FAILED;
    now = NULL;
    close(fd);
    pthread_mutex_lock(&lock);
    int done = j->done;
    j->left = 1;
    pthread_mutex_unlock(&lock);
    if (!done) return r;
    r = j->result;
    if (r > 0) {
        if ((uint64_t)r > cap) r = FAILED;
        else memcpy(out, j->got, (size_t)r);
    }
    drop(j);
    return r;
}

#elif defined(_WIN32)
static int64_t result;
static uint8_t got[LONGEST];

static int name_for(const uint8_t *name, size_t n, WCHAR *out, int room) {
    WCHAR dummy[2];
    int test = GetEnvironmentVariableW(L"BSSH_TEST_HOME", dummy, 2) != 0;
    /* The tests of bssh have entries of their own, and only those that want some. */
    if (test && GetEnvironmentVariableW(L"BSSH_TEST_KEYCHAIN", dummy, 2) == 0) return 0;
    const WCHAR *front = test ? L"bssh-test:" : L"bssh:";
    int f = (int)wcslen(front), w = n ? MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, (const char *)name, (int)n, out + f, room - f - 1) : 0;
    if (w <= 0) return 0;
    memcpy(out, front, (size_t)f * sizeof *out);
    out[f + w] = 0;
    return 1;
}
/* Nothing here makes anybody wait. */
int32_t bssh_os_keychain_start(int32_t what, const uint8_t *name, size_t n, const uint8_t *secret, size_t sn) {
    WCHAR target[400];
    WCHAR user[] = L"bssh";
    CREDENTIALW *c = NULL;
    if (sn > LONGEST || memchr(name, 0, n) || !name_for(name, n, target, 400)) return GONE;
    result = 0;
    if (what == PUT) {
        CREDENTIALW put = {.Type = CRED_TYPE_GENERIC, .TargetName = target, .CredentialBlobSize = (DWORD)sn, .CredentialBlob = (LPBYTE)secret, .Persist = CRED_PERSIST_LOCAL_MACHINE, .UserName = user};
        if (!CredWriteW(&put, 0)) result = GONE;
    } else if (what == DROP) {
        if (!CredDeleteW(target, CRED_TYPE_GENERIC, 0)) result = GetLastError() == ERROR_NOT_FOUND ? MISSING : GONE;
    } else if (!CredReadW(target, CRED_TYPE_GENERIC, 0, &c)) {
        /* A login over the network, as with sshd and a key, has no Credential Manager: ERROR_NO_SUCH_LOGON_SESSION. */
        result = GetLastError() == ERROR_NOT_FOUND ? MISSING : GONE;
    } else {
        result = c->CredentialBlobSize <= LONGEST ? (int64_t)c->CredentialBlobSize : FAILED;
        if (result > 0) memcpy(got, c->CredentialBlob, (size_t)result);
        OPENSSL_cleanse(c->CredentialBlob, c->CredentialBlobSize);
        CredFree(c);
    }
    return AGAIN;
}
int64_t bssh_os_keychain_finish(int32_t fd, uint8_t *out, size_t cap) {
    int64_t r = result;
    (void)fd;
    if (r > 0) {
        if ((uint64_t)r > cap) r = FAILED;
        else memcpy(out, got, (size_t)r);
    }
    OPENSSL_cleanse(got, sizeof got);
    result = FAILED;
    return r;
}

#else
int32_t bssh_os_keychain_start(int32_t what, const uint8_t *name, size_t n, const uint8_t *secret, size_t sn) { (void)what; (void)name; (void)n; (void)secret; (void)sn; return GONE; }
int64_t bssh_os_keychain_finish(int32_t fd, uint8_t *out, size_t cap) { (void)fd; (void)out; (void)cap; return FAILED; }
#endif

/* What the tests of bssh give to bssh-ksm instead of Keeper's own servers, or 0 bytes. GONE: this is a test, and it has none, so that nothing may
   go to Keeper. */
int64_t bssh_os_helper_test(uint8_t *out, size_t n) {
    const char *home = getenv("BSSH_TEST_HOME"), *test = getenv("BSSH_TEST_KEEPER");
    if (!home || !*home) return 0;
    if (!test || !*test) return GONE;
    size_t len = strlen(test);
    if (len > n) return FAILED;
    memcpy(out, test, len);
    return (int64_t)len;
}
