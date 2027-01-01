/* Starts the viewer of a remote desktop (client/desktop.blood) and says whether it still runs. The words are bssh's own: nothing that a
   server said is among them, and no shell reads them. */
#define _GNU_SOURCE
#include <stddef.h>
#include <stdint.h>

/* So many viewers at once: one for each desktop that a session has open. */
#define VIEWERS 4
#define WORDS 16

#ifndef _WIN32
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>
#include "os.h"

static pid_t viewers[VIEWERS];

int64_t bssh_os_view(const uint8_t *words, size_t n, int32_t terminal) {
    char text[1024], *args[WORDS + 1];
    struct sigaction usual;
    sigset_t all, was;
    int told[2], why = 0, at = 0, slot = 0;
    /* Each word ends with a 0. */
    if (n == 0 || n > sizeof text || words[n - 1] != 0) return FAILED;
    memcpy(text, words, n);
    for (size_t i = 0; i < n; i += strlen(text + i) + 1) {
        if (at == WORDS) return FAILED;
        args[at++] = text + i;
    }
    args[at] = NULL;
    while (slot < VIEWERS && viewers[slot] != 0) slot++;
    if (slot == VIEWERS || pipe(told) != 0) return FAILED;
    for (int i = 0; i < 2; i++) fcntl(told[i], F_SETFD, FD_CLOEXEC);
    sigfillset(&all);
    pthread_sigmask(SIG_SETMASK, &all, &was);
    pid_t child = fork();
    if (child == 0) {
        if (!terminal) {
            /* Away from the terminal: that is bssh's, and so is Ctrl+C. */
            int none = open("/dev/null", O_RDWR);
            setsid();
            if (none < 0 || dup2(none, 0) < 0 || dup2(none, 1) < 0 || dup2(none, 2) < 0) _exit(127);
        }
        /* Everything of bssh's own closes by itself. What bssh was given without that is nothing for a viewer. */
        for (int fd = 3; fd < 256; fd++) if (fd != told[1]) close(fd);
        memset(&usual, 0, sizeof usual);
        usual.sa_handler = SIG_DFL;
        for (int i = 1; i < NSIG; i++) sigaction(i, &usual, NULL);
        sigemptyset(&all);
        sigprocmask(SIG_SETMASK, &all, NULL);
        execvp(args[0], args);
        why = errno;
        if (write(told[1], &why, sizeof why) < 0) {}
        _exit(127);
    }
    pthread_sigmask(SIG_SETMASK, &was, NULL);
    close(told[1]);
    if (child < 0) { close(told[0]); return FAILED; }
    /* The end of this pipe is the start of the program; anything in it says why there was none. */
    ssize_t got;
    while ((got = read(told[0], &why, sizeof why)) < 0 && errno == EINTR) {}
    close(told[0]);
    if (got > 0) {
        while (waitpid(child, NULL, 0) < 0 && errno == EINTR) {}
        return why == ENOENT || why == ENOTDIR || why == EACCES ? MISSING : FAILED;
    }
    viewers[slot] = child;
    return slot + 1;
}

int32_t bssh_os_viewing(int64_t id) {
    if (id < 1 || id > VIEWERS || viewers[id - 1] == 0) return 0;
    pid_t r = waitpid(viewers[id - 1], NULL, WNOHANG);
    if (r == 0 || (r < 0 && errno == EINTR)) return 1;
    viewers[id - 1] = 0;
    return 0;
}

#else
#include <windows.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>
/* Windows has macros of these names. */
#undef FAILED
#undef AGAIN
#include "os.h"
#define FAILED (-2)

static HANDLE viewers[VIEWERS];

/* Only what needs no quoting rules of Windows to stay one word, and no name that leads out of the directory of the system. */
static int is_plain(const uint8_t *w, size_t n, int program) {
    if (n == 0 || n > 200) return 0;
    for (size_t i = 0; i < n; i++) {
        uint8_t c = w[i];
        int fine = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == '-';
        if (!fine && (program || (c != '/' && c != ':' && c != '.' && c != '@' && c != '+' && c != '='))) return 0;
    }
    return 1;
}

int64_t bssh_os_view(const uint8_t *words, size_t n, int32_t terminal) {
    WCHAR program[MAX_PATH + 220], line[2048];
    STARTUPINFOW how = {.cb = sizeof how};
    PROCESS_INFORMATION child;
    size_t at = 0, len = 0;
    int slot = 0, first = 1;
    (void)terminal;
    if (n == 0 || n > 1024 || words[n - 1] != 0) return FAILED;
    while (slot < VIEWERS && viewers[slot] != NULL) slot++;
    if (slot == VIEWERS) return FAILED;
    /* The viewer is the one of Windows itself, from where Windows keeps it, whatever the PATH or the directory of the moment say. */
    UINT dir = GetSystemDirectoryW(program, MAX_PATH);
    if (dir == 0 || dir >= MAX_PATH) return FAILED;
    for (size_t i = 0; i < n; i += strlen((const char *)words + i) + 1) {
        size_t wn = strlen((const char *)words + i);
        if (!is_plain(words + i, wn, first)) return FAILED;
        if (first) {
            program[dir] = L'\\';
            for (size_t k = 0; k < wn; k++) program[dir + 1 + k] = (WCHAR)words[i + k];
            wcscpy(program + dir + 1 + wn, L".exe");
            if (GetFileAttributesW(program) == INVALID_FILE_ATTRIBUTES) return MISSING;
            len = (size_t)swprintf(line, 2048, L"\"%ls\"", program);
        } else {
            if (len + wn + 2 >= 2048) return FAILED;
            line[len++] = L' ';
            for (size_t k = 0; k < wn; k++) line[len++] = (WCHAR)words[i + k];
            line[len] = 0;
        }
        first = 0;
        at++;
    }
    if (at == 0 || at > WORDS) return FAILED;
    program[dir] = 0;
    WCHAR where[MAX_PATH];
    wcscpy(where, program);
    program[dir] = L'\\';
    /* A terminal or an SSH server may have bssh in a job that ends everything with it. Not every one lets a program leave. */
    if (!CreateProcessW(program, line, NULL, NULL, FALSE, CREATE_BREAKAWAY_FROM_JOB, NULL, where, &how, &child) &&
        !CreateProcessW(program, line, NULL, NULL, FALSE, 0, NULL, where, &how, &child)) return FAILED;
    CloseHandle(child.hThread);
    viewers[slot] = child.hProcess;
    return slot + 1;
}

int32_t bssh_os_viewing(int64_t id) {
    if (id < 1 || id > VIEWERS || viewers[id - 1] == NULL) return 0;
    if (WaitForSingleObject(viewers[id - 1], 0) == WAIT_TIMEOUT) return 1;
    CloseHandle(viewers[id - 1]);
    viewers[id - 1] = NULL;
    return 0;
}
#endif
