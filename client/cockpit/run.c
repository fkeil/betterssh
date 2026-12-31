/* Starts bssh once more for the host that was chosen in the list, and waits for it. Linux and macOS; Windows uses Blood's own call. */
#ifndef _WIN32
#define _POSIX_C_SOURCE 200809L
#include <errno.h>
#include <signal.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <termios.h>
#include <unistd.h>

/* The client catches the signals that end a program, to put back the terminal settings it changed. The list changes nothing through the
   client, and the library that paints it leaves a signal alone that somebody else catches: a kill would leave the list on the screen and
   the mouse switched on. So the usual action comes back, and the library takes over from there. */
void bssh_os_crash_as_before(void);
void bssh_cockpit_plain_signals(void) {
    static const int all[] = {SIGINT, SIGTERM, SIGHUP, SIGQUIT, SIGTSTP};
    struct sigaction usual, now;
    memset(&usual, 0, sizeof usual);
    usual.sa_handler = SIG_DFL;
    for (size_t i = 0; i < sizeof all / sizeof *all; i++)
        if (sigaction(all[i], NULL, &now) == 0 && now.sa_handler != SIG_IGN) sigaction(all[i], &usual, NULL);
    /* And a crash is whose it was before the client caught it for the picture beside its panel. */
    bssh_os_crash_as_before();
}

/* The title of the window says `bssh` while the list is shown. The terminal puts the one from before aside and takes it out again, as in a
   session (client/plan/focus.blood); the list's own is taken away first, for a terminal that keeps none. */
static const char KEEP_TITLE[] = "\x1b[22;2t", OLD_TITLE[] = "\x1b]2;\x1b\\\x1b[23;2t";
static const int ENDING[] = {SIGINT, SIGTERM, SIGHUP, SIGQUIT};
enum { ENDINGS = sizeof ENDING / sizeof *ENDING };
static struct sigaction theirs[ENDINGS];
static volatile sig_atomic_t title_kept, on_guard;

static void old_title(void) {
    if (!title_kept) return;
    title_kept = 0;
    if (write(1, OLD_TITLE, sizeof OLD_TITLE - 1) < 0) return;
}

/* A kill: the old title first, then the library, which puts the terminal back and lets the signal end the program. */
static void title_first(int sig, siginfo_t *about, void *more) {
    int e = errno;
    old_title();
    errno = e;
    for (size_t i = 0; i < ENDINGS; i++) {
        if (ENDING[i] != sig) continue;
        if (theirs[i].sa_flags & SA_SIGINFO) theirs[i].sa_sigaction(sig, about, more);
        else theirs[i].sa_handler(sig);
    }
}

static int is_mine(const struct sigaction *a) { return (a->sa_flags & SA_SIGINFO) && a->sa_sigaction == title_first; }

/* Before the list is painted (`shown` 1) and after it (0), on every way out of it. */
void bssh_cockpit_title(int32_t shown) {
    struct sigaction now;
    if (shown) {
        on_guard = 0;
        title_kept = write(1, KEEP_TITLE, sizeof KEEP_TITLE - 1) > 0;
        return;
    }
    /* The library is done with the terminal: its way of ending counts again, if it has not taken that away itself. */
    for (size_t i = 0; i < ENDINGS; i++)
        if (sigaction(ENDING[i], NULL, &now) == 0 && is_mine(&now)) sigaction(ENDING[i], &theirs[i], NULL);
    old_title();
}

/* Called while the list is painted, when the library catches the signals that end a program. Only the first call does something. */
void bssh_cockpit_title_after_kill(void) {
    struct sigaction now, mine;
    if (on_guard) return;
    on_guard = 1;
    for (size_t i = 0; i < ENDINGS; i++) {
        if (sigaction(ENDING[i], NULL, &now) != 0 || is_mine(&now)) continue;
        /* Nobody catches it: then nobody puts the terminal back either, and the title is the least of it. */
        if (!(now.sa_flags & SA_SIGINFO) && (now.sa_handler == SIG_DFL || now.sa_handler == SIG_IGN)) continue;
        theirs[i] = now;
        mine = now;
        mine.sa_sigaction = title_first;
        mine.sa_flags = (now.sa_flags | SA_SIGINFO) & ~SA_RESETHAND;
        sigaction(ENDING[i], &mine, NULL);
    }
}

/* The file in which a client that the list starts says what the list cannot see (client/list.blood). `path` ends with a 0. */
void bssh_cockpit_note_file(const uint8_t *path, size_t n) {
    if (n > 0 && path[n - 1] == 0) setenv("BSSH_LIST_NOTE", (const char *)path, 1);
}

/* `packed`: the program and its arguments, each ended by a 0. The exit status; 256 and the signal that ended it; -1 if it did not start. */
int32_t bssh_cockpit_run(const uint8_t *packed, size_t n) {
    struct sigaction ignore, was_int, was_quit, usual;
    struct termios before;
    sigset_t none;
    size_t words = 0, at = 0;
    int status = 0, has_terminal;
    char **argv;
    pid_t pid;
    if (n == 0 || packed[n - 1] != 0) return -1;
    for (size_t i = 0; i < n; i++) words += packed[i] == 0;
    argv = calloc(words + 1, sizeof *argv);
    if (!argv) return -1;
    for (size_t i = 0; i < words; i++) {
        argv[i] = (char *)(uintptr_t)(packed + at);
        at += strlen(argv[i]) + 1;
    }
    has_terminal = tcgetattr(0, &before) == 0;
    /* Ctrl-C at a question of the client is for the client. This program has to be there afterwards. */
    memset(&ignore, 0, sizeof ignore);
    ignore.sa_handler = SIG_IGN;
    sigaction(SIGINT, &ignore, &was_int);
    sigaction(SIGQUIT, &ignore, &was_quit);
    pid = fork();
    if (pid == 0) {
        /* As a shell starts it: nothing ignored that the user did not ignore, nothing blocked. */
        memset(&usual, 0, sizeof usual);
        usual.sa_handler = SIG_DFL;
        if (was_int.sa_handler != SIG_IGN) sigaction(SIGINT, &usual, NULL);
        if (was_quit.sa_handler != SIG_IGN) sigaction(SIGQUIT, &usual, NULL);
        sigaction(SIGPIPE, &usual, NULL);
        sigemptyset(&none);
        sigprocmask(SIG_SETMASK, &none, NULL);
        execv(argv[0], argv);
        _exit(127);
    }
    free(argv);
    if (pid > 0) {
        for (;;) {
            pid_t r = waitpid(pid, &status, WUNTRACED);
            if (r < 0 && errno == EINTR) continue;
            if (r < 0) { pid = -1; break; }
            if (!WIFSTOPPED(status)) break;
            /* The client stopped itself (`~^Z`). The shell watches this program, so it has to stop too, or nobody has the terminal. `fg` wakes both. */
            kill(getpid(), SIGSTOP);
            kill(pid, SIGCONT);
        }
    }
    sigaction(SIGINT, &was_int, NULL);
    sigaction(SIGQUIT, &was_quit, NULL);
    /* A client that was killed could not put the terminal back. */
    if (has_terminal) tcsetattr(0, TCSANOW, &before);
    if (pid < 0) return -1;
    return WIFEXITED(status) ? WEXITSTATUS(status) : WIFSIGNALED(status) ? 256 + WTERMSIG(status) : -1;
}
#else
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdint.h>
#include <stdlib.h>

/* Ctrl-C at a question of the client is for the client, but Windows tells every program at the console. This one has to be there
   afterwards: so it does not listen while a client runs, nor in the moment after, when the news may still be on its way. Ctrl-Break and
   a closed window end both. While the list is shown Ctrl-C is a key like others, and no news. */
static volatile LONG client_runs;
static volatile ULONGLONG client_ended;
static BOOL WINAPI not_for_the_list(DWORD what) { return what == CTRL_C_EVENT && (client_runs || GetTickCount64() - client_ended < 2000); }
void bssh_cockpit_plain_signals(void) { SetConsoleCtrlHandler(not_for_the_list, TRUE); }

/* On Windows the list gives the window no title (`run.blood`), so there is none to bring back. */
void bssh_cockpit_title(int32_t shown) { (void)shown; }
void bssh_cockpit_title_after_kill(void) {}

void bssh_cockpit_note_file(const uint8_t *path, size_t n) {
    if (n > 0 && path[n - 1] == 0) SetEnvironmentVariableA("BSSH_LIST_NOTE", (const char *)path);
}

/* One argument in quotes, so that the start of a C program takes the line apart again as it was: a quote gets a backslash, and the
   backslashes before a quote are doubled. Room for twice the length and three more. */
static size_t quoted(WCHAR *to, const WCHAR *a) {
    size_t n = 0, slashes = 0;
    to[n++] = L'"';
    for (; *a; a++) {
        if (*a == L'"') for (size_t i = 0; i <= slashes; i++) to[n++] = L'\\';
        slashes = *a == L'\\' ? slashes + 1 : 0;
        to[n++] = *a;
    }
    for (size_t i = 0; i < slashes; i++) to[n++] = L'\\';
    to[n++] = L'"';
    return n;
}

/* As above. The program is this one, wherever it was found when it was started: as `.\bssh`, by PATH, or with its whole path. The exit
   status; 258 if Ctrl-C ended it, 256 if something else did before its time; -1 if it did not start. */
int32_t bssh_cockpit_run(const uint8_t *packed, size_t n) {
    static WCHAR program[32768];
    STARTUPINFOW how = {.cb = sizeof how};
    PROCESS_INFORMATION child;
    DWORD code = 0, keys_were = 0, screen_was = 0;
    if (n == 0 || n > 32000 || packed[n - 1] != 0) return -1;
    DWORD length = GetModuleFileNameW(NULL, program, 32768);
    if (length == 0 || length >= 32768) return -1;
    WCHAR *words = malloc((n + 1) * sizeof *words), *line = malloc((2 * (n + length) + 4 * n + 8) * sizeof *line);
    int have = words ? MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, (const char *)packed, (int)n, words, (int)n) : 0;
    if (!line || have <= 0) { free(words); free(line); return -1; }
    /* The first word is the program as Blood names it; Windows knows it better. */
    size_t at = quoted(line, program);
    for (int i = 0, first = 1; i < have; i += lstrlenW(words + i) + 1, first = 0) {
        if (first) continue;
        line[at++] = L' ';
        at += quoted(line + at, words + i);
    }
    line[at] = 0;
    free(words);
    HANDLE keys = CreateFileW(L"CONIN$", GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
    HANDLE screen = CreateFileW(L"CONOUT$", GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
    BOOL keys_known = GetConsoleMode(keys, &keys_were), screen_known = GetConsoleMode(screen, &screen_was);
    InterlockedExchange(&client_runs, 1);
    BOOL started = at < 32767 && CreateProcessW(program, line, NULL, NULL, TRUE, 0, NULL, NULL, &how, &child);
    free(line);
    if (started) {
        WaitForSingleObject(child.hProcess, INFINITE);
        if (!GetExitCodeProcess(child.hProcess, &code)) code = 256;
        CloseHandle(child.hProcess);
        CloseHandle(child.hThread);
    }
    client_ended = GetTickCount64();
    InterlockedExchange(&client_runs, 0);
    /* A client that was killed could not put the console back. */
    if (keys_known) SetConsoleMode(keys, keys_were);
    if (screen_known) SetConsoleMode(screen, screen_was);
    CloseHandle(keys);
    CloseHandle(screen);
    if (!started) return -1;
    return code < 256 ? (int32_t)code : code == STATUS_CONTROL_C_EXIT ? 258 : 256;
}
#endif
