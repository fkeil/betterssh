/* os.blood for Windows. A console and a pipe cannot be waited for together with sockets, and reading or writing them may take for ever. So each
   has a thread that moves bytes between it and a buffer; the program itself only waits for sockets, one of which the threads wake it with. */
#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#include <iphlpapi.h>
#include <windows.h>
#include <werapi.h>
#include <powrprof.h>
#include <sddl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <userenv.h>
#undef FAILED
#include "os.h"

/* The rule for key files, in keys/c/files.h: Blood lets a package include only what is its own. */
enum { NOTHING, THEY_READ, ANYBODY };
int32_t bssh_file_acl(void *file, int32_t others);
int32_t bssh_file_wide(const uint8_t *path, size_t n, wchar_t *to, size_t room);

#define ROOM 262144
#define PIECE 65536

/* One way of a descriptor that is no socket. All of it belongs to whoever holds `lock`, except for `file`. */
struct flow {
    HANDLE file, busy; /* `busy`: the event of an operation on a pipe */
    BOOL pipe, screen, ends, dropped, started;
    uint8_t *b;
    size_t at, len, most;
    int32_t over; /* 0; GONE or FAILED; for a reader 1 is the end */
    int32_t lost; /* The same for a writer, if not all of it got out. GONE once a write has said so. */
    CONDITION_VARIABLE moved;
};
/* What stands behind the numbers 0 to 2, and behind those from FIRST on. */
struct place { struct flow *in, *out; };
#define FIRST 0x40000000
#define TERMINAL FIRST
static struct place standard[3], others[16];

static CRITICAL_SECTION lock;
static SOCKET wake = INVALID_SOCKET;
static BOOL waits, stirred; /* The program is waiting, or about to; something happened since it last did. */
static volatile LONG catching, ended;

/* The console. Its input is read by one thread, which is told here what to make of the keys. */
static HANDLE keyboard = INVALID_HANDLE_VALUE, told;
static struct flow typed, *screen;
static BOOL raw, hidden, wanted;
static DWORD keyboard_was, screen_was, screen_raw;
static BOOL screen_changed;
static COORD last_size;
static uint8_t line[4096];
static size_t line_len;
static WCHAR half; /* The first half of a character that takes two. */

/* Under `lock`. */
static void rouse(void) {
    stirred = TRUE;
    if (waits && wake != INVALID_SOCKET) { waits = FALSE; send(wake, "", 1, 0); }
}
static struct place *place_of(int32_t fd) {
    if (fd >= 0 && fd < 3) return &standard[fd];
    return fd >= FIRST && fd < FIRST + 16 ? &others[fd - FIRST] : NULL;
}
static HANDLE std_handle(int32_t fd) { return GetStdHandle(fd == 0 ? STD_INPUT_HANDLE : fd == 1 ? STD_OUTPUT_HANDLE : STD_ERROR_HANDLE); }
static BOOL is_console(HANDLE h) {
    DWORD mode;
    return h && h != INVALID_HANDLE_VALUE && GetConsoleMode(h, &mode);
}
static void run(LPTHREAD_START_ROUTINE f, void *arg) {
    HANDLE t = CreateThread(NULL, 0, f, arg, 0, NULL);
    if (!t) abort();
    CloseHandle(t);
}

/* Bytes in a buffer. Under `lock`. */
static size_t put_in(struct flow *f, const uint8_t *b, size_t n) {
    if (n > f->most - f->len) n = f->most - f->len;
    size_t end = (f->at + f->len) % ROOM, first = n < ROOM - end ? n : ROOM - end;
    memcpy(f->b + end, b, first);
    memcpy(f->b, b + first, n - first);
    f->len += n;
    return n;
}
static size_t take_out(struct flow *f, uint8_t *to, size_t n) {
    if (n > f->len) n = f->len;
    size_t first = n < ROOM - f->at ? n : ROOM - f->at;
    if (to) { memcpy(to, f->b + f->at, first); memcpy(to + first, f->b, n - first); }
    /* It may be a password, or a code that was shown while somebody typed it. */
    if (f == &typed || f->screen) { SecureZeroMemory(f->b + f->at, first); SecureZeroMemory(f->b, n - first); }
    f->at = (f->at + n) % ROOM;
    f->len -= n;
    return n;
}
static void set_up(struct flow *f, HANDLE file) {
    memset(f, 0, sizeof *f);
    f->file = file;
    f->most = ROOM;
    f->pipe = file && GetFileType(file) == FILE_TYPE_PIPE;
    f->busy = CreateEventW(NULL, TRUE, FALSE, NULL);
    f->b = calloc(1, ROOM);
    if (!f->b || !f->busy) abort();
}
static struct flow *new_flow(HANDLE file) {
    struct flow *f = malloc(sizeof *f);
    if (!f) abort();
    set_up(f, file);
    return f;
}
static void free_flow(struct flow *f) {
    if (f->file) CloseHandle(f->file);
    CloseHandle(f->busy);
    /* What went to the agent, to a pipe or to a vault. */
    SecureZeroMemory(f->b, ROOM);
    free(f->b);
    free(f);
}

/* One read or write of the thread that owns this way. A pipe may have been opened either way, and like this both work. */
static BOOL move_bytes(struct flow *f, BOOL out, uint8_t *b, DWORD n, DWORD *done) {
    OVERLAPPED o = {.hEvent = f->busy}, *how = f->pipe ? &o : NULL;
    *done = 0;
    BOOL good = out ? WriteFile(f->file, b, n, done, how) : ReadFile(f->file, b, n, done, how);
    if (!good && how && GetLastError() == ERROR_IO_PENDING) good = GetOverlappedResult(f->file, how, done, TRUE);
    return good;
}
static DWORD WINAPI read_all(void *arg) {
    struct flow *f = arg;
    uint8_t *b = malloc(PIECE);
    if (!b) abort();
    for (;;) {
        DWORD n = 0;
        EnterCriticalSection(&lock);
        while (f->len > ROOM - PIECE && !f->dropped) SleepConditionVariableCS(&f->moved, &lock, INFINITE);
        BOOL dropped = f->dropped;
        LeaveCriticalSection(&lock);
        BOOL good = !dropped && move_bytes(f, FALSE, b, PIECE, &n);
        DWORD e = good ? 0 : GetLastError();
        /* Somebody can write nothing into a pipe, and that is not its end. */
        if (good && n == 0 && f->pipe) continue;
        EnterCriticalSection(&lock);
        if (n > 0) put_in(f, b, n);
        if (!f->dropped && (!good || n == 0) && e != ERROR_MORE_DATA) f->over = good || e == ERROR_BROKEN_PIPE || e == ERROR_HANDLE_EOF || e == ERROR_NO_DATA ? 1 : FAILED;
        BOOL over = f->over != 0 || f->dropped;
        dropped = f->dropped;
        rouse();
        LeaveCriticalSection(&lock);
        if (!over) continue;
        SecureZeroMemory(b, PIECE);
        free(b);
        if (dropped) free_flow(f);
        return 0;
    }
}

/* How much of `b` is whole characters. The rest of the last one may still come. */
static size_t whole(const uint8_t *b, size_t n) {
    for (size_t back = 1; back <= 3 && back <= n; back++) {
        uint8_t c = b[n - back];
        if ((c & 0xC0) == 0x80) continue;
        return c >= 0xF0 ? (back < 4 ? n - back : n) : c >= 0xE0 ? (back < 3 ? n - back : n) : c >= 0xC0 ? (back < 2 ? n - back : n) : n;
    }
    return n;
}
static BOOL show(HANDLE file, const uint8_t *b, size_t n) {
    static WCHAR w[PIECE + 8]; /* Only the screen's one thread comes here. */
    int all = MultiByteToWideChar(CP_UTF8, 0, (const char *)b, (int)n, w, PIECE + 8);
    int at = 0;
    while (at < all) {
        DWORD done = 0;
        int most = all - at < 8192 ? all - at : 8192;
        if (at + most < all && IS_HIGH_SURROGATE(w[at + most - 1])) most--;
        if (!WriteConsoleW(file, w + at, (DWORD)most, &done, NULL) || done == 0) break;
        at += (int)done;
    }
    SecureZeroMemory(w, (size_t)all * sizeof *w);
    return at == all;
}
static DWORD WINAPI write_all(void *arg) {
    struct flow *f = arg;
    uint8_t *b = malloc(PIECE + 4);
    size_t kept = 0; /* The start of a character. */
    if (!b) abort();
    EnterCriticalSection(&lock);
    for (;;) {
        while (f->len == 0 && !f->ends) SleepConditionVariableCS(&f->moved, &lock, INFINITE);
        if (f->len == 0) break;
        size_t n = f->len < PIECE ? f->len : PIECE, first = n < ROOM - f->at ? n : ROOM - f->at;
        memcpy(b + kept, f->b + f->at, first);
        memcpy(b + kept + first, f->b, n - first);
        LeaveCriticalSection(&lock);
        BOOL good = TRUE;
        size_t all = kept + n;
        if (f->screen) {
            size_t now = whole(b, all);
            good = now == 0 || show(f->file, b, now);
            kept = all - now;
            memmove(b, b + now, kept);
            SecureZeroMemory(b + kept, now);
        } else {
            for (size_t at = 0; good && at < all;) {
                DWORD done;
                good = move_bytes(f, TRUE, b + at, (DWORD)(all - at), &done);
                at += done;
            }
        }
        DWORD e = good ? 0 : GetLastError();
        EnterCriticalSection(&lock);
        /* Until now it counted as waiting. */
        take_out(f, NULL, n);
        if (!good) { f->over = e == ERROR_BROKEN_PIPE || e == ERROR_NO_DATA || e == ERROR_PIPE_NOT_CONNECTED || f->screen ? GONE : FAILED; f->lost = f->over; take_out(f, NULL, f->len); }
        WakeAllConditionVariable(&f->moved);
        rouse();
        if (!good) break;
    }
    BOOL dropped = f->dropped;
    if (f->ends && !dropped) { CloseHandle(f->file); f->file = NULL; f->over = GONE; }
    WakeAllConditionVariable(&f->moved);
    LeaveCriticalSection(&lock);
    SecureZeroMemory(b, PIECE + 4);
    free(b);
    if (dropped) free_flow(f);
    return 0;
}
/* Until everything is out, or for `ms` at most. */
static void drain(struct flow *f, DWORD ms) {
    if (!f) return;
    ULONGLONG end = GetTickCount64() + ms;
    EnterCriticalSection(&lock);
    while (f->len > 0 && f->over == 0) {
        ULONGLONG time = GetTickCount64();
        /* Whoever ends the program does not want to wait for a pipe that nobody reads. */
        if (ms != INFINITE && time >= end) break;
        SleepConditionVariableCS(&f->moved, &lock, 100);
        if (ended && ms == INFINITE) { ms = 200; end = time + ms; }
    }
    LeaveCriticalSection(&lock);
}

/* --- the console --- */

/* From the ends of the program, too: nothing here waits for a thread. */
static void put_back(void) {
    if (raw) { raw = FALSE; SetConsoleMode(keyboard, keyboard_was); }
    if (screen_changed) { screen_changed = FALSE; SetConsoleMode(screen->file, screen_was); }
}
/* A key, as the program on the server or a line on this computer wants it. */
static void add_text(WCHAR c, void (*add)(const uint8_t *, size_t)) {
    WCHAR w[2] = {c};
    uint8_t b[8];
    int n = 1;
    if (IS_HIGH_SURROGATE(c)) { half = c; return; }
    if (IS_LOW_SURROGATE(c) && half) { w[0] = half; w[1] = c; n = 2; }
    half = 0;
    int len = WideCharToMultiByte(CP_UTF8, 0, w, n, (char *)b, sizeof b, NULL, NULL);
    if (len > 0) add(b, (size_t)len);
    SecureZeroMemory(b, sizeof b);
}
static void add_raw(const uint8_t *b, size_t n) { put_in(&typed, b, n); }
static void echo(const char *s) {
    if (!hidden && screen) { put_in(screen, (const uint8_t *)s, strlen(s)); WakeAllConditionVariable(&screen->moved); }
}
/* One byte less than there is room for: the line end always fits. */
static void add_to_line(const uint8_t *b, size_t n) {
    char shown[9] = {0};
    if (line_len + n >= sizeof line) return;
    memcpy(line + line_len, b, n);
    line_len += n;
    memcpy(shown, b, n);
    echo(shown);
}
/* A line of text: the keys that a line of cmd.exe has, as far as a password or a yes needs them. True once it is complete. */
static BOOL edit_line(WCHAR c) {
    if (c == '\r' || c == '\n') {
        echo("\r\n");
        line[line_len] = '\n';
        put_in(&typed, line, line_len + 1);
    } else if ((c == 0x1a || c == 4) && line_len == 0) {
        echo("\r\n");
        typed.over = 1;
    } else {
        if (c == 8 || c == 0x7f || c == 0x15) {
            while (line_len > 0) {
                uint8_t first = line[--line_len];
                if ((first & 0xC0) == 0x80) continue;
                echo(first >= 0xE3 ? "\b\b  \b\b" : "\b \b"); /* Most of these are two columns wide. */
                if (c != 0x15) break;
            }
        } else if (c == '\t' || c >= 32) add_text(c, add_to_line);
        return FALSE;
    }
    SecureZeroMemory(line, sizeof line);
    line_len = 0;
    return TRUE;
}
/* bssh's own keys in a session begin with Ctrl-], which is 29 (docs/cli.md section 15). Here that is Ctrl with whatever key has the ] of this
   keyboard, and Ctrl-5 as well, as in xterm and the terminals after it. Windows itself gives the key with the ] what the American keyboard has
   in its place: on a Brazilian one that is Ctrl-\ (28), which ends programs, and on others it is nothing.
   A console with ENABLE_VIRTUAL_TERMINAL_INPUT says only the character of a key that goes down, without the key. The key is in the record of
   its coming up, and Ctrl, Alt and Shift have records of their own. */
#define MENU 29
#define BACKSLASH 28
static struct { HKL layout; WORD key; WCHAR with_ctrl, alone, five; } bracket;
static DWORD modifiers; /* As the last record with a key had them. */
static WCHAR nameless;  /* The last character without a key, if none with a key came since. */
/* What was typed since a character that may be Ctrl-], and has to wait for its key. */
static WCHAR waiting[64];
static size_t wait_len;
static BOOL ctrl_up; /* Ctrl came up before that key did. */
static ULONGLONG wait_since;
#define LONGEST_WAIT 1000

enum { ALONE, CTRL, ALTGR };
static WCHAR character(WORD key, int with) {
    BYTE down[256] = {0};
    WCHAR w[8];
    if (with != ALONE) down[VK_CONTROL] = 0x80;
    if (with == ALTGR) down[VK_MENU] = 0x80;
    /* 4: it changes nothing for the next key. */
    return ToUnicodeEx(key, MapVirtualKeyExW(key, MAPVK_VK_TO_VSC, bracket.layout), down, w, 8, 4, bracket.layout) == 1 ? w[0] : 0;
}
/* Not a letter, which has a meaning of its own with Ctrl: the ] of a Czech keyboard is AltGr-G. */
static WORD key_with(WCHAR c, int with) {
    for (WORD k = 1; k < 255; k++) if (!(k >= 'A' && k <= 'Z') && character(k, with) == c) return k;
    return 0;
}
static void find_bracket(void) {
    /* The terminal's window has the layout that is in use. A console without one has that of its start. */
    HKL layout = GetKeyboardLayout(GetWindowThreadProcessId(GetForegroundWindow(), NULL));
    WCHAR set[32];
    if (!layout) layout = GetKeyboardLayout(0);
    if (layout == bracket.layout) return;
    bracket.layout = layout;
    WORD key = key_with(']', ALONE);
    if (!key) key = key_with(']', ALTGR);
    /* Without one it is the key in its American place, if Ctrl makes nothing of that. */
    if (!key && character(VK_OEM_6, CTRL) == 0) key = VK_OEM_6;
    bracket.key = key;
    bracket.with_ctrl = key ? character(key, CTRL) : 0;
    bracket.alone = key ? character(key, ALONE) : 0;
    bracket.five = character('5', ALONE);
    /* The tests have only the keyboard of their computer. */
    DWORD n = GetEnvironmentVariableW(L"BSSH_TEST_HOME", NULL, 0) ? GetEnvironmentVariableW(L"BSSH_TEST_KEYBOARD", set, 32) : 0;
    unsigned v[4];
    if (n > 0 && n < 32 && swscanf_s(set, L"%x,%x,%x,%x", &v[0], &v[1], &v[2], &v[3]) == 4) {
        bracket.key = (WORD)v[0]; bracket.with_ctrl = (WCHAR)v[1]; bracket.alone = (WCHAR)v[2]; bracket.five = (WCHAR)v[3];
    }
}
static BOOL only_ctrl(DWORD m) { return (m & (LEFT_CTRL_PRESSED | RIGHT_CTRL_PRESSED)) && !(m & (LEFT_ALT_PRESSED | RIGHT_ALT_PRESSED)); }
/* Ctrl-] from a console that has left the key in the record. */
static BOOL is_menu(const KEY_EVENT_RECORD *k) {
    WCHAR c = k->uChar.UnicodeChar;
    WORD key = k->wVirtualKeyCode;
    return k->bKeyDown && key && only_ctrl(k->dwControlKeyState) && ((key == bracket.key && (c == 0 || c == BACKSLASH)) || (key == '5' && c == 0 && !(k->dwControlKeyState & SHIFT_PRESSED)));
}
static BOOL may_be_menu(WCHAR c) {
    if (!only_ctrl(modifiers)) return FALSE;
    if (c == BACKSLASH) return bracket.with_ctrl == BACKSLASH;
    /* What has no character with Ctrl comes as the one that it has without. The end of `ESC [ 1 ; 5 C` is no key: that is Ctrl with an arrow. */
    return c > ' ' && (c == bracket.alone || c == bracket.five) && (nameless == 0 || nameless == c);
}
static void decide(BOOL menu) {
    WCHAR first = waiting[0];
    for (size_t i = 0; i < wait_len; i++) add_text(menu && waiting[i] == first ? MENU : waiting[i], add_raw);
    SecureZeroMemory(waiting, sizeof waiting);
    wait_len = 0;
}
static void add_key(const KEY_EVENT_RECORD *k) {
    WCHAR c = k->uChar.UnicodeChar;
    BOOL unsure = !k->wVirtualKeyCode && may_be_menu(c);
    /* All of a sequence counts as its first character does. */
    if (!k->wVirtualKeyCode) nameless = nameless && nameless != c ? 0xFFFF : c ? c : 0xFFFF;
    if (wait_len == 0 && !unsure) { add_text(is_menu(k) ? MENU : c, add_raw); return; }
    if (wait_len == 0) { wait_since = GetTickCount64(); ctrl_up = FALSE; }
    waiting[wait_len++] = is_menu(k) ? MENU : c;
    if (wait_len == sizeof waiting / sizeof *waiting) decide(FALSE);
}
/* Every record with a key, before what it types. */
static void look_at(const KEY_EVENT_RECORD *k) {
    WORD key = k->wVirtualKeyCode;
    if (!key) return;
    nameless = 0;
    modifiers = k->dwControlKeyState;
    if (key == VK_CONTROL && k->bKeyDown) find_bracket();
    if (wait_len == 0 || k->bKeyDown) return;
    WCHAR c = waiting[0];
    if (key == VK_CONTROL) ctrl_up = TRUE;
    else if (c == BACKSLASH) {
        if (key == bracket.key) decide(TRUE);
        else if (key == '4' || character(key, CTRL) == BACKSLASH) decide(FALSE);
    /* A paste with Ctrl-V begins while Ctrl is down, but its characters come up without it. */
    } else if (key == (c == bracket.alone ? bracket.key : '5')) decide(ctrl_up || only_ctrl(modifiers));
}
/* How long to wait for the key to come up. Whoever holds it longer gets the menu, which does no harm. */
static DWORD wait_ends(void) {
    ULONGLONG gone = GetTickCount64() - wait_since;
    if (wait_len > 0 && gone < LONGEST_WAIT) return (DWORD)(LONGEST_WAIT - gone);
    if (wait_len > 0) { decide(TRUE); rouse(); }
    return INFINITE;
}
/* What this record types. Alt with digits on the number pad gives its character when Alt is let go. */
static BOOL types(const KEY_EVENT_RECORD *k) {
    if (!k->bKeyDown) return k->wVirtualKeyCode == VK_MENU && k->uChar.UnicodeChar != 0;
    if (k->uChar.UnicodeChar != 0) return TRUE;
    if (raw && is_menu(k)) return TRUE;
    /* Ctrl-Space sends a 0. The console says that with the key that this keyboard has for it, which is mostly the 2. Other keys without a
       character are Shift and the like. */
    return raw && (k->wVirtualKeyCode == 0 || ((k->dwControlKeyState & (LEFT_CTRL_PRESSED | RIGHT_CTRL_PRESSED)) && (k->wVirtualKeyCode == VK_SPACE || k->wVirtualKeyCode == LOBYTE(VkKeyScanW(0)))));
}
/* How many of the records that wait are for this line: those up to a key that may end it. Taking each on its own needs two or three questions to the
   console for every key, and a pasted line of a thousand letters took two seconds. */
static DWORD of_this_line(INPUT_RECORD *all, DWORD most) {
    DWORD n = 0;
    if (!PeekConsoleInputW(keyboard, all, most, &n)) return 0;
    for (DWORD at = 0; at < n; at++) {
        const KEY_EVENT_RECORD *k = &all[at].Event.KeyEvent;
        WCHAR c = k->uChar.UnicodeChar;
        if (all[at].EventType == KEY_EVENT && types(k) && (c == '\r' || c == '\n' || c == 0x1a || c == 4)) return at + 1;
    }
    return n;
}
static DWORD WINAPI read_keys(void *arg) {
    HANDLE both[2] = {told, keyboard};
    static INPUT_RECORD all[512];
    (void)arg;
    EnterCriticalSection(&lock);
    for (;;) {
        /* A line is read only when somebody wants one: what comes after it may be for another program. */
        BOOL reads = raw ? typed.len < ROOM / 2 : wanted && typed.len == 0 && typed.over == 0;
        DWORD ms = wait_ends();
        LeaveCriticalSection(&lock);
        WaitForMultipleObjects(reads ? 2 : 1, both, FALSE, ms);
        EnterCriticalSection(&lock);
        for (;;) {
            DWORD n = 0;
            reads = raw ? typed.len < ROOM / 2 : wanted && typed.len == 0 && typed.over == 0;
            if (!reads) break;
            /* What follows a line stays where it is. */
            if (!raw) n = of_this_line(all, 512);
            else if (!GetNumberOfConsoleInputEvents(keyboard, &n)) n = 0;
            if (n == 0 || !ReadConsoleInputW(keyboard, all, n < 512 ? n : 512, &n)) break;
            for (DWORD at = 0; at < n; at++) {
                const KEY_EVENT_RECORD *k = &all[at].Event.KeyEvent;
                if (all[at].EventType == WINDOW_BUFFER_SIZE_EVENT) rouse();
                if (all[at].EventType == FOCUS_EVENT) modifiers = 0;
                if (all[at].EventType != KEY_EVENT) continue;
                if (raw) look_at(k);
                if (!types(k)) continue;
                for (int i = k->wRepeatCount > 1 ? k->wRepeatCount : 1; i > 0; i--) {
                    if (raw) add_key(k);
                    else if (edit_line(k->uChar.UnicodeChar)) { wanted = FALSE; break; }
                }
            }
        }
        SecureZeroMemory(all, sizeof all);
        if (typed.len > 0 || typed.over) rouse();
    }
}
static struct flow *the_screen(void) {
    if (screen) return screen;
    HANDLE h = CreateFileW(L"CONOUT$", GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
    if (h == INVALID_HANDLE_VALUE) return NULL;
    if (!GetConsoleMode(h, &screen_was)) { CloseHandle(h); return NULL; }
    screen = new_flow(h);
    screen->screen = screen->started = TRUE;
    screen->most = 16384; /* A console is slow, and whoever ends bssh should not have to see all that is waiting here. */
    run(write_all, screen);
    /* Colours and the like, whoever they come from. */
    screen_changed = SetConsoleMode(h, screen_was | ENABLE_PROCESSED_OUTPUT | ENABLE_VIRTUAL_TERMINAL_PROCESSING);
    return screen;
}
static BOOL the_keyboard(void) {
    if (keyboard != INVALID_HANDLE_VALUE) return TRUE;
    HANDLE h = CreateFileW(L"CONIN$", GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
    if (h == INVALID_HANDLE_VALUE) return FALSE;
    set_up(&typed, NULL);
    typed.started = TRUE;
    told = CreateEventW(NULL, FALSE, FALSE, NULL);
    keyboard = h;
    run(read_keys, NULL);
    return TRUE;
}
/* What was on the screen comes back, and what a question or the picture beside the panel (client/panel) has shown is gone. */
static volatile LONG covered, canvas;
/* What bssh says while its picture stands would be written into the picture. It waits here until the session shows it in the shell's
   part, or until the picture goes. */
static char aside[16384];
static size_t aside_len;
static void uncover(void) {
    DWORD n;
    if (InterlockedExchange(&canvas, 0) && screen) {
        WriteConsoleW(screen->file, L"\x1b[?2026l\x1b[?1002l\x1b[?1003l\x1b[?1006l\x1b[0m\x1b[?25h\x1b[?1049l", 50, &n, NULL);
        /* Nobody will show it any more. */
        static wchar_t said[sizeof aside];
        int k = aside_len > 0 ? MultiByteToWideChar(CP_UTF8, 0, aside, (int)aside_len, said, (int)(sizeof said / sizeof *said)) : 0;
        if (k > 0) WriteConsoleW(screen->file, said, (DWORD)k, &n, NULL);
        aside_len = 0;
    }
    if (InterlockedExchange(&covered, 0) && screen) WriteConsoleW(screen->file, L"\x1b[?1049l", 8, &n, NULL);
}
static int asides_wait;
void bssh_os_canvas(int32_t on) { InterlockedExchange(&canvas, on != 0); asides_wait = on == 1; }
int32_t bssh_os_is_terminal(int32_t fd);
int64_t bssh_os_aside(int32_t fd, const uint8_t *text, size_t n) {
    if (!canvas || !asides_wait || !bssh_os_is_terminal(fd)) return FAILED;
    if (n > sizeof aside - aside_len) n = sizeof aside - aside_len;
    memcpy(aside + aside_len, text, n);
    aside_len += n;
    return 0;
}
int64_t bssh_os_asides(uint8_t *out, size_t n) {
    size_t k = aside_len < n ? aside_len : n;
    memcpy(out, aside, k);
    memmove(aside, aside + k, aside_len - k);
    aside_len -= k;
    return (int64_t)k;
}
/* What was selected beside the panel goes to the clipboard of Windows itself: a console without a terminal around it knows no `OSC 52`. */
int64_t bssh_os_copy(const uint8_t *text, size_t n) {
    if (n > INT_MAX) return FAILED;
    int wide = n == 0 ? 0 : MultiByteToWideChar(CP_UTF8, 0, (const char *)text, (int)n, NULL, 0);
    if (n > 0 && wide <= 0) return FAILED;
    HGLOBAL h = GlobalAlloc(GMEM_MOVEABLE, ((size_t)wide + 1) * sizeof(wchar_t));
    if (!h) return FAILED;
    wchar_t *w = GlobalLock(h);
    if (!w) { GlobalFree(h); return FAILED; }
    if (wide > 0) MultiByteToWideChar(CP_UTF8, 0, (const char *)text, (int)n, w, wide);
    w[wide] = 0;
    GlobalUnlock(h);
    /* Another program may have it open for a moment. */
    BOOL open = FALSE;
    for (int i = 0; i < 5 && !(open = OpenClipboard(NULL)); i++) Sleep(10);
    if (!open) { GlobalFree(h); return FAILED; }
    EmptyClipboard();
    /* From here on the memory is the clipboard's. */
    BOOL good = SetClipboardData(CF_UNICODETEXT, h) != NULL;
    if (!good) GlobalFree(h);
    CloseClipboard();
    return good ? 0 : FAILED;
}
/* The text that the clipboard has, as UTF-8: its length, 0 if it has none, or FAILED if it is longer than `out`. */
int64_t bssh_os_pasted(uint8_t *out, size_t n) {
    int64_t r = 0;
    if (!IsClipboardFormatAvailable(CF_UNICODETEXT) || !OpenClipboard(NULL)) return 0;
    HANDLE h = GetClipboardData(CF_UNICODETEXT);
    const wchar_t *w = h ? GlobalLock(h) : NULL;
    if (w) {
        int need = WideCharToMultiByte(CP_UTF8, 0, w, -1, NULL, 0, NULL, NULL);
        if (need <= 1) r = 0;
        else if ((size_t)need - 1 > n || n > INT_MAX) r = FAILED;
        else {
            /* Without the zero at its end. */
            char *all = malloc((size_t)need);
            if (!all) r = FAILED;
            else {
                WideCharToMultiByte(CP_UTF8, 0, w, -1, all, need, NULL, NULL);
                memcpy(out, all, (size_t)need - 1);
                r = need - 1;
                free(all);
            }
        }
        GlobalUnlock(h);
    }
    CloseClipboard();
    return r;
}
int32_t bssh_os_cover(int32_t on) { return InterlockedExchange(&covered, on != 0); }
static BOOL WINAPI on_end(DWORD what) {
    if (catching) {
        EnterCriticalSection(&lock);
        ended = 1;
        rouse();
        LeaveCriticalSection(&lock);
        /* When this returns the program is gone at once. It gets the time that Windows gives it to end by itself. */
        if (what != CTRL_C_EVENT && what != CTRL_BREAK_EVENT) Sleep(4500);
        return TRUE;
    }
    uncover();
    put_back();
    return FALSE;
}
static LONG WINAPI on_crash(EXCEPTION_POINTERS *e) {
    (void)e;
    uncover();
    put_back();
    return EXCEPTION_CONTINUE_SEARCH;
}

int32_t bssh_os_is_terminal(int32_t fd) { return fd == TERMINAL ? others[0].in != NULL : fd >= 0 && fd < 3 && is_console(std_handle(fd)); }
int32_t bssh_os_sits_here(void) { return bssh_os_is_terminal(0) && bssh_os_is_terminal(1); }
int32_t bssh_os_open_terminal(void) {
    /* Without a window there is nobody who could see a question, though there may be a console. */
    if (!GetConsoleWindow() || !the_keyboard() || !the_screen()) return -1;
    others[0] = (struct place){&typed, screen};
    return TERMINAL;
}
int32_t bssh_os_output(int32_t fd) { return fd; }
static BOOL window_size(COORD *size) {
    CONSOLE_SCREEN_BUFFER_INFO i;
    if (!the_screen() || !GetConsoleScreenBufferInfo(screen->file, &i)) return FALSE;
    size->X = (SHORT)(i.srWindow.Right - i.srWindow.Left + 1);
    size->Y = (SHORT)(i.srWindow.Bottom - i.srWindow.Top + 1);
    return TRUE;
}
int32_t bssh_os_size(int32_t fd, uint32_t *out, size_t n) {
    COORD size;
    (void)fd;
    if (n != 4 || !window_size(&size)) return FAILED;
    out[0] = (uint32_t)size.X; out[1] = (uint32_t)size.Y; out[2] = out[3] = 0;
    return 0;
}
int32_t bssh_os_resized(void) {
    COORD size;
    if (!raw || !window_size(&size) || (size.X == last_size.X && size.Y == last_size.Y)) return 0;
    last_size = size;
    return 1;
}
/* RFC 4254 section 8. The console has no such settings; these are what its keys mean: Backspace sends 127, and text is UTF-8.
   IXON (38) is off: no console stops its output at Ctrl-S, so nobody here expects a shell to stand still after it until Ctrl-Q. */
int64_t bssh_os_modes(int32_t fd, uint8_t *out, size_t n) {
    static const uint8_t all[] = {128, 0, 0, 0x96, 0, 129, 0, 0, 0x96, 0, 3, 0, 0, 0, 127, 38, 0, 0, 0, 0, 42, 0, 0, 0, 1, 0};
    (void)fd;
    if (n < sizeof all) return FAILED;
    memcpy(out, all, sizeof all);
    return sizeof all;
}
int32_t bssh_os_raw(int32_t fd) {
    if (raw || !bssh_os_is_terminal(fd) || !the_keyboard() || !the_screen()) return FAILED;
    drain(screen, INFINITE);
    window_size(&last_size);
    EnterCriticalSection(&lock);
    /* Selecting with the mouse stays the window's business: quick edit is left as it is, and so are the mouse's own records. */
    BOOL good = GetConsoleMode(keyboard, &keyboard_was) &&
        SetConsoleMode(keyboard, (keyboard_was & ~(DWORD)(ENABLE_PROCESSED_INPUT | ENABLE_LINE_INPUT | ENABLE_ECHO_INPUT | ENABLE_MOUSE_INPUT)) | ENABLE_WINDOW_INPUT | ENABLE_VIRTUAL_TERMINAL_INPUT);
    if (good) {
        raw = TRUE;
        half = 0;
        /* A line feed goes down and not to the left: the server's terminal has done that already. */
        screen_raw = screen_was | ENABLE_PROCESSED_OUTPUT | ENABLE_WRAP_AT_EOL_OUTPUT | ENABLE_VIRTUAL_TERMINAL_PROCESSING | DISABLE_NEWLINE_AUTO_RETURN;
        if (SetConsoleMode(screen->file, screen_raw)) screen_changed = TRUE;
    }
    LeaveCriticalSection(&lock);
    SetEvent(told);
    return good ? 0 : FAILED;
}
int32_t bssh_os_quiet(int32_t fd) {
    if (raw || hidden || !bssh_os_is_terminal(fd)) return FAILED;
    EnterCriticalSection(&lock);
    hidden = TRUE;
    LeaveCriticalSection(&lock);
    return 0;
}
void bssh_os_restore(void) {
    if (!raw && !hidden) return;
    drain(screen, INFINITE);
    EnterCriticalSection(&lock);
    if (raw) {
        put_back();
        decide(FALSE);
        modifiers = 0;
        screen_changed = SetConsoleMode(screen->file, screen_was | ENABLE_PROCESSED_OUTPUT | ENABLE_VIRTUAL_TERMINAL_PROCESSING);
    }
    hidden = FALSE;
    wanted = FALSE;
    LeaveCriticalSection(&lock);
}
void bssh_os_forget_typed(int32_t fd) {
    (void)fd;
    if (keyboard == INVALID_HANDLE_VALUE) return;
    EnterCriticalSection(&lock);
    take_out(&typed, NULL, typed.len);
    SecureZeroMemory(waiting, sizeof waiting);
    wait_len = 0;
    line_len = 0;
    FlushConsoleInputBuffer(keyboard);
    LeaveCriticalSection(&lock);
}
/* Windows has nothing like Ctrl-Z in a shell. */
void bssh_os_suspend(void) {}

/* --- bytes --- */

static struct flow *reader(int32_t fd) {
    struct place *p = place_of(fd);
    if (!p) return NULL;
    if (fd == 0 && !p->in) {
        HANDLE h = std_handle(0);
        if (is_console(h) && the_keyboard()) p->in = &typed;
        else {
            p->in = new_flow(h);
            if (!h || h == INVALID_HANDLE_VALUE) { p->in->over = 1; p->in->started = TRUE; }
        }
    }
    if (p->in && !p->in->started) { p->in->started = TRUE; run(read_all, p->in); }
    return p->in;
}
static BOOL same(HANDLE a, HANDLE b) {
    typedef BOOL (WINAPI *compare)(HANDLE, HANDLE);
    compare f = (compare)(void *)GetProcAddress(GetModuleHandleW(L"kernelbase.dll"), "CompareObjectHandles");
    return a == b || (f && f(a, b));
}
static struct flow *writer(int32_t fd) {
    struct place *p = place_of(fd);
    if (!p) return NULL;
    if ((fd == 1 || fd == 2) && !p->out) {
        HANDLE h = std_handle(fd);
        struct place *other = &standard[3 - fd];
        if (is_console(h) && the_screen()) p->out = screen;
        else if (!h || h == INVALID_HANDLE_VALUE) { p->out = new_flow(NULL); p->out->over = GONE; p->out->started = TRUE; }
        /* With `2>&1` what is written first comes first. */
        else if (other->out && !other->out->screen && other->out->over == 0 && same(h, std_handle(3 - fd))) p->out = other->out;
        else p->out = new_flow(h);
    }
    if (p->out && !p->out->started) { p->out->started = TRUE; run(write_all, p->out); }
    return p->out;
}
int64_t bssh_os_read(int32_t fd, uint8_t *out, size_t n) {
    if (n == 0) return AGAIN;
    struct flow *f = reader(fd);
    if (!f) {
        if (place_of(fd) || fd < 0) return FAILED;
        int r = recv((SOCKET)fd, (char *)out, n > INT_MAX ? INT_MAX : (int)n, 0);
        return r >= 0 ? r : WSAGetLastError() == WSAEWOULDBLOCK ? AGAIN : FAILED;
    }
    EnterCriticalSection(&lock);
    int64_t r = f->len > 0 ? (int64_t)take_out(f, out, n) : f->over == 0 ? AGAIN : f->over == 1 ? 0 : f->over;
    if (f == &typed) {
        /* The end of a line at the keyboard is not the end of all of them. */
        if (r == 0) typed.over = 0;
        SetEvent(told);
    }
    WakeAllConditionVariable(&f->moved);
    LeaveCriticalSection(&lock);
    return r;
}
int64_t bssh_os_write(int32_t fd, const uint8_t *b, size_t n) {
    struct flow *f = writer(fd);
    if (!f) {
        if (place_of(fd) || fd < 0) return FAILED;
        int r = send((SOCKET)fd, (const char *)b, n > INT_MAX ? INT_MAX : (int)n, 0);
        int e = r < 0 ? WSAGetLastError() : 0;
        return r >= 0 ? r : e == WSAEWOULDBLOCK ? AGAIN : e == WSAECONNRESET || e == WSAECONNABORTED || e == WSAESHUTDOWN ? GONE : FAILED;
    }
    EnterCriticalSection(&lock);
    int64_t r = f->over ? f->over : (int64_t)put_in(f, b, n);
    if (r < 0) f->lost = GONE;
    WakeAllConditionVariable(&f->moved);
    LeaveCriticalSection(&lock);
    return r == 0 && n > 0 ? AGAIN : r;
}
int64_t bssh_os_landed(int32_t fd) {
    struct flow *f = writer(fd);
    drain(f, INFINITE);
    EnterCriticalSection(&lock);
    int64_t r = !f ? 0 : f->lost ? f->lost : f->len > 0 ? GONE : 0;
    LeaveCriticalSection(&lock);
    return r;
}
void bssh_os_shut(int32_t fd) { if (!place_of(fd)) shutdown((SOCKET)fd, SD_SEND); }
void bssh_os_end_output(int32_t fd) {
    struct flow *f = writer(fd);
    /* What stderr still has to say goes the same way. */
    if (!f || f->screen || same(std_handle(1), std_handle(2))) return;
    EnterCriticalSection(&lock);
    f->ends = TRUE;
    WakeAllConditionVariable(&f->moved);
    LeaveCriticalSection(&lock);
}
/* Under `lock`. The thread, if there is one, does the rest; one that writes first writes what it has. */
static void drop(struct flow *f) {
    if (!f) return;
    if (!f->started || f->over) { free_flow(f); return; }
    f->dropped = f->ends = TRUE;
    WakeAllConditionVariable(&f->moved);
}
void bssh_os_close(int32_t fd) {
    struct place *p = place_of(fd);
    if (fd < 3 || fd == TERMINAL) return;
    if (!p) { closesocket((SOCKET)fd); return; }
    EnterCriticalSection(&lock);
    if (p->in && p->in->file) CancelIoEx(p->in->file, NULL);
    drop(p->in);
    drop(p->out);
    *p = (struct place){0};
    LeaveCriticalSection(&lock);
}
void bssh_os_cut(int32_t fd) {
    struct linger none = {1, 0};
    if (fd < 3 || place_of(fd)) return;
    setsockopt((SOCKET)fd, SOL_SOCKET, SO_LINGER, (const char *)&none, sizeof none);
    closesocket((SOCKET)fd);
}
void bssh_os_finish(void) {
    for (int fd = 1; fd < 3; fd++) drain(standard[fd].out, INFINITE);
    for (int i = 1; i < 16; i++) if (!others[i].in) drain(others[i].out, INFINITE);
    EnterCriticalSection(&lock);
    put_back();
    LeaveCriticalSection(&lock);
}
/* A number for these two ways. */
static int32_t keep(struct flow *in, struct flow *out) {
    for (int i = 1; i < 16; i++) {
        if (others[i].in || others[i].out) continue;
        others[i] = (struct place){in, out};
        return FIRST + i;
    }
    abort();
}

/* --- waiting --- */

uint64_t bssh_os_now(void) {
    /* The time since the start with the time asleep, to 0.1 us. GetTickCount64 is the same clock, but moves in steps of 16 ms. */
    typedef void (WINAPI *clock)(ULONGLONG *);
    static clock f;
    ULONGLONG t;
    if (!f) f = (clock)(void *)GetProcAddress(GetModuleHandleW(L"kernelbase.dll"), "QueryInterruptTimePrecise");
    if (!f) return GetTickCount64();
    f(&t);
    return t / 10000;
}
/* What a descriptor of ours is ready for. Under `lock`. */
static int32_t ready(int32_t fd, int32_t events) {
    struct place *p = place_of(fd);
    int32_t r = 0;
    if ((events & 1) && p->in && (p->in->len > 0 || p->in->over)) r |= 1;
    if ((events & 2) && p->out && (p->out->len < p->out->most || p->out->over)) r |= 2;
    return r;
}
void bssh_os_poll(const int32_t *fds, size_t n, int32_t *events, size_t ne, int32_t ms) {
    static WSAPOLLFD *p;
    static size_t room;
    char bin[64];
    if (n + 1 > room) {
        WSAPOLLFD *more = realloc(p, (n + 64) * sizeof *p);
        if (more) { p = more; room = n + 64; }
    }
    if (n + 1 > room || ne != n) { put_back(); abort(); }
    for (size_t i = 0; i < n; i++) if (place_of(fds[i])) {
        if (events[i] & 1) reader(fds[i]);
        if (events[i] & 2) writer(fds[i]);
    }
    /* Its time stands still while the computer sleeps. Usually Windows says when that is over, see bssh_os_watch_network. */
    if (ms < 0 || ms > 5000) ms = 5000;
    /* Without the socket that wakes it up it has to look by itself. */
    if (wake == INVALID_SOCKET && ms > 20) ms = 20;
    EnterCriticalSection(&lock);
    for (size_t i = 0; i < n; i++) {
        BOOL ours = place_of(fds[i]) != NULL;
        p[i].fd = events[i] && fds[i] >= 0 && !ours ? (SOCKET)fds[i] : INVALID_SOCKET;
        p[i].events = (short)((events[i] & 1 ? POLLIN : 0) | (events[i] & 2 ? POLLOUT : 0));
        p[i].revents = 0;
        if (!ours) continue;
        if (events[i] & 1 && place_of(fds[i])->in == &typed && !raw && !wanted) { wanted = TRUE; SetEvent(told); }
        if (ready(fds[i], events[i])) ms = 0;
    }
    if (stirred) ms = 0;
    waits = TRUE;
    LeaveCriticalSection(&lock);
    p[n] = (WSAPOLLFD){.fd = wake, .events = POLLIN};
    int got = 0;
    if (wake != INVALID_SOCKET || n > 0) got = WSAPoll(p, (ULONG)n + 1, ms);
    /* With nothing to wait for it fails at once. */
    if (got < 0 && ms > 0) Sleep((DWORD)(ms > 20 ? 20 : ms));
    EnterCriticalSection(&lock);
    waits = stirred = FALSE;
    if (wake != INVALID_SOCKET) while (recv(wake, bin, sizeof bin, 0) > 0) {}
    for (size_t i = 0; i < n; i++) {
        if (place_of(fds[i])) { events[i] = events[i] ? ready(fds[i], events[i]) : 0; continue; }
        short r = got > 0 ? p[i].revents : 0;
        events[i] &= (r & ~POLLOUT ? 1 : 0) | (r & ~POLLIN ? 2 : 0);
    }
    LeaveCriticalSection(&lock);
}
void bssh_os_tune(int32_t fd) {
    int on = 1;
    setsockopt((SOCKET)fd, SOL_SOCKET, SO_KEEPALIVE, (const char *)&on, sizeof on);
    setsockopt((SOCKET)fd, IPPROTO_TCP, TCP_NODELAY, (const char *)&on, sizeof on);
}

/* --- the program and its user --- */

void bssh_os_start(void) {
    WSADATA data;
    struct sockaddr_in a = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    int n = sizeof a;
    u_long on = 1;
    InitializeCriticalSection(&lock);
    /* No picture of the memory goes to a file or to Microsoft when the program crashes. */
    SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX);
    WerSetFlags(WER_FAULT_REPORTING_FLAG_NOHEAP);
    /* `abort` would tell Windows of a crash in a way that no handler can stop. */
    _set_abort_behavior(0, _WRITE_ABORT_MSG | _CALL_REPORTFAULT);
    /* libcrypto locks 1 MiB of memory for private numbers, and Windows allows no more than the smallest working set. */
    SetProcessWorkingSetSize(GetCurrentProcess(), 8 << 20, 64 << 20);
    SetUnhandledExceptionFilter(on_crash);
    SetConsoleCtrlHandler(on_end, TRUE);
    if (WSAStartup(MAKEWORD(2, 2), &data) != 0) return;
    /* A socket that is connected to itself, so nobody else can send to it. */
    wake = WSASocketW(AF_INET, SOCK_DGRAM, IPPROTO_UDP, NULL, 0, WSA_FLAG_OVERLAPPED | WSA_FLAG_NO_HANDLE_INHERIT);
    if (bind(wake, (struct sockaddr *)&a, sizeof a) != 0 || getsockname(wake, (struct sockaddr *)&a, &n) != 0 || connect(wake, (struct sockaddr *)&a, sizeof a) != 0) {
        closesocket(wake);
        wake = INVALID_SOCKET;
    } else ioctlsocket(wake, FIONBIO, &on);
}
void bssh_os_catch(void) { catching = 1; }
int32_t bssh_os_ended(void) { return ended; }

static BOOL me(TOKEN_INFORMATION_CLASS what, void *out, DWORD n) {
    HANDLE token;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) return FALSE;
    BOOL good = GetTokenInformation(token, what, out, n, &n);
    CloseHandle(token);
    return good;
}
/* The last number of the user's SID. It is never 0. */
uint32_t bssh_os_uid(void) {
    union { TOKEN_USER user; uint8_t room[256]; } t;
    return me(TokenUser, &t, sizeof t) ? *GetSidSubAuthority(t.user.User.Sid, (DWORD)(*GetSidSubAuthorityCount(t.user.User.Sid) - 1)) : 1;
}
/* As UTF-8 with `/`, or below zero. */
static int64_t narrow(const WCHAR *w, uint8_t *out, size_t n) {
    int len = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, w, -1, (char *)out, n > INT_MAX ? INT_MAX : (int)n, NULL, NULL);
    if (len <= 1) return FAILED;
    for (int i = 0; i < len; i++) if (out[i] == '\\') out[i] = '/';
    return len - 1;
}
int64_t bssh_os_account(int32_t what, uint8_t *out, size_t n) {
    WCHAR w[1024];
    DWORD len = 1024;
    HANDLE token;
    if (what == 0) return GetUserNameW(w, &len) ? narrow(w, out, n) : MISSING;
    if (what == 2) return GetAllUsersProfileDirectoryW(w, &len) ? narrow(w, out, n) : MISSING;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) return MISSING;
    BOOL good = GetUserProfileDirectoryW(token, w, &len);
    CloseHandle(token);
    return good ? narrow(w, out, n) : MISSING;
}

/* --- files --- */

static int32_t missing(void) {
    DWORD e = GetLastError();
    return e == ERROR_FILE_NOT_FOUND || e == ERROR_PATH_NOT_FOUND || e == ERROR_INVALID_NAME || e == ERROR_BAD_PATHNAME || e == ERROR_NOT_READY ? MISSING : FAILED;
}
static HANDLE open_file(const uint8_t *path, size_t n, DWORD access, DWORD how, DWORD flags) {
    WCHAR *w = malloc(32768 * sizeof *w);
    HANDLE f = INVALID_HANDLE_VALUE;
    SetLastError(ERROR_INVALID_NAME);
    if (w && bssh_file_wide(path, n, w, 32768)) {
        f = CreateFileW(w, access, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL, how, flags | SECURITY_SQOS_PRESENT | SECURITY_ANONYMOUS, NULL);
    }
    DWORD e = GetLastError();
    free(w);
    SetLastError(e);
    return f;
}
/* A plain file of this user's that nobody else may write to, and no link to one. */
static HANDLE open_own(const uint8_t *path, size_t n, DWORD access, DWORD how, int32_t *why) {
    BY_HANDLE_FILE_INFORMATION about;
    HANDLE f = open_file(path, n, access, how, FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS);
    *why = f == INVALID_HANDLE_VALUE && missing() == MISSING ? MISSING : INSECURE;
    if (f == INVALID_HANDLE_VALUE) return f;
    if (GetFileType(f) == FILE_TYPE_DISK && GetFileInformationByHandle(f, &about) &&
        (about.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)) == 0 && bssh_file_acl(f, THEY_READ) == 0) return f;
    CloseHandle(f);
    return INVALID_HANDLE_VALUE;
}
int64_t bssh_os_read_file(const uint8_t *path, size_t pn, int32_t checked, uint8_t *out, size_t n) {
    BY_HANDLE_FILE_INFORMATION about;
    int32_t why = 0;
    size_t at = 0;
    HANDLE f = checked == 2 ? open_own(path, pn, GENERIC_READ, OPEN_EXISTING, &why) : open_file(path, pn, GENERIC_READ, OPEN_EXISTING, 0);
    if (f == INVALID_HANDLE_VALUE) return checked == 2 ? why : missing();
    /* Of the devices only NUL is empty and never waits. */
    if (GetFileType(f) != FILE_TYPE_DISK) { DWORD mode; BOOL nul = GetFileType(f) == FILE_TYPE_CHAR && !GetConsoleMode(f, &mode); CloseHandle(f); return nul ? 0 : FAILED; }
    if (!GetFileInformationByHandle(f, &about) || (about.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)) { CloseHandle(f); return FAILED; }
    if (checked == 1 && bssh_file_acl(f, THEY_READ) != 0) { CloseHandle(f); return INSECURE; }
    while (at < n) {
        DWORD got = 0;
        if (!ReadFile(f, out + at, n - at > 1 << 30 ? 1 << 30 : (DWORD)(n - at), &got, NULL)) { CloseHandle(f); return FAILED; }
        if (got == 0) break;
        at += got;
    }
    CloseHandle(f);
    return (int64_t)at;
}
int64_t bssh_os_own_directory(const uint8_t *path, size_t pn, uint8_t *out, size_t n) {
    BY_HANDLE_FILE_INFORMATION about;
    WCHAR w[4096];
    HANDLE f = open_file(path, pn, GENERIC_READ, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS);
    if (f == INVALID_HANDLE_VALUE) return MISSING;
    int64_t r = FAILED;
    DWORD len = GetFinalPathNameByHandleW(f, w, 4096, VOLUME_NAME_DOS);
    if (GetFileInformationByHandle(f, &about) && (about.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) && len > 0 && len < 4096) {
        /* \\?\C:\x or \\?\UNC\computer\x */
        WCHAR *start = w;
        if (wcsncmp(w, L"\\\\?\\UNC\\", 8) == 0) { start = w + 6; *start = L'\\'; }
        else if (wcsncmp(w, L"\\\\?\\", 4) == 0) start = w + 4;
        r = bssh_file_acl(f, THEY_READ) == 0 ? narrow(start, out, n) : INSECURE;
    }
    CloseHandle(f);
    return r;
}
int64_t bssh_os_append(const uint8_t *path, size_t pn, const uint8_t *text, size_t n, int32_t own) {
    int32_t why;
    DWORD access = FILE_GENERIC_READ | FILE_APPEND_DATA, done = 0;
    /* Locks hold back everybody's reading, so this one is far behind the end. Other copies of bssh wait there. */
    OVERLAPPED behind = {.OffsetHigh = 0x7fffffff}, last = {0};
    LARGE_INTEGER end;
    if (n == 0) return FAILED;
    HANDLE f = own ? open_own(path, pn, access, OPEN_ALWAYS, &why) : open_file(path, pn, access, OPEN_ALWAYS, 0);
    if (f == INVALID_HANDLE_VALUE) return FAILED;
    BOOL locked = LockFileEx(f, LOCKFILE_EXCLUSIVE_LOCK, 0, 1, 0, &behind);
    uint8_t before = '\n', *all = malloc(n + 2);
    size_t at = 0;
    if (GetFileSizeEx(f, &end) && end.QuadPart > 0) {
        last.Offset = (DWORD)(end.QuadPart - 1);
        last.OffsetHigh = (DWORD)((end.QuadPart - 1) >> 32);
        if (!ReadFile(f, &before, 1, &done, &last)) before = '\n';
    }
    BOOL good = all != NULL;
    if (good) {
        if (before != '\n') all[at++] = '\n';
        memcpy(all + at, text, n);
        at += n;
        all[at++] = '\n';
        /* One write at the end never tears a line. */
        good = WriteFile(f, all, (DWORD)at, &done, NULL) && done == at;
    }
    free(all);
    if (locked) UnlockFileEx(f, 0, 1, 0, &behind);
    CloseHandle(f);
    return good ? 0 : FAILED;
}
/* Only this user and the system, as Microsoft's ssh-keygen has it, and nothing of what the directory hands down. */
static PSECURITY_DESCRIPTOR for_me_alone(void) {
    union { TOKEN_USER user; uint8_t room[256]; } me;
    WCHAR *sid = NULL, rule[600];
    HANDLE token;
    DWORD n;
    PSECURITY_DESCRIPTOR d = NULL;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) return NULL;
    BOOL known = GetTokenInformation(token, TokenUser, &me, sizeof me, &n) && ConvertSidToStringSidW(me.user.User.Sid, &sid);
    CloseHandle(token);
    if (!known) return NULL;
    swprintf(rule, 600, L"O:%lsD:P(A;;FA;;;%ls)(A;;FA;;;SY)(A;;FA;;;BA)", sid, sid);
    LocalFree(sid);
    return ConvertStringSecurityDescriptorToSecurityDescriptorW(rule, SDDL_REVISION_1, &d, NULL) ? d : NULL;
}
int64_t bssh_os_create_private(const uint8_t *path, size_t pn, const uint8_t *b, size_t n) {
    WCHAR *w = malloc(32768 * sizeof *w);
    SECURITY_ATTRIBUTES rule = {sizeof rule, for_me_alone(), FALSE};
    int64_t r = FAILED;
    DWORD done = 0;
    if (w && rule.lpSecurityDescriptor && bssh_file_wide(path, pn, w, 32768)) {
        HANDLE f = CreateFileW(w, GENERIC_WRITE, 0, &rule, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, NULL);
        if (f != INVALID_HANDLE_VALUE) {
            if (WriteFile(f, b, (DWORD)n, &done, NULL) && done == n && FlushFileBuffers(f)) r = 0;
            CloseHandle(f);
            if (r != 0) DeleteFileW(w);
        } else if (GetLastError() == ERROR_FILE_EXISTS) r = EXISTS;
    }
    LocalFree(rule.lpSecurityDescriptor);
    free(w);
    return r;
}
int32_t bssh_os_open_log(const uint8_t *path, size_t pn) {
    HANDLE f = open_file(path, pn, FILE_APPEND_DATA, OPEN_ALWAYS, 0);
    return f == INVALID_HANDLE_VALUE ? -1 : keep(NULL, new_flow(f));
}

/* --- the agent, names, and the network --- */

int32_t bssh_os_agent(const uint8_t *path, size_t n) {
    static const char pipe[] = "//./pipe/";
    /* Only a pipe of this computer: another one would learn who is asking. */
    for (size_t i = 0; i < sizeof pipe - 1; i++) if (i >= n || (path[i] == '\\' ? '/' : path[i] | (path[i] >= 'A' && path[i] <= 'Z' ? 32 : 0)) != (uint8_t)pipe[i]) return MISSING;
    HANDLE h = INVALID_HANDLE_VALUE;
    for (int tries = 0; tries < 20 && h == INVALID_HANDLE_VALUE; tries++) {
        /* The agent may learn who this is, but not act as this user. */
        WCHAR w[1024];
        if (!bssh_file_wide(path, n, w, 1024)) return MISSING;
        h = CreateFileW(w, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION, NULL);
        if (h == INVALID_HANDLE_VALUE && GetLastError() != ERROR_PIPE_BUSY) return MISSING;
        if (h == INVALID_HANDLE_VALUE) Sleep(50);
    }
    if (h == INVALID_HANDLE_VALUE) return FAILED;
    HANDLE twin, self = GetCurrentProcess();
    /* Who else may talk to it does not matter; who made it does. */
    if (GetFileType(h) != FILE_TYPE_PIPE || bssh_file_acl(h, ANYBODY) != 0) { CloseHandle(h); return INSECURE; }
    if (!DuplicateHandle(self, h, self, &twin, 0, FALSE, DUPLICATE_SAME_ACCESS)) { CloseHandle(h); return FAILED; }
    return keep(new_flow(h), new_flow(twin));
}
int32_t bssh_os_display(const uint8_t *path, size_t n, int32_t abstract) { (void)path, (void)n, (void)abstract; return MISSING; }
int32_t bssh_os_local_server(const uint8_t *path, size_t pn, uint8_t *out, size_t n) {
    (void)path, (void)pn, (void)out, (void)n;
    return MISSING;
}

/* --- bssh-ksm, the program that talks to Keeper --- */

static HANDLE helper, helper_job;
DWORD bssh_os_own_path(WCHAR *w, DWORD room);

/* Whether somebody else may write to it. */
static BOOL is_open(const WCHAR *file) {
    HANDLE f = CreateFileW(file, READ_CONTROL, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL, OPEN_EXISTING, 0, NULL);
    if (f == INVALID_HANDLE_VALUE) return TRUE;
    BOOL r = bssh_file_acl(f, THEY_READ) != 0;
    CloseHandle(f);
    return r;
}
/* Opens it so that nobody can write to it, rename it or put another one into its place until it runs, and looks at what is open. `file` becomes
   the name of just that, without any links in the directories. A link itself would lead to a file that was not meant. */
static HANDLE hold_helper(WCHAR *file, DWORD room, const WCHAR *own, int32_t *why) {
    BY_HANDLE_FILE_INFORMATION about;
    HANDLE f = INVALID_HANDLE_VALUE;
    for (int tries = 0; tries < 20; tries++) {
        f = CreateFileW(file, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, NULL);
        /* Whoever has just written it may still look at it, as a virus scanner does. */
        if (f != INVALID_HANDLE_VALUE || GetLastError() != ERROR_SHARING_VIOLATION) break;
        Sleep(50);
    }
    if (f == INVALID_HANDLE_VALUE) { *why = GetLastError() == ERROR_FILE_NOT_FOUND || GetLastError() == ERROR_PATH_NOT_FOUND ? MISSING : FAILED; return f; }
    /* It gets secrets, so nobody may change it who cannot change bssh itself. */
    BOOL good = GetFileInformationByHandle(f, &about) && !(about.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)) && (bssh_file_acl(f, THEY_READ) == 0 || is_open(own));
    WCHAR *name = malloc(room * sizeof *name);
    DWORD n = good && name ? GetFinalPathNameByHandleW(f, name, room, VOLUME_NAME_DOS) : 0;
    /* \\?\C:\x is C:\x, except that it may be longer. What has another form, as on a server, keeps its name. */
    if (n > 6 && n < room && wcsncmp(name, L"\\\\?\\", 4) == 0 && name[5] == L':') memcpy(file, n < MAX_PATH ? name + 4 : name, (n < MAX_PATH ? n - 3 : n + 1) * sizeof *name);
    free(name);
    if (good) return f;
    CloseHandle(f);
    *why = INSECURE;
    return INVALID_HANDLE_VALUE;
}
/* Suspended, with these three handles and no others, and nothing in its environment but where Windows is. */
static BOOL start_helper(const WCHAR *file, HANDLE in, HANDLE out, HANDLE none, PROCESS_INFORMATION *child) {
    STARTUPINFOEXW how = {.StartupInfo = {.cb = sizeof how, .dwFlags = STARTF_USESTDHANDLES, .hStdInput = in, .hStdOutput = out, .hStdError = none}};
    HANDLE these[] = {in, out, none};
    WCHAR line[MAX_PATH + 4], env[MAX_PATH + 32] = {0}, windows[MAX_PATH], system[MAX_PATH];
    SIZE_T n = 0;
    UINT len = GetWindowsDirectoryW(windows, MAX_PATH), sys = GetSystemDirectoryW(system, MAX_PATH);
    if (len == 0 || len >= MAX_PATH || sys == 0 || sys >= MAX_PATH) return FALSE;
    swprintf(line, MAX_PATH + 4, L"bssh-ksm");
    /* Two zeros at the end: the array has them already. */
    swprintf(env, MAX_PATH + 30, L"SystemRoot=%ls", windows);
    InitializeProcThreadAttributeList(NULL, 1, 0, &n);
    how.lpAttributeList = malloc(n);
    if (!how.lpAttributeList || !InitializeProcThreadAttributeList(how.lpAttributeList, 1, 0, &n)) { free(how.lpAttributeList); return FALSE; }
    BOOL good = UpdateProcThreadAttribute(how.lpAttributeList, 0, PROC_THREAD_ATTRIBUTE_HANDLE_LIST, these, sizeof these, NULL, NULL) &&
        CreateProcessW(file, line, NULL, NULL, TRUE, CREATE_SUSPENDED | CREATE_NO_WINDOW | CREATE_UNICODE_ENVIRONMENT | EXTENDED_STARTUPINFO_PRESENT, env, system, &how.StartupInfo, child);
    DeleteProcThreadAttributeList(how.lpAttributeList);
    free(how.lpAttributeList);
    return good;
}
int32_t bssh_os_helper_start(void) {
    /* Everything of the program ends when bssh does, however that happens, and it starts no others. */
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION limit = {.BasicLimitInformation = {.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE | JOB_OBJECT_LIMIT_ACTIVE_PROCESS | JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION, .ActiveProcessLimit = 1}};
    SECURITY_ATTRIBUTES hand_down = {sizeof hand_down, NULL, TRUE};
    PROCESS_INFORMATION child = {0};
    HANDLE in[2] = {0}, out[2] = {0}, none, held;
    int32_t r = FAILED, why;
    if (helper) return FAILED;
    WCHAR *own = malloc(32768 * sizeof *own), *file = malloc(32768 * sizeof *file), *end;
    /* That of an installed bssh lies beside this very version, also when `bin` leads to a newer one by now (install.c). */
    DWORD n = own ? bssh_os_own_path(own, 32768) : 0;
    if (!file || n == 0 || n >= 32000 || !(end = wcsrchr(own, L'\\'))) { free(own); free(file); return MISSING; }
    /* Only the one beside this program, wherever that was started from. */
    swprintf(file, 32768, L"%.*ls\\bssh-ksm.exe", (int)(end - own), own);
    held = hold_helper(file, 32768, own, &why);
    if (held == INVALID_HANDLE_VALUE) { free(own); free(file); return why; }
    none = CreateFileW(L"NUL", GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, &hand_down, OPEN_EXISTING, 0, NULL);
    helper_job = CreateJobObjectW(NULL, NULL);
    if (none != INVALID_HANDLE_VALUE && helper_job && SetInformationJobObject(helper_job, JobObjectExtendedLimitInformation, &limit, sizeof limit) &&
        CreatePipe(&in[0], &in[1], &hand_down, 65536) && CreatePipe(&out[0], &out[1], &hand_down, 65536) &&
        SetHandleInformation(in[1], HANDLE_FLAG_INHERIT, 0) && SetHandleInformation(out[0], HANDLE_FLAG_INHERIT, 0) && start_helper(file, in[0], out[1], none, &child)) {
        if (AssignProcessToJobObject(helper_job, child.hProcess) && ResumeThread(child.hThread) != (DWORD)-1) {
            r = keep(new_flow(out[0]), new_flow(in[1]));
            helper = child.hProcess;
        } else {
            TerminateProcess(child.hProcess, 1);
            CloseHandle(child.hProcess);
        }
        CloseHandle(child.hThread);
    }
    if (r < 0) {
        if (in[1]) CloseHandle(in[1]);
        if (out[0]) CloseHandle(out[0]);
        if (helper_job) CloseHandle(helper_job);
        helper_job = NULL;
    }
    if (in[0]) CloseHandle(in[0]);
    if (out[1]) CloseHandle(out[1]);
    if (none != INVALID_HANDLE_VALUE) CloseHandle(none);
    CloseHandle(held);
    free(own);
    free(file);
    return r;
}
int32_t bssh_os_helper_finish(int32_t fd) {
    DWORD code = 0;
    if (!helper) return FAILED;
    /* If it is about to end it may do that by itself, so that somebody hears how. */
    BOOL ended_itself = WaitForSingleObject(helper, 100) == WAIT_OBJECT_0;
    if (ended_itself) GetExitCodeProcess(helper, &code);
    else { TerminateJobObject(helper_job, 1); WaitForSingleObject(helper, 5000); }
    /* Now nothing can hold up the two threads that read and write. */
    bssh_os_close(fd);
    CloseHandle(helper);
    CloseHandle(helper_job);
    helper = helper_job = NULL;
    return ended_itself ? (int32_t)(code & 0x7fffffff) : 256 + 9;
}

struct question { struct flow *to; WCHAR host[1025]; };
static DWORD WINAPI answer(void *arg) {
    struct question *q = arg;
    ADDRINFOW want = {.ai_family = AF_UNSPEC, .ai_socktype = SOCK_STREAM}, *all = NULL;
    char text[4096], one[NI_MAXHOST];
    size_t at = 0;
    int e = GetAddrInfoW(q->host, NULL, &want, &all);
    if (e) at = (size_t)snprintf(text, sizeof text, "!%s\n", e == WSAHOST_NOT_FOUND || e == WSANO_DATA ? "No such host is known" : e == WSATRY_AGAIN ? "Temporary failure in name resolution" :
        e == WSANO_RECOVERY ? "The name server cannot answer" : "The name cannot be looked up");
    for (ADDRINFOW *a = all; a && at + sizeof one + 1 < sizeof text; a = a->ai_next) {
        if (getnameinfo(a->ai_addr, (socklen_t)a->ai_addrlen, one, sizeof one, NULL, 0, NI_NUMERICHOST) == 0) at += (size_t)snprintf(text + at, sizeof text - at, "%s\n", one);
    }
    if (all) FreeAddrInfoW(all);
    EnterCriticalSection(&lock);
    BOOL dropped = q->to->dropped;
    put_in(q->to, (const uint8_t *)text, at);
    q->to->over = 1;
    rouse();
    LeaveCriticalSection(&lock);
    if (dropped) free_flow(q->to);
    free(q);
    return 0;
}
int32_t bssh_os_look_up(const uint8_t *host, size_t n) {
    struct question *q = calloc(1, sizeof *q);
    if (!q || n == 0 || memchr(host, 0, n) || MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, (const char *)host, (int)n, q->host, 1024) <= 0) { free(q); return FAILED; }
    q->to = new_flow(NULL);
    q->to->started = TRUE;
    int32_t fd = keep(q->to, NULL);
    run(answer, q);
    return fd;
}

/* A sum over all addresses of this computer that can be used, in any order. `has`: whether `own` is among them. */
static uint64_t addresses(const struct sockaddr_storage *own, BOOL *has) {
    MIB_UNICASTIPADDRESS_TABLE *t;
    uint64_t sum = 0;
    *has = TRUE;
    if (GetUnicastIpAddressTable(AF_UNSPEC, &t) != NO_ERROR) return 0;
    *has = FALSE;
    const uint8_t *o4 = (const uint8_t *)&((const struct sockaddr_in *)own)->sin_addr, *o6 = (const uint8_t *)&((const struct sockaddr_in6 *)own)->sin6_addr;
    for (ULONG i = 0; i < t->NumEntries; i++) {
        const MIB_UNICASTIPADDRESS_ROW *r = &t->Table[i];
        if (r->DadState != IpDadStatePreferred && r->DadState != IpDadStateDeprecated) continue;
        BOOL v4 = r->Address.si_family == AF_INET;
        const uint8_t *b = v4 ? (const uint8_t *)&r->Address.Ipv4.sin_addr : (const uint8_t *)&r->Address.Ipv6.sin6_addr;
        size_t n = v4 ? 4 : 16;
        uint64_t h = 1469598103934665603u;
        for (size_t k = 0; k < n; k++) h = (h ^ b[k]) * 1099511628211u;
        sum += h;
        if (own->ss_family == r->Address.si_family && memcmp(b, v4 ? o4 : o6, n) == 0) *has = TRUE;
    }
    FreeMibTable(t);
    return sum;
}
static uint64_t network;
/* A new address, or the end of the computer's sleep. */
static void news(struct flow *f) {
    EnterCriticalSection(&lock);
    if (f->len == 0) put_in(f, (const uint8_t *)"!", 1);
    rouse();
    LeaveCriticalSection(&lock);
}
static void WINAPI on_address(void *f, MIB_UNICASTIPADDRESS_ROW *row, MIB_NOTIFICATION_TYPE what) { (void)row; (void)what; news(f); }
static ULONG CALLBACK on_power(void *f, ULONG what, void *more) { (void)what; (void)more; news(f); return 0; }
int32_t bssh_os_watch_network(void) {
    static struct flow *f;
    static DEVICE_NOTIFY_SUBSCRIBE_PARAMETERS power;
    struct sockaddr_storage none = {0};
    HPOWERNOTIFY sleeps;
    HANDLE h;
    BOOL has;
    network = addresses(&none, &has);
    if (!f) {
        f = new_flow(NULL);
        f->started = TRUE;
        power = (DEVICE_NOTIFY_SUBSCRIBE_PARAMETERS){on_power, f};
        PowerRegisterSuspendResumeNotification(DEVICE_NOTIFY_CALLBACK, &power, &sleeps);
        NotifyUnicastIpAddressChange(AF_UNSPEC, on_address, f, FALSE, &h);
    }
    return keep(f, NULL);
}
int32_t bssh_os_network_changed(int32_t fd, int32_t s) {
    struct sockaddr_storage own = {0};
    int n = sizeof own;
    BOOL has;
    EnterCriticalSection(&lock);
    take_out(place_of(fd)->in, NULL, ROOM);
    LeaveCriticalSection(&lock);
    BOOL known = s >= 0 && getsockname((SOCKET)s, (struct sockaddr *)&own, &n) == 0;
    uint64_t now = addresses(&own, &has);
    if (now == network) return 0;
    network = now;
    return known && !has ? 2 : 1;
}
#endif
