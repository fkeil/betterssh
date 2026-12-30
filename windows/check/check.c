/* What only the check needs from Windows: see check.blood. */
#include <winsock2.h>
#include <windows.h>
#include <werapi.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

/* 0xAA64 is Arm and 0x8664 is x64. `what` 0: this computer; 1: this program, which another one would only imitate. 2: the version of Windows. */
uint32_t bssh_check_machine(int32_t what) {
    typedef BOOL (WINAPI *ask)(HANDLE, USHORT *, USHORT *);
    typedef LONG (WINAPI *version)(OSVERSIONINFOW *);
    USHORT program = 0, computer = 0;
    OSVERSIONINFOW v = {.dwOSVersionInfoSize = sizeof v};
    ask f = (ask)(void *)GetProcAddress(GetModuleHandleW(L"kernel32.dll"), "IsWow64Process2");
    version g = (version)(void *)GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "RtlGetVersion");
    if (what == 2) return g && g(&v) == 0 ? v.dwBuildNumber : 0;
    if (what == 0) return f && f(GetCurrentProcess(), &program, &computer) ? computer : 0;
    const uint8_t *me = (const uint8_t *)GetModuleHandleW(NULL);
    return ((const IMAGE_NT_HEADERS *)(me + ((const IMAGE_DOS_HEADER *)me)->e_lfanew))->FileHeader.Machine;
}
/* ms: 0 since the start, 1 of them asleep. */
uint64_t bssh_check_time(int32_t what) {
    ULONGLONG awake = 0;
    QueryUnbiasedInterruptTime(&awake);
    ULONGLONG all = GetTickCount64();
    return what == 0 ? all : all > awake / 10000 ? all - awake / 10000 : 0;
}
int32_t bssh_check_no_dumps(void) {
    DWORD flags = 0;
    return WerGetFlags(GetCurrentProcess(), &flags) == S_OK && (flags & WER_FAULT_REPORTING_FLAG_NOHEAP) && (GetErrorMode() & SEM_NOGPFAULTERRORBOX);
}
int32_t bssh_check_port(int32_t fd) {
    struct sockaddr_in a;
    int n = sizeof a;
    return getsockname((SOCKET)fd, (struct sockaddr *)&a, &n) == 0 ? ntohs(a.sin_port) : -1;
}
/* The settings of the console, or -1. */
int64_t bssh_check_modes(void) {
    DWORD in = 0, out = 0;
    HANDLE i = CreateFileW(L"CONIN$", GENERIC_READ | GENERIC_WRITE, 3, NULL, OPEN_EXISTING, 0, NULL), o = CreateFileW(L"CONOUT$", GENERIC_READ | GENERIC_WRITE, 3, NULL, OPEN_EXISTING, 0, NULL);
    BOOL good = GetConsoleMode(i, &in) && GetConsoleMode(o, &out);
    CloseHandle(i);
    CloseHandle(o);
    return good ? (int64_t)in << 32 | out : -1;
}
/* Presses keys: characters, and the arrow up for U+2191. */
int32_t bssh_check_type(const uint8_t *text, size_t n) {
    WCHAR w[256];
    DWORD done = 0;
    INPUT_RECORD r[2] = {{.EventType = KEY_EVENT}, {.EventType = KEY_EVENT}};
    HANDLE h = CreateFileW(L"CONIN$", GENERIC_READ | GENERIC_WRITE, 3, NULL, OPEN_EXISTING, 0, NULL);
    int len = MultiByteToWideChar(CP_UTF8, 0, (const char *)text, (int)n, w, 256);
    BOOL good = h != INVALID_HANDLE_VALUE;
    for (int i = 0; good && i < len; i++) {
        SHORT key = VkKeyScanW(w[i]);
        BOOL up = w[i] == 0x2191, control = w[i] < 32 && w[i] != '\r' && w[i] != 8;
        for (int k = 0; k < 2; k++) {
            KEY_EVENT_RECORD *e = &r[k].Event.KeyEvent;
            e->bKeyDown = k == 0;
            e->wRepeatCount = 1;
            e->wVirtualKeyCode = up ? VK_UP : w[i] == 8 ? VK_BACK : key == -1 ? VK_PACKET : LOBYTE(key);
            e->wVirtualScanCode = (WORD)MapVirtualKeyW(e->wVirtualKeyCode, MAPVK_VK_TO_VSC);
            e->uChar.UnicodeChar = up ? 0 : w[i];
            e->dwControlKeyState = up ? ENHANCED_KEY : control ? LEFT_CTRL_PRESSED : key != -1 && (HIBYTE(key) & 1) ? SHIFT_PRESSED : 0;
        }
        good = WriteConsoleInputW(h, r, 2, &done) && done == 2;
    }
    CloseHandle(h);
    return good;
}

static HANDLE child;
/* Starts a program in this console, or with `in` and `out` as its files. */
int32_t bssh_check_start(const uint8_t *line, size_t n, const uint8_t *in, size_t inn, const uint8_t *out, size_t outn) {
    static WCHAR l[4096], i[1024], o[1024];
    SECURITY_ATTRIBUTES inherit = {sizeof inherit, NULL, TRUE};
    STARTUPINFOW s = {.cb = sizeof s};
    PROCESS_INFORMATION p;
    memset(l, 0, sizeof l); memset(i, 0, sizeof i); memset(o, 0, sizeof o);
    MultiByteToWideChar(CP_UTF8, 0, (const char *)line, (int)n, l, 4095);
    if (inn) {
        MultiByteToWideChar(CP_UTF8, 0, (const char *)in, (int)inn, i, 1023);
        MultiByteToWideChar(CP_UTF8, 0, (const char *)out, (int)outn, o, 1023);
        s.dwFlags = STARTF_USESTDHANDLES;
        s.hStdInput = CreateFileW(i, GENERIC_READ, 3, &inherit, OPEN_EXISTING, 0, NULL);
        s.hStdOutput = s.hStdError = CreateFileW(o, GENERIC_WRITE, 3, &inherit, CREATE_ALWAYS, 0, NULL);
    }
    BOOL good = CreateProcessW(NULL, l, NULL, NULL, inn != 0, 0, NULL, NULL, &s, &p);
    if (inn) { CloseHandle(s.hStdInput); CloseHandle(s.hStdOutput); }
    if (!good) return 0;
    CloseHandle(p.hThread);
    child = p.hProcess;
    return 1;
}
/* Its exit status, or -1 while it runs. After `ms` it is stopped: -2. */
int64_t bssh_check_ended(uint32_t ms, int32_t stop) {
    DWORD code = 0;
    if (WaitForSingleObject(child, ms) != WAIT_OBJECT_0) {
        if (!stop) return -1;
        TerminateProcess(child, 1);
        CloseHandle(child);
        return -2;
    }
    GetExitCodeProcess(child, &code);
    CloseHandle(child);
    return code;
}
