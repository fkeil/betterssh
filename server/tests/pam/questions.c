/* The server's side of PAM's questions, with a net process that answers wrongly. `questions MODULE.so DIRECTORY`; no root needed. */
#include "../../os/c/os.h"
#include <stdio.h>
#include <sys/wait.h>
#include <time.h>

int32_t bssh_pam_begin(const uint8_t *, size_t, const uint8_t *, size_t, const uint8_t *, size_t, const uint8_t *, size_t, int32_t, uint32_t, uint64_t);
int32_t bssh_pam_authenticate(const uint8_t *, size_t);
int32_t bssh_pam_open(void);
int32_t bssh_pam_is_for(const uint8_t *, size_t);
int64_t bssh_pam_environment(uint8_t *, size_t);
int64_t bssh_pam_texts(uint8_t *, size_t);
void bssh_pam_end(void);
int32_t bssh_os_pair(int32_t *, size_t);
int64_t bssh_os_send(int32_t, const uint8_t *, size_t, const int32_t *, size_t);

#define B(s) (const uint8_t *)(s), strlen(s)
enum { ASK = 8, ANSWERS = 4 };
static const char *module, *dir;
static int failed, count;

static uint64_t now(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (uint64_t)t.tv_sec * 1000 + (uint64_t)t.tv_nsec / 1000000;
}
/* One login in a process of its own; `answers` waits in the channel, `times` over. Returns whether it is let in. */
static int login(const char *what, const char *answers, size_t n, int times, int closed, char *asked, size_t *an) {
    char rule[4200];
    int fds[2];
    if (bssh_os_pair(fds, 2) != 0) exit(2);
    fflush(stdout);
    pid_t pid = fork();
    if (pid == 0) {
        close(fds[0]);
        snprintf(rule, sizeof rule, "%s/test", dir);
        FILE *f = fopen(rule, "w");
        if (!f) _exit(2);
        fprintf(f, "auth required %s %s\naccount required %s\nsession required %s\n", module, what, module, module);
        fclose(f);
        if (!bssh_pam_begin(B("test"), B("somebody"), B("127.0.0.1"), B(dir), fds[1], ASK << 8 | ANSWERS, now() + 300)) _exit(2);
        if (bssh_pam_authenticate(B("typed")) != 0) { bssh_pam_end(); exit(1); }
        uint8_t env[100];
        int64_t e = bssh_pam_is_for(B("somebody")) && !bssh_pam_is_for(B("somebod")) && bssh_pam_open() == 0 ? bssh_pam_environment(env, sizeof env) : 0;
        bssh_pam_end();
        exit(e == 20 && memcmp(env, "GIVEN=by the module", 20) == 0 ? 0 : 3);
    }
    close(fds[1]);
    for (int i = 0; i < times; i++) if (n > 0) bssh_os_send(fds[0], (const uint8_t *)answers, n, NULL, 0);
    if (closed) close(fds[0]);
    int st;
    waitpid(pid, &st, 0);
    if (asked) { ssize_t r = read(fds[0], asked, *an); *an = r > 0 ? (size_t)r : 0; }
    if (!closed) close(fds[0]);
    return WIFEXITED(st) ? WEXITSTATUS(st) : 100 + WTERMSIG(st);
}
static void check(const char *name, int good) {
    count++;
    if (!good) { failed++; printf("FAIL %s\n", name); }
}
#define SAY(what, s, times, closed) login(what, s, sizeof s - 1, times, closed, NULL, NULL)

int main(int argc, char **argv) {
    if (argc != 3) return 2;
    module = argv[1];
    dir = argv[2];
    static const char want[] = "\x08\0\0\0\0\0\0\0\x15Hello \x1b[31m\xff\nCareful\n\0\0\0\2\0\0\0\6Code: \1\0\0\0\0\0";
    static char asked[1000], big[40000] = "\4\0\0\0\2\0\0\x9c\x00";
    size_t n = sizeof asked;
    check("the typed password", SAY("typed", "", 0, 0) == 0);
    check("two answers", login("more", "\4\0\0\0\2\0\0\0\003123\0\0\0\6second", 22, 1, 0, asked, &n) == 0);
    check("the questions", n == sizeof want - 1 && memcmp(asked, want, n) == 0);
    check("other answers", SAY("more", "\4\0\0\0\2\0\0\0\003123\0\0\0\6secxnd", 1, 0) == 1);
    check("one answer", SAY("more", "\4\0\0\0\1\0\0\0\003123", 1, 0) == 1);
    check("three answers", SAY("more", "\4\0\0\0\3\0\0\0\003123\0\0\0\6second\0\0\0\0", 1, 0) == 1);
    check("two said and one there", SAY("more", "\4\0\0\0\2\0\0\0\003123", 1, 0) == 1);
    check("a length beyond the end", SAY("more", "\4\0\0\0\2\0\0\0\003123\xff\xff\xff\xffsecond", 1, 0) == 1);
    check("a length that ends early", SAY("more", "\4\0\0\0\2\0\0\0\003123\0\0", 1, 0) == 1);
    check("something behind it", SAY("more", "\4\0\0\0\2\0\0\0\003123\0\0\0\6secondx", 1, 0) == 1);
    check("a zero byte", SAY("more", "\4\0\0\0\2\0\0\0\003123\0\0\0\7second\0", 1, 0) == 1);
    check("another kind", SAY("more", "\5\0\0\0\2\0\0\0\003123\0\0\0\6second", 1, 0) == 1);
    check("a single byte", SAY("more", "\4", 1, 0) == 1);
    check("a long answer", login("more", big, 9 + 20000, 1, 0, NULL, NULL) == 1);
    check("a message that is too long", login("more", big, sizeof big, 1, 0, NULL, NULL) == 1);
    check("nobody there", SAY("more", "", 0, 1) == 1);
    uint64_t began = now();
    check("no answer", SAY("more", "", 0, 0) == 1 && now() - began >= 250 && now() - began < 2000);
    check("questions without end", SAY("always", "\4\0\0\0\1\0\0\0\1x", 20, 0) == 1);
    check("an unknown kind of question", SAY("odd", "", 0, 0) == 1);
    check("too many messages at once", SAY("many", "", 0, 0) == 1);
    printf("%s PAM's questions: %d checks, %d failed\n", failed ? "FAIL" : "ok  ", count, failed);
    return failed != 0;
}
