/* Loaded into a finished program with LD_PRELOAD, for client/against_openssh.py: at SIGUSR1 it searches the program's own memory,
   which no other process may read once `crypto.harden()` ran. $LOOK names a file with lines of `label hex`, 16 bytes each and
   inverted as in pieces.py, which it reads only then; the labels of what was found go to $LOOK.found, a line each, with "done" at
   the end. Nothing here takes memory from the heap, where it could overwrite what is to be found. */
#include "probe.c"
#include <signal.h>
#include <stdlib.h>

static char label[MAX_PIECES][24], file[512];

static void load(void) {
    static char all[1 << 16];
    char text[64];
    uint8_t piece[PIECE];
    int fd = open(file, O_RDONLY | O_CLOEXEC), at = 0, n = 0;
    ssize_t len = fd < 0 ? 0 : read(fd, all, sizeof all - 1);
    if (fd >= 0) close(fd);
    all[len > 0 ? len : 0] = 0;
    probe_reset();
    while (pieces < MAX_PIECES && sscanf(all + at, "%23s %63s%n", label[pieces], text, &n) == 2) {
        for (int i = 0; i < PIECE; i++) {
            unsigned x = 0;
            sscanf(text + 2 * i, "%2x", &x);
            piece[i] = (uint8_t)x;
        }
        probe_add(piece, PIECE);
        at += n;
    }
}
static void look(int sig) {
    char name[600];
    (void)sig;
    load();
    snprintf(name, sizeof name, "%s.found", file);
    int fd = open(name, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    if (fd < 0) return;
    probe_prepare();
    probe_copies();
    for (int i = 0; i < pieces; i++) if (seen[i]) dprintf(fd, "%s\n", label[i]);
    dprintf(fd, "done\n");
    close(fd);
}
__attribute__((constructor)) static void start(void) {
    /* A stack of its own, so that what earlier calls left on the program's stack is still there. */
    static char stack[1 << 16];
    const char *path = getenv("LOOK");
    if (!path) return;
    snprintf(file, sizeof file, "%s", path);
    stack_t s = {.ss_sp = stack, .ss_size = sizeof stack};
    struct sigaction a = {.sa_handler = look, .sa_flags = SA_ONSTACK | SA_RESTART};
    sigaltstack(&s, NULL);
    sigaction(SIGUSR1, &a, NULL);
}
