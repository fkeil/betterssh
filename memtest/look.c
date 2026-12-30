/* Loaded into a finished program with LD_PRELOAD, for client/against_openssh.py: at SIGUSR1 it searches the program's own memory,
   which no other process may read once `crypto.harden()` ran. $LOOK names a file with lines of `label hex`, 16 bytes each and
   inverted as in pieces.py; the labels of what was found go to $LOOK.found, a line each, with "done" at the end. */
#include "probe.c"
#include <signal.h>
#include <stdlib.h>

static char label[MAX_PIECES][24], file[512];

static void look(int sig) {
    char name[600];
    (void)sig;
    snprintf(name, sizeof name, "%s.found", file);
    FILE *f = fopen(name, "w");
    if (!f) return;
    probe_prepare();
    for (int r = 0; r < regions; r++) {
        /* One piece at a time would take too long; what a region has is enough to know. */
        if (search(region[r].lo, region[r].hi, 0)) fprintf(f, "%s\n", label[last_piece]);
    }
    fprintf(f, "done\n");
    fclose(f);
}
__attribute__((constructor)) static void start(void) {
    /* A stack of its own, so that what earlier calls left on the program's stack is still there. */
    static char stack[1 << 16];
    const char *path = getenv("LOOK");
    FILE *f = path ? fopen(path, "r") : NULL;
    char text[64];
    uint8_t piece[PIECE];
    if (!f) return;
    snprintf(file, sizeof file, "%s", path);
    probe_reset();
    while (pieces < MAX_PIECES && fscanf(f, "%23s %63s", label[pieces], text) == 2) {
        for (int i = 0; i < PIECE; i++) {
            unsigned x = 0;
            sscanf(text + 2 * i, "%2x", &x);
            piece[i] = (uint8_t)x;
        }
        probe_add(piece, PIECE);
    }
    fclose(f);
    stack_t s = {.ss_sp = stack, .ss_size = sizeof stack};
    struct sigaction a = {.sa_handler = look, .sa_flags = SA_ONSTACK | SA_RESTART};
    sigaltstack(&s, NULL);
    sigaction(SIGUSR1, &a, NULL);
}
