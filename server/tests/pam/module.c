/* A PAM module that asks what its argument says, and lets in who answers as expected. */
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

struct pam_message { int msg_style; const char *msg; };
struct pam_response { char *resp; int resp_retcode; };
struct pam_conv { int (*conv)(int, const struct pam_message **, struct pam_response **, void *); void *data; };
int pam_get_item(const void *h, int item, const void **value);
int pam_putenv(void *h, const char *line);

static int put(void *h, int n, const struct pam_message *m, const char **want) {
    const struct pam_conv *c = NULL;
    const struct pam_message *list[40];
    struct pam_response *r = NULL;
    for (int i = 0; i < n; i++) list[i] = m + i;
    if (pam_get_item(h, 5, (const void **)&c) != 0 || c->conv(n, list, &r, c->data) != 0) return 0;
    int good = 1;
    for (int i = 0; i < n; i++) {
        good &= want[i] ? r[i].resp && strcmp(r[i].resp, want[i]) == 0 : !r[i].resp;
        free(r[i].resp);
    }
    free(r);
    return good;
}
int pam_sm_authenticate(void *h, int flags, int argc, const char **argv) {
    (void)flags;
    const char *what = argc > 0 ? argv[0] : "";
    int good = 0;
    if (strcmp(what, "typed") == 0) {
        struct pam_message m[] = {{1, "Password: "}};
        const char *want[] = {"typed"};
        good = put(h, 1, m, want);
    } else if (strcmp(what, "more") == 0) {
        struct pam_message m[] = {{4, "Hello \x1b[31m\xff"}, {1, "Password: "}, {2, "Code: "}, {3, "Careful"}, {1, NULL}};
        const char *want[] = {NULL, "typed", "123", NULL, "second"};
        good = put(h, 5, m, want);
    } else if (strcmp(what, "always") == 0) {
        struct pam_message m[] = {{1, "Again: "}};
        const char *want[] = {"x"};
        good = put(h, 1, m, (const char *[]){"typed"});
        while (good) good = put(h, 1, m, want);
    } else if (strcmp(what, "odd") == 0) {
        struct pam_message m[] = {{7, "?"}};
        good = put(h, 1, m, (const char *[]){NULL});
    } else if (strcmp(what, "many") == 0) {
        struct pam_message m[40];
        const char *want[40] = {0};
        for (int i = 0; i < 40; i++) m[i] = (struct pam_message){4, "x"};
        good = put(h, 40, m, want);
    } else if (strcmp(what, "wordy") == 0) {
        static char text[10001];
        memset(text, 'x', 10000);
        struct pam_message m[] = {{4, text}, {4, text}, {1, "Password: "}};
        const char *want[] = {NULL, NULL, "typed"};
        good = put(h, 3, m, want);
    }
    return good ? 0 : 7;
}
/* Nothing may be taken back that was not done. */
static int established, opened;
int pam_sm_setcred(void *h, int flags, int argc, const char **argv) {
    (void)h; (void)argc; (void)argv;
    if (flags & 4 && !established) _exit(8);
    established = 1;
    return 0;
}
int pam_sm_acct_mgmt(void *h, int flags, int argc, const char **argv) { (void)h; (void)flags; (void)argc; (void)argv; return 0; }
int pam_sm_open_session(void *h, int flags, int argc, const char **argv) { (void)flags; (void)argc; (void)argv; opened = 1; return pam_putenv(h, "GIVEN=by the module"); }
int pam_sm_close_session(void *h, int flags, int argc, const char **argv) { if (!opened) _exit(9); (void)h; (void)flags; (void)argc; (void)argv; return 0; }
