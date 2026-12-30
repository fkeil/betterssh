/* PAM (auth.md A4.2). Its library is loaded when it is needed, and there is one transaction per process. Prototypes and
   numbers are those of Linux-PAM 1.7.0, _pam_types.h. */
#include "os.h"
#include <dlfcn.h>
#include <poll.h>
#include <time.h>

typedef struct pam_handle pam_handle_t;
struct pam_message { int msg_style; const char *msg; };
struct pam_response { char *resp; int resp_retcode; };
struct pam_conv { int (*conv)(int, const struct pam_message **, struct pam_response **, void *); void *data; };
enum {
    PAM_SUCCESS = 0, PAM_SYSTEM_ERR = 4, PAM_CONV_ERR = 19, PAM_USER = 2, PAM_TTY = 3, PAM_RHOST = 4, PAM_FAIL_DELAY = 10,
    PAM_PROMPT_ECHO_OFF = 1, PAM_PROMPT_ECHO_ON = 2, PAM_ERROR_MSG = 3, PAM_TEXT_INFO = 4, PAM_DISALLOW_NULL_AUTHTOK = 1,
    PAM_ESTABLISH_CRED = 2, PAM_DELETE_CRED = 4, PAM_CHANGE_EXPIRED_AUTHTOK = 0x20, PAM_SILENT = 0x8000
};

static struct {
    int (*start)(const char *, const char *, const struct pam_conv *, pam_handle_t **);
    int (*start_confdir)(const char *, const char *, const struct pam_conv *, const char *, pam_handle_t **);
    int (*end)(pam_handle_t *, int);
    int (*set_item)(pam_handle_t *, int, const void *);
    int (*get_item)(const pam_handle_t *, int, const void **);
    int (*authenticate)(pam_handle_t *, int);
    int (*acct_mgmt)(pam_handle_t *, int);
    int (*chauthtok)(pam_handle_t *, int);
    int (*setcred)(pam_handle_t *, int);
    int (*open_session)(pam_handle_t *, int);
    int (*close_session)(pam_handle_t *, int);
    char **(*getenvlist)(pam_handle_t *);
    const char *(*strerror)(pam_handle_t *, int);
} pam;
static pam_handle_t *handle;
static int last;

/* What the client typed already, for the first hidden prompt. */
static char password[1024];
static int have_password;
/* What the modules want to tell. */
static char texts[16384];
static size_t told;
/* Where questions go to, and the kinds of the two messages. -1: nobody can be asked. */
static int channel;
static uint8_t ask_kind, answers_kind;
static int rounds;
static uint64_t patience;
/* What has to be undone at the end. */
static int established, opened;

static uint64_t now(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (uint64_t)t.tv_sec * 1000 + (uint64_t)t.tv_nsec / 1000000;
}
/* What does not fit any more is cut off. */
static void tell(const char *s) {
    size_t n = s ? strlen(s) : 0, room = sizeof texts - told;
    if (n == 0 || room < 2) return;
    if (n > room - 1) n = room - 1;
    memcpy(texts + told, s, n);
    told += n;
    texts[told++] = '\n';
}

/* A message under construction, in the form of server/rules/messages.blood. */
struct note { uint8_t b[32768]; size_t n; int full; };
static void put(struct note *m, const void *b, size_t n) {
    if (m->n + n > sizeof m->b) { m->full = 1; return; }
    memcpy(m->b + m->n, b, n);
    m->n += n;
}
static void put_number(struct note *m, size_t v) {
    uint8_t b[4] = {(uint8_t)(v >> 24), (uint8_t)(v >> 16), (uint8_t)(v >> 8), (uint8_t)v};
    put(m, b, 4);
}
static void put_string(struct note *m, const char *s, size_t n) { put_number(m, n); put(m, s, n); }
static int take_number(const struct note *m, size_t *at, uint32_t *v) {
    if (m->n - *at < 4) return 0;
    const uint8_t *b = m->b + *at;
    *v = (uint32_t)b[0] << 24 | (uint32_t)b[1] << 16 | (uint32_t)b[2] << 8 | b[3];
    *at += 4;
    return 1;
}

static int wait_for(short what) {
    struct pollfd p = {.fd = channel, .events = what};
    uint64_t t;
    while ((t = now()) < patience) {
        int r = poll(&p, 1, (int)(patience - t));
        if (r > 0) return (p.revents & what) != 0;
        if (r < 0 && errno != EINTR) return 0;
    }
    return 0;
}
static int ask_with(struct note *m, int n, const struct pam_message **msg, struct pam_response *out, int open);
/* Puts the prompts among `msg` that have no answer yet to the client. No answer stays here, whatever comes of it. */
static int ask(int n, const struct pam_message **msg, struct pam_response *out, int open) {
    static struct note m;
    int good = ask_with(&m, n, msg, out, open);
    explicit_bzero(&m, sizeof m);
    return good;
}
static int ask_with(struct note *m, int n, const struct pam_message **msg, struct pam_response *out, int open) {
    int32_t fds[1];
    size_t at = 1;
    uint32_t count, len;
    int good = 0;
    if (channel < 0 || ++rounds > 8) return 0;
    m->n = 0;
    m->full = 0;
    put(m, &ask_kind, 1);
    put_string(m, "", 0);
    put_string(m, texts, told);
    put_number(m, (size_t)open);
    for (int i = 0; i < n; i++) {
        int style = msg[i]->msg_style;
        uint8_t echo = style == PAM_PROMPT_ECHO_ON;
        if ((style != PAM_PROMPT_ECHO_ON && style != PAM_PROMPT_ECHO_OFF) || out[i].resp) continue;
        const char *s = msg[i]->msg ? msg[i]->msg : "";
        put_string(m, s, strlen(s));
        put(m, &echo, 1);
    }
    told = 0;
    int64_t bssh_os_send(int32_t, const uint8_t *, size_t, const int32_t *, size_t);
    int64_t bssh_os_recv(int32_t, uint8_t *, size_t, int32_t *, size_t);
    if (m->full || !wait_for(POLLOUT) || bssh_os_send(channel, m->b, m->n, NULL, 0) < 0 || !wait_for(POLLIN)) return 0;
    int64_t r = bssh_os_recv(channel, m->b, sizeof m->b, fds, 0);
    if (r < 1) return 0;
    m->n = (size_t)r;
    if (m->b[0] == answers_kind && take_number(m, &at, &count) && count == (uint32_t)open) {
        good = 1;
        for (int i = 0; good && i < n; i++) {
            int style = msg[i]->msg_style;
            if ((style != PAM_PROMPT_ECHO_ON && style != PAM_PROMPT_ECHO_OFF) || out[i].resp) continue;
            good = take_number(m, &at, &len) && len <= m->n - at && len < 1024 && !memchr(m->b + at, 0, len) &&
                   (out[i].resp = strndup((char *)m->b + at, len));
            if (good) at += len;
        }
        good = good && at == m->n;
    }
    return good;
}
static int converse(int n, const struct pam_message **msg, struct pam_response **resp, void *data) {
    (void)data;
    *resp = NULL;
    if (n <= 0 || n > 32) return PAM_CONV_ERR;
    struct pam_response *out = calloc((size_t)n, sizeof *out);
    int open = 0, good = out != NULL;
    for (int i = 0; good && i < n; i++) {
        switch (msg[i]->msg_style) {
        case PAM_TEXT_INFO: case PAM_ERROR_MSG: tell(msg[i]->msg); break;
        case PAM_PROMPT_ECHO_OFF:
            if (have_password) { have_password = 0; good = (out[i].resp = strdup(password)) != NULL; break; }
            open++;
            break;
        case PAM_PROMPT_ECHO_ON: open++; break;
        default: good = 0;
        }
    }
    if (good && open > 0) good = ask(n, msg, out, open);
    if (good) { *resp = out; return PAM_SUCCESS; }
    for (int i = 0; out && i < n; i++)
        if (out[i].resp) { explicit_bzero(out[i].resp, strlen(out[i].resp)); free(out[i].resp); }
    free(out);
    return PAM_CONV_ERR;
}
/* The server has its own delay, the same for everybody (A5.1). One that only real accounts get would give them away. */
static void no_delay(int code, unsigned us, void *data) { (void)code; (void)us; (void)data; }

static int load(void) {
    void *lib = dlopen("libpam.so.0", RTLD_NOW | RTLD_GLOBAL);
    if (!lib) return 0;
#define FIND(name) (*(void **)&pam.name = dlsym(lib, "pam_" #name))
    FIND(start_confdir);
    return FIND(start) && FIND(end) && FIND(set_item) && FIND(get_item) && FIND(authenticate) && FIND(acct_mgmt) && FIND(chauthtok) &&
           FIND(setcred) && FIND(open_session) && FIND(close_session) && FIND(getenvlist) && FIND(strerror);
}
/* `rules` is a directory instead of /etc/pam.d, for tests; empty for the system's. Everything after it is about questions. */
int32_t bssh_pam_begin(const uint8_t *service, size_t sn, const uint8_t *user, size_t un, const uint8_t *from, size_t fn,
                       const uint8_t *rules, size_t rn, int32_t chan, uint32_t kinds, uint64_t until) {
    static const struct pam_conv conv = {converse, NULL};
    char s[64], u[256], f[128], d[1024];
    void (*quiet)(int, unsigned, void *) = no_delay;
    if (!text(s, sizeof s, service, sn) || !text(u, sizeof u, user, un) || !text(f, sizeof f, from, fn) || !text(d, sizeof d, rules, rn)) return 0;
    if (handle || !load() || (rn > 0 && !pam.start_confdir)) return 0;
    channel = chan;
    rounds = 0;
    ask_kind = (uint8_t)(kinds >> 8);
    answers_kind = (uint8_t)kinds;
    patience = until;
    last = rn > 0 ? pam.start_confdir(s, u, &conv, d, &handle) : pam.start(s, u, &conv, &handle);
    if (last != PAM_SUCCESS) { handle = NULL; return 0; }
    void *delay = NULL;
    memcpy(&delay, &quiet, sizeof delay);
    /* Some modules insist on a terminal's name; OpenSSH says "ssh" as well. */
    return pam.set_item(handle, PAM_RHOST, f) == PAM_SUCCESS && pam.set_item(handle, PAM_TTY, "ssh") == PAM_SUCCESS &&
           pam.set_item(handle, PAM_FAIL_DELAY, delay) == PAM_SUCCESS;
}
int32_t bssh_pam_authenticate(const uint8_t *pass, size_t n) {
    if (!text(password, sizeof password, pass, n)) return PAM_SYSTEM_ERR;
    have_password = 1;
    last = pam.authenticate(handle, PAM_DISALLOW_NULL_AUTHTOK);
    have_password = 0;
    explicit_bzero(password, sizeof password);
    return last;
}
/* A module may map names. Then the login would be for somebody whom nobody checked. */
int32_t bssh_pam_is_for(const uint8_t *user, size_t un) {
    const void *now_is = NULL;
    return pam.get_item(handle, PAM_USER, &now_is) == PAM_SUCCESS && now_is && strlen(now_is) == un && memcmp(now_is, user, un) == 0;
}
int32_t bssh_pam_account(void) { return last = pam.acct_mgmt(handle, 0); }
int32_t bssh_pam_new_password(void) { return last = pam.chauthtok(handle, PAM_CHANGE_EXPIRED_AUTHTOK); }
int32_t bssh_pam_open(void) {
    channel = -1;
    /* A module that comes before one that fails may have done its part. */
    established = 1;
    if ((last = pam.setcred(handle, PAM_ESTABLISH_CRED)) != PAM_SUCCESS) return last;
    last = pam.open_session(handle, 0);
    opened = last == PAM_SUCCESS;
    return last;
}
void bssh_pam_end(void) {
    if (!handle) return;
    channel = -1;
    if (opened) last = pam.close_session(handle, PAM_SILENT);
    if (established) pam.setcred(handle, PAM_DELETE_CRED | PAM_SILENT);
    pam.end(handle, last);
    handle = NULL;
    established = opened = 0;
    told = 0;
}
/* What the modules said since the last time. */
int64_t bssh_pam_texts(uint8_t *out, size_t n) {
    size_t r = told < n ? told : n;
    memcpy(out, texts, r);
    told = 0;
    return (int64_t)r;
}
/* `NAME=value`, each with a zero byte behind it. */
int64_t bssh_pam_environment(uint8_t *out, size_t n) {
    char **list = pam.getenvlist(handle);
    size_t at = 0;
    for (char **e = list; e && *e; e++) {
        size_t l = strlen(*e) + 1;
        if (at + l <= n) { memcpy(out + at, *e, l); at += l; }
        free(*e);
    }
    free(list);
    return (int64_t)at;
}
int64_t bssh_pam_reason(uint8_t *out, size_t n) {
    const char *s = handle ? pam.strerror(handle, last) : "PAM does not start";
    size_t l = s ? strlen(s) : 0;
    if (l > n) l = n;
    memcpy(out, s, l);
    return (int64_t)l;
}
