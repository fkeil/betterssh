/* Searches this process's memory for secrets. It knows each secret only as inverted 16-byte pieces, and
   handles it one byte at a time, so that the probe itself never makes a copy. */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <fcntl.h>
#include <openssl/evp.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/uio.h>
#include <unistd.h>

enum { PIECE = 16, MAX_PIECES = 2048, MAX_REGIONS = 512 };
static volatile uint8_t inverted[MAX_PIECES][PIECE];
/* Pieces that start with the same byte form a list. */
static int first[256], next[MAX_PIECES], pieces;
static struct { unsigned long lo, hi; } region[MAX_REGIONS];
static int regions, last_piece;
static uint8_t seen[MAX_PIECES];
/* Shared secrets: they are gone when a step of the key exchange returns. */
static uint8_t brief[MAX_PIECES];
/* Copies found between two steps where none may be. */
static uint64_t dropped;
static unsigned long last_at;

void probe_reset(void) {
    memset(first, -1, sizeof first);
    memset(seen, 0, sizeof seen);
    pieces = regions = 0;
    dropped = 0;
}
static void keep(void) {
    uint8_t b = (uint8_t)~inverted[pieces][0];
    brief[pieces] = 0;
    next[pieces] = first[b];
    first[b] = pieces++;
}
/* A piece that is already inverted. */
void probe_add(const uint8_t *piece, size_t n) {
    if (n != PIECE || pieces == MAX_PIECES) return;
    for (int i = 0; i < PIECE; i++) inverted[pieces][i] = piece[i];
    keep();
}
/* A secret in use, also in the byte order of libcrypto's big numbers. The first 16 bytes do not count if
   there are others: free() writes its list pointers there. */
void probe_learn(const uint8_t *secret, size_t n) {
    const volatile uint8_t *s = secret;
    size_t at[2] = {n >= 2 * PIECE ? PIECE : 0, n - PIECE};
    if (n < PIECE) return;
    for (int o = 0; o < 4 && pieces < MAX_PIECES; o++) {
        if (o % 2 == 1 && at[0] == at[1]) continue;
        for (size_t i = 0, j = at[o % 2]; i < PIECE; i++, j++) inverted[pieces][i] = (uint8_t)~s[o < 2 ? j : n - 1 - j];
        keep();
    }
}
static void learn_brief(const uint8_t *secret, size_t n) {
    int from = pieces;
    probe_learn(secret, n);
    while (from < pieces) brief[from++] = 1;
}
/* Writes a fresh secret to out and learns it. */
void probe_fresh(uint64_t seed, uint8_t *out, size_t n) {
    volatile uint8_t *o = out;
    uint64_t s = seed * 0x9E3779B97F4A7C15ull + 1;
    for (size_t i = 0; i < n; i++) {
        s ^= s << 13; s ^= s >> 7; s ^= s << 17;
        o[i] = (uint8_t)(s >> 32);
    }
    probe_learn(out, n);
}
void probe_restore(const uint8_t *from, size_t fn, uint8_t *out, size_t n) {
    volatile uint8_t *o = out;
    for (size_t i = 0; i < n && i < fn; i++) o[i] = (uint8_t)~from[i];
}

/* Without the pages that nobody may read: the guard page of a thread's stack is not listed as such in maps. */
static void add_region(unsigned long lo, unsigned long hi) {
    unsigned long page = (unsigned long)sysconf(_SC_PAGESIZE);
    int inside = 0;
    for (unsigned long p = lo; p < hi; p += page) {
        char c;
        struct iovec to = {&c, 1}, from = {(void *)p, 1};
        if (process_vm_readv(getpid(), &to, 1, &from, 1, 0) != 1) { inside = 0; continue; }
        if (!inside && regions == MAX_REGIONS) return;
        if (!inside) region[regions++].lo = p;
        inside = 1;
        region[regions - 1].hi = p + page;
    }
}
/* Lists the readable, writable mappings. Called before a case, so that its own frames bury nothing. */
void probe_prepare(void) {
    static char maps[1 << 18];
    int fd = open("/proc/self/maps", O_RDONLY);
    size_t len = 0;
    ssize_t r;
    while (fd >= 0 && (r = read(fd, maps + len, sizeof maps - 1 - len)) > 0) len += (size_t)r;
    if (fd >= 0) close(fd);
    maps[len] = 0;
    regions = 0;
    for (char *l = maps; l && *l && regions < MAX_REGIONS; l = strchr(l, '\n'), l = l ? l + 1 : NULL) {
        char perm[5];
        unsigned long lo, hi;
        const char *eol = strchr(l, '\n'), *vv = strstr(l, "[v");
        if (sscanf(l, "%lx-%lx %4s", &lo, &hi, perm) != 3) continue;
        if (perm[0] == 'r' && perm[1] == 'w' && !(vv && (!eol || vv < eol))) add_region(lo, hi);
    }
}
static uint64_t search(unsigned long lo, unsigned long hi, int only_brief) {
    uint64_t found = 0;
    for (unsigned long p = lo; p + PIECE <= hi; p++) {
        const volatile uint8_t *m = (const volatile uint8_t *)p;
        for (int k = first[m[0]]; k >= 0; k = next[k]) {
            if (only_brief && !brief[k]) continue;
            int i = 1;
            while (i < PIECE && m[i] == (uint8_t)~inverted[k][i]) i++;
            if (i == PIECE) { found++; last_piece = k; last_at = p; seen[k] = 1; }
        }
    }
    return found;
}
/* Copies in heap, stack and data. Small frames: they leave the dead stack as the case did. */
uint64_t probe_copies(void) {
    uint64_t found = 0;
    for (int r = 0; r < regions; r++) found += search(region[r].lo, region[r].hi, 0);
    return found;
}
/* Between two steps: nothing in the stack below the caller, where only finished calls have been, and no shared secret
   anywhere. What is freed is soon overwritten, so a search at the end would miss it. */
void probe_between(void) {
    unsigned long here = (unsigned long)&here;
    for (int r = 0; r < regions; r++) {
        dropped += search(region[r].lo, region[r].hi, 1);
        if (region[r].lo <= here && here < region[r].hi) dropped += search(region[r].lo, here - 256, 0);
    }
}
uint64_t probe_dropped(void) { return dropped; }
uint32_t probe_last_piece(void) { return (uint32_t)last_piece; }
/* Where the last copy was: 1 this thread's stack, 2 brk heap, 3 elsewhere. */
uint32_t probe_last_place(void) {
    unsigned long here = (unsigned long)&here, brk = (unsigned long)sbrk(0);
    for (int r = 0; r < regions; r++)
        if (region[r].lo <= last_at && last_at < region[r].hi)
            return region[r].lo <= here && here < region[r].hi ? 1 : region[r].hi == brk ? 2 : 3;
    return 3;
}

/* What the shim's stack scrubbing is for: libcrypto alone, one short ChaCha20-Poly1305 record. */
void probe_unscrubbed_chacha(const uint8_t *key, size_t n) {
    uint8_t iv[12] = {0}, b[32] = {0};
    int l;
    EVP_CIPHER_CTX *c = EVP_CIPHER_CTX_new();
    if (n == 32 && c && EVP_EncryptInit_ex2(c, EVP_chacha20_poly1305(), key, iv, NULL) == 1)
        EVP_EncryptUpdate(c, b, &l, b, (int)sizeof b);
    EVP_CIPHER_CTX_free(c);
}

/* Secrets that a package makes and never shows: these stand in front of libcrypto's own functions and learn shared
   secrets and keys on their way, while spying is on. */
static int spying;
void probe_spy(int32_t on) { spying = on; }
#define REAL(name) static __typeof__(&name) real; if (!real) *(void **)&real = dlsym(RTLD_NEXT, #name)
static void learn_key(const EVP_CIPHER_CTX *c, const EVP_CIPHER *ci, const unsigned char *key) {
    if (spying && key) probe_learn(key, (size_t)(ci ? EVP_CIPHER_get_key_length(ci) : EVP_CIPHER_CTX_get_key_length(c)));
}
int EVP_PKEY_derive(EVP_PKEY_CTX *c, unsigned char *out, size_t *n) {
    REAL(EVP_PKEY_derive);
    int ok = real(c, out, n);
    if (spying && ok == 1 && out) learn_brief(out, *n);
    return ok;
}
int EVP_PKEY_encapsulate(EVP_PKEY_CTX *c, unsigned char *text, size_t *tn, unsigned char *out, size_t *n) {
    REAL(EVP_PKEY_encapsulate);
    int ok = real(c, text, tn, out, n);
    if (spying && ok == 1 && out) learn_brief(out, *n);
    return ok;
}
int EVP_CipherInit_ex2(EVP_CIPHER_CTX *c, const EVP_CIPHER *ci, const unsigned char *key, const unsigned char *iv, int enc, const OSSL_PARAM p[]) {
    REAL(EVP_CipherInit_ex2);
    learn_key(c, ci, key);
    return real(c, ci, key, iv, enc, p);
}
int EVP_EncryptInit_ex2(EVP_CIPHER_CTX *c, const EVP_CIPHER *ci, const unsigned char *key, const unsigned char *iv, const OSSL_PARAM p[]) {
    REAL(EVP_EncryptInit_ex2);
    learn_key(c, ci, key);
    return real(c, ci, key, iv, p);
}
int EVP_MAC_init(EVP_MAC_CTX *c, const unsigned char *key, size_t n, const OSSL_PARAM p[]) {
    REAL(EVP_MAC_init);
    /* Once for each key, not for each packet. The first four bytes are too few to be found as a copy. The shim starts a
       Poly1305 context with zeros. */
    static unsigned char seen[4];
    static const unsigned char zeros[4];
    if (spying && key && n >= 32 && memcmp(seen, key, sizeof seen) != 0 && memcmp(zeros, key, sizeof zeros) != 0) {
        memcpy(seen, key, sizeof seen);
        probe_learn(key, n);
    }
    return real(c, key, n, p);
}
