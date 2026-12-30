/* Random bytes, wiping, hashes, MACs and key derivation. */
#include "shim.h"
#include <openssl/rand.h>
#include <openssl/kdf.h>
#ifdef _WIN32
#define NOINLINE __declspec(noinline)
#else
#define NOINLINE __attribute__((noinline))
#include <sys/resource.h>
#endif
#ifdef __linux__
#include <sys/prctl.h>
#endif

NOINLINE void bssh_scrub_record(void) {
    uint8_t dead[4096];
    OPENSSL_cleanse(dead, sizeof dead);
}
NOINLINE void bssh_scrub_deep(void) {
    uint8_t dead[32768];
    OPENSSL_cleanse(dead, sizeof dead);
}

int32_t bssh_random(uint8_t *out, size_t n) {
    if (n > INT_MAX) return FAIL;
    return done(n == 0 || RAND_bytes(out, (int)n) == 1);
}
void bssh_cleanse(uint8_t *p, size_t n) { if (n) OPENSSL_cleanse(p, n); }
int32_t bssh_ct_eq(const uint8_t *a, size_t an, const uint8_t *b, size_t bn) {
    return an == bn && (an == 0 || CRYPTO_memcmp(a, b, an) == 0);
}

/* libcrypto reads no openssl.cnf from now on, if this comes before everything else that uses it. */
int32_t bssh_without_configuration(void) { return done(OPENSSL_init_crypto(OPENSSL_INIT_NO_LOAD_CONFIG, NULL) == 1); }

/* Bit 0: libcrypto keeps private numbers in locked, undumped pages. Bit 1: no core dumps. */
int32_t bssh_harden(void) {
    int32_t got = 0;
    if (CRYPTO_secure_malloc_initialized() || CRYPTO_secure_malloc_init(1 << 20, 16) == 1) got |= 1;
#ifndef _WIN32
    /* Only the soft limit: a session's commands get back what the account had. */
    struct rlimit core;
    int quiet = getrlimit(RLIMIT_CORE, &core) == 0;
    core.rlim_cur = 0;
    quiet = quiet && setrlimit(RLIMIT_CORE, &core) == 0;
#ifdef __linux__
    quiet = quiet && prctl(PR_SET_DUMPABLE, 0, 0, 0, 0) == 0;
#endif
    if (quiet) got |= 2;
#endif
    ERR_clear_error();
    return got;
}

static const EVP_MD *md_of(uint32_t h) {
    switch (h) {
    case 1: return EVP_sha1();
    case 256: return EVP_sha256();
    case 384: return EVP_sha384();
    case 512: return EVP_sha512();
    default: return NULL;
    }
}

int32_t bssh_digest(uint32_t h, const uint8_t *d, size_t n, uint8_t *out, size_t on) {
    const EVP_MD *md = h == 1 ? NULL : md_of(h);
    unsigned len = 0;
    if (!md || on != (size_t)EVP_MD_get_size(md)) return FAIL;
    return done(EVP_Digest(NN(d), n, out, &len, md, NULL) == 1 && len == on);
}
EVP_MD_CTX *bssh_hash_new(uint32_t h) {
    const EVP_MD *md = h == 1 ? NULL : md_of(h);
    EVP_MD_CTX *c = md ? EVP_MD_CTX_new() : NULL;
    if (c && EVP_DigestInit_ex2(c, md, NULL) != 1) { EVP_MD_CTX_free(c); c = NULL; }
    if (!c) ERR_clear_error();
    return c;
}
int32_t bssh_hash_update(EVP_MD_CTX *c, const uint8_t *d, size_t n) {
    return done(EVP_DigestUpdate(c, NN(d), n) == 1);
}
/* The hash so far; the running state goes on. */
int32_t bssh_hash_peek(EVP_MD_CTX *c, uint8_t *out, size_t on) {
    unsigned len = 0;
    if (on != (size_t)EVP_MD_get_size(EVP_MD_CTX_get0_md(c))) return FAIL;
    EVP_MD_CTX *t = EVP_MD_CTX_new();
    int ok = t && EVP_MD_CTX_copy_ex(t, c) == 1 && EVP_DigestFinal_ex(t, out, &len) == 1 && len == on;
    EVP_MD_CTX_free(t);
    return done(ok);
}
void bssh_hash_free(EVP_MD_CTX *c) { EVP_MD_CTX_free(c); }

/* The key stays here because OpenSSL 3.0.2 (Ubuntu 22.04) computes a wrong MAC when a context is started again
   without it. */
typedef struct { EVP_MAC_CTX *c; size_t kn; uint8_t key[]; } bssh_hmac_key;

void bssh_hmac_free(bssh_hmac_key *h) {
    if (!h) return;
    EVP_MAC_CTX_free(h->c);
    OPENSSL_clear_free(h, sizeof *h + h->kn);
}
bssh_hmac_key *bssh_hmac_new(uint32_t id, const uint8_t *key, size_t kn) {
    const EVP_MD *md = md_of(id);
    EVP_MAC *mac = md && kn <= INT_MAX ? EVP_MAC_fetch(NULL, "HMAC", NULL) : NULL;
    bssh_hmac_key *h = mac ? OPENSSL_zalloc(sizeof *h + kn) : NULL;
    if (h) {
        OSSL_PARAM p[2] = {
            OSSL_PARAM_construct_utf8_string(OSSL_MAC_PARAM_DIGEST, (char *)EVP_MD_get0_name(md), 0),
            OSSL_PARAM_construct_end()};
        h->kn = kn;
        if (kn) memcpy(h->key, key, kn);
        h->c = EVP_MAC_CTX_new(mac);
        if (!h->c || EVP_MAC_CTX_set_params(h->c, p) != 1) { bssh_hmac_free(h); h = NULL; }
    }
    EVP_MAC_free(mac);
    if (!h) ERR_clear_error();
    return h;
}
/* MAC over a || b: SSH-2 authenticates a sequence number in front of the packet. */
int32_t bssh_hmac(bssh_hmac_key *h, const uint8_t *a, size_t an, const uint8_t *b, size_t bn, uint8_t *out, size_t on) {
    size_t len = 0;
    int ok = EVP_MAC_init(h->c, h->key, h->kn, NULL) == 1 && on == EVP_MAC_CTX_get_mac_size(h->c) &&
             EVP_MAC_update(h->c, NN(a), an) == 1 && EVP_MAC_update(h->c, NN(b), bn) == 1 &&
             EVP_MAC_final(h->c, out, &len, on) == 1 && len == on;
    bssh_scrub_record();
    return done(ok);
}

/* RFC 5869 with SHA-256, one half at a time. */
static int32_t hkdf(int mode, const uint8_t *key, size_t kn, const uint8_t *salt, size_t sn,
                    const uint8_t *info, size_t in, uint8_t *out, size_t on) {
    EVP_KDF *kdf = EVP_KDF_fetch(NULL, "HKDF", NULL);
    EVP_KDF_CTX *c = kdf ? EVP_KDF_CTX_new(kdf) : NULL;
    int ok = 0;
    EVP_KDF_free(kdf);
    if (c) {
        OSSL_PARAM p[6], *q = p;
        *q++ = OSSL_PARAM_construct_int(OSSL_KDF_PARAM_MODE, &mode);
        *q++ = OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_DIGEST, (char *)"SHA256", 0);
        *q++ = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_KEY, (void *)NN(key), kn);
        if (sn) *q++ = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_SALT, (void *)salt, sn);
        if (in) *q++ = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_INFO, (void *)info, in);
        *q = OSSL_PARAM_construct_end();
        ok = EVP_KDF_derive(c, out, on, p) == 1;
    }
    EVP_KDF_CTX_free(c);
    bssh_scrub_record();
    if (!ok) OPENSSL_cleanse(out, on);
    return done(ok);
}
int32_t bssh_hkdf_extract(const uint8_t *salt, size_t sn, const uint8_t *ikm, size_t kn, uint8_t *prk, size_t pn) {
    if (pn != 32) return FAIL;
    return hkdf(EVP_KDF_HKDF_MODE_EXTRACT_ONLY, ikm, kn, salt, sn, NULL, 0, prk, pn);
}
int32_t bssh_hkdf_expand(const uint8_t *prk, size_t pn, const uint8_t *info, size_t in, uint8_t *out, size_t on) {
    if (pn < 32 || on == 0 || on > 255 * 32) return FAIL;
    return hkdf(EVP_KDF_HKDF_MODE_EXPAND_ONLY, prk, pn, NULL, 0, info, in, out, on);
}

int32_t bssh_bcrypt_pbkdf(const uint8_t *pass, size_t pn, const uint8_t *salt, size_t sn, uint32_t rounds,
                          uint8_t *out, size_t on) {
    int ok = bcrypt_pbkdf((const char *)NN(pass), pn, NN(salt), sn, out, on, rounds) == 0;
    bssh_scrub_deep();
    return done(ok);
}
