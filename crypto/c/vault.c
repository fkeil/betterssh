/* What vaults need besides: memory that stays out of the swap file and out of core dumps, key derivation from a password, AES-256-CBC, and
   ChaCha20 without a tag. */
#if !defined(_WIN32) && !defined(_DEFAULT_SOURCE)
#define _DEFAULT_SOURCE
#endif
#if defined(__APPLE__)
#define _DARWIN_C_SOURCE
#endif
#include "shim.h"
#include <openssl/kdf.h>
#ifdef _WIN32
#include <windows.h>
#else
#include <sys/mman.h>
#include <unistd.h>
#endif

uint64_t bssh_page(void) {
#ifdef _WIN32
    SYSTEM_INFO i;
    GetSystemInfo(&i);
    return i.dwPageSize;
#else
    long n = sysconf(_SC_PAGESIZE);
    return n > 0 ? (uint64_t)n : 4096;
#endif
}
/* The first whole page in b, as an offset, and how many bytes of whole pages follow. */
static size_t whole_pages(const uint8_t *b, size_t n, size_t *many) {
    size_t page = (size_t)bssh_page(), skip = (page - (uintptr_t)b % page) % page;
    *many = n > skip ? (n - skip) / page * page : 0;
    return skip;
}
/* Locks the whole pages in b, for memory shares its pages with other things. Returns where they begin, or -1 if there are none or the
   system does not want to. */
int64_t bssh_lock(uint8_t *b, size_t n) {
    size_t many, at = whole_pages(b, n, &many);
    if (many == 0) return FAIL;
#ifdef _WIN32
    if (!VirtualLock(b + at, many)) return FAIL;
#else
    if (mlock(b + at, many) != 0) return FAIL;
#ifdef MADV_DONTDUMP
    (void)madvise(b + at, many, MADV_DONTDUMP);
#endif
#endif
    return (int64_t)at;
}
void bssh_unlock(uint8_t *b, size_t n) {
    size_t many, at = whole_pages(b, n, &many);
    if (many == 0) return;
#ifdef _WIN32
    (void)VirtualUnlock(b + at, many);
#else
#ifdef MADV_DODUMP
    (void)madvise(b + at, many, MADV_DODUMP);
#endif
    (void)munlock(b + at, many);
#endif
}

int32_t bssh_pbkdf2(const uint8_t *pass, size_t pn, const uint8_t *salt, size_t sn, uint32_t rounds, uint8_t *out, size_t on) {
    if (rounds == 0 || rounds > INT_MAX || pn > INT_MAX || sn > INT_MAX || on == 0 || on > INT_MAX) return FAIL;
    int ok = PKCS5_PBKDF2_HMAC((const char *)NN(pass), (int)pn, NN(salt), (int)sn, (int)rounds, EVP_sha256(), (int)on, out) == 1;
    bssh_scrub_deep();
    return done(ok);
}
/* Argon2id, or Argon2d if d, version 1.3. libcrypto has them since 3.2; before that this is UNSUPPORTED. mem is in KiB. */
int32_t bssh_argon2(int32_t d, const uint8_t *pass, size_t pn, const uint8_t *salt, size_t sn, uint32_t mem, uint32_t rounds, uint32_t lanes,
                      uint8_t *out, size_t on) {
    EVP_KDF *kdf = EVP_KDF_fetch(NULL, d ? "ARGON2D" : "ARGON2ID", NULL);
    if (!kdf) { ERR_clear_error(); return UNSUPPORTED; }
    EVP_KDF_CTX *c = EVP_KDF_CTX_new(kdf);
    EVP_KDF_free(kdf);
    /* One thread computes all lanes: the result is the same. */
    uint32_t threads = 1;
    OSSL_PARAM p[] = {
        OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_PASSWORD, (void *)NN(pass), pn),
        OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_SALT, (void *)NN(salt), sn),
        OSSL_PARAM_construct_uint32(OSSL_KDF_PARAM_ITER, &rounds),
        OSSL_PARAM_construct_uint32("memcost", &mem),
        OSSL_PARAM_construct_uint32("lanes", &lanes),
        OSSL_PARAM_construct_uint32("threads", &threads),
        OSSL_PARAM_construct_end(),
    };
    int ok = c && EVP_KDF_derive(c, out, on, p) == 1;
    EVP_KDF_CTX_free(c);
    bssh_scrub_deep();
    return done(ok);
}

/* AES-256-CBC with the padding of PKCS #7, from `in` to `out`, which has room for one more block. Returns the length. */
static int64_t cbc(int seal, const uint8_t *key, size_t kn, const uint8_t *iv, size_t in_, const uint8_t *in, size_t n, uint8_t *out, size_t on) {
    if (kn != 32 || in_ != 16 || n > INT_MAX - 32 || on < n + 16) return FAIL;
    EVP_CIPHER_CTX *c = EVP_CIPHER_CTX_new();
    int a = 0, b = 0;
    int ok = c && EVP_CipherInit_ex2(c, EVP_aes_256_cbc(), key, iv, seal, NULL) == 1 && EVP_CipherUpdate(c, out, &a, NN(in), (int)n) == 1 &&
             EVP_CipherFinal_ex(c, out + a, &b) == 1;
    EVP_CIPHER_CTX_free(c);
    if (!ok) OPENSSL_cleanse(out, on);
    return done(ok) == OK ? (int64_t)a + b : FAIL;
}
int64_t bssh_cbc_seal(const uint8_t *key, size_t kn, const uint8_t *iv, size_t in_, const uint8_t *in, size_t n, uint8_t *out, size_t on) {
    return cbc(1, key, kn, iv, in_, in, n, out, on);
}
/* Only for what a MAC has vouched for already. */
int64_t bssh_cbc_open(const uint8_t *key, size_t kn, const uint8_t *iv, size_t in_, const uint8_t *in, size_t n, uint8_t *out, size_t on) {
    if (n == 0 || n % 16 != 0) return FAIL;
    return cbc(0, key, kn, iv, in_, in, n, out, on);
}

/* The key derivation of KeePass from before Argon2: each half of b is encrypted `rounds` times with AES-256. CBC over zeros does the same, because
   every block is the encryption of the one before. */
int32_t bssh_aes_rounds(const uint8_t *key, size_t kn, uint64_t rounds, uint8_t *b, size_t n) {
    static const uint8_t zeros[8192];
    uint8_t out[sizeof zeros];
    if (kn != 32 || n != 32 || rounds == 0) return FAIL;
    int ok = 1;
    for (int half = 0; ok && half < 2; half++) {
        EVP_CIPHER_CTX *c = EVP_CIPHER_CTX_new();
        ok = c && EVP_EncryptInit_ex2(c, EVP_aes_256_cbc(), key, b + 16 * half, NULL) == 1 && EVP_CIPHER_CTX_set_padding(c, 0) == 1;
        for (uint64_t left = rounds; ok && left > 0;) {
            int many = left < sizeof zeros / 16 ? (int)left * 16 : (int)sizeof zeros, got = 0;
            ok = EVP_EncryptUpdate(c, out, &got, zeros, many) == 1 && got == many;
            left -= (uint64_t)many / 16;
            if (left == 0) memcpy(b + 16 * half, out + many - 16, 16);
        }
        EVP_CIPHER_CTX_free(c);
    }
    OPENSSL_cleanse(out, sizeof out);
    return done(ok);
}

/* ChaCha20 with a nonce of 12 bytes, from byte `at` of its stream on. */
int32_t bssh_chacha20(const uint8_t *key, size_t kn, const uint8_t *nonce, size_t nn, uint64_t at, uint8_t *b, size_t n) {
    uint8_t iv[16], skip[64] = {0};
    uint64_t block = at / 64;
    int before = (int)(at % 64), got = 0;
    /* The counter has 32 bits. */
    if (kn != 32 || nn != 12 || n > INT_MAX || block + n / 64 + 2 > UINT32_MAX) return FAIL;
    for (int i = 0; i < 4; i++) iv[i] = (uint8_t)(block >> (8 * i));
    memcpy(iv + 4, nonce, 12);
    EVP_CIPHER_CTX *c = EVP_CIPHER_CTX_new();
    int ok = c && EVP_EncryptInit_ex2(c, EVP_chacha20(), key, iv, NULL) == 1 && (before == 0 || EVP_EncryptUpdate(c, skip, &got, skip, before) == 1) &&
             (n == 0 || EVP_EncryptUpdate(c, b, &got, b, (int)n) == 1);
    EVP_CIPHER_CTX_free(c);
    OPENSSL_cleanse(skip, sizeof skip);
    bssh_scrub_record();
    return done(ok);
}
