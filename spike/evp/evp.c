/* bssh spike: narrow shim over OpenSSL 3 libcrypto EVP. 0 = ok, -1 = failure, -2 = bad tag. */
#include <limits.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/kdf.h>
#include <openssl/params.h>
#include <openssl/rand.h>

#define OK 0
#define FAIL (-1)
#define BADTAG (-2)

static const uint8_t EMPTY[1];
#define NN(p) ((p) ? (p) : EMPTY)

static int done(int ok) { if (!ok) ERR_clear_error(); return ok ? OK : FAIL; }

int32_t bssh_random(uint8_t *out, size_t n) {
    if (n > INT_MAX) return FAIL;
    return done(n == 0 || RAND_bytes(out, (int)n) == 1);
}
void bssh_cleanse(uint8_t *p, size_t n) { if (n) OPENSSL_cleanse(p, n); }
int32_t bssh_ct_eq(const uint8_t *a, size_t an, const uint8_t *b, size_t bn) {
    return an == bn && (an == 0 || CRYPTO_memcmp(a, b, an) == 0);
}

int32_t bssh_sha256(const uint8_t *d, size_t n, uint8_t *out, size_t on) {
    unsigned len = 0;
    if (on != 32) return FAIL;
    return done(EVP_Digest(NN(d), n, out, &len, EVP_sha256(), NULL) == 1 && len == 32);
}
int32_t bssh_hmac_sha256(const uint8_t *k, size_t kn, const uint8_t *d, size_t n, uint8_t *out, size_t on) {
    size_t len = 0;
    if (on != 32) return FAIL;
    return done(EVP_Q_mac(NULL, "HMAC", NULL, "SHA256", NULL, NN(k), kn, NN(d), n, out, on, &len) != NULL && len == 32);
}
int32_t bssh_hkdf_sha256(const uint8_t *ikm, size_t ikmn, const uint8_t *salt, size_t sn,
                         const uint8_t *info, size_t in, uint8_t *out, size_t on) {
    EVP_KDF *kdf = EVP_KDF_fetch(NULL, "HKDF", NULL);
    EVP_KDF_CTX *c = kdf ? EVP_KDF_CTX_new(kdf) : NULL;
    OSSL_PARAM p[5];
    int ok = 0;
    if (c) {
        p[0] = OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_DIGEST, (char *)"SHA256", 0);
        p[1] = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_KEY, (void *)NN(ikm), ikmn);
        p[2] = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_SALT, (void *)NN(salt), sn);
        p[3] = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_INFO, (void *)NN(info), in);
        p[4] = OSSL_PARAM_construct_end();
        ok = EVP_KDF_derive(c, out, on, p) == 1;
    }
    EVP_KDF_CTX_free(c);
    EVP_KDF_free(kdf);
    return done(ok);
}

int32_t bssh_x25519_public(const uint8_t *priv, size_t pn, uint8_t *out, size_t on) {
    size_t len = 32;
    if (pn != 32 || on != 32) return FAIL;
    EVP_PKEY *k = EVP_PKEY_new_raw_private_key(EVP_PKEY_X25519, NULL, priv, 32);
    int ok = k && EVP_PKEY_get_raw_public_key(k, out, &len) == 1 && len == 32;
    EVP_PKEY_free(k);
    return done(ok);
}
int32_t bssh_x25519(const uint8_t *priv, size_t pn, const uint8_t *peer, size_t en, uint8_t *out, size_t on) {
    size_t len = 32;
    if (pn != 32 || en != 32 || on != 32) return FAIL;
    EVP_PKEY *k = EVP_PKEY_new_raw_private_key(EVP_PKEY_X25519, NULL, priv, 32);
    EVP_PKEY *q = EVP_PKEY_new_raw_public_key(EVP_PKEY_X25519, NULL, peer, 32);
    EVP_PKEY_CTX *c = k ? EVP_PKEY_CTX_new(k, NULL) : NULL;
    /* OpenSSL fails the derive when the shared secret is all zero (small-order peer). */
    int ok = q && c && EVP_PKEY_derive_init(c) == 1 && EVP_PKEY_derive_set_peer(c, q) == 1 &&
             EVP_PKEY_derive(c, out, &len) == 1 && len == 32;
    EVP_PKEY_CTX_free(c);
    EVP_PKEY_free(q);
    EVP_PKEY_free(k);
    return done(ok);
}

int32_t bssh_ed25519_public(const uint8_t *seed, size_t sn, uint8_t *out, size_t on) {
    size_t len = 32;
    if (sn != 32 || on != 32) return FAIL;
    EVP_PKEY *k = EVP_PKEY_new_raw_private_key(EVP_PKEY_ED25519, NULL, seed, 32);
    int ok = k && EVP_PKEY_get_raw_public_key(k, out, &len) == 1 && len == 32;
    EVP_PKEY_free(k);
    return done(ok);
}
int32_t bssh_ed25519_sign(const uint8_t *seed, size_t sn, const uint8_t *m, size_t mn, uint8_t *sig, size_t gn) {
    size_t len = 64;
    if (sn != 32 || gn != 64) return FAIL;
    EVP_PKEY *k = EVP_PKEY_new_raw_private_key(EVP_PKEY_ED25519, NULL, seed, 32);
    EVP_MD_CTX *c = EVP_MD_CTX_new();
    int ok = k && c && EVP_DigestSignInit(c, NULL, NULL, NULL, k) == 1 &&
             EVP_DigestSign(c, sig, &len, NN(m), mn) == 1 && len == 64;
    EVP_MD_CTX_free(c);
    EVP_PKEY_free(k);
    return done(ok);
}
int32_t bssh_ed25519_verify(const uint8_t *pub, size_t pn, const uint8_t *m, size_t mn, const uint8_t *sig, size_t gn) {
    if (pn != 32 || gn != 64) return FAIL;
    EVP_PKEY *k = EVP_PKEY_new_raw_public_key(EVP_PKEY_ED25519, NULL, pub, 32);
    EVP_MD_CTX *c = EVP_MD_CTX_new();
    int r = FAIL;
    if (k && c && EVP_DigestVerifyInit(c, NULL, NULL, NULL, k) == 1)
        r = EVP_DigestVerify(c, sig, 64, NN(m), mn) == 1 ? OK : BADTAG;
    EVP_MD_CTX_free(c);
    EVP_PKEY_free(k);
    if (r != OK) ERR_clear_error();
    return r;
}

/* libcrypto's ChaCha20 leaves the raw key in its dead stack frames for short records
   (repro/openssl_chacha_stack.c), so overwrite the stack below us after every record. */
__attribute__((noinline)) static void scrub_stack(void) {
    uint8_t dead[4096];
    OPENSSL_cleanse(dead, sizeof dead);
}

/* One AEAD direction: the key is scheduled once, each record only sets a nonce. */
EVP_CIPHER_CTX *bssh_aead_new(uint32_t alg, const uint8_t *key, size_t kn, int32_t seal) {
    const EVP_CIPHER *ci = alg == 1 ? EVP_chacha20_poly1305() : alg == 2 ? EVP_aes_256_gcm() : NULL;
    if (!ci || kn != 32) return NULL;
    EVP_CIPHER_CTX *c = EVP_CIPHER_CTX_new();
    if (c && EVP_CipherInit_ex2(c, ci, key, NULL, seal != 0, NULL) != 1) {
        EVP_CIPHER_CTX_free(c);
        c = NULL;
    }
    if (!c) ERR_clear_error();
    return c;
}
void bssh_aead_free(EVP_CIPHER_CTX *c) { EVP_CIPHER_CTX_free(c); }

/* buf is plaintext || 16 spare bytes; encrypted in place, tag written to the tail. */
int32_t bssh_aead_seal(EVP_CIPHER_CTX *c, const uint8_t *nonce, size_t nn, const uint8_t *aad, size_t an,
                       uint8_t *buf, size_t bn) {
    int n = 0, f = 0;
    if (nn != 12 || bn < 16 || bn > INT_MAX || an > INT_MAX) return FAIL;
    int m = (int)(bn - 16);
    int ok = EVP_EncryptInit_ex2(c, NULL, NULL, nonce, NULL) == 1 &&
             (an == 0 || EVP_EncryptUpdate(c, NULL, &n, aad, (int)an) == 1) &&
             EVP_EncryptUpdate(c, buf, &n, buf, m) == 1 && n == m &&
             EVP_EncryptFinal_ex(c, buf + m, &f) == 1 && f == 0 &&
             EVP_CIPHER_CTX_ctrl(c, EVP_CTRL_AEAD_GET_TAG, 16, buf + m) == 1;
    scrub_stack();
    if (!ok) OPENSSL_cleanse(buf, bn);
    return done(ok);
}
/* buf is ciphertext || tag; decrypted in place, wiped when the tag does not match. */
int32_t bssh_aead_open(EVP_CIPHER_CTX *c, const uint8_t *nonce, size_t nn, const uint8_t *aad, size_t an,
                       uint8_t *buf, size_t bn) {
    int n = 0, f = 0;
    if (nn != 12 || bn < 16 || bn > INT_MAX || an > INT_MAX) return FAIL;
    int m = (int)(bn - 16);
    int ok = EVP_DecryptInit_ex2(c, NULL, NULL, nonce, NULL) == 1 &&
             EVP_CIPHER_CTX_ctrl(c, EVP_CTRL_AEAD_SET_TAG, 16, buf + m) == 1 &&
             (an == 0 || EVP_DecryptUpdate(c, NULL, &n, aad, (int)an) == 1) &&
             EVP_DecryptUpdate(c, buf, &n, buf, m) == 1 && n == m;
    int good = ok && EVP_DecryptFinal_ex(c, buf + m, &f) == 1;
    scrub_stack();
    if (!ok) { OPENSSL_cleanse(buf, bn); return done(0); }
    if (!good) {
        OPENSSL_cleanse(buf, bn);
        ERR_clear_error();
        return BADTAG;
    }
    return OK;
}
