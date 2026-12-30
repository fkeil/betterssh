/* Record protection. Everything works in place: one buffer in, the same buffer out. */
#include "shim.h"

/* One AEAD direction: the key is scheduled once, each record only sets a nonce. */
EVP_CIPHER_CTX *bssh_aead_new(uint32_t alg, const uint8_t *key, size_t kn, int32_t seal) {
    const EVP_CIPHER *ci = alg == 1 ? EVP_chacha20_poly1305() : alg == 2 ? EVP_aes_256_gcm() :
                           alg == 3 ? EVP_aes_128_gcm() : NULL;
    if (!ci || kn != (size_t)EVP_CIPHER_get_key_length(ci)) return NULL;
    EVP_CIPHER_CTX *c = EVP_CIPHER_CTX_new();
    if (c && EVP_CipherInit_ex2(c, ci, key, NULL, seal != 0, NULL) != 1) {
        EVP_CIPHER_CTX_free(c);
        c = NULL;
    }
    bssh_scrub_record();
    if (!c) ERR_clear_error();
    return c;
}
void bssh_cipher_free(EVP_CIPHER_CTX *c) { EVP_CIPHER_CTX_free(c); }

/* buf is plaintext || 16 spare bytes; the tag goes to the tail. */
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
    bssh_scrub_record();
    if (!ok) OPENSSL_cleanse(buf, bn);
    return done(ok);
}
/* buf is ciphertext || tag. OpenSSL writes plaintext before it checks the tag, so a refused record
   is wiped before anyone can read it. */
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
    bssh_scrub_record();
    if (good) return OK;
    OPENSSL_cleanse(buf, bn);
    ERR_clear_error();
    return ok ? REFUSED : FAIL;
}

/* AES-CTR keystream that runs on from call to call, as RFC 4344 wants. */
EVP_CIPHER_CTX *bssh_ctr_new(const uint8_t *key, size_t kn, const uint8_t *iv, size_t in) {
    const EVP_CIPHER *ci = kn == 16 ? EVP_aes_128_ctr() : kn == 24 ? EVP_aes_192_ctr() :
                           kn == 32 ? EVP_aes_256_ctr() : NULL;
    if (!ci || in != 16) return NULL;
    EVP_CIPHER_CTX *c = EVP_CIPHER_CTX_new();
    if (c && EVP_EncryptInit_ex2(c, ci, key, iv, NULL) != 1) {
        EVP_CIPHER_CTX_free(c);
        c = NULL;
    }
    bssh_scrub_record();
    if (!c) ERR_clear_error();
    return c;
}
int32_t bssh_ctr_apply(EVP_CIPHER_CTX *c, uint8_t *buf, size_t bn) {
    int n = 0;
    if (bn > INT_MAX) return FAIL;
    int ok = bn == 0 || (EVP_EncryptUpdate(c, buf, &n, buf, (int)bn) == 1 && (size_t)n == bn);
    bssh_scrub_record();
    if (!ok) OPENSSL_cleanse(buf, bn);
    return done(ok);
}

/* chacha20-poly1305@openssh.com (OpenSSH PROTOCOL.chacha20poly1305): K2, the first 32 key bytes, encrypts
   the payload from block 1 and makes the Poly1305 key in block 0; K1, the last 32, encrypts the length. */
struct bssh_sshchacha { EVP_CIPHER_CTX *main, *header; EVP_MAC_CTX *poly; };

void bssh_sshchacha_free(bssh_sshchacha *c) {
    if (!c) return;
    EVP_CIPHER_CTX_free(c->main);
    EVP_CIPHER_CTX_free(c->header);
    /* Freeing alone would leave the last one-time key in the heap. */
    if (c->poly) EVP_MAC_init(c->poly, (const uint8_t[32]){0}, 32, NULL);
    EVP_MAC_CTX_free(c->poly);
    OPENSSL_free(c);
    ERR_clear_error();
}
bssh_sshchacha *bssh_sshchacha_new(const uint8_t *key, size_t kn) {
    if (kn != 64) return NULL;
    bssh_sshchacha *c = OPENSSL_zalloc(sizeof *c);
    if (!c) return NULL;
    EVP_MAC *mac = EVP_MAC_fetch(NULL, "POLY1305", NULL);
    c->main = EVP_CIPHER_CTX_new();
    c->header = EVP_CIPHER_CTX_new();
    c->poly = mac ? EVP_MAC_CTX_new(mac) : NULL;
    EVP_MAC_free(mac);
    int ok = c->main && c->header && c->poly &&
             EVP_EncryptInit_ex2(c->main, EVP_chacha20(), key, NULL, NULL) == 1 &&
             EVP_EncryptInit_ex2(c->header, EVP_chacha20(), key + 32, NULL, NULL) == 1;
    bssh_scrub_record();
    if (ok) return c;
    bssh_sshchacha_free(c);
    ERR_clear_error();
    return NULL;
}
/* libcrypto's ChaCha20 IV is the 64-bit little-endian block counter, then the 8-byte nonce. */
static int chacha_at(EVP_CIPHER_CTX *c, uint64_t seq, uint8_t block, uint8_t *out, const uint8_t *in, size_t n) {
    uint8_t iv[16] = {block};
    int l = 0;
    for (int i = 0; i < 8; i++) iv[15 - i] = (uint8_t)(seq >> (8 * i));
    return EVP_EncryptInit_ex2(c, NULL, NULL, iv, NULL) == 1 &&
           (n == 0 || (EVP_EncryptUpdate(c, out, &l, in, (int)n) == 1 && (size_t)l == n));
}
/* buf is length field || payload || 16-byte tag. */
int32_t bssh_sshchacha_crypt(bssh_sshchacha *c, uint64_t seq, uint8_t *buf, size_t bn, size_t len_field, int seal) {
    uint8_t key[32] = {0}, tag[16];
    size_t tl = 0;
    if ((len_field != 0 && len_field != 4) || bn < len_field + 16 || bn > INT_MAX) return FAIL;
    size_t m = bn - 16;
    int ok = chacha_at(c->main, seq, 0, key, key, 32), good = 1;
    if (ok && seal)
        ok = chacha_at(c->header, seq, 0, buf, buf, len_field) &&
             chacha_at(c->main, seq, 1, buf + len_field, buf + len_field, m - len_field);
    ok = ok && EVP_MAC_init(c->poly, key, 32, NULL) == 1 && EVP_MAC_update(c->poly, buf, m) == 1 &&
         EVP_MAC_final(c->poly, tag, &tl, 16) == 1 && tl == 16;
    if (ok && seal) memcpy(buf + m, tag, 16);
    if (ok && !seal) {
        good = CRYPTO_memcmp(tag, buf + m, 16) == 0;
        if (good)
            ok = chacha_at(c->header, seq, 0, buf, buf, len_field) &&
                 chacha_at(c->main, seq, 1, buf + len_field, buf + len_field, m - len_field);
    }
    /* A correct tag for a forged record must not stay around either. */
    OPENSSL_cleanse(key, sizeof key);
    OPENSSL_cleanse(tag, sizeof tag);
    bssh_scrub_record();
    if (ok && good) return OK;
    OPENSSL_cleanse(buf, bn);
    ERR_clear_error();
    return ok ? REFUSED : FAIL;
}
int32_t bssh_sshchacha_seal(bssh_sshchacha *c, uint64_t seq, uint8_t *buf, size_t bn) {
    return bssh_sshchacha_crypt(c, seq, buf, bn, 4, 1);
}
int32_t bssh_sshchacha_open(bssh_sshchacha *c, uint64_t seq, uint8_t *buf, size_t bn) {
    return bssh_sshchacha_crypt(c, seq, buf, bn, 4, 0);
}
/* The length alone, needed before the rest has arrived. It is not authenticated yet. */
int32_t bssh_sshchacha_length(bssh_sshchacha *c, uint64_t seq, const uint8_t *head, size_t hn, uint8_t *out, size_t on) {
    if (hn != 4 || on != 4) return FAIL;
    int ok = chacha_at(c->header, seq, 0, out, head, 4);
    bssh_scrub_record();
    return done(ok);
}
