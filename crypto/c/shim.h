/* Shared by the shim's C files. Return codes: 0 ok, -1 failure, -2 authentication refused (tag,
   signature or passphrase), -3 well formed but nothing we accept. */
#ifndef BSSH_SHIM_H
#define BSSH_SHIM_H
#include <limits.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/params.h>

#define OK 0
#define FAIL (-1)
#define REFUSED (-2)
#define UNSUPPORTED (-3)

/* Blood passes NULL for an empty slice, and some EVP calls read NULL as "not given". */
static const uint8_t EMPTY[1] = {0};
#define NN(p) ((p) ? (p) : EMPTY)

/* A stale entry in the error queue would confuse any other OpenSSL user in this thread. */
static inline int32_t done(int ok) {
    if (!ok) ERR_clear_error();
    return ok ? OK : FAIL;
}

/* libcrypto leaves key material in dead stack frames: ChaCha20 for short records
   (spike/repro/openssl_chacha_stack.c), big-number code in signing and key loading. The record path
   uses little stack, key operations a lot. */
void bssh_scrub_record(void);
void bssh_scrub_deep(void);

/* sign.c */
int bssh_ec_point(EVP_PKEY *k, uint8_t *out, size_t on);
int bssh_ec_public(const char *curve, const uint8_t *d, size_t dn, uint8_t *out, size_t on);

EVP_CIPHER_CTX *bssh_aead_new(uint32_t alg, const uint8_t *key, size_t kn, int32_t seal);
int32_t bssh_aead_open(EVP_CIPHER_CTX *c, const uint8_t *nonce, size_t nn, const uint8_t *aad, size_t an,
                       uint8_t *buf, size_t bn);

/* chacha20-poly1305@openssh.com, record.c. The first `clear` bytes of buf are the length field. */
typedef struct bssh_sshchacha bssh_sshchacha;
bssh_sshchacha *bssh_sshchacha_new(const uint8_t *key, size_t kn);
void bssh_sshchacha_free(bssh_sshchacha *c);
int32_t bssh_sshchacha_crypt(bssh_sshchacha *c, uint64_t seq, uint8_t *buf, size_t bn, size_t len_field, int seal);

#define bcrypt_pbkdf bssh_vendor_bcrypt_pbkdf
int bcrypt_pbkdf(const char *pass, size_t passlen, const uint8_t *salt, size_t saltlen,
                 uint8_t *key, size_t keylen, unsigned int rounds);
#endif
