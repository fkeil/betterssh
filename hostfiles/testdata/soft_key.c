/* A security key without a device, for the scripts against_openssh.sh: a library that ssh and ssh-keygen load as
   SecurityKeyProvider (OpenSSH's sk-api.h, version 0x000a0000). The key handle is the private key itself, so it protects
   nothing. Signatures carry the flags in the environment variable SOFT_KEY_FLAGS, a digit: 1 is a touch, 4 a PIN; and the counter in
   SOFT_KEY_COUNTER, below 256. */
#include <openssl/ec.h>
#include <openssl/evp.h>
#include <openssl/sha.h>
#include <openssl/x509.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

struct sk_enroll_response {
    uint8_t flags;
    uint8_t *public_key; size_t public_key_len;
    uint8_t *key_handle; size_t key_handle_len;
    uint8_t *signature; size_t signature_len;
    uint8_t *attestation_cert; size_t attestation_cert_len;
    uint8_t *authdata; size_t authdata_len;
};
struct sk_sign_response {
    uint8_t flags;
    uint32_t counter;
    uint8_t *sig_r; size_t sig_r_len;
    uint8_t *sig_s; size_t sig_s_len;
};
enum { ECDSA = 0, ED25519 = 1 };

uint32_t sk_api_version(void) { return 0x000a0000; }

int sk_enroll(uint32_t alg, const uint8_t *challenge, size_t challenge_len, const char *application, uint8_t flags, const char *pin,
              void **options, struct sk_enroll_response **out) {
    (void)challenge; (void)challenge_len; (void)application; (void)pin; (void)options;
    struct sk_enroll_response *r = calloc(1, sizeof *r);
    EVP_PKEY *k = alg == ED25519 ? EVP_PKEY_Q_keygen(NULL, NULL, "ED25519") : EVP_PKEY_Q_keygen(NULL, NULL, "EC", "P-256");
    if (!r || !k) return -1;
    r->flags = flags;
    if (alg == ED25519) {
        r->public_key = malloc(r->public_key_len = 32);
        EVP_PKEY_get_raw_public_key(k, r->public_key, &r->public_key_len);
    } else r->public_key_len = EVP_PKEY_get1_encoded_public_key(k, &r->public_key);
    int n = i2d_PrivateKey(k, &r->key_handle);
    r->key_handle_len = n > 0 ? (size_t)n : 0;
    r->signature = calloc(1, 1);
    EVP_PKEY_free(k);
    *out = r;
    return n > 0 && r->public_key_len > 0 ? 0 : -1;
}

int sk_sign(uint32_t alg, const uint8_t *data, size_t data_len, const char *application, const uint8_t *handle, size_t handle_len,
            uint8_t flags, const char *pin, void **options, struct sk_sign_response **out) {
    (void)flags; (void)pin; (void)options;
    const char *say = getenv("SOFT_KEY_FLAGS"), *count = getenv("SOFT_KEY_COUNTER");
    struct sk_sign_response *r = calloc(1, sizeof *r);
    uint8_t m[69] = {0}, sig[128];
    size_t n = sizeof sig;
    EVP_PKEY *k = d2i_AutoPrivateKey(NULL, &handle, (long)handle_len);
    EVP_MD_CTX *c = EVP_MD_CTX_new();
    if (!r || !k || !c) return -1;
    r->flags = say ? (uint8_t)(say[0] - '0') : 1;
    r->counter = count ? (uint8_t)atoi(count) : 1;
    SHA256((const uint8_t *)application, strlen(application), m);
    m[32] = r->flags;
    m[36] = (uint8_t)r->counter;
    SHA256(data, data_len, m + 37);
    if (EVP_DigestSignInit(c, NULL, alg == ED25519 ? NULL : EVP_sha256(), NULL, k) != 1 || EVP_DigestSign(c, sig, &n, m, sizeof m) != 1) return -1;
    if (alg == ED25519) {
        r->sig_r = malloc(r->sig_r_len = n);
        memcpy(r->sig_r, sig, n);
    } else {
        const uint8_t *p = sig;
        ECDSA_SIG *s = d2i_ECDSA_SIG(NULL, &p, (long)n);
        r->sig_r = malloc(r->sig_r_len = r->sig_s_len = 32);
        r->sig_s = malloc(32);
        BN_bn2binpad(ECDSA_SIG_get0_r(s), r->sig_r, 32);
        BN_bn2binpad(ECDSA_SIG_get0_s(s), r->sig_s, 32);
        ECDSA_SIG_free(s);
    }
    EVP_MD_CTX_free(c);
    EVP_PKEY_free(k);
    *out = r;
    return 0;
}

int sk_load_resident_keys(const char *pin, void **options, void ***keys, size_t *n) {
    (void)pin; (void)options; (void)keys; (void)n;
    return -2;
}
