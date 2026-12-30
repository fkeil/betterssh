/* Decrypting private key files. The derived key never leaves this file's stack, which is wiped. */
#include "shim.h"
#include <openssl/asn1.h>
#include <openssl/objects.h>
#include <openssl/pkcs12.h>
#include <openssl/x509.h>

static int cbc(const EVP_CIPHER *ci, const uint8_t *key, const uint8_t *iv, uint8_t *buf, size_t n, int pad, int *out) {
    EVP_CIPHER_CTX *c = EVP_CIPHER_CTX_new();
    int a = 0, b = 0;
    int ok = c && EVP_DecryptInit_ex2(c, ci, key, iv, NULL) == 1 && EVP_CIPHER_CTX_set_padding(c, pad) == 1 &&
             EVP_DecryptUpdate(c, buf, &a, buf, (int)n) == 1 && EVP_DecryptFinal_ex(c, buf + a, &b) == 1;
    EVP_CIPHER_CTX_free(c);
    *out = a + b;
    return ok;
}

/* An openssh-key-v1 private section, in place: bcrypt_pbkdf makes key || iv. buf ends with the tag for the
   ciphers that have one. `cipher`: 1..3 AES-128/192/256-CTR, 4..6 the same in CBC, 7/8 AES-128/256-GCM,
   9 chacha20-poly1305@openssh.com. */
int32_t bssh_openssh_decrypt(uint32_t cipher, const uint8_t *pass, size_t pn, const uint8_t *salt, size_t sn,
                             uint32_t rounds, uint8_t *buf, size_t bn) {
    const EVP_CIPHER *ci = NULL;
    uint8_t dk[64];
    size_t kn = 64, in = 0;
    int r = FAIL, n = 0;
    if (cipher >= 1 && cipher <= 3) ci = cipher == 1 ? EVP_aes_128_ctr() : cipher == 2 ? EVP_aes_192_ctr() : EVP_aes_256_ctr();
    if (cipher >= 4 && cipher <= 6) ci = cipher == 4 ? EVP_aes_128_cbc() : cipher == 5 ? EVP_aes_192_cbc() : EVP_aes_256_cbc();
    if (cipher == 7 || cipher == 8) ci = cipher == 7 ? EVP_aes_128_gcm() : EVP_aes_256_gcm();
    if (cipher < 1 || cipher > 9 || bn == 0 || bn > INT_MAX) return FAIL;
    if (ci) { kn = (size_t)EVP_CIPHER_get_key_length(ci); in = (size_t)EVP_CIPHER_get_iv_length(ci); }
    if (bcrypt_pbkdf((const char *)NN(pass), pn, NN(salt), sn, dk, kn + in, rounds) == 0) {
        if (cipher <= 6) {
            r = cbc(ci, dk, dk + kn, buf, bn, 0, &n) && (size_t)n == bn ? OK : FAIL;
        } else if (cipher <= 8) {
            EVP_CIPHER_CTX *c = bssh_aead_new(cipher == 8 ? 2 : 3, dk, kn, 0);
            if (c) r = bssh_aead_open(c, dk + kn, 12, NULL, 0, buf, bn);
            EVP_CIPHER_CTX_free(c);
        } else {
            bssh_sshchacha *c = bssh_sshchacha_new(dk, 64);
            if (c) r = bssh_sshchacha_crypt(c, 0, buf, bn, 0, 0);
            bssh_sshchacha_free(c);
        }
    }
    OPENSSL_cleanse(dk, sizeof dk);
    bssh_scrub_deep();
    if (r != OK) ERR_clear_error();
    return r;
}

/* OpenSSL's old PEM encryption: one round of MD5 over passphrase and the first 8 IV bytes. Returns the
   plaintext length. `cipher`: 1..3 AES-128/192/256-CBC, 4 DES-EDE3-CBC. */
int64_t bssh_pem_decrypt(uint32_t cipher, const uint8_t *pass, size_t pn, const uint8_t *iv, size_t in,
                         uint8_t *buf, size_t bn) {
    const EVP_CIPHER *ci = cipher == 1 ? EVP_aes_128_cbc() : cipher == 2 ? EVP_aes_192_cbc() :
                           cipher == 3 ? EVP_aes_256_cbc() : cipher == 4 ? EVP_des_ede3_cbc() : NULL;
    uint8_t key[EVP_MAX_KEY_LENGTH];
    int n = 0;
    if (!ci || in != (size_t)EVP_CIPHER_get_iv_length(ci) || bn == 0 || bn > INT_MAX || pn > INT_MAX) return FAIL;
    int ok = EVP_BytesToKey(ci, EVP_md5(), iv, NN(pass), (int)pn, 1, key, NULL) == EVP_CIPHER_get_key_length(ci) &&
             cbc(ci, key, iv, buf, bn, 1, &n);
    OPENSSL_cleanse(key, sizeof key);
    bssh_scrub_deep();
    if (ok) return n;
    ERR_clear_error();
    return REFUSED;
}

/* A key file may ask for any amount of work; more than this is an attack or a mistake. */
#define MAX_PBKDF2_ROUNDS 10000000
/* N * r: libcrypto stops at 32 MiB, which is 128 bytes for each of these. */
#define MAX_SCRYPT_BLOCKS (1u << 18)
#define MAX_SCRYPT_PARALLEL 64

static int kdf_affordable(const X509_ALGOR *alg) {
    const ASN1_OBJECT *oid;
    const void *param;
    int type, ok = 0;
    int64_t rounds = 0;
    X509_ALGOR_get0(&oid, &type, &param, alg);
    if (OBJ_obj2nid(oid) != NID_pbes2 || type != V_ASN1_SEQUENCE) return 0;
    PBE2PARAM *pbe = ASN1_item_unpack(param, ASN1_ITEM_rptr(PBE2PARAM));
    if (!pbe) return 0;
    X509_ALGOR_get0(&oid, &type, &param, pbe->keyfunc);
    if (type == V_ASN1_SEQUENCE && OBJ_obj2nid(oid) == NID_id_pbkdf2) {
        PBKDF2PARAM *k = ASN1_item_unpack(param, ASN1_ITEM_rptr(PBKDF2PARAM));
        ok = k && ASN1_INTEGER_get_int64(&rounds, k->iter) == 1 && rounds >= 1 && rounds <= MAX_PBKDF2_ROUNDS;
        PBKDF2PARAM_free(k);
    } else if (type == V_ASN1_SEQUENCE && OBJ_obj2nid(oid) == NID_id_scrypt) {
        uint64_t n = 0, r = 0, p = 0;
        SCRYPT_PARAMS *k = ASN1_item_unpack(param, ASN1_ITEM_rptr(SCRYPT_PARAMS));
        ok = k && ASN1_INTEGER_get_uint64(&n, k->costParameter) == 1 && ASN1_INTEGER_get_uint64(&r, k->blockSize) == 1 &&
             ASN1_INTEGER_get_uint64(&p, k->parallelizationParameter) == 1 && n && r && p &&
             n < MAX_SCRYPT_BLOCKS && r <= (MAX_SCRYPT_BLOCKS - 1) / n && p <= MAX_SCRYPT_PARALLEL;
        SCRYPT_PARAMS_free(k);
    }
    PBE2PARAM_free(pbe);
    return ok;
}

/* A PKCS#8 EncryptedPrivateKeyInfo with PBES2. Writes the DER key inside and returns its length. Reading that
   key is not left to libcrypto: its decoders free their copies of the private key without wiping them. */
int64_t bssh_pkcs8_decrypt(const uint8_t *der, size_t n, const uint8_t *pass, size_t pn, uint8_t *out, size_t on) {
    const uint8_t *p = der;
    const X509_ALGOR *alg = NULL;
    const ASN1_OCTET_STRING *body = NULL;
    uint8_t *plain = NULL;
    int len = 0;
    int64_t r = FAIL;
    if (n == 0 || n > INT_MAX || pn > INT_MAX) return FAIL;
    X509_SIG *x = d2i_X509_SIG(NULL, &p, (long)n);
    if (x) X509_SIG_get0(x, &alg, &body);
    if (x && p == der + n && !kdf_affordable(alg)) {
        r = UNSUPPORTED;
    } else if (x && p == der + n) {
        r = REFUSED;
        if (PKCS12_pbe_crypt(alg, (const char *)NN(pass), (int)pn, ASN1_STRING_get0_data(body),
                             ASN1_STRING_length(body), &plain, &len, 0) && len >= 0 && (size_t)len <= on) {
            memcpy(out, plain, (size_t)len);
            r = len;
        }
        OPENSSL_clear_free(plain, len > 0 ? (size_t)len : 0);
    }
    X509_SIG_free(x);
    bssh_scrub_deep();
    if (r < 0) ERR_clear_error();
    return r;
}
