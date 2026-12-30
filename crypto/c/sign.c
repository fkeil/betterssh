/* Long-lived signing keys, kept inside libcrypto, and signature checks. */
#include "shim.h"
#include <openssl/bn.h>
#include <openssl/ec.h>

#define ED25519 1
#define EC256 2
#define EC384 3
#define EC521 4
#define RSA 5
#define RSA_MIN_BITS 2048
#define RSA_MAX_BITS 16384

static const char *curve_of(uint32_t kind) {
    return kind == EC256 ? "P-256" : kind == EC384 ? "P-384" : kind == EC521 ? "P-521" : NULL;
}
static size_t field_of(uint32_t kind) { return kind == EC256 ? 32 : kind == EC384 ? 48 : 66; }
static const EVP_MD *curve_md(uint32_t kind) {
    return kind == EC256 ? EVP_sha256() : kind == EC384 ? EVP_sha384() : EVP_sha512();
}
static const EVP_MD *rsa_md(uint32_t hash) {
    return hash == 256 ? EVP_sha256() : hash == 512 ? EVP_sha512() : NULL;
}

int32_t bssh_key_kind(EVP_PKEY *k) {
    char g[64];
    size_t n = 0;
    if (EVP_PKEY_is_a(k, "ED25519")) return ED25519;
    if (EVP_PKEY_is_a(k, "RSA")) {
        int bits = EVP_PKEY_get_bits(k);
        return bits >= RSA_MIN_BITS && bits <= RSA_MAX_BITS ? RSA : FAIL;
    }
    if (!EVP_PKEY_is_a(k, "EC") || EVP_PKEY_get_group_name(k, g, sizeof g, &n) != 1) return FAIL;
    if (!strcmp(g, "prime256v1") || !strcmp(g, "P-256")) return EC256;
    if (!strcmp(g, "secp384r1") || !strcmp(g, "P-384")) return EC384;
    if (!strcmp(g, "secp521r1") || !strcmp(g, "P-521")) return EC521;
    return FAIL;
}

static int verify(EVP_PKEY *k, const EVP_MD *md, const uint8_t *m, size_t mn, const uint8_t *sig, size_t sn) {
    EVP_MD_CTX *c = EVP_MD_CTX_new();
    int r = FAIL;
    if (k && c && EVP_DigestVerifyInit(c, NULL, md, NULL, k) == 1)
        r = EVP_DigestVerify(c, sig, sn, NN(m), mn) == 1 ? OK : REFUSED;
    EVP_MD_CTX_free(c);
    if (r != OK) ERR_clear_error();
    return r;
}
static int sign(EVP_PKEY *k, const EVP_MD *md, const uint8_t *m, size_t mn, uint8_t *sig, size_t *sn) {
    EVP_MD_CTX *c = EVP_MD_CTX_new();
    int ok = c && EVP_DigestSignInit(c, NULL, md, NULL, k) == 1 && EVP_DigestSign(c, sig, sn, NN(m), mn) == 1;
    EVP_MD_CTX_free(c);
    return ok;
}

/* r || s, each as wide as the curve's field. */
static int raw_from_der(const uint8_t *der, size_t n, uint8_t *out, size_t field) {
    const uint8_t *p = der;
    const BIGNUM *r, *s;
    ECDSA_SIG *e = d2i_ECDSA_SIG(NULL, &p, (long)n);
    if (!e) return 0;
    ECDSA_SIG_get0(e, &r, &s);
    int ok = BN_bn2binpad(r, out, (int)field) == (int)field && BN_bn2binpad(s, out + field, (int)field) == (int)field;
    ECDSA_SIG_free(e);
    return ok;
}
static int der_from_raw(const uint8_t *raw, size_t field, uint8_t **der) {
    ECDSA_SIG *e = ECDSA_SIG_new();
    BIGNUM *r = BN_bin2bn(raw, (int)field, NULL), *s = BN_bin2bn(raw + field, (int)field, NULL);
    int n = 0;
    *der = NULL;
    if (e && r && s && ECDSA_SIG_set0(e, r, s) == 1) { r = s = NULL; n = i2d_ECDSA_SIG(e, der); }
    BN_free(r);
    BN_free(s);
    ECDSA_SIG_free(e);
    return n;
}

/* The signature's length, or -1. `hash` chooses rsa-sha2-256 or -512 and is ignored for other keys. */
int64_t bssh_key_sign(EVP_PKEY *k, uint32_t hash, const uint8_t *m, size_t mn, uint8_t *out, size_t on) {
    int32_t kind = bssh_key_kind(k);
    size_t len = on;
    int ok = 0;
    if (kind == ED25519) {
        ok = on >= 64 && sign(k, NULL, m, mn, out, &len) && len == 64;
    } else if (kind == RSA) {
        size_t want = (size_t)EVP_PKEY_get_size(k);
        ok = rsa_md(hash) && on >= want && sign(k, rsa_md(hash), m, mn, out, &len) && len == want;
    } else if (kind > 0) {
        uint8_t der[160];
        size_t dn = sizeof der;
        len = 2 * field_of((uint32_t)kind);
        ok = on >= len && sign(k, curve_md((uint32_t)kind), m, mn, der, &dn) &&
             raw_from_der(der, dn, out, field_of((uint32_t)kind));
    }
    bssh_scrub_deep();
    if (ok) return (int64_t)len;
    ERR_clear_error();
    return FAIL;
}

/* A public exponent over 64 bits only makes verification slow for whoever checks the key. */
static int rsa_public_ok(const BIGNUM *n, const BIGNUM *e) {
    return n && e && BN_num_bits(n) >= RSA_MIN_BITS && BN_num_bits(n) <= RSA_MAX_BITS && BN_is_odd(n) &&
           BN_is_odd(e) && !BN_is_one(e) && BN_num_bits(e) <= 64;
}
static int rsa_ok(EVP_PKEY *k) {
    BIGNUM *n = NULL, *e = NULL;
    int ok = EVP_PKEY_get_bn_param(k, OSSL_PKEY_PARAM_RSA_N, &n) == 1 &&
             EVP_PKEY_get_bn_param(k, OSSL_PKEY_PARAM_RSA_E, &e) == 1 && rsa_public_ok(n, e);
    BN_free(n);
    BN_free(e);
    return ok;
}

/* The last step of every loader: takes over k and gives it back only if it is a kind we accept and its halves
   belong together. A trial signature finds any mismatch, at far less cost than RSA primality tests. */
static EVP_PKEY *accept_key(EVP_PKEY *k, int32_t *why) {
    static const uint8_t probe[] = "bssh key check";
    int32_t kind = k ? bssh_key_kind(k) : FAIL;
    int ok = kind > 0 && (kind != RSA || rsa_ok(k));
    *why = k && !ok ? UNSUPPORTED : FAIL;
    if (ok && kind != ED25519) {
        const EVP_MD *md = kind == RSA ? EVP_sha256() : curve_md((uint32_t)kind);
        uint8_t sig[RSA_MAX_BITS / 8];
        size_t n = sizeof sig;
        ok = sign(k, md, probe, sizeof probe, sig, &n) && verify(k, md, probe, sizeof probe, sig, n) == OK;
    }
    bssh_scrub_deep();
    if (ok) *why = OK;
    if (ok) return k;
    EVP_PKEY_free(k);
    ERR_clear_error();
    return NULL;
}

EVP_PKEY *bssh_key_ed25519(const uint8_t *seed, size_t sn, const uint8_t *pub, size_t pn, int32_t *why) {
    uint8_t own[32];
    size_t len = 32;
    *why = FAIL;
    if (sn != 32 || (pn != 0 && pn != 32)) return NULL;
    EVP_PKEY *k = EVP_PKEY_new_raw_private_key(EVP_PKEY_ED25519, NULL, seed, 32);
    /* Signing with somebody else's public half would give the private key away. */
    if (k && pn && (EVP_PKEY_get_raw_public_key(k, own, &len) != 1 || len != 32 || memcmp(own, pub, 32) != 0)) {
        EVP_PKEY_free(k);
        k = NULL;
    }
    return accept_key(k, why);
}

/* OSSL_PARAM wants native byte order, and unlike OSSL_PARAM_BLD this leaves no copy we cannot wipe. */
typedef struct { OSSL_PARAM p[12]; int n; uint8_t *mem; size_t used, cap; } params;

static int push_bn(params *a, const char *name, const BIGNUM *b) {
    size_t n = b ? (size_t)BN_num_bytes(b) : 0;
    if (n == 0) n = 1;
    if (!b || a->n >= 10 || n > a->cap - a->used || BN_bn2nativepad(b, a->mem + a->used, (int)n) != (int)n) return 0;
    a->p[a->n++] = OSSL_PARAM_construct_BN(name, a->mem + a->used, n);
    a->used += n;
    return 1;
}
static EVP_PKEY *load(params *a, const char *type, int selection) {
    EVP_PKEY_CTX *c = EVP_PKEY_CTX_new_from_name(NULL, type, NULL);
    EVP_PKEY *k = NULL;
    a->p[a->n] = OSSL_PARAM_construct_end();
    if (!c || EVP_PKEY_fromdata_init(c) != 1 || EVP_PKEY_fromdata(c, &k, selection, a->p) != 1) k = NULL;
    EVP_PKEY_CTX_free(c);
    return k;
}
static EVP_PKEY *ec_load(uint32_t kind, const BIGNUM *d, const uint8_t *point, size_t pn) {
    uint8_t mem[80];
    params a = {.mem = mem, .cap = sizeof mem};
    if (!curve_of(kind) || pn != 1 + 2 * field_of(kind) || point[0] != 4) return NULL;
    a.p[a.n++] = OSSL_PARAM_construct_utf8_string(OSSL_PKEY_PARAM_GROUP_NAME, (char *)curve_of(kind), 0);
    /* fromdata refuses a point that is not on the curve. */
    a.p[a.n++] = OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_PUB_KEY, (void *)point, pn);
    EVP_PKEY *k = !d || push_bn(&a, OSSL_PKEY_PARAM_PRIV_KEY, d)
                      ? load(&a, "EC", d ? EVP_PKEY_KEYPAIR : EVP_PKEY_PUBLIC_KEY) : NULL;
    OPENSSL_cleanse(mem, sizeof mem);
    return k;
}
/* The uncompressed point of a key. Not OSSL_PKEY_PARAM_PUB_KEY, which is compressed in early 3.0 versions. */
int bssh_ec_point(EVP_PKEY *k, uint8_t *out, size_t on) {
    BIGNUM *x = NULL, *y = NULL;
    int field = (int)(on / 2);
    int ok = on % 2 == 1 && EVP_PKEY_get_bn_param(k, OSSL_PKEY_PARAM_EC_PUB_X, &x) == 1 &&
             EVP_PKEY_get_bn_param(k, OSSL_PKEY_PARAM_EC_PUB_Y, &y) == 1 && BN_bn2binpad(x, out + 1, field) == field &&
             BN_bn2binpad(y, out + 1 + field, field) == field;
    if (ok) out[0] = 4;
    BN_free(x);
    BN_free(y);
    return ok;
}
/* The uncompressed point of a private key: fromdata does not work it out. */
int bssh_ec_public(const char *curve, const uint8_t *d, size_t dn, uint8_t *out, size_t on) {
    EC_GROUP *g = EC_GROUP_new_by_curve_name(EC_curve_nist2nid(curve));
    EC_POINT *q = g ? EC_POINT_new(g) : NULL;
    BIGNUM *b = BN_bin2bn(d, (int)dn, BN_secure_new());
    BN_CTX *c = BN_CTX_secure_new();
    int ok = q && b && c && !BN_is_zero(b) && BN_cmp(b, EC_GROUP_get0_order(g)) < 0 &&
             EC_POINT_mul(g, q, b, NULL, NULL, c) == 1 &&
             EC_POINT_point2oct(g, q, POINT_CONVERSION_UNCOMPRESSED, out, on, c) == on;
    BN_CTX_free(c);
    BN_clear_free(b);
    EC_POINT_free(q);
    EC_GROUP_free(g);
    return ok;
}
EVP_PKEY *bssh_key_ecdsa(uint32_t kind, const uint8_t *d, size_t dn, const uint8_t *point, size_t pn, int32_t *why) {
    uint8_t own[133];
    *why = FAIL;
    if (!curve_of(kind) || dn == 0 || dn > 66) return NULL;
    if (pn == 0) {
        pn = 1 + 2 * field_of(kind);
        if (!bssh_ec_public(curve_of(kind), d, dn, own, pn)) return accept_key(NULL, why);
        point = own;
    }
    BIGNUM *b = BN_bin2bn(d, (int)dn, BN_secure_new());
    EVP_PKEY *k = b ? ec_load(kind, b, point, pn) : NULL;
    BN_clear_free(b);
    return accept_key(k, why);
}

EVP_PKEY *bssh_key_rsa(const uint8_t *n, size_t nn, const uint8_t *e, size_t en, const uint8_t *d, size_t dn,
                       const uint8_t *p, size_t pn, const uint8_t *q, size_t qn, const uint8_t *qi, size_t in,
                       int32_t *why) {
    static const char *const names[8] = {
        OSSL_PKEY_PARAM_RSA_N, OSSL_PKEY_PARAM_RSA_E, OSSL_PKEY_PARAM_RSA_D, OSSL_PKEY_PARAM_RSA_FACTOR1,
        OSSL_PKEY_PARAM_RSA_FACTOR2, OSSL_PKEY_PARAM_RSA_COEFFICIENT1, OSSL_PKEY_PARAM_RSA_EXPONENT1,
        OSSL_PKEY_PARAM_RSA_EXPONENT2};
    const uint8_t *src[6] = {n, e, d, p, q, qi};
    const size_t len[6] = {nn, en, dn, pn, qn, in};
    BIGNUM *b[8] = {0}, *t = BN_secure_new();
    BN_CTX *c = BN_CTX_secure_new();
    params a = {.cap = 8 * (RSA_MAX_BITS / 8 + 1)};
    EVP_PKEY *k = NULL;
    int ok = t && c && (a.mem = OPENSSL_malloc(a.cap)) != NULL;
    for (int i = 0; ok && i < 6; i++) {
        ok = len[i] > 0 && len[i] <= RSA_MAX_BITS / 8 + 1 &&
             (b[i] = BN_bin2bn(src[i], (int)len[i], BN_secure_new())) != NULL;
        if (ok && i > 1) BN_set_flags(b[i], BN_FLG_CONSTTIME);
    }
    /* The file has no d mod (p-1) and d mod (q-1). */
    for (int i = 0; ok && i < 2; i++)
        ok = !BN_is_zero(b[3 + i]) && !BN_is_one(b[3 + i]) && (b[6 + i] = BN_secure_new()) != NULL &&
             BN_copy(t, b[3 + i]) && BN_sub_word(t, 1) && BN_mod(b[6 + i], b[2], t, c);
    ok = ok && rsa_public_ok(b[0], b[1]) && BN_mul(t, b[3], b[4], c) && BN_cmp(t, b[0]) == 0;
    for (int i = 0; ok && i < 8; i++) ok = push_bn(&a, names[i], b[i]);
    if (ok) k = load(&a, "RSA", EVP_PKEY_KEYPAIR);
    int size_ok = b[1] == NULL || rsa_public_ok(b[0], b[1]);
    for (int i = 0; i < 8; i++) BN_clear_free(b[i]);
    BN_clear_free(t);
    BN_CTX_free(c);
    OPENSSL_clear_free(a.mem, a.cap);
    k = accept_key(k, why);
    if (!size_ok) *why = UNSUPPORTED;
    return k;
}

/* Part 0 is the Ed25519 key, the EC point or RSA's e; part 1 is RSA's n. Returns the length. */
int64_t bssh_key_public(EVP_PKEY *k, uint32_t part, uint8_t *out, size_t on) {
    int32_t kind = bssh_key_kind(k);
    size_t len = on;
    int ok = 0;
    if (kind == ED25519) {
        ok = part == 0 && EVP_PKEY_get_raw_public_key(k, out, &len) == 1;
    } else if (kind == RSA) {
        BIGNUM *b = NULL;
        ok = part < 2 && EVP_PKEY_get_bn_param(k, part ? OSSL_PKEY_PARAM_RSA_N : OSSL_PKEY_PARAM_RSA_E, &b) == 1 &&
             (size_t)BN_num_bytes(b) <= on;
        if (ok) len = (size_t)BN_bn2bin(b, out);
        BN_free(b);
    } else if (kind > 0) {
        len = 1 + 2 * field_of((uint32_t)kind);
        ok = part == 0 && on >= len && bssh_ec_point(k, out, len);
    }
    if (ok) return (int64_t)len;
    ERR_clear_error();
    return FAIL;
}
void bssh_key_free(EVP_PKEY *k) {
    EVP_PKEY_free(k);
    bssh_scrub_deep();
}

int32_t bssh_ed25519_verify(const uint8_t *pub, size_t pn, const uint8_t *m, size_t mn, const uint8_t *sig, size_t sn) {
    if (pn != 32) return FAIL;
    if (sn != 64) return REFUSED;
    EVP_PKEY *k = EVP_PKEY_new_raw_public_key(EVP_PKEY_ED25519, NULL, pub, 32);
    int r = verify(k, NULL, m, mn, sig, sn);
    EVP_PKEY_free(k);
    return r;
}
int32_t bssh_ecdsa_verify(uint32_t kind, const uint8_t *point, size_t pn, const uint8_t *m, size_t mn,
                          const uint8_t *sig, size_t sn) {
    if (!curve_of(kind)) return FAIL;
    if (sn != 2 * field_of(kind)) return REFUSED;
    uint8_t *der = NULL;
    EVP_PKEY *k = ec_load(kind, NULL, point, pn);
    int n = k ? der_from_raw(sig, field_of(kind), &der) : 0;
    int r = n > 0 ? verify(k, curve_md(kind), m, mn, der, (size_t)n) : done(0);
    OPENSSL_free(der);
    EVP_PKEY_free(k);
    return r;
}
int32_t bssh_rsa_verify(uint32_t hash, const uint8_t *n, size_t nn, const uint8_t *e, size_t en,
                        const uint8_t *m, size_t mn, const uint8_t *sig, size_t sn) {
    uint8_t mem[RSA_MAX_BITS / 8 + 16];
    params a = {.mem = mem, .cap = sizeof mem};
    if (!rsa_md(hash) || nn == 0 || nn > RSA_MAX_BITS / 8 + 1 || en == 0 || en > 9) return FAIL;
    BIGNUM *bn = BN_bin2bn(n, (int)nn, NULL), *be = BN_bin2bn(e, (int)en, NULL);
    EVP_PKEY *k = rsa_public_ok(bn, be) && push_bn(&a, OSSL_PKEY_PARAM_RSA_N, bn) &&
                  push_bn(&a, OSSL_PKEY_PARAM_RSA_E, be) ? load(&a, "RSA", EVP_PKEY_PUBLIC_KEY) : NULL;
    int r = !k ? done(0) : sn != (size_t)EVP_PKEY_get_size(k) ? REFUSED : verify(k, rsa_md(hash), m, mn, sig, sn);
    EVP_PKEY_free(k);
    BN_free(bn);
    BN_free(be);
    return r;
}
