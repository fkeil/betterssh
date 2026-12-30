/* Ephemeral key agreement. Groups use their TLS numbers. */
#include "shim.h"

#define X25519 0x001D
#define P256 0x0017
#define P384 0x0018
#define P521 0x0019
#define HYBRID 0x11EC
#define MLKEM_EK 1184
#define MLKEM_CT 1088

typedef struct { uint32_t group; EVP_PKEY *key, *kem; } bssh_eph;

static const char *curve_of(uint32_t g) {
    return g == P256 ? "P-256" : g == P384 ? "P-384" : g == P521 ? "P-521" : NULL;
}
static size_t secret_len(uint32_t g) {
    switch (g) {
    case X25519: case P256: return 32;
    case P384: return 48;
    case P521: return 66;
    case HYBRID: return 64;
    default: return 0;
    }
}
static size_t public_len(uint32_t g) { return g == X25519 ? 32 : 1 + 2 * secret_len(g); }

/* ML-KEM-768 came with OpenSSL 3.5. Asked by name, so older headers still compile this. */
int32_t bssh_mlkem_supported(void) {
    EVP_KEYMGMT *m = EVP_KEYMGMT_fetch(NULL, "ML-KEM-768", NULL);
    EVP_KEYMGMT_free(m);
    ERR_clear_error();
    return m != NULL;
}

static EVP_PKEY *from_params(const char *type, int selection, OSSL_PARAM *p) {
    EVP_PKEY_CTX *c = EVP_PKEY_CTX_new_from_name(NULL, type, NULL);
    EVP_PKEY *k = NULL;
    if (!c || EVP_PKEY_fromdata_init(c) != 1 || EVP_PKEY_fromdata(c, &k, selection, p) != 1) k = NULL;
    EVP_PKEY_CTX_free(c);
    return k;
}
static EVP_PKEY *mlkem_from(const char *param, const uint8_t *d, size_t n, int selection) {
    OSSL_PARAM p[2] = {OSSL_PARAM_construct_octet_string(param, (void *)d, n), OSSL_PARAM_construct_end()};
    return from_params("ML-KEM-768", selection, p);
}
static EVP_PKEY *peer_key(uint32_t g, const uint8_t *d, size_t n) {
    if (n != public_len(g)) return NULL;
    if (g == X25519) return EVP_PKEY_new_raw_public_key(EVP_PKEY_X25519, NULL, d, n);
    if (d[0] != 4) return NULL;
    /* fromdata refuses a point that is not on the curve; these curves have no small subgroup. */
    OSSL_PARAM p[3] = {
        OSSL_PARAM_construct_utf8_string(OSSL_PKEY_PARAM_GROUP_NAME, (char *)curve_of(g), 0),
        OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_PUB_KEY, (void *)d, n), OSSL_PARAM_construct_end()};
    return from_params("EC", EVP_PKEY_PUBLIC_KEY, p);
}
static int derive(EVP_PKEY *k, uint32_t g, const uint8_t *peer, size_t pn, uint8_t *out, size_t on) {
    size_t len = on;
    EVP_PKEY *q = peer_key(g, peer, pn);
    EVP_PKEY_CTX *c = q ? EVP_PKEY_CTX_new(k, NULL) : NULL;
    /* For X25519 OpenSSL fails here when the result is all zero (a small-order peer key). */
    int ok = c && on == secret_len(g) && EVP_PKEY_derive_init(c) == 1 && EVP_PKEY_derive_set_peer(c, q) == 1 &&
             EVP_PKEY_derive(c, out, &len) == 1 && len == on;
    EVP_PKEY_CTX_free(c);
    EVP_PKEY_free(q);
    return ok;
}
static int put_public(EVP_PKEY *k, uint32_t g, uint8_t *out, size_t on) {
    size_t len = on;
    if (on != public_len(g)) return 0;
    if (g == X25519) return EVP_PKEY_get_raw_public_key(k, out, &len) == 1 && len == on;
    return bssh_ec_point(k, out, on);
}
static EVP_PKEY *generate(uint32_t g) {
    if (g == X25519) return EVP_PKEY_Q_keygen(NULL, NULL, "X25519");
    return curve_of(g) ? EVP_PKEY_Q_keygen(NULL, NULL, "EC", curve_of(g)) : NULL;
}

void bssh_eph_free(bssh_eph *e) {
    if (!e) return;
    EVP_PKEY_free(e->key);
    EVP_PKEY_free(e->kem);
    OPENSSL_free(e);
}
static bssh_eph *finish(bssh_eph *e, int ok) {
    bssh_scrub_deep();
    if (ok) return e;
    bssh_eph_free(e);
    ERR_clear_error();
    return NULL;
}
bssh_eph *bssh_eph_generate(uint32_t g) {
    bssh_eph *e = secret_len(g) ? OPENSSL_zalloc(sizeof *e) : NULL;
    if (!e) return NULL;
    e->group = g;
    e->key = generate(g == HYBRID ? X25519 : g);
    if (g == HYBRID) e->kem = EVP_PKEY_Q_keygen(NULL, NULL, "ML-KEM-768");
    return finish(e, e->key && (g != HYBRID || e->kem));
}
/* Known-answer tests need fixed keys. Hybrid: the FIPS 203 seed d || z, then the X25519 key. */
bssh_eph *bssh_eph_fixed(uint32_t g, const uint8_t *priv, size_t n) {
    if (g != X25519 && g != HYBRID && !curve_of(g)) return NULL;
    if (n != (g == HYBRID ? 96 : secret_len(g))) return NULL;
    bssh_eph *e = OPENSSL_zalloc(sizeof *e);
    if (!e) return NULL;
    e->group = g;
    if (curve_of(g)) {
        uint8_t num[66], pub[133];
        if (!bssh_ec_public(curve_of(g), priv, n, pub, public_len(g))) return finish(e, 0);
        for (size_t i = 0; i < n; i++) num[i] = priv[n - 1 - i];
        OSSL_PARAM p[4] = {
            OSSL_PARAM_construct_utf8_string(OSSL_PKEY_PARAM_GROUP_NAME, (char *)curve_of(g), 0),
            OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_PUB_KEY, pub, public_len(g)),
            OSSL_PARAM_construct_BN(OSSL_PKEY_PARAM_PRIV_KEY, num, n), OSSL_PARAM_construct_end()};
        e->key = from_params("EC", EVP_PKEY_KEYPAIR, p);
        OPENSSL_cleanse(num, sizeof num);
    } else {
        if (g == HYBRID) { e->kem = mlkem_from("seed", priv, 64, EVP_PKEY_KEYPAIR); priv += 64; }
        e->key = EVP_PKEY_new_raw_private_key(EVP_PKEY_X25519, NULL, priv, 32);
    }
    return finish(e, e->key && (g != HYBRID || e->kem));
}
/* The client's share. */
int32_t bssh_eph_public(bssh_eph *e, uint8_t *out, size_t on) {
    size_t len = MLKEM_EK;
    if (e->group != HYBRID) return done(put_public(e->key, e->group, out, on));
    return done(on == MLKEM_EK + 32 &&
                EVP_PKEY_get_octet_string_param(e->kem, OSSL_PKEY_PARAM_PUB_KEY, out, MLKEM_EK, &len) == 1 &&
                len == MLKEM_EK && put_public(e->key, X25519, out + MLKEM_EK, 32));
}
/* The client's half, once the server's share is here. */
int32_t bssh_eph_agree(bssh_eph *e, const uint8_t *peer, size_t pn, uint8_t *out, size_t on) {
    int ok = on == secret_len(e->group);
    if (ok && e->group == HYBRID) {
        size_t len = 32;
        EVP_PKEY_CTX *c = pn == MLKEM_CT + 32 ? EVP_PKEY_CTX_new(e->kem, NULL) : NULL;
        ok = c && EVP_PKEY_decapsulate_init(c, NULL) == 1 &&
             EVP_PKEY_decapsulate(c, out, &len, peer, MLKEM_CT) == 1 && len == 32 &&
             derive(e->key, X25519, peer + MLKEM_CT, 32, out + 32, 32);
        EVP_PKEY_CTX_free(c);
    } else if (ok) {
        ok = derive(e->key, e->group, peer, pn, out, on);
    }
    bssh_scrub_deep();
    if (!ok) OPENSSL_cleanse(out, on);
    return done(ok);
}
/* The server's side in one step: its own key pair never outlives the call. */
int32_t bssh_respond(uint32_t g, const uint8_t *peer, size_t pn, uint8_t *share, size_t sn, uint8_t *out, size_t on) {
    uint32_t dh = g == HYBRID ? X25519 : g;
    if (!secret_len(g) || on != secret_len(g)) return FAIL;
    EVP_PKEY *k = generate(dh);
    int ok = k != NULL;
    if (ok && g == HYBRID) {
        size_t cl = MLKEM_CT, len = 32;
        /* Loading the key makes the FIPS 203 input check. */
        EVP_PKEY *ek = pn == MLKEM_EK + 32 ? mlkem_from(OSSL_PKEY_PARAM_PUB_KEY, peer, MLKEM_EK, EVP_PKEY_PUBLIC_KEY) : NULL;
        EVP_PKEY_CTX *c = ek ? EVP_PKEY_CTX_new(ek, NULL) : NULL;
        ok = c && sn == MLKEM_CT + 32 && EVP_PKEY_encapsulate_init(c, NULL) == 1 &&
             EVP_PKEY_encapsulate(c, share, &cl, out, &len) == 1 && cl == MLKEM_CT && len == 32 &&
             put_public(k, X25519, share + MLKEM_CT, 32) &&
             derive(k, X25519, peer + MLKEM_EK, 32, out + 32, 32);
        EVP_PKEY_CTX_free(c);
        EVP_PKEY_free(ek);
    } else if (ok) {
        ok = put_public(k, g, share, sn) && derive(k, g, peer, pn, out, on);
    }
    EVP_PKEY_free(k);
    bssh_scrub_deep();
    if (!ok) OPENSSL_cleanse(out, on);
    return done(ok);
}
