/* SUPERCOP's SHA-512 entry point, answered by libcrypto. */
#ifndef BSSH_VENDOR_CRYPTO_API_H
#define BSSH_VENDOR_CRYPTO_API_H
#include "includes.h"
#define crypto_hash_sha512_BYTES 64U
static inline int crypto_hash_sha512(uint8_t *out, const void *in, size_t n) {
    /* A failed hash must not become a predictable key. */
    if (EVP_Digest(in, n, out, NULL, EVP_sha512(), NULL) != 1) abort();
    return 0;
}
#endif
