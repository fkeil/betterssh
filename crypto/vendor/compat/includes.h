/* What OpenSSH's portability layer gives bcrypt_pbkdf.c and blowfish.c, on top of libcrypto. The
   vendored files stay byte for byte as OpenSSH ships them. */
#ifndef BSSH_VENDOR_INCLUDES_H
#define BSSH_VENDOR_INCLUDES_H
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/rand.h>

/* bcrypt_pbkdf.c fills a 32-byte array from a 32-character literal on purpose. */
#if defined(__clang__)
#if __has_warning("-Wunterminated-string-initialization")
#pragma clang diagnostic ignored "-Wunterminated-string-initialization"
#endif
#elif defined(__GNUC__) && __GNUC__ >= 15
#pragma GCC diagnostic ignored "-Wunterminated-string-initialization"
#endif

#define HAVE_STDLIB_H 1
#define u_int8_t uint8_t
#define u_int16_t uint16_t
#define u_int32_t uint32_t
#define explicit_bzero(p, n) OPENSSL_cleanse((p), (n))
/* Only reached for refused arguments, where the caller also gets -1. */
#define arc4random_buf(p, n) ((void)RAND_bytes((p), (int)(n)))
static inline void freezero(void *p, size_t n) {
    OPENSSL_cleanse(p, n);
    free(p);
}

/* libutil and libc on some systems export these names. */
#define bcrypt_pbkdf bssh_vendor_bcrypt_pbkdf
#define Blowfish_encipher bssh_vendor_Blowfish_encipher
#define Blowfish_decipher bssh_vendor_Blowfish_decipher
#define Blowfish_initstate bssh_vendor_Blowfish_initstate
#define Blowfish_expand0state bssh_vendor_Blowfish_expand0state
#define Blowfish_expandstate bssh_vendor_Blowfish_expandstate
#define Blowfish_stream2word bssh_vendor_Blowfish_stream2word
#define blf_key bssh_vendor_blf_key
#define blf_enc bssh_vendor_blf_enc
#define blf_dec bssh_vendor_blf_dec
#define blf_ecb_encrypt bssh_vendor_blf_ecb_encrypt
#define blf_ecb_decrypt bssh_vendor_blf_ecb_decrypt
#define blf_cbc_encrypt bssh_vendor_blf_cbc_encrypt
#define blf_cbc_decrypt bssh_vendor_blf_cbc_decrypt
#include "blf.h"
#endif
