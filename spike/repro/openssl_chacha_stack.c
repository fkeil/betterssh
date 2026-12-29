/* Smallest reproduction, no Blood: libcrypto's ChaCha20 leaves the raw key in dead stack memory.
   cc -O2 openssl_chacha_stack.c ../wipe/probe.c -lcrypto && ./a.out */
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <stdint.h>
#include <stdio.h>
void probe_new_key(uint64_t, uint8_t *, size_t); void probe_prepare(void); uint64_t probe_copies(void); uint32_t probe_where(uint64_t);
__attribute__((noinline)) static void seal(const EVP_CIPHER *ci, size_t n) {
    uint8_t k[32], iv[12] = {0}, b[4096] = {0}; int l;
    probe_new_key(7, k, 32);
    EVP_CIPHER_CTX *c = EVP_CIPHER_CTX_new();
    EVP_EncryptInit_ex2(c, ci, k, iv, NULL);
    OPENSSL_cleanse(k, 32);
    EVP_EncryptUpdate(c, b, &l, b, (int)n);
    EVP_EncryptFinal_ex(c, b + n, &l);
    EVP_CIPHER_CTX_free(c);
}
int main(void) {
    for (int a = 0; a < 2; a++) for (size_t n = 16; n <= 4000; n *= 5) {
        probe_prepare();
        seal(a ? EVP_aes_256_gcm() : EVP_chacha20_poly1305(), n);
        uint64_t c = probe_copies();
        printf("%s %zu bytes: %lu copies, place %u\n", a ? "aes-256-gcm" : "chacha20-poly1305", n, c, probe_where(c));
    }
}
