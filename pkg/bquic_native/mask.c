/* One block of AES, for header protection (RFC 9001, 5.4.3). Blood's std.crypto does not give out single blocks. */
#include <openssl/evp.h>
#include <stdint.h>

void bquic_mask_free(void *ctx) { EVP_CIPHER_CTX_free((EVP_CIPHER_CTX *)ctx); }

void *bquic_mask_new(const uint8_t *key, size_t len) {
    if (len != 16 && len != 32) return NULL;
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    if (!ctx) return NULL;
    if (EVP_EncryptInit_ex(ctx, len == 16 ? EVP_aes_128_ecb() : EVP_aes_256_ecb(), NULL, key, NULL) != 1 ||
        EVP_CIPHER_CTX_set_padding(ctx, 0) != 1) {
        bquic_mask_free(ctx);
        return NULL;
    }
    return ctx;
}

/* Encrypts whole blocks: a burst's samples in one call. 0 when it worked. */
int32_t bquic_mask(void *ctx, const uint8_t *in, size_t len, uint8_t *out, size_t cap) {
    int n = 0;
    if (!ctx || len == 0 || len % 16 != 0 || len > 65536 || cap < len) return -1;
    return EVP_EncryptUpdate((EVP_CIPHER_CTX *)ctx, out, &n, in, (int)len) == 1 && (size_t)n == len ? 0 : -1;
}
