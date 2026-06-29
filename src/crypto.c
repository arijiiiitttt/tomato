/* ══════════════════════════════════════════════════════════════════
 *  crypto.c — AES-256-CBC encryption / HMAC-SHA256 authentication
 *
 *  Key derivation : PBKDF2-SHA256, 100 000 iterations
 *  Encryption     : AES-256-CBC, fresh random IV per packet
 *  Authentication : HMAC-SHA256 over (IV || ciphertext)
 *                   verified BEFORE decryption (prevents padding oracle)
 *  HMAC compare   : constant-time (prevents timing attacks)
 * ══════════════════════════════════════════════════════════════════ */
#include "tomato.h"

/* ── Derive a 256-bit AES key from a password using PBKDF2 ─────── */
int crypto_derive_key(crypto_ctx_t *ctx, const char *password,
                       const uint8_t *salt)
{
    memcpy(ctx->salt, salt, SALT_SIZE);

    if (PKCS5_PBKDF2_HMAC(password, (int)strlen(password),
                           ctx->salt,  SALT_SIZE,
                           PBKDF2_ITERATIONS,
                           EVP_sha256(),
                           AES_KEY_SIZE, ctx->key) != 1) {
        fprintf(stderr, "[crypto] PBKDF2 key derivation failed\n");
        return -1;
    }
    return 0;
}

/* ── AES-256-CBC encrypt ────────────────────────────────────────── */
/*
 *  Parameters
 *    plain       : plaintext input buffer
 *    plain_len   : length of plaintext
 *    iv_out      : caller-supplied AES_IV_SIZE-byte buffer; filled with
 *                  a freshly-generated random IV
 *    cipher_out  : caller-supplied buffer of at least plain_len + 16 bytes
 *
 *  Returns ciphertext length on success, -1 on failure.
 */
int crypto_encrypt(crypto_ctx_t *ctx,
                   const uint8_t *plain,  int plain_len,
                   uint8_t *iv_out, uint8_t *cipher_out)
{
    EVP_CIPHER_CTX *cctx = NULL;
    int out_len = 0, final_len = 0;
    int ret = -1;

    if (RAND_bytes(iv_out, AES_IV_SIZE) != 1) {
        fprintf(stderr, "[crypto] RAND_bytes failed\n");
        return -1;
    }

    cctx = EVP_CIPHER_CTX_new();
    if (!cctx) goto done;

    if (EVP_EncryptInit_ex(cctx, EVP_aes_256_cbc(), NULL,
                           ctx->key, iv_out) != 1)           goto done;
    if (EVP_EncryptUpdate(cctx, cipher_out, &out_len,
                          plain, plain_len) != 1)             goto done;
    if (EVP_EncryptFinal_ex(cctx, cipher_out + out_len,
                             &final_len) != 1)                goto done;

    ret = out_len + final_len;

done:
    EVP_CIPHER_CTX_free(cctx);
    return ret;
}

/* ── AES-256-CBC decrypt ────────────────────────────────────────── */
/*
 *  Returns plaintext length on success, -1 on failure.
 *  Always call crypto_verify_hmac() BEFORE calling this function.
 */
int crypto_decrypt(crypto_ctx_t *ctx,
                   const uint8_t *iv,
                   const uint8_t *cipher, int cipher_len,
                   uint8_t *plain_out)
{
    EVP_CIPHER_CTX *cctx = NULL;
    int out_len = 0, final_len = 0;
    int ret = -1;

    cctx = EVP_CIPHER_CTX_new();
    if (!cctx) goto done;

    if (EVP_DecryptInit_ex(cctx, EVP_aes_256_cbc(), NULL,
                           ctx->key, iv) != 1)                goto done;
    if (EVP_DecryptUpdate(cctx, plain_out, &out_len,
                          cipher, cipher_len) != 1)           goto done;
    if (EVP_DecryptFinal_ex(cctx, plain_out + out_len,
                             &final_len) != 1)                goto done;

    ret = out_len + final_len;

done:
    EVP_CIPHER_CTX_free(cctx);
    return ret;
}

/* ── HMAC-SHA256 ────────────────────────────────────────────────── */
void crypto_hmac(crypto_ctx_t *ctx,
                 const uint8_t *data, int len,
                 uint8_t *hmac_out)
{
    unsigned int hmac_len = HMAC_SIZE;
    HMAC(EVP_sha256(),
         ctx->key, AES_KEY_SIZE,
         data, (size_t)len,
         hmac_out, &hmac_len);
}

/* ── Constant-time HMAC verification ───────────────────────────── */
/*  Returns 0 if HMAC matches, -1 otherwise. */
int crypto_verify_hmac(crypto_ctx_t *ctx,
                        const uint8_t *data, int len,
                        const uint8_t *expected)
{
    uint8_t computed[HMAC_SIZE];
    int diff = 0, i;

    crypto_hmac(ctx, data, len, computed);

    for (i = 0; i < HMAC_SIZE; i++)
        diff |= computed[i] ^ expected[i];

    return (diff == 0) ? 0 : -1;
}
