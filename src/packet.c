/* ══════════════════════════════════════════════════════════════════
 *  packet.c — Wire packet encoding and decoding
 *
 *  Wire format (all big-endian):
 *
 *  ┌──────────┬────────┬──────────────┬──────────────────┬──────────────────┐
 *  │ magic 4B │ len 2B │   IV  16 B   │   HMAC  32 B     │  ciphertext N B  │
 *  └──────────┴────────┴──────────────┴──────────────────┴──────────────────┘
 *
 *  magic   : 0x544D544F ("TMTO") — fast sanity filter
 *  len     : length of ciphertext field in bytes
 *  IV      : fresh 16-byte AES initialisation vector (random per packet)
 *  HMAC    : HMAC-SHA256 over (IV || ciphertext)
 *  cipher  : AES-256-CBC encrypted IP packet
 *
 *  Security order: HMAC is verified BEFORE decryption.
 * ══════════════════════════════════════════════════════════════════ */
#include "tomato.h"

/* Scratch buffer for HMAC input: IV + max ciphertext + CBC padding */
#define MAC_SCRATCH  (AES_IV_SIZE + BUFFER_SIZE + 32)

/* ── Encode: encrypt payload and frame it for transmission ─────── */
/*
 *  Returns total wire bytes written to `out`, or -1 on error.
 *  `out_size` must be at least sizeof(tomato_hdr_t) + payload_len + 32.
 */
int packet_encode(crypto_ctx_t *ctx,
                  const uint8_t *payload,   int payload_len,
                  uint8_t       *out,       int out_size)
{
    uint8_t  iv[AES_IV_SIZE];
    uint8_t  cipher[BUFFER_SIZE + 32];   /* +32 for CBC block padding */
    uint8_t  mac_scratch[MAC_SCRATCH];
    tomato_hdr_t hdr;
    int cipher_len, total;

    if (payload_len <= 0 || payload_len > BUFFER_SIZE) return -1;

    /* Encrypt */
    cipher_len = crypto_encrypt(ctx, payload, payload_len, iv, cipher);
    if (cipher_len < 0) return -1;

    total = (int)sizeof(tomato_hdr_t) + cipher_len;
    if (total > out_size) return -1;

    /* Build HMAC over IV || ciphertext */
    if (AES_IV_SIZE + cipher_len > (int)sizeof(mac_scratch)) return -1;
    memcpy(mac_scratch,              iv,     AES_IV_SIZE);
    memcpy(mac_scratch + AES_IV_SIZE, cipher, cipher_len);

    /* Fill header */
    hdr.magic       = htonl(MAGIC);
    hdr.payload_len = htons((uint16_t)cipher_len);
    memcpy(hdr.iv,   iv,   AES_IV_SIZE);
    crypto_hmac(ctx, mac_scratch, AES_IV_SIZE + cipher_len, hdr.hmac);

    /* Write to output */
    memcpy(out,                      &hdr,   sizeof(hdr));
    memcpy(out + sizeof(hdr),         cipher, cipher_len);

    return total;
}

/* ── Decode: verify, then decrypt a received wire packet ───────── */
/*
 *  Returns decrypted payload length, or -1 on any error /
 *  authentication failure.  Caller should silently drop the packet
 *  on -1 (do not send error responses to avoid oracle attacks).
 */
int packet_decode(crypto_ctx_t *ctx,
                  const uint8_t *in,          int in_len,
                  uint8_t       *payload_out, int out_size)
{
    tomato_hdr_t hdr;
    uint8_t mac_scratch[MAC_SCRATCH];
    const uint8_t *cipher;
    int cipher_len, plain_len;

    if (in_len < (int)sizeof(tomato_hdr_t)) return -1;

    memcpy(&hdr, in, sizeof(hdr));

    /* Magic check */
    if (ntohl(hdr.magic) != MAGIC)  return -1;

    cipher_len = (int)ntohs(hdr.payload_len);
    if (cipher_len <= 0)            return -1;
    if ((int)sizeof(hdr) + cipher_len != in_len) return -1;

    cipher = in + sizeof(hdr);

    /* Verify HMAC BEFORE decrypting */
    if (AES_IV_SIZE + cipher_len > (int)sizeof(mac_scratch)) return -1;
    memcpy(mac_scratch,               hdr.iv, AES_IV_SIZE);
    memcpy(mac_scratch + AES_IV_SIZE, cipher, cipher_len);

    if (crypto_verify_hmac(ctx, mac_scratch, AES_IV_SIZE + cipher_len,
                            hdr.hmac) != 0)
        return -1;   /* authentication failed — silently drop */

    /* Decrypt */
    plain_len = crypto_decrypt(ctx, hdr.iv, cipher, cipher_len, payload_out);
    if (plain_len < 0 || plain_len > out_size) return -1;

    return plain_len;
}
