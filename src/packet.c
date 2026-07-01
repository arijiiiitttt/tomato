#include "tomato.h"

#define MAC_SCRATCH  (AES_IV_SIZE + BUFFER_SIZE + 32)

int packet_encode(crypto_ctx_t *ctx,
                  const uint8_t *payload,   int payload_len,
                  uint8_t       *out,       int out_size)
{
    uint8_t  iv[AES_IV_SIZE];
    uint8_t  cipher[BUFFER_SIZE + 32];   
    uint8_t  mac_scratch[MAC_SCRATCH];
    tomato_hdr_t hdr;
    int cipher_len, total;

    if (payload_len <= 0 || payload_len > BUFFER_SIZE) return -1;

   
    cipher_len = crypto_encrypt(ctx, payload, payload_len, iv, cipher);
    if (cipher_len < 0) return -1;

    total = (int)sizeof(tomato_hdr_t) + cipher_len;
    if (total > out_size) return -1;

    if (AES_IV_SIZE + cipher_len > (int)sizeof(mac_scratch)) return -1;
    memcpy(mac_scratch,              iv,     AES_IV_SIZE);
    memcpy(mac_scratch + AES_IV_SIZE, cipher, cipher_len);

    /* Fill header */
    hdr.magic       = htonl(MAGIC);
    hdr.payload_len = htons((uint16_t)cipher_len);
    memcpy(hdr.iv,   iv,   AES_IV_SIZE);
    crypto_hmac(ctx, mac_scratch, AES_IV_SIZE + cipher_len, hdr.hmac);

   
    memcpy(out,                      &hdr,   sizeof(hdr));
    memcpy(out + sizeof(hdr),         cipher, cipher_len);

    return total;
}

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

   
    if (ntohl(hdr.magic) != MAGIC)  return -1;

    cipher_len = (int)ntohs(hdr.payload_len);
    if (cipher_len <= 0)            return -1;
    if ((int)sizeof(hdr) + cipher_len != in_len) return -1;

    cipher = in + sizeof(hdr);

  
    if (AES_IV_SIZE + cipher_len > (int)sizeof(mac_scratch)) return -1;
    memcpy(mac_scratch,               hdr.iv, AES_IV_SIZE);
    memcpy(mac_scratch + AES_IV_SIZE, cipher, cipher_len);

    if (crypto_verify_hmac(ctx, mac_scratch, AES_IV_SIZE + cipher_len,
                            hdr.hmac) != 0)
        return -1;   

    plain_len = crypto_decrypt(ctx, hdr.iv, cipher, cipher_len, payload_out);
    if (plain_len < 0 || plain_len > out_size) return -1;

    return plain_len;
}
