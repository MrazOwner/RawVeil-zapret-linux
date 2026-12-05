#include "quic.h"

#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <stdlib.h>
#include <string.h>

#define RV_QUIC_INITIAL_MIN 1200u
#define RV_QUIC_TAG_LEN 16u

static const uint8_t rv_quic_salt_v1[20] = {
    0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17,
    0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad, 0xcc, 0xbb, 0x7f, 0x0a
};
static const uint8_t rv_quic_salt_v2[20] = {
    0x0d, 0xed, 0xe3, 0xde, 0xf7, 0x00, 0xa6, 0xdb, 0x81, 0x93,
    0x81, 0xbe, 0x6e, 0x26, 0x9d, 0xcb, 0xf9, 0xbd, 0x2e, 0xd9
};

static int quic_varint_size(uint64_t value)
{
    if (value < 64u) {
        return 1;
    }
    if (value < 16384u) {
        return 2;
    }
    if (value < 1073741824u) {
        return 4;
    }
    return 8;
}

static int quic_write_varint(uint8_t *out, size_t outsz, size_t *pos,
                             uint64_t value)
{
    int n = quic_varint_size(value);
    uint64_t v;

    if (out == NULL || pos == NULL || *pos + (size_t)n > outsz) {
        return -1;
    }
    switch (n) {
    case 1:
        out[*pos] = (uint8_t)value;
        break;
    case 2:
        out[*pos] = (uint8_t)(0x40u | ((value >> 8) & 0x3fu));
        out[*pos + 1] = (uint8_t)value;
        break;
    case 4:
        v = value;
        out[*pos] = (uint8_t)(0x80u | ((v >> 24) & 0x3fu));
        out[*pos + 1] = (uint8_t)(v >> 16);
        out[*pos + 2] = (uint8_t)(v >> 8);
        out[*pos + 3] = (uint8_t)v;
        break;
    default:
        v = value;
        out[*pos] = (uint8_t)(0xc0u | ((v >> 56) & 0x3fu));
        out[*pos + 1] = (uint8_t)(v >> 48);
        out[*pos + 2] = (uint8_t)(v >> 40);
        out[*pos + 3] = (uint8_t)(v >> 32);
        out[*pos + 4] = (uint8_t)(v >> 24);
        out[*pos + 5] = (uint8_t)(v >> 16);
        out[*pos + 6] = (uint8_t)(v >> 8);
        out[*pos + 7] = (uint8_t)v;
        break;
    }
    *pos += (size_t)n;
    return 0;
}


static int quic_hkdf_expand_label(const uint8_t *secret, size_t secret_len,
                                  const char *label, uint8_t *out,
                                  size_t out_len)
{
    uint8_t info[80];
    uint8_t digest[32];
    char full_label[48];
    size_t pos = 0;
    unsigned int hlen = 0;
    int n;
    size_t label_len;

    /*
     * RFC 8446 7.1: HkdfLabel.label is "tls13 " + Label, and the HKDF-Expand
     * step appends the block counter (0x01) after the info string.  Omitting
     * either of them yields keys that do not match RFC 9001 Appendix A.
     */
    n = snprintf(full_label, sizeof(full_label), "tls13 %s", label);
    if (n < 0 || (size_t)n >= sizeof(full_label)) {
        return -1;
    }
    label_len = (size_t)n;
    if (label_len > 255 || out_len > sizeof(digest) ||
        2 + 1 + label_len + 1 + 1 > sizeof(info)) {
        return -1;
    }
    info[pos++] = (uint8_t)(out_len >> 8);
    info[pos++] = (uint8_t)out_len;
    info[pos++] = (uint8_t)label_len;
    memcpy(info + pos, full_label, label_len);
    pos += label_len;
    info[pos++] = 0; /* empty context */
    info[pos++] = 1; /* HKDF-Expand block counter */
    if (HMAC(EVP_sha256(), secret, (int)secret_len, info, pos,
             digest, &hlen) == NULL || hlen < out_len) {
        return -1;
    }
    memcpy(out, digest, out_len);
    return 0;
}

static int quic_initial_keys(const uint8_t *dcid, size_t dcid_len,
                             uint32_t version, uint8_t key[16],
                             uint8_t iv[12], uint8_t hp[16])
{
    const uint8_t *salt;
    const char *key_label;
    const char *iv_label;
    const char *hp_label;
    uint8_t initial_secret[32];
    uint8_t client_secret[32];
    unsigned int len = 0;
    int label_ok;

    if (version == RV_QUIC_VERSION_1) {
        salt = rv_quic_salt_v1;
        /* RFC 9001 5.1 / A.1. */
        key_label = "quic key";
        iv_label = "quic iv";
        hp_label = "quic hp";
    } else if (version == RV_QUIC_VERSION_2) {
        salt = rv_quic_salt_v2;
        /* RFC 9369 3.3.2: v2 renames the packet-protection labels. */
        key_label = "quicv2 key";
        iv_label = "quicv2 iv";
        hp_label = "quicv2 hp";
    } else {
        return -1;
    }
    if (HMAC(EVP_sha256(), salt, 20, dcid, (int)dcid_len,
             initial_secret, &len) == NULL || len != 32) {
        return -1;
    }
    if (quic_hkdf_expand_label(initial_secret, sizeof(initial_secret),
                               "client in", client_secret,
                               sizeof(client_secret)) < 0) {
        return -1;
    }
    label_ok = quic_hkdf_expand_label(client_secret, sizeof(client_secret),
                                     key_label, key, 16) == 0 &&
               quic_hkdf_expand_label(client_secret, sizeof(client_secret),
                                      iv_label, iv, 12) == 0 &&
               quic_hkdf_expand_label(client_secret, sizeof(client_secret),
                                      hp_label, hp, 16) == 0;
    return label_ok ? 0 : -1;
}


static int read_varint(const uint8_t *data, size_t len, size_t *pos,
                       uint64_t *value)
{
    size_t prefix;
    size_t need;
    uint64_t v;

    if (data == NULL || pos == NULL || value == NULL || *pos >= len) {
        return -1;
    }
    prefix = (size_t)(data[*pos] >> 6);
    need = (size_t)1u << prefix;
    if (*pos + need > len) {
        return -1;
    }
    v = (uint64_t)(data[*pos] & 0x3fu);
    for (size_t i = 1; i < need; i++) {
        v = (v << 8) | data[*pos + i];
    }
    *pos += need;
    *value = v;
    return 0;
}

static int quic_aes_gcm(const uint8_t key[16], const uint8_t iv[12],
                        const uint8_t *aad, size_t aad_len,
                        uint64_t pn, const uint8_t *in, size_t in_len,
                        uint8_t *out, const uint8_t *tag, int encrypt)
{
    EVP_CIPHER_CTX *ctx;
    uint8_t nonce[12];
    int out_len = 0;
    int final_len = 0;
    int ok;

    memcpy(nonce, iv, sizeof(nonce));
    for (int i = 0; i < 8; i++) {
        nonce[sizeof(nonce) - 1 - i] ^= (uint8_t)(pn >> (i * 8));
    }
    ctx = EVP_CIPHER_CTX_new();
    if (ctx == NULL) {
        return -1;
    }
    ok = EVP_CipherInit_ex(ctx, EVP_aes_128_gcm(), NULL, key, nonce,
                           encrypt) == 1;
    if (ok && aad_len > 0) {
        ok = EVP_CipherUpdate(ctx, NULL, &out_len, aad, (int)aad_len) == 1;
    }
    if (ok && in_len > 0) {
        ok = EVP_CipherUpdate(ctx, out, &out_len, in, (int)in_len) == 1;
    }
    if (ok && encrypt) {
        ok = EVP_CipherFinal_ex(ctx, out + out_len, &final_len) == 1;
        out_len += final_len;
        ok = ok && EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG,
                                       RV_QUIC_TAG_LEN, out + out_len) == 1;
        if (ok) {
            out_len += (int)RV_QUIC_TAG_LEN;
        }
    } else if (ok) {
        ok = EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG,
                                 RV_QUIC_TAG_LEN, (void *)tag) == 1 &&
             EVP_CipherFinal_ex(ctx, out + out_len, &final_len) == 1;
        out_len += final_len;
    }
    EVP_CIPHER_CTX_free(ctx);
    return ok ? out_len : -1;
}

static int quic_header_mask(const uint8_t hp[16], const uint8_t *sample,
                            uint8_t mask[5])
{
    EVP_CIPHER_CTX *ctx;
    uint8_t block[16];
    int out_len = 0;
    int ok;

    ctx = EVP_CIPHER_CTX_new();
    if (ctx == NULL) {
        return -1;
    }
    ok = EVP_EncryptInit_ex(ctx, EVP_aes_128_ecb(), NULL, hp, NULL) == 1 &&
         EVP_CIPHER_CTX_set_padding(ctx, 0) == 1 &&
         EVP_EncryptUpdate(ctx, block, &out_len, sample, 16) == 1 &&
         out_len == 16;
    EVP_CIPHER_CTX_free(ctx);
    if (!ok) {
        return -1;
    }
    memcpy(mask, block, 5);
    return 0;
}

static int read_cid(const uint8_t *data, size_t len, size_t *pos,
                    uint8_t *dst, size_t *dst_len)
{
    size_t n;

    if (*pos >= len) {
        return -1;
    }
    n = data[*pos];
    (*pos)++;
    if (n > RV_QUIC_MAX_CID || *pos + n > len) {
        return -1;
    }
    memcpy(dst, data + *pos, n);
    *dst_len = n;
    *pos += n;
    return 0;
}

static int parse_initial_layout(const uint8_t *data, size_t len, size_t pos,
                                uint32_t version, rv_quic_info *info)
{
    uint64_t token_len;
    uint64_t packet_len;
    size_t after_token;
    size_t before_length;
    size_t pn_len;

    before_length = pos;
    if (read_varint(data, len, &pos, &token_len) < 0) {
        return -1;
    }
    if (token_len > len - pos) {
        return -1;
    }
    pos += (size_t)token_len;
    after_token = pos;
    if (read_varint(data, len, &pos, &packet_len) < 0) {
        return -1;
    }
    if (packet_len == 0 || packet_len > len - pos) {
        return -1;
    }
    pn_len = (size_t)(data[0] & 0x03u) + 1u;
    if (packet_len < pn_len) {
        return -1;
    }

    info->version = version;
    info->token_len = token_len;
    info->header_len = pos + pn_len;
    info->packet_len = pos + (size_t)packet_len;
    info->payload_len = (size_t)packet_len - pn_len;
    info->is_initial = 1;
    (void)after_token;
    (void)before_length;
    return 0;
}

int rv_quic_parse(const uint8_t *data, size_t len, rv_quic_info *info)
{
    size_t pos;
    uint32_t version;

    if (info == NULL) {
        return -1;
    }
    memset(info, 0, sizeof(*info));
    if (data == NULL || len < 1) {
        return 0;
    }

    if ((data[0] & 0x80u) == 0) {
        /* Short header: the fixed bit must be set. DCID length is not
         * signalled on the wire; callers that need it must use flow state. */
        if ((data[0] & 0x40u) == 0) {
            return 0;
        }
        info->is_short = 1;
        info->header_len = 1;
        info->packet_len = len;
        info->payload_len = len - 1;
        return 1;
    }

    if ((data[0] & 0x40u) == 0 || len < 7) {
        return 0;
    }
    version = ((uint32_t)data[1] << 24) | ((uint32_t)data[2] << 16) |
              ((uint32_t)data[3] << 8) | (uint32_t)data[4];
    info->is_long = 1;
    info->version = version;
    pos = 5;
    if (read_cid(data, len, &pos, info->dcid, &info->dcid_len) < 0 ||
        read_cid(data, len, &pos, info->scid, &info->scid_len) < 0) {
        return -1;
    }

    if (version == 0) {
        info->is_version_negotiation = 1;
        info->header_len = pos;
        info->packet_len = len;
        info->payload_len = len - pos;
        return 1;
    }

    if (parse_initial_layout(data, len, pos, version, info) == 0 &&
        (len >= 1200u || info->token_len > 0)) {
        return 1;
    }

    /* Handshake / 0-RTT / Retry, or an Initial whose header protection
     * prevents an exact length parse. Keep the long-header classification. */
    memset(info, 0, sizeof(*info));
    info->is_long = 1;
    info->version = version;
    pos = 5;
    if (read_cid(data, len, &pos, info->dcid, &info->dcid_len) < 0 ||
        read_cid(data, len, &pos, info->scid, &info->scid_len) < 0) {
        return -1;
    }
    info->header_len = pos;
    info->packet_len = len;
    info->payload_len = len - pos;
    return 1;
}

int rv_quic_initial_decrypt(const uint8_t *packet, size_t len,
                            uint8_t *plaintext, size_t plaintext_size,
                            rv_quic_initial *out)
{
    uint8_t key[16], iv[12], hp[16], mask[5];
    uint8_t aad[256];
    uint8_t pn_bytes[4];
    uint64_t token_len = 0;
    uint64_t payload_len = 0;
    uint64_t pn = 0;
    size_t pos = 5;
    size_t packet_end;
    size_t cipher_len;
    uint8_t first;
    int i;
    int n;

    if (out == NULL || packet == NULL || plaintext == NULL || len < 7) {
        return -1;
    }
    memset(out, 0, sizeof(*out));
    if ((packet[0] & 0x80u) == 0 || (packet[0] & 0x40u) == 0) {
        return -1;
    }
    out->version = ((uint32_t)packet[1] << 24) |
                   ((uint32_t)packet[2] << 16) |
                   ((uint32_t)packet[3] << 8) | (uint32_t)packet[4];
    if (out->version != RV_QUIC_VERSION_1 &&
        out->version != RV_QUIC_VERSION_2) {
        return -1;
    }
    if (read_cid(packet, len, &pos, out->dcid, &out->dcid_len) < 0 ||
        read_cid(packet, len, &pos, out->scid, &out->scid_len) < 0) {
        return -1;
    }
    if (read_varint(packet, len, &pos, &token_len) < 0 ||
        token_len > len - pos || token_len > 1024) {
        return -1;
    }
    out->token_offset = pos;
    out->token_len = (size_t)token_len;
    pos += (size_t)token_len;
    if (read_varint(packet, len, &pos, &payload_len) < 0 ||
        payload_len == 0 || payload_len > len - pos) {
        return -1;
    }
    out->pn_offset = pos;
    packet_end = pos + (size_t)payload_len;
    if (out->pn_offset + 4 + 16 > packet_end) {
        return -1;
    }
    if (quic_initial_keys(out->dcid, out->dcid_len, out->version,
                          key, iv, hp) < 0 ||
        quic_header_mask(hp, packet + out->pn_offset + 4, mask) < 0) {
        return -1;
    }
    first = packet[0] ^ (mask[0] & 0x0f);
    out->pn_len = (size_t)(first & 0x03u) + 1u;
    if (out->pn_offset + out->pn_len > packet_end) {
        return -1;
    }
    for (i = 0; i < (int)out->pn_len; i++) {
        pn_bytes[i] = packet[out->pn_offset + i] ^ mask[1 + i];
        pn = (pn << 8) | pn_bytes[i];
    }
    if (out->pn_offset + out->pn_len > sizeof(aad)) {
        return -1;
    }
    memcpy(aad, packet, out->pn_offset + out->pn_len);
    aad[0] = first;
    for (i = 0; i < (int)out->pn_len; i++) {
        aad[out->pn_offset + i] = pn_bytes[i];
    }
    cipher_len = packet_end - (out->pn_offset + out->pn_len);
    if (cipher_len < RV_QUIC_TAG_LEN ||
        cipher_len - RV_QUIC_TAG_LEN > plaintext_size) {
        return -1;
    }
    n = quic_aes_gcm(key, iv, aad, out->pn_offset + out->pn_len, pn,
                     packet + out->pn_offset + out->pn_len,
                     cipher_len - RV_QUIC_TAG_LEN, plaintext,
                     packet + packet_end - RV_QUIC_TAG_LEN, 0);
    if (n < 0) {
        return -1;
    }
    out->first_byte = first;
    out->packet_number = pn;
    out->header_len = out->pn_offset + out->pn_len;
    out->packet_len = packet_end;
    out->plaintext_len = (size_t)n;
    return 0;
}

static int quic_build_initial(const uint8_t *token, size_t token_len,
                              const rv_quic_initial *info, uint64_t pn,
                              uint64_t crypto_offset, const uint8_t *crypto,
                              size_t crypto_len, uint8_t *out, size_t out_size,
                              size_t *out_len)
{
    uint8_t key[16], iv[12], hp[16], mask[5];
    uint8_t *plain;
    size_t pos = 0;
    size_t pn_offset;
    size_t pn_len = 2;
    size_t frame_len;
    size_t frame_hdr;
    size_t header_base;
    size_t plaintext_len;
    size_t length_field;
    int n;

    if (info == NULL || out == NULL || out_size < RV_QUIC_INITIAL_MIN ||
        crypto == NULL || crypto_len == 0) {
        return -1;
    }
    frame_hdr = 1 + (size_t)quic_varint_size(crypto_offset) +
                (size_t)quic_varint_size(crypto_len);
    frame_len = frame_hdr + crypto_len;
    header_base = 1 + 4 + 1 + info->dcid_len + 1 + info->scid_len +
                  (size_t)quic_varint_size(token_len) + token_len +
                  2 + pn_len;
    if (header_base + frame_len + RV_QUIC_TAG_LEN > RV_QUIC_INITIAL_MIN) {
        return -1;
    }
    plaintext_len = RV_QUIC_INITIAL_MIN - header_base - RV_QUIC_TAG_LEN;
    if (plaintext_len < frame_len) {
        return -1;
    }
    plain = calloc(1, plaintext_len);
    if (plain == NULL) {
        return -1;
    }
    plain[pos++] = 0x06; /* CRYPTO */
    if (quic_write_varint(plain, plaintext_len, &pos, crypto_offset) < 0 ||
        quic_write_varint(plain, plaintext_len, &pos, crypto_len) < 0) {
        free(plain);
        return -1;
    }
    memcpy(plain + pos, crypto, crypto_len);

    pos = 0;
    out[pos++] = (uint8_t)((info->version == RV_QUIC_VERSION_2
                                ? 0xd0u : 0xc0u) | (pn_len - 1u));
    out[pos++] = (uint8_t)(info->version >> 24);
    out[pos++] = (uint8_t)(info->version >> 16);
    out[pos++] = (uint8_t)(info->version >> 8);
    out[pos++] = (uint8_t)info->version;
    out[pos++] = (uint8_t)info->dcid_len;
    memcpy(out + pos, info->dcid, info->dcid_len);
    pos += info->dcid_len;
    out[pos++] = (uint8_t)info->scid_len;
    memcpy(out + pos, info->scid, info->scid_len);
    pos += info->scid_len;
    if (quic_write_varint(out, out_size, &pos, token_len) < 0) {
        free(plain);
        return -1;
    }
    if (token_len > 0) {
        if (pos + token_len > out_size) {
            free(plain);
            return -1;
        }
        memcpy(out + pos, token, token_len);
        pos += token_len;
    }
    length_field = pn_len + plaintext_len + RV_QUIC_TAG_LEN;
    if (quic_write_varint(out, out_size, &pos, length_field) < 0) {
        free(plain);
        return -1;
    }
    pn_offset = pos;
    out[pos++] = (uint8_t)(pn >> 8);
    out[pos++] = (uint8_t)pn;
    if (quic_initial_keys(info->dcid, info->dcid_len, info->version,
                          key, iv, hp) < 0) {
        free(plain);
        return -1;
    }
    n = quic_aes_gcm(key, iv, out, pn_offset + pn_len, pn, plain,
                     plaintext_len, out + pn_offset + pn_len,
                     NULL, 1);
    free(plain);
    if (n < 0 || (size_t)n != plaintext_len + RV_QUIC_TAG_LEN) {
        return -1;
    }
    *out_len = pn_offset + pn_len + (size_t)n;
    if (*out_len != RV_QUIC_INITIAL_MIN ||
        quic_header_mask(hp, out + pn_offset + 4, mask) < 0) {
        return -1;
    }
    out[0] ^= mask[0] & 0x0f;
    out[pn_offset] ^= mask[1];
    out[pn_offset + 1] ^= mask[2];
    return 0;
}

int rv_quic_initial_encode_crypto(const uint8_t *dcid, size_t dcid_len,
                                  uint32_t version, const uint8_t *crypto,
                                  size_t crypto_len, uint8_t *out,
                                  size_t out_size, size_t *out_len)
{
    rv_quic_initial info;

    /* RFC 9001 5.2: the client's first Initial carries a DCID of >= 8 bytes. */
    if (dcid == NULL || dcid_len < RV_QUIC_MIN_CLIENT_DCID ||
        dcid_len > RV_QUIC_MAX_CID ||
        crypto == NULL || crypto_len == 0) {
        return -1;
    }
    memset(&info, 0, sizeof(info));
    info.version = version;
    info.dcid_len = dcid_len;
    memcpy(info.dcid, dcid, dcid_len);
    return quic_build_initial(NULL, 0, &info, 0, 0, crypto, crypto_len,
                              out, out_size, out_len);
}

static int quic_split_at(const uint8_t *packet, size_t len,
                        size_t want_split,
                        uint8_t *out1, size_t out1_size, size_t *len1,
                        uint8_t *out2, size_t out2_size, size_t *len2)
{
    uint8_t plaintext[4096];
    rv_quic_initial info;
    size_t pos;
    uint64_t frame_type;
    uint64_t crypto_offset;
    uint64_t crypto_len;
    size_t crypto_data;
    size_t split;
    int rc;

    if (out1 == NULL || out2 == NULL || len1 == NULL || len2 == NULL ||
        rv_quic_initial_decrypt(packet, len, plaintext, sizeof(plaintext),
                                &info) < 0) {
        return -1;
    }
    pos = 0;
    for (;;) {
        if (pos >= info.plaintext_len) {
            return -1;
        }
        if (plaintext[pos] == 0x00) { /* PADDING */
            pos++;
            continue;
        }
        if (read_varint(plaintext, info.plaintext_len, &pos, &frame_type) < 0) {
            return -1;
        }
        if (frame_type == 0x06) { /* CRYPTO */
            if (read_varint(plaintext, info.plaintext_len, &pos,
                            &crypto_offset) < 0 ||
                read_varint(plaintext, info.plaintext_len, &pos,
                            &crypto_len) < 0 ||
                crypto_len > info.plaintext_len - pos) {
                return -1;
            }
            crypto_data = pos;
            break;
        }
        return -1;
    }
    if (crypto_len < 2) {
        return -1;
    }
    split = want_split != 0 ? want_split : (size_t)crypto_len / 2u;
    if (split == 0 || split >= crypto_len) {
        return -1;
    }
    rc = quic_build_initial(packet + info.token_offset, info.token_len,
                            &info, info.packet_number, crypto_offset,
                            plaintext + crypto_data, split,
                            out1, out1_size, len1);
    if (rc < 0) {
        return -1;
    }
    return quic_build_initial(packet + info.token_offset, info.token_len,
                              &info, info.packet_number + 1u,
                              crypto_offset + split,
                              plaintext + crypto_data + split,
                              (size_t)crypto_len - split,
                              out2, out2_size, len2);
}

int rv_quic_initial_split(const uint8_t *packet, size_t len,
                          uint8_t *out1, size_t out1_size, size_t *len1,
                          uint8_t *out2, size_t out2_size, size_t *len2)
{
    return quic_split_at(packet, len, 0, out1, out1_size, len1,
                         out2, out2_size, len2);
}

int rv_quic_initial_split_at(const uint8_t *packet, size_t len, size_t split_at,
                             uint8_t *out1, size_t out1_size, size_t *len1,
                             uint8_t *out2, size_t out2_size, size_t *len2)
{
    return quic_split_at(packet, len, split_at, out1, out1_size, len1,
                         out2, out2_size, len2);
}

/*
 * Decrypt an Initial and report where the first CRYPTO frame payload lives
 * inside the plaintext buffer, so callers can compute an own split offset
 * (--quic-crypto-split=sni).
 */
int rv_quic_initial_crypto_info(const uint8_t *packet, size_t len,
                                uint8_t *plaintext, size_t plaintext_size,
                                size_t *plaintext_len, size_t *crypto_data,
                                size_t *crypto_len)
{
    rv_quic_initial info;
    size_t pos = 0;
    uint64_t frame_type;
    uint64_t c_offset;
    uint64_t c_len;

    if (plaintext == NULL || plaintext_len == NULL || crypto_data == NULL ||
        crypto_len == NULL ||
        rv_quic_initial_decrypt(packet, len, plaintext, plaintext_size,
                                &info) < 0) {
        return -1;
    }
    for (;;) {
        if (pos >= info.plaintext_len) {
            return -1;
        }
        if (plaintext[pos] == 0x00) {
            pos++;
            continue;
        }
        if (read_varint(plaintext, info.plaintext_len, &pos, &frame_type) < 0) {
            return -1;
        }
        if (frame_type != 0x06) {
            return -1;
        }
        if (read_varint(plaintext, info.plaintext_len, &pos, &c_offset) < 0 ||
            read_varint(plaintext, info.plaintext_len, &pos, &c_len) < 0 ||
            c_len > info.plaintext_len - pos) {
            return -1;
        }
        *plaintext_len = info.plaintext_len;
        *crypto_data = pos;
        *crypto_len = (size_t)c_len;
        return 0;
    }
}

size_t rv_quic_build_version_negotiation(const uint8_t *dcid, size_t dcid_len,
                                         const uint8_t *scid, size_t scid_len,
                                         uint8_t *out, size_t out_size)
{
    static const uint8_t versions[] = { 0x00, 0x00, 0x00, 0x01,
                                        0x6b, 0x33, 0x43, 0xcf };
    size_t need = 1 + 4 + 1 + dcid_len + 1 + scid_len + sizeof(versions);
    size_t n = 0;

    if (out == NULL || dcid == NULL || scid == NULL || out_size < need ||
        dcid_len > RV_QUIC_MAX_CID || scid_len > RV_QUIC_MAX_CID) {
        return 0;
    }
    out[n++] = 0x80 | 0x40; /* long header form, fixed bit, any packet type */
    out[n++] = 0;           /* version 0 = version negotiation */
    out[n++] = 0;
    out[n++] = 0;
    out[n++] = 0;
    out[n++] = (uint8_t)dcid_len;
    memcpy(out + n, dcid, dcid_len);
    n += dcid_len;
    out[n++] = (uint8_t)scid_len;
    memcpy(out + n, scid, scid_len);
    n += scid_len;
    memcpy(out + n, versions, sizeof(versions));
    n += sizeof(versions);
    return n;
}

int rv_quic_test_initial_keys(const uint8_t *dcid, size_t dcid_len,
                              uint32_t version, uint8_t key[16],
                              uint8_t iv[12], uint8_t hp[16])
{
    return quic_initial_keys(dcid, dcid_len, version, key, iv, hp);
}

size_t rv_quic_build_vn_no_support(const uint8_t *dcid, size_t dcid_len,
                                   const uint8_t *scid, size_t scid_len,
                                   uint8_t *out, size_t out_size)
{
    /* No version list at all: "I speak none of your versions", which tells the
     * client to give up on QUIC right now instead of retrying. */
    size_t need = 1 + 4 + 1 + dcid_len + 1 + scid_len;
    size_t n = 0;

    if (out == NULL || dcid == NULL || scid == NULL || out_size < need ||
        dcid_len > RV_QUIC_MAX_CID || scid_len > RV_QUIC_MAX_CID) {
        return 0;
    }
    out[n++] = 0x80 | 0x40; /* long header form, fixed bit */
    out[n++] = 0;           /* version 0 = version negotiation */
    out[n++] = 0;
    out[n++] = 0;
    out[n++] = 0;
    out[n++] = (uint8_t)dcid_len;
    memcpy(out + n, dcid, dcid_len);
    n += dcid_len;
    out[n++] = (uint8_t)scid_len;
    memcpy(out + n, scid, scid_len);
    n += scid_len;
    return n;
}

size_t rv_quic_pad_datagram(uint8_t *buf, size_t len, size_t cap,
                            unsigned pad_min, unsigned pad_max, uint32_t *seed)
{
    size_t target;
    unsigned span;

    if (buf == NULL || pad_max == 0 || pad_min > pad_max || len >= pad_max) {
        return len;
    }
    span = pad_max - pad_min + 1u;
    *seed = (*seed) * 1103515245u + 12345u;
    target = (size_t)pad_min + (size_t)((*seed >> 16) % span);
    if (target < len) {
        target = len;
    }
    if (target > cap) {
        target = cap;
    }
    if (target > len) {
        memset(buf + len, 0, target - len);
    }
    return target;
}
