#ifndef RV_QUIC_H
#define RV_QUIC_H

#include <stddef.h>
#include <stdint.h>

#define RV_QUIC_VERSION_1 0x00000001u
#define RV_QUIC_VERSION_2 0x6b3343cfu
#define RV_QUIC_MAX_CID 20u
#define RV_QUIC_MIN_CLIENT_DCID 8

/*
 * QUIC header parser plus RFC 9001 Initial crypto-split helpers.  The light
 * parser classifies datagrams for block/fragment/fake strategies; the crypto
 * helpers decrypt/re-encrypt client Initial packets for quic_crypto_split.
 */
typedef struct rv_quic_initial {
    uint32_t version;
    uint8_t dcid[RV_QUIC_MAX_CID];
    uint8_t scid[RV_QUIC_MAX_CID];
    size_t dcid_len;
    size_t scid_len;
    size_t token_offset;
    size_t token_len;
    size_t pn_offset;
    size_t pn_len;
    size_t header_len;
    size_t packet_len;
    uint64_t packet_number;
    uint8_t first_byte;
    size_t plaintext_len;
} rv_quic_initial;

typedef struct rv_quic_info {
    int is_long;
    int is_short;
    int is_initial;
    int is_version_negotiation;
    uint32_t version;
    uint8_t dcid[RV_QUIC_MAX_CID];
    uint8_t scid[RV_QUIC_MAX_CID];
    size_t dcid_len;
    size_t scid_len;
    size_t header_len;
    size_t packet_len;      /* bytes belonging to the first QUIC packet */
    size_t payload_len;     /* packet_len - header_len */
    uint64_t token_len;
} rv_quic_info;

/*
 * Returns 1 for a plausible QUIC long/short header, 0 for "not QUIC",
 * -1 for a malformed/truncated QUIC-looking packet.
 */
/* Builds an RFC 9000 version negotiation packet (version 0, version list).
 * Returns the packet length, or 0 when the output buffer is too small. */
/* Exposed for tests: derive the Initial key schedule (RFC 9001 5.2). */
int rv_quic_test_initial_keys(const uint8_t *dcid, size_t dcid_len,
                              uint32_t version, uint8_t key[16],
                              uint8_t iv[12], uint8_t hp[16]);

size_t rv_quic_build_version_negotiation(const uint8_t *dcid, size_t dcid_len,
                                         const uint8_t *scid, size_t scid_len,
                                         uint8_t *out, size_t out_size);

/*
 * Version negotiation packet with an *empty* supported-version list.
 * RFC 9000 6.2: on receiving it the client MUST abandon QUIC and fall back to
 * TCP.  Used by quic_block so the browser switches transport immediately
 * instead of waiting out a multi-second handshake timeout (the "video takes
 * 10 seconds to start" symptom).
 */
size_t rv_quic_build_vn_no_support(const uint8_t *dcid, size_t dcid_len,
                                   const uint8_t *scid, size_t scid_len,
                                   uint8_t *out, size_t out_size);

int rv_quic_parse(const uint8_t *data, size_t len, rv_quic_info *info);

/*
 * Decrypt a client Initial packet and split its first CRYPTO frame into two
 * valid protected Initial packets.  The two resulting packets are padded to
 * 1200 bytes each, so they stay ordinary UDP datagrams without IP
 * fragmentation.  Returns 0 on success and -1 for unsupported/malformed
 * packets (caller should fall back to quic_fragment/quic_block).
 */
int rv_quic_initial_decrypt(const uint8_t *packet, size_t len,
                            uint8_t *plaintext, size_t plaintext_size,
                            rv_quic_initial *out);
int rv_quic_initial_split(const uint8_t *packet, size_t len,
                          uint8_t *out1, size_t out1_size, size_t *len1,
                          uint8_t *out2, size_t out2_size, size_t *len2);

/* Split at an explicit CRYPTO offset (0 = half, backwards compatible). */
int rv_quic_initial_split_at(const uint8_t *packet, size_t len,
                             size_t split_at,
                             uint8_t *out1, size_t out1_size,
                             size_t *len1, uint8_t *out2,
                             size_t out2_size, size_t *len2);

/* Decrypt + locate the first CRYPTO frame for sni-precise splitting. */
int rv_quic_initial_crypto_info(const uint8_t *packet, size_t len,
                                uint8_t *plaintext,
                                size_t plaintext_size,
                                size_t *plaintext_len, size_t *crypto_data,
                                size_t *crypto_len);

/* Build one padded Initial for tests and synthetic probes. */
int rv_quic_initial_encode_crypto(const uint8_t *dcid, size_t dcid_len,
                                  uint32_t version, const uint8_t *crypto,
                                  size_t crypto_len, uint8_t *out,
                                  size_t out_size, size_t *out_len);

/*
 * Pad a UDP payload with zero bytes into [pad_min, pad_max] (zapret's
 * "udplen").  Applied to *fake* datagrams only: a real QUIC packet would be
 * corrupted, a fake one only needs to look longer to the DPI.
 * Returns the new length; *seed advances the pseudo-random choice.
 */
size_t rv_quic_pad_datagram(uint8_t *buf, size_t len, size_t cap,
                            unsigned pad_min, unsigned pad_max, uint32_t *seed);

#endif /* RV_QUIC_H */
