#ifndef RV_TLS_PARSER_H
#define RV_TLS_PARSER_H

#include <stddef.h>
#include <stdint.h>

#define RV_TLS_SNI_MAX 256

typedef struct rv_tls_info {
    int is_client_hello;
    int has_sni;
    char sni[RV_TLS_SNI_MAX];
    size_t record_len;
    /* Offset/length of the SNI host_name inside the TCP payload. */
    size_t sni_offset;
    size_t sni_len;
} rv_tls_info;

/*
 * Parse a complete TLS ClientHello record from TCP payload.
 *
 * Returns 1 when a ClientHello was parsed, 0 when the payload is not a
 * (complete) ClientHello, -1 for malformed handshake data.
 */
int rv_tls_parse_client_hello(const uint8_t *data, size_t len,
                              rv_tls_info *info);

/*
 * Rebuild a ClientHello with a different SNI length.  Only used for fake
 * packets: the real TCP stream must keep its original byte length.
 * Returns the new payload length, or -1 when the input is not a parsable
 * ClientHello or the output buffer is too small.
 */
int rv_tls_replace_sni(const uint8_t *data, size_t len,
                       const char *new_sni,
                       uint8_t *out, size_t outsz);

typedef struct rv_tls_rebuild_options {
    int grease_count;       /* GREASE extensions before SNI */
    int padding_max;        /* RFC 7685 padding extension max bytes */
    const char *decoy_sni;  /* optional equal-length SNI poison */
} rv_tls_rebuild_options;

/* Rebuild a ClientHello with GREASE/padding/decoy SNI and fix all lengths. */
int rv_tls_rebuild_client_hello(const uint8_t *data, size_t len,
                                const rv_tls_rebuild_options *opts,
                                uint8_t *out, size_t outsz);

/* Split one ClientHello handshake into valid TLS records around the SNI. */
int rv_tls_record_split(const uint8_t *data, size_t len, int record_count,
                        int chunk_size, uint8_t *out, size_t outsz);

/*
 * Same-length SNI substitution for fake packets.  A large ClientHello (for
 * example Chrome's post-quantum one, ~1.9 KB) spans several TCP segments, so
 * the captured record is incomplete and rv_tls_replace_sni() cannot rewrite
 * the length fields.  This variant keeps every TLS length field untouched and
 * only overwrites the host_name bytes (padding with 'a' / truncating the fake
 * name), which is enough to keep the real SNI away from the DPI.
 *
 * Returns the copied length (== len) or -1 when no SNI is present.
 */
/* Build an allow-listed host name of exactly `len` bytes (hostfakesplit). */
void rv_tls_fake_sni_for_len(size_t len, char *out, size_t out_size);

int rv_tls_replace_sni_inplace(const uint8_t *data, size_t len,
                               const char *new_sni,
                               uint8_t *out, size_t outsz);

/* Insert one OOB byte inside the SNI (caller sets TCP URG). */
int rv_tls_insert_oob(const uint8_t *data, size_t len,
                      uint8_t byte, uint8_t *out, size_t outsz);

/*
 * Opt-in DPI evasion: randomly toggle the ASCII letter case of the SNI
 * host_name in-place (same length, only [A-Za-z] bytes; at least one change).
 * The transformation is deterministic for a given seed, so a retransmitted
 * ClientHello looks identical.  Returns 0 on success, -1 when the input is not
 * a ClientHello with an in-bounds SNI or it contains no ASCII letters.
 */
int rv_tls_mangle_sni_case(uint8_t *data, size_t len,
                           const rv_tls_info *tls, uint32_t seed);

#endif /* RV_TLS_PARSER_H */
