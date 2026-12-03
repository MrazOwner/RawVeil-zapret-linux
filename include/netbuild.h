#ifndef RV_NETBUILD_H
#define RV_NETBUILD_H

#include <stddef.h>
#include <stdint.h>

#include "packet.h"

/*
 * L3 builders.  Output starts with the IPv4/IPv6 header and contains no
 * Ethernet/VLAN framing. Source headers are read from orig using
 * pkt->l2_len; TC events may prepend a synthetic L2 header for TUN/L3.
 */
int rv_build_tcp_l3(const uint8_t *orig, size_t orig_len,
                    const rv_packet *pkt,
                    uint32_t seq, uint32_t ack, uint8_t flags,
                    const uint8_t *payload, size_t payload_len,
                    uint8_t ttl_override,
                    uint8_t *out, size_t outsz, size_t *outlen);

int rv_build_udp_l3(const uint8_t *orig, size_t orig_len,
                    const rv_packet *pkt,
                    const uint8_t *payload, size_t payload_len,
                    uint8_t ttl_override,
                    uint8_t *out, size_t outsz, size_t *outlen);

int rv_build_ip_fragment_l3(const uint8_t *full_l3, size_t full_len,
                            const rv_packet *pkt,
                            size_t frag_l4_offset, size_t frag_l4_len,
                            int more_fragments, uint32_t fragment_id,
                            uint8_t *out, size_t outsz, size_t *outlen);

/*
 * Append a TCP MD5-signature option (kind 19, length 18, dummy digest) and
 * recompute IP/TCP checksums.  Used by the fake-packet "fooling=md5sig"
 * mode: DPI parsers often fail on the option while the real server rejects
 * the out-of-window fake packet.
 */
int rv_tcp_add_md5_option(uint8_t *frame, size_t *frame_len,
                          size_t frame_size, const rv_packet *pkt);

/* Set the TCP receive window and recompute the TCP checksum. */
int rv_tcp_set_window(uint8_t *frame, size_t frame_len,
                      const rv_packet *pkt, uint16_t window);

/* Set URG flag and urgent pointer, then recompute the TCP checksum. */
int rv_tcp_set_urgent(uint8_t *frame, size_t frame_len,
                      const rv_packet *pkt, uint16_t urgent);

/*
 * Shift the TCP timestamp value (TSopt, kind 8) by delta_ms and recompute the
 * TCP checksum.  Used by the fake constructor ("ts" fooling / PAWS): a fake
 * with a stale TSval is dropped by the server but still parsed by the DPI.
 * Like the other netbuild helpers, frame must start at the IP header.
 * Returns 0 on success, -1 when the packet has no timestamp option.
 */
int rv_tcp_shift_timestamp(uint8_t *frame, size_t frame_len,
                           const rv_packet *pkt, int32_t delta_ms);

/*
 * Set the IPv4 header id and recompute the IP checksum.  zapret's
 * "ip_id=zero" makes the fake packet look unlike a normal stack packet while
 * staying valid enough for the DPI to parse.  Works on frames that start at
 * the IP header; returns -1 for non-IPv4 or a short frame.
 */
int rv_ip_set_id(uint8_t *frame, size_t frame_len, uint16_t id);

/* Exposed for tests. */
uint16_t rv_ip_checksum(const uint8_t *data, size_t len);

#endif /* RV_NETBUILD_H */
