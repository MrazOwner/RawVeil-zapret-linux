#ifndef RV_PACKET_H
#define RV_PACKET_H

#include <stddef.h>
#include <stdint.h>

typedef struct rv_packet {
    int family;            /* AF_INET or AF_INET6 */
    int proto;             /* IPPROTO_TCP / IPPROTO_UDP / other */
    int has_ports;
    int truncated;         /* IP length claims more bytes than captured */
    int ip_fragmented;     /* IPv4 MF or non-zero fragment offset */

    uint16_t sport;
    uint16_t dport;
    uint8_t src[16];
    uint8_t dst[16];

    size_t l2_len;         /* Ethernet + VLAN headers */
    size_t l3_hdr_len;     /* IPv4 IHL or 40 */
    size_t l3_len;         /* IP total length, bounded by capture */
    size_t l4_off;         /* absolute offset of TCP/UDP header */
    size_t l4_hdr_len;     /* TCP data offset or 8 for UDP */
    size_t payload_off;    /* absolute offset of L7 payload */
    size_t payload_len;

    uint16_t ip_id;
    uint32_t flow_label;
    uint8_t ttl;
    uint8_t tcp_flags;
    uint32_t tcp_seq;
    uint32_t tcp_ack;
} rv_packet;

/*
 * Parse an untrusted Ethernet frame. Every offset is bounds-checked.
 * Returns 1 for IPv4/IPv6, 0 for non-IP, -1 for malformed/truncated input.
 */
int rv_packet_parse(rv_packet *pkt, const uint8_t *buf, size_t len);

#endif /* RV_PACKET_H */
