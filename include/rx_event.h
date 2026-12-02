#ifndef RV_RX_EVENT_H
#define RV_RX_EVENT_H

#include <stdint.h>

/*
 * Compact ingress/RX events fed to the strategy engine.
 *
 * The capture backend produces one event per interesting inbound packet
 * (server RST, ServerHello, ICMP Time Exceeded for Auto-TTL).  Only the
 * header fields are copied - no payload - so the RX path stays cheap.
 */
#define RV_RX_RST 1u
#define RV_RX_SERVER_HELLO 2u
#define RV_RX_ICMP_TIME_EXCEEDED 3u

typedef struct rv_rx_event {
    uint32_t type;
    uint32_t ifindex;
    uint32_t family;   /* AF_INET / AF_INET6 of the outer packet */
    uint32_t proto;    /* IPPROTO_TCP for RST/ServerHello               */
    uint8_t src[16];
    uint8_t dst[16];
    uint16_t sport;
    uint16_t dport;
    uint8_t ttl;
    uint8_t flags;     /* TCP flags of the observed segment             */
    uint16_t reserved;
    uint32_t seq;
    uint32_t ack;
    /* Inner packet of an ICMP error (Time Exceeded / Unreachable). */
    uint32_t inner_family;
    uint8_t inner_src[16];
    uint8_t inner_dst[16];
    uint16_t inner_sport;
    uint16_t inner_dport;
    uint8_t inner_ttl;
    uint8_t inner_proto;
    uint16_t inner_reserved;
} rv_rx_event;

#endif /* RV_RX_EVENT_H */
