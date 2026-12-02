#ifndef RV_SENDER_H
#define RV_SENDER_H

#include <stddef.h>
#include <stdint.h>
#include <sys/socket.h>

typedef struct rv_tx_frame {
    const uint8_t *data;
    size_t len;
} rv_tx_frame;

typedef struct rv_sender rv_sender;

/*
 * ifname may be empty (kernel routing) or an uplink name for
 * SO_BINDTODEVICE. mark is applied as SO_MARK; 0 disables it.
 */
rv_sender *rv_sender_create(const char *ifname, uint32_t mark,
                            char *err, size_t errlen);
void rv_sender_destroy(rv_sender *sender);

/*
 * Send pure L3 packets (IPv4/IPv6 header first) through IPPROTO_RAW
 * sockets using sendmmsg().  Destination comes from the IP header.
 * Returns the number of frames sent, or -1 on a fatal socket error.
 */
int rv_sender_send_batch(rv_sender *sender, const rv_tx_frame *frames,
                         size_t count);

/*
 * Build a destination sockaddr from a pure L3 packet.  Ports are always
 * zero: IPPROTO_RAW rejects a non-zero sin_port/sin6_port with EINVAL.
 * Exposed for tests.
 */
int rv_sender_l3_addr(const uint8_t *data, size_t len,
                      struct sockaddr_storage *addr, socklen_t *addrlen);

/* Interface MTU (L3), used to segment large TCP payloads before TX. */
unsigned int rv_sender_mtu(const rv_sender *sender);

#endif /* RV_SENDER_H */
