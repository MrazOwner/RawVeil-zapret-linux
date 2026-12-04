#ifndef RV_CAPTURE_H
#define RV_CAPTURE_H

#include <stddef.h>
#include <stdint.h>

#include "common.h"
#include "config.h"
#include "rx_event.h"

struct rv_engine;
struct rv_dns;
typedef struct rv_capture rv_capture;

typedef struct rv_capture_stats {
    uint64_t frames_seen;       /* queued packets received from NFQUEUE   */
    uint64_t outgoing;          /* outgoing packets processed            */
    uint64_t incoming;          /* inbound packets fed to the RX analyser*/
    uint64_t dns_events;        /* intercepted plain-DNS events          */
    uint64_t flow_bypass_updates;
    uint64_t flow_expired;
    uint64_t ipv4;
    uint64_t ipv6;
    uint64_t tcp;
    uint64_t udp;
    uint64_t other_l4;
    uint64_t read_errors;
    uint64_t parse_errors;
    uint64_t truncated;
    uint64_t verdict_drop;      /* original packet suppressed (emitted)  */
    uint64_t verdict_accept;    /* original packet passed through        */
    uint64_t verdict_errors;    /* nfq_set_verdict() returned < 0        */
    uint64_t nfq_batch_errors;  /* nfq_handle_packet() aborted a batch   */
    uint64_t rx_enobufs;        /* recv() reported ENOBUFS (kernel drop) */
    uint64_t no_packet_id;      /* NFQUEUE packet without a header       */
    uint64_t rx_events;
    uint64_t rx_rst;
    uint64_t rx_server_hello;
    uint64_t rx_icmp_time_exceeded;
} rv_capture_stats;

/*
 * Install the nftables table (inet rawveil) that queues target packets to
 * NFQUEUE and open the queue (default queue_num = 200).
 *
 * Needs CAP_NET_ADMIN (nft table + NFQUEUE) and CAP_NET_RAW (L3 TX); call this
 * before drop_privileges.
 */
rv_capture *rv_capture_open(const rv_config *cfg, const char *ifname,
                            char *err, size_t errlen);
void rv_capture_close(rv_capture *cap);

/*
 * Remove the nftables table installed by RawVeil.  Safe to call when the
 * table does not exist; used by `rawveil stop`/`cleanup` and before start.
 */
void rv_capture_nft_cleanup(void);

/* True when `table inet rawveil` still exists (leftover after a crash). */
int rv_capture_nft_present(void);

/* Kept for compatibility: the NFQUEUE backend never disables offloads. */
int rv_capture_restore_saved_offloads(void);

/*
 * Poll the NFQUEUE socket and process up to one batch of packets.
 * Heartbeat is refreshed while waiting. timeout_ms bounds the wait.
 * Returns number of packets processed, 0 on timeout, -1 on fatal error.
 */
int rv_capture_read(rv_capture *cap, struct rv_engine *engine,
                    int timeout_ms);

void rv_capture_get_stats(const rv_capture *cap, rv_capture_stats *out);
const char *rv_capture_interface(const rv_capture *cap);

/* Attach the DNS resolver used for queued plain-DNS packets. */
void rv_capture_set_dns(rv_capture *cap, struct rv_dns *dns);

/* True when this build has a real libnetfilter_queue backend. */
int rv_capture_backend_available(void);

#endif /* RV_CAPTURE_H */

