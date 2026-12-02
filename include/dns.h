#ifndef RV_DNS_H
#define RV_DNS_H

#include <stddef.h>
#include <stdint.h>

#include "config.h"
#include "packet.h"

typedef struct rv_dns rv_dns;

typedef struct rv_dns_stats {
    uint64_t queries;
    uint64_t cache_hits;
    uint64_t upstream_ok;
    uint64_t upstream_fail;
    uint64_t servfail;
    uint64_t malformed;
    uint64_t plain_fallback;  /* served by the marked plain-DNS fallback */
} rv_dns_stats;

/*
 * Start the local DNS proxy described by [dns]/[doh].
 * Modes:
 *   off/system - no proxy is started
 *   dot        - local UDP/TCP proxy -> DNS-over-TLS
 *   doh        - local UDP/TCP proxy -> DNS-over-HTTPS (libcurl)
 *
 * The proxy binds listen (default 127.0.0.1:5353). With intercept_plain it
 * also consumes eBPF PKT_FLAG_DNS events, resolves them via DoH/DoT and
 * injects the reply back to the originating socket.
 */
rv_dns *rv_dns_start(const rv_config *cfg, char *err, size_t errlen);
void rv_dns_stop(rv_dns *dns);
void rv_dns_get_stats(rv_dns *dns, rv_dns_stats *out);
int rv_dns_enabled(const rv_config *cfg);
int rv_dns_intercept_enabled(const rv_config *cfg);

/*
 * Handle a DNS packet mirrored by eBPF.  The packet is copied into the
 * resolver queue and returns immediately; a worker resolves it through
 * DoH/DoT and injects the reply back to the originating local address/port.
 * This keeps the ring-buffer consumer free while the resolver's own TLS
 * traffic is being processed by the DPI engine.
 */
int rv_dns_intercept(rv_dns *dns, const rv_packet *pkt,
                     const uint8_t *payload, size_t payload_len);

/* Build a DNS SERVFAIL reply from a query; exposed for unit tests. */
int rv_dns_make_servfail(const uint8_t *query, size_t query_len,
                         size_t question_end, uint8_t *out, size_t outsz,
                         size_t *out_len);

#endif /* RV_DNS_H */
