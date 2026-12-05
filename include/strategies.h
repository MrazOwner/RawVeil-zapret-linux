#ifndef RV_STRATEGIES_H
#define RV_STRATEGIES_H

#include <stddef.h>
#include <stdint.h>
#include <time.h>

#include "config.h"
#include "rx_event.h"
#include "packet.h"
#include "tracker.h"

typedef struct rv_engine rv_engine;

/*
 * What the policy engine wants the TC flow to do with the next packets.
 * capture.c translates this into the BPF flow map and does not decide
 * anything itself.
 */
typedef enum rv_flow_disposition {
    RV_FLOW_DISPOSITION_BYPASS = 0,   /* hand the flow back to the kernel   */
    RV_FLOW_DISPOSITION_CAPTURE = 1,  /* keep suppressing + re-emitting     */
    RV_FLOW_DISPOSITION_BLOCK = 2,    /* keep suppressing and drop packets  */
    RV_FLOW_DISPOSITION_UNCHANGED = 3 /* leave the current TC state alone   */
} rv_flow_disposition;

typedef struct rv_engine_stats {
    uint64_t matched_packets;
    uint64_t strategy_packets;
    uint64_t injected_frames;
    uint64_t resent_frames;
    uint64_t send_errors;
    uint64_t skipped_truncated;
    uint64_t passthrough_frames;
    uint64_t dropped_packets;
    uint64_t fragmented_packets;
    uint64_t stage_advances;   /* stage N failed -> stage N+1            */
    uint64_t stage_timeouts;   /* stage deadline fired                   */
    uint64_t stage_blocks;     /* policy switched a flow to block        */
    uint64_t flow_bypasses;    /* policy handed flows back to the kernel */
    uint64_t verified_flows;   /* ServerHello observed                   */
    uint64_t blocked_packets;  /* dropped by policy (block)              */
    uint64_t resplit_capped;   /* retransmit budget exhausted -> original */
} rv_engine_stats;

/* Per-profile counters exposed in the statistics file. */
typedef struct rv_profile_stats_row {
    char name[RV_MAX_NAME];
    int stage;
    int index;
    uint64_t attempts;
    uint64_t successes;
    uint64_t rsts;
    uint64_t timeouts;
} rv_profile_stats_row;

/*
 * Read-only view of a compiled profile, used by tests and diagnostics.
 * Strings are copied so the caller never touches engine internals.
 */
typedef struct rv_profile_info {
    char name[RV_MAX_NAME];
    char strategy[24];
    int stage;
    int segments;
    int split_sni_mode;
    int split_pos;
    int seqovl;
    int fake_count;
    int fake_ttl;
    int fake_ttl_auto;
    int fake_flags;
    int fake_order;
    int fake_ts_offset;
    int fake_seq_offset;
    int fake_sni_rotate;
    int fake_payload_kind;
    int fake_len;
    int ttl_min;
    int ttl_max;
    int wssize;
    int wssize_min;
    int wssize_max;
    int desync_data_packets;
    int grease_flood;
    int tls_record_split;
    int random_padding;
    int split_jitter_us;
    int fake_quic_initial;
    int quic_ttl;
    int hostfake;
    int seqovl_fake;
    int fake_sni_auto;
    int fake_quic_repeats;
    int quic_crypto_split_sni;
    int udp_fake_len_min;
    int udp_fake_len_max;
    int on_verified_capture;
    int on_rst;
    int on_timeout;
    int fallback_index;
} rv_profile_info;

/*
 * Build the strategy engine: compiles enabled [profile.*] sections, opens
 * IPv4/IPv6 IPPROTO_RAW TX sockets and a flow tracker. ifname is optional;
 * when set it is applied with SO_BINDTODEVICE. base_dir is used to resolve
 * relative fake_payload paths after daemonisation.
 */
rv_engine *rv_engine_create(const rv_config *cfg, const char *ifname,
                            const char *base_dir, char *err, size_t errlen);

/*
 * Test/offline mode: compiles profiles and tracks flows, but does not open
 * raw TX sockets. Built packets are counted but not sent. Used by
 * tests/engine_test.c so strategy logic can be validated without CAP_NET_RAW.
 */
rv_engine *rv_engine_create_offline(const rv_config *cfg,
                                    const char *base_dir,
                                    char *err, size_t errlen);
int rv_engine_reload(rv_engine *engine, const rv_config *cfg,
                     char *err, size_t errlen);
void rv_engine_destroy(rv_engine *engine);

/*
 * Process one captured outgoing packet through the bypass policy: pick the
 * stage/profile, apply its action and report the requested TC state.
 * capture.c must apply the returned disposition to the BPF flow map.
 */
rv_flow_disposition rv_engine_on_packet(rv_engine *engine,
                                        const rv_packet *pkt,
                                        const uint8_t *frame,
                                        size_t frame_len);

/*
 * Process a compact ingress/RX event (RST, ServerHello, ICMP) through the same
 * policy.  Returns RV_FLOW_DISPOSITION_UNCHANGED when the event must not touch
 * the flow state (e.g. ICMP Time Exceeded used for Auto-TTL only).
 */
rv_flow_disposition rv_engine_on_rx(rv_engine *engine,
                                    const rv_rx_event *event);

/*
 * Advance expired stage timers and return how many milliseconds remain until
 * the next deadline (0 = nothing pending).  Called from the capture loop so
 * the poll timeout can be shortened; this is the only timer source for
 * scenario transitions.
 */
uint32_t rv_engine_service(rv_engine *engine, uint64_t now_ms);

/* Send the non-blocking Auto-TTL probe series for the current uplink. */
int rv_engine_start_autottl(rv_engine *engine);

/* Current calibrated fake TTL; 0 when no hop has been learned yet. */
unsigned rv_engine_auto_ttl(const rv_engine *engine);

/* True when a captured UDP datagram fits one uplink MTU and can be rebuilt
 * as a single L3 frame (oversized/GSO originals are left to the kernel). */
int udp_original_fits(rv_engine *engine, const rv_packet *pkt);

/* True after on_packet() when an oversized UDP original was left to the
 * kernel; the capture layer then ACCEPTs the original instead of dropping it. */
int rv_engine_keep_original(rv_engine *engine);

void rv_engine_expire(rv_engine *engine, time_t now);
void rv_engine_get_stats(rv_engine *engine, rv_engine_stats *out);
size_t rv_engine_tracker_count(rv_engine *engine);

/* Copy per-profile policy counters (up to max rows); returns the row count. */
size_t rv_engine_profile_stats(rv_engine *engine, rv_profile_stats_row *rows,
                               size_t max);

/* Copy metadata of one compiled profile; returns 1 when the index is valid. */
int rv_engine_profile_info(rv_engine *engine, size_t index,
                           rv_profile_info *out);

/* Per-flow ingress counters from the BPF MAP; enables data-phase shaping. */
int rv_engine_handle_rx_stats(rv_engine *engine, const rv_flow_key *key,
                              uint64_t bytes, uint64_t packets, time_t now);

/* Snapshot of the tracked flow; used by tests and diagnostics. */
int rv_engine_flow_view(rv_engine *engine, const rv_flow_key *key,
                        rv_tracker_view *out);

/* Persisted SNI test/inspection helper; -1 when not verified. */
int rv_engine_verified_profile_for_sni(rv_engine *engine, const char *sni);

#endif /* RV_STRATEGIES_H */
