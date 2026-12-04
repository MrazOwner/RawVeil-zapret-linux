#ifndef RV_TRACKER_H
#define RV_TRACKER_H

#include <stddef.h>
#include <stdint.h>
#include <time.h>

typedef struct rv_flow_key {
    int family;
    int proto;
    uint8_t src[16];
    uint8_t dst[16];
    uint16_t sport;
    uint16_t dport;
} rv_flow_key;

#define RV_FLOW_SNI_MAX 256

#define RV_FLOW_RX_NONE 0u
#define RV_FLOW_RX_SENT_DESYNC 1u
#define RV_FLOW_RX_VERIFIED_OK 2u
#define RV_FLOW_RX_FAILED_RST 3u
#define RV_FLOW_RX_FAILED_TIMEOUT 4u

#include "dataphase.h"

typedef struct rv_tracker_view {
    rv_dataphase dp;             /* data-phase degradation detector */
    int dp_action;               /* pending escalation, rv_dataphase_action */
    uint64_t packets_seen;
    uint64_t data_packets;
    uint64_t payload_bytes;
    int handled;
    int frozen;
    time_t first_seen;
    time_t last_seen;
    /* Cached L7 classification and SNI for the flow. */
    unsigned l7;
    char sni[RV_FLOW_SNI_MAX];
    /* Index into the compiled profile array, -1 when not selected yet. */
    int profile_index;
    unsigned rx_state;
    unsigned retransmits;
    uint64_t failed_profiles;
    uint64_t rx_bytes;
    uint64_t rx_packets;
    time_t rx_last_time;
    int throttled;
    int throttle_wssize;

    /*
     * Bypass-policy (scenario) state.  Timers use CLOCK_MONOTONIC
     * milliseconds so stage timeouts are independent of wall-clock jumps.
     */
    int blocked;                 /* policy: drop every packet of this flow */
    int bypassed;                /* policy handed the flow back to the kernel */
    unsigned stage;              /* current policy stage of the profile */
    uint64_t stage_started_ms;   /* first attempt of the current stage */
    uint64_t stage_deadline_ms;  /* 0 = no pending stage timer */
    uint32_t attempt_seq;        /* TCP seq of the current attempt */
    uint32_t resplits;           /* re-splits already done for this attempt */
} rv_tracker_view;

/* One expired stage timer, returned by rv_tracker_collect_timers(). */
typedef struct rv_tracker_timer {
    rv_flow_key key;
    int profile_index;
    unsigned stage;
    uint64_t deadline_ms;
} rv_tracker_timer;

typedef struct rv_tracker rv_tracker;

rv_tracker *rv_tracker_create(int max_entries, int tcp_timeout,
                              int udp_timeout);
void rv_tracker_destroy(rv_tracker *tracker);
void rv_tracker_clear(rv_tracker *tracker);

/*
 * Record an outgoing packet in its flow and return a snapshot.
 * Returns 1 for a newly created flow, 0 for an existing one, -1 when the
 * table is full and the packet could not be tracked.
 */
int rv_tracker_touch(rv_tracker *tracker, const rv_flow_key *key,
                     time_t now, rv_tracker_view *out);

/* Extended touch: payload_len is used for data-packet/byte counters. */
int rv_tracker_touch_ex(rv_tracker *tracker, const rv_flow_key *key,
                        time_t now, size_t payload_len,
                        rv_tracker_view *out);

/* Read an existing flow without updating counters/timestamps.
 * Returns 1 when found, 0 when absent/invalid. */
int rv_tracker_get(rv_tracker *tracker, const rv_flow_key *key,
                   rv_tracker_view *out);

/* Update strategy flags after a decision has been made. */
void rv_tracker_set_flags(rv_tracker *tracker, const rv_flow_key *key,
                          int handled, int frozen);

/* Cache L7 classification/SNI and lock the selected profile for the flow. */
void rv_tracker_set_meta(rv_tracker *tracker, const rv_flow_key *key,
                         unsigned l7, const char *sni, int profile_index);

/* RX-aware state machine used by the auto-fallback logic. */
void rv_tracker_set_state(rv_tracker *tracker, const rv_flow_key *key,
                          unsigned state);
void rv_tracker_set_retransmits(rv_tracker *tracker, const rv_flow_key *key,
                                unsigned retransmits);
void rv_tracker_mark_profile_failed(rv_tracker *tracker,
                                    const rv_flow_key *key,
                                    unsigned profile_index);

/*
 * Bypass-policy state.  stage/deadline are CLOCK_MONOTONIC milliseconds;
 * deadline_ms == 0 disables the timer for the flow.
 */
void rv_tracker_set_stage(rv_tracker *tracker, const rv_flow_key *key,
                          int profile_index, unsigned stage,
                          uint64_t started_ms, uint64_t deadline_ms);
void rv_tracker_clear_deadline(rv_tracker *tracker, const rv_flow_key *key);
void rv_tracker_set_attempt_seq(rv_tracker *tracker, const rv_flow_key *key,
                                uint32_t seq);

/*
 * Retransmitted-ClientHello budget.  inc_* returns the new counter value, or
 * -1 when the flow is not tracked; set_* resets it (done on every new stage).
 */
int rv_tracker_inc_resplits(rv_tracker *tracker, const rv_flow_key *key);
void rv_tracker_set_resplits(rv_tracker *tracker, const rv_flow_key *key,
                             uint32_t value);
void rv_tracker_set_blocked(rv_tracker *tracker, const rv_flow_key *key,
                            int blocked);
void rv_tracker_set_bypassed(rv_tracker *tracker, const rv_flow_key *key,
                             int bypassed);

/*
 * Report flows whose stage timer expired (deadline <= now_ms) and the nearest
 * future deadline.  Expired timers are cleared under the bucket lock so the
 * same flow is reported exactly once.  Returns the number of entries written
 * to out (at most max); *nearest_ms is UINT64_MAX when no timer remains.
 *
 * The caller is expected to run this from the single capture thread, like the
 * rest of the policy engine.
 */
size_t rv_tracker_collect_timers(rv_tracker *tracker, uint64_t now_ms,
                                 rv_tracker_timer *out, size_t max,
                                 uint64_t *nearest_ms);

/*
 * Update per-flow ingress counters and return 1 when the data-phase rate
 * drops below the anti-shaping threshold after a verified handshake.
 */
/* Seeds the per-flow detector from the selected profile; no-op when off. */
int rv_tracker_init_dp(rv_tracker *tracker, const rv_flow_key *key,
                       int enabled, unsigned slow_kbps,
                       unsigned long long min_bytes);
/* Returns and clears the pending escalation (rv_dataphase_action). */
int rv_tracker_take_dp_action(rv_tracker *tracker, const rv_flow_key *key);
/* Applies TIGHTEN: latches throttling with the minimal window. */
int rv_tracker_apply_dp_tighten(rv_tracker *tracker, const rv_flow_key *key);

int rv_tracker_update_rx(rv_tracker *tracker, const rv_flow_key *key,
                         uint64_t bytes, uint64_t packets, time_t now,
                         int *throttled);

void rv_tracker_expire(rv_tracker *tracker, time_t now);
size_t rv_tracker_count(rv_tracker *tracker);

/*
 * Number of live flows with an armed stage timer.  This is maintained by the
 * tracker itself (armed on set_stage, disarmed on clear/collect/expire/evict),
 * so it can never drift the way an external counter does when a flow is
 * forgotten.  Used as the fast-path guard for the timer scan.
 */
size_t rv_tracker_armed_count(rv_tracker *tracker);

/*
 * Earliest armed stage deadline in monotonic milliseconds, or UINT64_MAX when
 * no timer is armed.  Recomputed by rv_tracker_collect_timers(), which lets the
 * caller skip full scans until the deadline is actually due.
 */
uint64_t rv_tracker_next_deadline(rv_tracker *tracker);

#endif /* RV_TRACKER_H */
