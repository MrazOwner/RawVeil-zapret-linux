/* RawVeil internal engine/actions interface.
 * Mechanical split of the former strategies.c: no logic change,
 * only removal of file-scope `static` and added prototypes. */
#ifndef RV_ACTIONS_INTERNAL_H
#define RV_ACTIONS_INTERNAL_H

#include "hostlist.h"
#include "strategies.h"

#include "l7.h"
#include "log.h"
#include "netbuild.h"
#include "quic.h"
#include "sender.h"
#include "tracker.h"
#include "tls_parser.h"

#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

#define RV_MAX_TX_BATCH 64
#define RV_MAX_FRAME (65535 + 128)
#define RV_MAX_UDP_FAKE_PAYLOAD 1400u
#define RV_MAX_PORT_RANGES 16
#define RV_MAX_FAKE_COUNT 16
#define RV_MAX_SEGMENTS 8
#define RV_MAX_FAKE_PAYLOAD 4096
/* Largest fake payload that still fits the path MTU with IP and
 * TCP/UDP headers; larger blobs made sendto() fail with EMSGSIZE. */
#define RV_MAX_WIRE_FAKE 1200
#define RV_MAX_FILTER_SNI 1024
#define RV_MAX_LIST_PATTERNS 8192
#define RV_MAX_LIST_LINE 512
#define RV_MAX_IP_RANGES 8192
/* Re-splits of a retransmitted ClientHello per stage attempt; see the comment
 * in apply_tcp_strategy() before raising this value. */
#define RV_MAX_RESPLITS 2

typedef struct rv_ip_range {
    int family;
    uint8_t addr[16];
    uint8_t mask[16];
} rv_ip_range;

typedef enum rv_strategy_kind {
    RV_STRATEGY_NONE = 0,
    RV_STRATEGY_MULTISPLIT,
    RV_STRATEGY_FAKE,
    RV_STRATEGY_FAKEDSPLIT,
    RV_STRATEGY_FAKE_SESSION,
    RV_STRATEGY_FAKE_QUIC_INITIAL,
    RV_STRATEGY_QUIC_BLOCK,
    RV_STRATEGY_QUIC_FRAGMENT,
    RV_STRATEGY_QUIC_CRYPTO_SPLIT,
    RV_STRATEGY_HOSTFAKESPLIT,
    RV_STRATEGY_TLS_IP_FRAGMENT
} rv_strategy_kind;

/*
 * What happens to a flow when a stage fails (RST from the server, no
 * ServerHello within timeout_ms, or the action could not be built).
 */
typedef enum rv_terminal_action {
    RV_TERMINAL_NEXT = 0,   /* advance to the next stage (explicit or by stage order) */
    RV_TERMINAL_BYPASS,     /* hand the flow back to the kernel                      */
    RV_TERMINAL_BLOCK       /* keep intercepting and drop the flow's packets         */
} rv_terminal_action;

/* Fake emission order relative to the split segments. */
typedef enum rv_fake_order {
    RV_FAKE_ORDER_BEFORE = 0,
    RV_FAKE_ORDER_BETWEEN,
    RV_FAKE_ORDER_AFTER,
    RV_FAKE_ORDER_INTERLEAVE
} rv_fake_order;

/* Fake payload source used when no blob file is configured. */
typedef enum rv_fake_payload_kind {
    RV_FAKE_PAYLOAD_AUTO = 0,   /* built-in generator / rebuilt ClientHello */
    RV_FAKE_PAYLOAD_TLS,
    RV_FAKE_PAYLOAD_HTTP,
    RV_FAKE_PAYLOAD_RANDOM,
    RV_FAKE_PAYLOAD_ZERO
} rv_fake_payload_kind;

typedef struct rv_port_range {
    uint16_t lo;
    uint16_t hi;
} rv_port_range;

typedef struct rv_compiled_profile {
    char name[RV_MAX_NAME];
    /* Multi-blob fake rotation (--fake-blob=a,b,c). */
    int quic_fingerprint_rotate; /* random version + DCID length */
    int quic_crypto_reverse; /* emit the second CRYPTO half first */
    int quic_vn;        /* 0 off, 1 VN + Initial, 2 VN only */
    int quic_dcid_rotate; /* decoy Initial gets a fresh random DCID */
    int psh_mode;       /* 0 = last segment, 1 = first, 2 = none */
    int ack_mode;       /* ACK disorder: 0 none, 1 plus, 2 minus, 3 alt */
    unsigned ack_delta;
    unsigned badseq_delta;
    unsigned char split_order[8]; /* explicit emit order for split segments */
    int split_order_len;          /* 0 = use split_reverse as before        */
    unsigned char *fake_blobs[4];
    size_t fake_blob_lens[4];
    int fake_blob_count;
    unsigned fake_blob_next; /* round-robin cursor, per profile */
    int data_escalate;             /* watch the data phase of this profile */
    unsigned data_slow_kbps;       /* below this rate a window is "slow"  */
    unsigned long long data_min_bytes; /* ignore the connection ramp-up   */
    int proto;                 /* 0 = any */
    rv_port_range ports[RV_MAX_PORT_RANGES];
    size_t port_count;
    unsigned l7_mask;          /* RV_L7_* */
    int l7_any;
    rv_strategy_kind strategy;
    int split_pos;
    int seqovl;
    int segments;
    int split_reverse;
    int split_all;
    int split_extra_one;
    int desync_data_packets;
    int desync_data_bytes;
    int desync_data_start;
    int fake_bad_checksum;
    int fake_md5sig;
    int fake_seq_offset;
    int wssize;
    int fake_count;
    int session_freeze_after;
    int fake_ttl;
    int fake_ttl_auto;
    int tcp_ack_offset;
    int grease_flood;
    int tls_record_split;
    int tls_record_chunk_size;
    int fake_rst;
    int fake_fin;
    int decoy_syn;
    int tcp_urg_oob;
    int random_split;
    int random_padding;
    int split_jitter_us;
    char seqovl_sni[RV_TLS_SNI_MAX];
    int replace_original;
    int fake_before;
    int priority;
    int frag_pos;
    int frag_count;
    int frag_reverse;
    int frag_size;             /* tls_ip_fragment L4 chunk size (bytes)  */
    int split_sni_mode;        /* 0=off, 1=before, 2=middle, 3=after */
    /* Comma-separated absolute/SNI-relative split markers (alt11):
     * "N, sld, sld+N, endhost, endhost-N, midsld".  Empty = use split_pos. */
    char split_positions[RV_MAX_FILTER_SNI];
    /* Bypass policy (scenario stage). */
    int stage;
    int timeout_ms;
    int on_verified_capture;   /* 1 = keep CAPTURE after ServerHello */
    rv_terminal_action on_rst;
    rv_terminal_action on_timeout;
    int fallback_index;        /* resolved next_on_fail, -1 when absent */
    /* Extended fake constructor (hybrid args). */
    rv_fake_order fake_order;
    rv_fake_payload_kind fake_payload_kind;
    int fake_flags;            /* 0 = reuse the captured TCP flags       */
    int fake_ts_offset;        /* TCP timestamp delta in ms (usually <0) */
    int ip_id_zero;            /* set IPv4 id = 0 on fakes (zapret ip_id=zero) */
    int seqovl_pattern_fake;   /* seqovl pattern: use fake payload bytes */
    int fake_tls_rnd;          /* randomise the fake ClientHello random     */
    int fake_tls_dupsid;       /* rewrite the fake session id               */
    int sni_mangle_case;       /* opt-in: toggle SNI letter case (same len) */
    /* Ordered pipeline: indices of the compiled profiles to run in sequence
     * on the same packet.  Empty = ordinary single-strategy profile. */
    int step_idx[RV_MAX_STEPS];
    size_t step_count;
    /* Set when the profile is only used as a pipeline step: such profiles are
     * never selected by the matcher, only executed in order by their pipeline. */
    int is_step;
    unsigned udp_pad_min;      /* pad fake UDP datagrams up to this size  */
    unsigned udp_pad_max;      /* ... and at most this size (0 = off)     */
    int fake_sni_rotate;
    int fake_len;
    int ttl_min;
    int ttl_max;
    int wssize_min;
    int wssize_max;
    int udp_fake_len_min;
    int udp_fake_len_max;
    int fake_quic_initial;
    int quic_ttl;
    uint8_t *udp_fake_payload;
    size_t udp_fake_payload_len;
    char udp_fake_blob[RV_MAX_PATH];
    uint8_t *udp_fake2_payload;
    size_t udp_fake2_payload_len;
    char udp_fake2_blob[RV_MAX_PATH];
    int udp_fake2_count;
    /* Step 3 techniques. */
    int hostfake;              /* hostfakesplit: same-length SNI swap */
    int seqovl_fake;           /* --seqovl-fake: fake prefix length    */
    int quic_crypto_split_sni; /* --quic-crypto-split=sni              */
    int fake_sni_auto;         /* --fake-sni-auto                      */
    int fake_quic_repeats;     /* --fake-quic-repeats                  */
    char filter_sni[RV_MAX_FILTER_SNI];
    char filter_sni_exclude[RV_MAX_FILTER_SNI];
    char **list_patterns;
    size_t list_pattern_count;
    rv_ip_range *ip_ranges;
    size_t ip_range_count;
    char fallback[RV_MAX_NAME];
    char fake_sni[RV_TLS_SNI_MAX];

    uint8_t *fake_payload;
    size_t fake_payload_len;
    int fake_payload_from_file;

    /* Diagnostics (not persisted): per-stage policy counters. */
    uint64_t attempts;
    uint64_t successes;
    uint64_t rsts;
    uint64_t timeouts;
} rv_compiled_profile;

#define RV_SNI_CACHE_MAX 256

typedef struct rv_sni_cache_entry {
    char sni[RV_TLS_SNI_MAX];
    char verified_name[RV_MAX_NAME];
    uint64_t failed_profiles;
    int verified_profile;
    unsigned ttl;
    time_t updated;
} rv_sni_cache_entry;

typedef struct rv_compiled_route {
    char sni[RV_MAX_FILTER_SNI];
    rv_compiled_profile *profile;
} rv_compiled_route;

struct rv_engine {
    const rv_config *cfg;
    rv_sender *sender;
    rv_tracker *tracker;
    char base_dir[RV_MAX_PATH];
    int redirect_original;
    /* Oversized UDP original left to the kernel (NF_ACCEPT) instead of being
     * rebuilt as one L3 frame; consumed by capture_process() after on_packet. */
    int keep_original;

    rv_compiled_profile *profiles;
    size_t profile_count;
    /* [route.*]: SNI pattern -> profile, consulted before the score matcher. */
    rv_compiled_route *routes;
    size_t route_count;
    rv_compiled_profile *default_route_profile;
    rv_sni_cache_entry sni_cache[RV_SNI_CACHE_MAX];
    size_t sni_cache_count;
    time_t sni_cache_saved_at;   /* last successful write, 0 = never */
    int sni_cache_dirty;         /* changes not yet flushed             */
    rv_hostlist_cache hostlist;  /* auto hostlist, memory resident      */
    unsigned auto_ttl_hop;
    time_t auto_ttl_updated;
    /* Number of flows with an armed stage timer (fast path guard). */
    size_t timers_armed;

    uint8_t *tx_bufs[RV_MAX_TX_BATCH];
    rv_tx_frame tx_frames[RV_MAX_TX_BATCH];
    size_t tx_count;
    uint16_t tx_window;
    unsigned tx_jitter_us;
    uint32_t pad_seed;         /* rng state for rv_quic_pad_datagram      */

    rv_engine_stats stats;
};

int sni_token_matches(const char *token, const char *sni);
int sni_cache_load(rv_engine *engine);
void sni_cache_save(rv_engine *engine);


/* Split plan: one entry per emitted TCP segment, already in emission order. */
typedef struct rv_tcp_plan {
    size_t start[RV_MAX_SEGMENTS + 1];
    size_t end[RV_MAX_SEGMENTS + 1];
    size_t logical[RV_MAX_SEGMENTS + 1];
    size_t count;
    int psh_mode;    /* 0 = PSH on the final segment, 1 = first emitted,
                      * 2 = no PSH at all */
    int ack_mode;    /* 0 = normal, 1 = +delta, 2 = -delta, 3 = alternate */
    unsigned ack_delta;
    unsigned badseq_delta; /* seq shifted back on the last segment */
    int ip_id_zero; /* zapret ip_id=zero: clear IPv4 ID on emitted segments */
    /* zapret seqovl_pattern: prepend these bytes to the first segment and
     * shift its seq back by ovl_len.  0 = plain behaviour. */
    size_t ovl_len;
    const uint8_t *ovl_pat;
    size_t ovl_pat_len;
} rv_tcp_plan;

/* ===================== Bypass policy (stage machine) ==================== */

typedef enum rv_failure_kind {
    RV_FAILURE_BUILD = 0,
    RV_FAILURE_RST,
    RV_FAILURE_TIMEOUT
} rv_failure_kind;
/* ---- shared between engine.c and src/actions ---- */
const char *rotation_sni(size_t index);
extern const char *const rv_fake_sni_rotation[];
const char *profile_str(const rv_config *cfg, const char *name,
                               const char *key, const char *def);
int profile_int_strict(const rv_config *cfg, const char *name,
                              const char *key, int def, int base,
                              long min, long max, int *out);
int profile_bool_strict(const rv_config *cfg, const char *name,
                               const char *key, int def, int *out);
int profile_sni_mode(const rv_config *cfg, const char *name, int *out);
int profile_terminal_action(const rv_config *cfg, const char *name,
                                   const char *key, rv_terminal_action def,
                                   rv_terminal_action *out);
int profile_on_verified(const rv_config *cfg, const char *name,
                               int *out);
const char *terminal_name(rv_terminal_action action);
int parse_fake_flags(const char *text, int *out);
int parse_fake_order(const char *text, rv_fake_order *out, int after);
int parse_payload_kind(const char *text, rv_fake_payload_kind *out);
int parse_strategy_name(const char *name, rv_strategy_kind *out);
int parse_proto_name(const char *name);
int parse_l7_mask(const char *text, unsigned *mask, int *is_any);
int parse_ports(const char *text, rv_compiled_profile *profile);
uint8_t pattern_byte(size_t i);
int fill_random(uint8_t *buf, size_t len);
void fill_pattern(uint8_t *buf, size_t len, size_t seed);
void buf_u8(uint8_t *buf, size_t *pos, unsigned value);
void buf_u16(uint8_t *buf, size_t *pos, unsigned value);
void buf_bytes(uint8_t *buf, size_t *pos, const void *src, size_t len);
size_t build_http_fake(const char *host, uint8_t *out, size_t out_size);
size_t build_random_fake(uint8_t *out, size_t out_size, size_t want);
size_t build_zero_fake(uint8_t *out, size_t out_size, size_t want);
size_t build_fake_payload(const rv_compiled_profile *profile, int index,
                                 const uint8_t *real, size_t real_len,
                                 uint8_t *out, size_t out_size);
size_t build_tls_client_hello(const char *sni, uint8_t *out,
                                     size_t out_size);
uint8_t *make_builtin_payload(const rv_compiled_profile *profile,
                                     size_t *out_len);
void ip_ranges_free(rv_compiled_profile *profile);
int ip_range_add(rv_compiled_profile *profile, const char *line);
int load_ip_list_files(rv_engine *engine, rv_compiled_profile *profile,
                              const char *value);
int ip_ranges_match(const rv_compiled_profile *profile,
                           int family, const uint8_t *dst);
void list_patterns_free(rv_compiled_profile *profile);
int list_patterns_add(rv_compiled_profile *profile, const char *line);
int load_list_files(rv_engine *engine, rv_compiled_profile *profile,
                           const char *value);
void free_profile_payloads(rv_compiled_profile *profiles, size_t count);
void load_fake_payload(rv_engine *engine, rv_compiled_profile *profile,
                              const char *configured_path);
void load_udp_fake(rv_engine *engine, rv_compiled_profile *profile);
int compile_one_profile(rv_engine *engine, const rv_config *cfg,
                               const rv_profile *src,
                               rv_compiled_profile *profile);
int compile_profiles(rv_engine *engine, const rv_config *cfg,
                            rv_compiled_profile **out, size_t *out_count);
rv_engine *engine_create_common(const rv_config *cfg,
                                       const char *ifname,
                                       const char *base_dir,
                                       int open_sender,
                                       char *err, size_t errlen);
rv_engine *rv_engine_create(const rv_config *cfg, const char *ifname,
                            const char *base_dir, char *err, size_t errlen);
rv_engine *rv_engine_create_offline(const rv_config *cfg,
                                    const char *base_dir,
                                    char *err, size_t errlen);
int rv_engine_reload(rv_engine *engine, const rv_config *cfg,
                     char *err, size_t errlen);
void rv_engine_destroy(rv_engine *engine);
int tx_add_l3(rv_engine *engine,
                     const uint8_t *l3, size_t l3_len);
int tx_add_tcp(rv_engine *engine, const uint8_t *orig,
                      size_t orig_len, const rv_packet *pkt,
                      uint32_t seq, uint32_t ack, uint8_t flags,
                      const uint8_t *payload, size_t payload_len,
                      uint8_t ttl_override);
int tx_add_udp(rv_engine *engine, const uint8_t *orig,
                      size_t orig_len, const rv_packet *pkt,
                      const uint8_t *payload, size_t payload_len,
                      uint8_t ttl_override);
int tx_flush(rv_engine *engine);
int port_match(const rv_compiled_profile *profile, uint16_t port);
int glob_match_ci(const char *pattern, const char *text);
int sni_token_matches(const char *token, const char *sni);
int sni_list_matches(const char *list, const char *sni);
int sni_patterns_match(const rv_compiled_profile *profile,
                              const char *sni);
int profile_matches(const rv_compiled_profile *profile,
                           const rv_packet *pkt, unsigned l7,
                           const char *sni);
int profile_score(const rv_compiled_profile *profile,
                         const rv_packet *pkt, unsigned l7,
                         const char *sni);
rv_sni_cache_entry *sni_cache_find(rv_engine *engine,
                                          const char *sni, int create);
rv_compiled_profile *find_profile(rv_engine *engine,
                                         const rv_packet *pkt,
                                         const rv_tracker_view *view,
                                         unsigned l7, const char *sni);
rv_compiled_profile *find_profile_by_name(rv_engine *engine,
                                                 const char *name);
int json_string_field(const char *line, const char *field,
                             char *out, size_t outsz);
int sni_cache_load(rv_engine *engine);
void sni_cache_save(rv_engine *engine);
#define RV_SNI_CACHE_SAVE_INTERVAL 5

void sni_cache_flush_if_due(rv_engine *engine, time_t now);
size_t tcp_max_payload(rv_engine *engine, const rv_packet *pkt);
int send_tcp_chunks(rv_engine *engine, const uint8_t *frame,
                           size_t frame_len, const rv_packet *pkt,
                           uint32_t seq, uint32_t ack, uint8_t flags,
                           const uint8_t *payload, size_t payload_len,
                           uint8_t ttl_override);
int send_original_tcp(rv_engine *engine, const uint8_t *frame,
                             size_t frame_len, const rv_packet *pkt);
int send_original_udp(rv_engine *engine, const uint8_t *frame,
                             size_t frame_len, const rv_packet *pkt);
/* True when the captured UDP datagram fits one uplink MTU. */
int udp_original_fits(rv_engine *engine, const rv_packet *pkt);
/* Set when send_original_udp() refused an oversized original: the caller must
 * let the kernel deliver the captured packet (NF_ACCEPT) instead of DROP. */
int rv_engine_keep_original(rv_engine *engine);
uint8_t effective_fake_ttl(const rv_engine *engine,
                                  const rv_compiled_profile *profile);
int build_tcp_plan(const rv_compiled_profile *profile, size_t split_pos,
                          size_t payload_len, rv_tcp_plan *plan);
int emit_tcp_plan(rv_engine *engine, const rv_tcp_plan *plan,
                         size_t from, size_t to, const uint8_t *frame,
                         size_t frame_len, const rv_packet *pkt);
int send_one_tcp_fake(rv_engine *engine,
                             const rv_compiled_profile *profile,
                             const uint8_t *frame, size_t frame_len,
                             const rv_packet *pkt, int index);
int send_tcp_fakes(rv_engine *engine,
                          const rv_compiled_profile *profile,
                          const uint8_t *frame, size_t frame_len,
                          const rv_packet *pkt);
int send_fakedsplit(rv_engine *engine,
                           const rv_compiled_profile *profile,
                           size_t split_pos, const uint8_t *frame,
                           size_t frame_len, const rv_packet *pkt);
void mark_last_tcp_bad_checksum(rv_engine *engine,
                                       const rv_packet *pkt);
int send_tcb_decoys(rv_engine *engine,
                           const rv_compiled_profile *profile,
                           const uint8_t *frame, size_t frame_len,
                           const rv_packet *pkt);
int send_oob_client_hello(rv_engine *engine,
                                 const rv_compiled_profile *profile,
                                 const uint8_t *frame, size_t frame_len,
                                 const rv_packet *pkt, const rv_tls_info *tls);

/* TLS helpers shared by the fake builders. */
int rv_tls_is_client_hello(const uint8_t *data, size_t len);
int rv_tls_mod_fake(uint8_t *data, size_t len, int rnd, int dupsid);
int send_udp_fakes(rv_engine *engine,
                          const rv_compiled_profile *profile,
                          const uint8_t *frame, size_t frame_len,
                          const rv_packet *pkt);
int send_quic_fake_initial(rv_engine *engine,
                                  const rv_compiled_profile *profile,
                                  const uint8_t *frame, size_t frame_len,
                                  const rv_packet *pkt, const rv_quic_info *qi);
const char *strategy_name_of(rv_strategy_kind kind);
void format_ip(int family, const uint8_t *addr,
                      char *buf, size_t buflen);
int send_tcp_splits(rv_engine *engine,
                           const rv_compiled_profile *profile,
                           size_t split_pos,
                           const uint8_t *frame, size_t frame_len,
                           const rv_packet *pkt);
size_t sni_midsld_offset(const char *host);
/* ALT11 explicit split positions: markers resolved against the parsed SNI. */
size_t sni_sld_offset(const char *host);
int resolve_split_positions(const rv_compiled_profile *profile,
                            const rv_tls_info *tls, size_t payload_len,
                            size_t *out, size_t max);
int build_tcp_plan_positions(const rv_compiled_profile *profile,
                             const size_t *positions, size_t n,
                             size_t payload_len, rv_tcp_plan *plan);
int send_tcp_splits_positions(rv_engine *engine,
                              const rv_compiled_profile *profile,
                              const size_t *positions, size_t n,
                              const uint8_t *frame, size_t frame_len,
                              const rv_packet *pkt);
/* Execute one ordered pipeline step (no original packet, no handled flag). */
int apply_tcp_pipeline_step(rv_engine *engine, rv_compiled_profile *profile,
                            const rv_flow_key *key, rv_tracker_view *view,
                            const uint8_t *frame, size_t frame_len,
                            const rv_packet *pkt);
int apply_tcp_strategy(rv_engine *engine, rv_compiled_profile *profile,
                              const rv_flow_key *key, rv_tracker_view *view,
                              const uint8_t *frame, size_t frame_len,
                              const rv_packet *pkt);
int send_udp_fragments(rv_engine *engine,
                              const rv_compiled_profile *profile,
                              const uint8_t *frame, size_t frame_len,
                              const rv_packet *pkt);
/* Experimental tls_ip_fragment: split the real TCP segment into IP fragments. */
int send_tcp_ip_fragments(rv_engine *engine,
                          const rv_compiled_profile *profile,
                          const uint8_t *frame, size_t frame_len,
                          const rv_packet *pkt);
/* Fake-SNI auto-selection (engine marks candidates on RX). */
const char *rv_fake_sni_pick(size_t index, int auto_mode);
void rv_fake_sni_mark(size_t index, int ok);
void rv_fake_sni_mark_last(int ok);
void rv_fake_sni_reset(void);
size_t rv_fake_sni_bad_mask(void);
int rv_fake_sni_state_save(const char *path);
int rv_fake_sni_state_load(const char *path, long ttl_seconds);
/* Fake TCP prefix with seq-N for --seqovl-fake. */
int send_seqovl_fake_prefix(rv_engine *engine,
                            const rv_compiled_profile *profile,
                            const uint8_t *frame, size_t frame_len,
                            const rv_packet *pkt);
int send_udp_crypto_split(rv_engine *engine,
                                 const rv_compiled_profile *profile,
                                 const uint8_t *frame, size_t frame_len,
                                 const rv_packet *pkt);
int apply_udp_strategy(rv_engine *engine, rv_compiled_profile *profile,
                              const rv_flow_key *key, rv_tracker_view *view,
                              const uint8_t *frame, size_t frame_len,
                              const rv_packet *pkt);
void fill_flow_key(rv_flow_key *key, const rv_packet *pkt);
int resend_original(rv_engine *engine, const uint8_t *frame,
                           size_t frame_len, const rv_packet *pkt);
int passthrough_unhandled(rv_engine *engine, const rv_packet *pkt,
                                 const uint8_t *frame, size_t frame_len);
unsigned detect_packet_l7(const rv_packet *pkt, const uint8_t *frame,
                                 char *sni, size_t snilen);
void autottl_probe_target(rv_engine *engine, const char *text);
int rv_engine_start_autottl(rv_engine *engine);
unsigned rv_engine_auto_ttl(const rv_engine *engine);
const char *failure_name(rv_failure_kind kind);
uint64_t monotonic_ms(void);
rv_compiled_profile *profile_by_index(rv_engine *engine, int index);
int profile_index_of(rv_engine *engine,
                            const rv_compiled_profile *profile);
void engine_timer_disarm(rv_engine *engine,
                                const rv_tracker_view *view);
void packet_from_key(const rv_flow_key *key, rv_packet *pkt);
int data_phase_active(const rv_compiled_profile *profile,
                             const rv_tracker_view *view);
rv_compiled_profile *find_next_profile(rv_engine *engine,
                                              const rv_packet *pkt,
                                              const rv_tracker_view *view,
                                              unsigned l7, const char *sni,
                                              int current);
rv_flow_disposition flow_advance(rv_engine *engine,
                                        const rv_flow_key *key,
                                        rv_tracker_view *view,
                                        rv_compiled_profile *from,
                                        rv_failure_kind kind,
                                        uint64_t now_ms);
void arm_stage(rv_engine *engine, const rv_flow_key *key,
                      rv_tracker_view *view, rv_compiled_profile *profile,
                      uint32_t seq, uint64_t now_ms);
rv_flow_disposition rv_engine_on_rx(rv_engine *engine,
                                    const rv_rx_event *event);
int rv_engine_handle_rx_stats(rv_engine *engine, const rv_flow_key *key,
                              uint64_t bytes, uint64_t packets, time_t now);
rv_flow_disposition rv_engine_on_packet(rv_engine *engine,
                                        const rv_packet *pkt,
                                        const uint8_t *frame, size_t frame_len);
void rv_engine_expire(rv_engine *engine, time_t now);
void rv_engine_get_stats(rv_engine *engine, rv_engine_stats *out);
size_t rv_engine_tracker_count(rv_engine *engine);
int rv_engine_flow_view(rv_engine *engine, const rv_flow_key *key,
                        rv_tracker_view *out);
int rv_engine_verified_profile_for_sni(rv_engine *engine, const char *sni);
uint32_t rv_engine_service(rv_engine *engine, uint64_t now_ms);
size_t rv_engine_profile_stats(rv_engine *engine, rv_profile_stats_row *rows,
                               size_t max);
int rv_engine_profile_info(rv_engine *engine, size_t index,
                           rv_profile_info *out);

/* Multi-blob fake rotation: round-robin over the configured list. */
const uint8_t *rv_fake_blob(const rv_compiled_profile *profile,
                            size_t *len);

#endif /* RV_ACTIONS_INTERNAL_H */
