#ifndef RV_CONFIG_H
#define RV_CONFIG_H

#include <stddef.h>
#include <stdint.h>

#include "common.h"
#include "log.h"

typedef struct rv_kv {
    char *key;
    char *value;
} rv_kv;

typedef struct rv_profile {
    char name[RV_MAX_NAME];
    rv_kv *kv;
    size_t kv_count;
    size_t kv_cap;
} rv_profile;

#define RV_DEFAULT_TX_MARK 0x5256u

typedef struct rv_global_config {
    /* "auto"/empty = resolve the interface carrying the default route. */
    char interface[RV_IFNAMSIZ];
    /* Empty = use the kernel route table. A separate TX interface applies
     * SO_BINDTODEVICE. */
    char send_interface[RV_IFNAMSIZ];
    /* SO_MARK applied to L3 TX sockets; nftables keeps marked packets out of
     * the NFQUEUE (loop guard). */
    uint32_t tx_mark;
    /* NFQUEUE number used by the nftables `inet rawveil` table. */
    int queue_num;
    /* Probe the path and use the discovered hop TTL for fake packets. */
    int auto_ttl;
    char auto_ttl_targets[RV_MAX_STR];
    int auto_ttl_max;
    char sni_cache_file[RV_MAX_PATH];
    rv_log_level log_level;
    char pid_file[RV_MAX_PATH];
    char stats_file[RV_MAX_PATH];
    /* Auto hostlist: learn domains from failed TLS handshakes. */
    int auto_hostlist;
    char auto_hostlist_file[RV_MAX_PATH];
    int auto_hostlist_ttl;
    /* Profile applied to learned domains ("auto hostlist" sink). */
    char auto_hostlist_profile[128];
    /* Profile used for hosts that match no [route.*] entry. */
    char default_profile[128];
    /* Clamp TCP MSS on SYN/SYN-ACK (0 = off).  Fixes PMTU blackholes that
     * make video stall even when the handshake succeeds. */
    int mss;
} rv_global_config;

typedef struct rv_tracking_config {
    int tcp_timeout;
    int udp_timeout;
    int max_entries;
} rv_tracking_config;

typedef struct rv_doh_config {
    int enabled;
    char mode[32];
    char endpoint[RV_MAX_PATH];
    char format[32];
    int cache_ttl;
    int negative_ttl;
    int fallback_to_system;
    char bootstrap_ips[RV_MAX_STR];
    /* Built-in DNS proxy (DoT/DoH). */
    char listen[RV_MAX_STR];
    char servers[RV_MAX_STR];
    int strict;
    int block_plain;
    int block_other_dot;
    /* Transparently intercept non-loopback plain DNS through eBPF TC. */
    int intercept_plain;
} rv_doh_config;

typedef struct rv_security_config {
    char drop_privileges_to[RV_MAX_STR];
    char required_caps[RV_MAX_STR];
} rv_security_config;

#define RV_MAX_STEPS 8

typedef struct rv_route {
    char name[64];                 /* [route.NAME] */
    char sni[RV_MAX_STR];          /* comma/space separated suffixes */
    char profile[128];             /* target profile name */
} rv_route;

typedef struct rv_config {
    rv_global_config global;
    rv_tracking_config tracking;
    rv_doh_config doh;
    rv_security_config security;
    rv_profile *profiles;
    size_t profile_count;
    size_t profile_cap;
    rv_route *routes;
    size_t route_count;
    size_t route_cap;
} rv_config;

void rv_config_defaults(rv_config *cfg);
void rv_config_free(rv_config *cfg);

/*
 * Parse an INI-like configuration file.
 *
 * The caller is expected to call rv_config_defaults() first. Values found in
 * the file override defaults.
 *
 * Returns:
 *    0  file loaded successfully
 *    1  file does not exist (required == 0; defaults remain in effect)
 *   -1  parse/IO error
 */
int rv_config_load(rv_config *cfg, const char *path, int required);

/* Validate ranges and cross-field constraints. Returns 0 or -1. */
int rv_config_validate(rv_config *cfg);

/*
 * Apply a "profile_name.key=value" override (used by --profile).
 * Creates the profile if it does not exist yet.
 * Returns 0 on success, -1 on a malformed specification.
 */
int rv_config_apply_profile_override(rv_config *cfg, const char *spec);

/* Profile accessors (return NULL / default when not found). */
const char *rv_config_profile_get(const rv_config *cfg, const char *profile,
                                  const char *key);
int rv_config_profile_get_bool(const rv_config *cfg, const char *profile,
                               const char *key, int def);
int rv_config_profile_get_int(const rv_config *cfg, const char *profile,
                              const char *key, int def);

/*
 * Hybrid profile format: expand every [profile.*] "args = ..." string into
 * regular INI keys (so the strategy compiler is unchanged) and split a
 * "||"-separated chain into numbered stages (name, name__2, ...).
 *
 * origin is only used for diagnostics ("file:line: ..."); it is called
 * automatically at the end of rv_config_load() and again by the CLI after
 * --profile overrides are applied.
 *
 * Returns 0 on success, -1 on an unknown flag / malformed value.
 */
int rv_config_expand_args(rv_config *cfg, const char *origin);

/*
 * Zero-config CLI mode (no configuration file needed).
 *
 * rv_config_cli_profiles() creates/refreshes the CLI profiles on top of the
 * current configuration:
 *   cli_tls  tcp/443, l7=tls  strategy from tls_args (hybrid "args" string),
 *            on_verified=bypass, on_rst=next, on_timeout=bypass
 *   cli_quic udp/443, l7=quic strategy from quic_args, or
 *            "--desync=quic_block" when quic_args is empty and quic_block is
 *            non-zero (default in CLI mode: browsers fall back to TCP)
 * Both profiles get priority 1000 so they win over file profiles.
 * Passing NULL/empty for both args and quic_block == 0 is a no-op.
 * The "args" strings are expanded with rv_config_expand_args().
 *
 * rv_config_apply_dns_mode() is the quick DNS switch:
 *   "doh" / "dot" -> enabled = true, intercept_plain = true, mode = doh|dot
 *   "off"         -> enabled = false, intercept_plain = false
 *   NULL          -> no-op
 *
 * Both return 0 on success, -1 on a malformed value / expansion error.
 */
int rv_config_cli_profiles(rv_config *cfg, const char *tls_args,
                           const char *quic_args, int quic_block);
int rv_config_apply_dns_mode(rv_config *cfg, const char *mode);

#endif /* RV_CONFIG_H */
