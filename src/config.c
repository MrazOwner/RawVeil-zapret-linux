#include "config.h"

#include <ctype.h>
#include <errno.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/types.h>

#define RV_CONFIG_LINE_MAX 8192
#define RV_DEFAULT_PROFILE_CAP 16
/* Matches RV_MAX_FAKE_PAYLOAD in src/engine.c. */
#define RV_ARGS_MAX_FAKE_LEN 4096

static int profile_kv_set(rv_profile *prof, const char *key, const char *value);
static int config_profile_set(rv_config *cfg, const char *name,
                              const char *key, const char *value);

static const char *profile_kv_get(const rv_profile *prof, const char *key)
{
    size_t i;

    if (prof == NULL || key == NULL) {
        return NULL;
    }
    for (i = 0; i < prof->kv_count; i++) {
        if (strcmp(prof->kv[i].key, key) == 0) {
            return prof->kv[i].value;
        }
    }
    return NULL;
}

static void profile_kv_delete(rv_profile *prof, const char *key)
{
    size_t i;

    if (prof == NULL || key == NULL) {
        return;
    }
    for (i = 0; i < prof->kv_count; i++) {
        if (strcmp(prof->kv[i].key, key) == 0) {
            free(prof->kv[i].key);
            free(prof->kv[i].value);
            memmove(&prof->kv[i], &prof->kv[i + 1],
                    (prof->kv_count - i - 1) * sizeof(prof->kv[0]));
            prof->kv_count--;
            return;
        }
    }
}

/* Copy every key except the hybrid "args" bookkeeping keys. */
static int profile_kv_copy(rv_profile *dst, const rv_profile *src)
{
    size_t i;

    for (i = 0; i < src->kv_count; i++) {
        const char *key = src->kv[i].key;

        if (strcmp(key, "args") == 0 || strcmp(key, "__args_line") == 0) {
            continue;
        }
        if (profile_kv_set(dst, key, src->kv[i].value) < 0) {
            return -1;
        }
    }
    return 0;
}

static int profile_set_string(rv_profile *prof, const char *key,
                              const char *value)
{
    return profile_kv_set(prof, key, value);
}

static int args_set_int(rv_profile *prof, const char *key, const char *value,
                        long min, long max, const char *flag,
                        const char *origin, unsigned long line)
{
    char *end = NULL;
    long parsed;
    char text[32];

    errno = 0;
    parsed = strtol(value, &end, 10);
    if (value == NULL || *value == '\0' || errno != 0 || end == value ||
        *end != '\0' || parsed < min || parsed > max) {
        LOG_ERROR("%s:%lu: invalid value for %s '%s' (expected %ld..%ld)",
                  origin, line, flag, value != NULL ? value : "", min, max);
        return -1;
    }
    (void)snprintf(text, sizeof(text), "%ld", parsed);
    return profile_kv_set(prof, key, text);
}

/* ---------------------------------------------------------------------- */
/* Hybrid "args = ..." parser                                             */
/* ---------------------------------------------------------------------- */

typedef struct args_numbers {
    const char *flag;
    const char *key;
    long min;
    long max;
} args_numbers;

static const args_numbers args_numeric[] = {
    { "--ttl-min", "ttl_min", 0, 255 },
    { "--ttl-max", "ttl_max", 0, 255 },
    { "--fake-len", "fake_len", 0, RV_ARGS_MAX_FAKE_LEN },
    { "--fake-seq-offset", "fake_seq_offset", INT_MIN, INT_MAX },
    { "--fake-ts-offset", "fake_ts_offset", INT_MIN, INT_MAX },
    { "--splits", "segments", 2, 8 },
    { "--seqovl", "seqovl", 0, 65535 },
    { "--sni-push", "grease_flood", 0, 128 },
    { "--grease", "grease_flood", 0, 128 },
    { "--rec-split", "tls_record_split", 0, 16 },
    { "--pad", "random_padding", 0, 4096 },
    { "--jitter", "split_jitter_us", 0, 1000000 },
    { "--post-hello-split", "desync_data_packets", 0, 1000000 },
    { "--data-pkts", "desync_data_packets", 0, 1000000 },
    { "--wssize", "wssize", 0, 65535 },
    { "--wssize-min", "wssize_min", 0, 65535 },
    { "--wssize-max", "wssize_max", 0, 65535 },
    { "--quic-ttl", "quic_ttl", 0, 255 },
    { "--fake-quic-repeats", "fake_quic_repeats", 0, 64 },
    { NULL, NULL, 0, 0 }
};

static const struct {
    const char *flag;
    const char *key;
} args_strings[] = {
    { "--fake-sni", "fake_sni" },
    { "--disorder-order", "disorder_order" },
    { "--fake-blob", "fake_blob" },
    { "--seqovl-sni", "seqovl_sni" },
    { "--udp-fake-blob", "udp_fake_blob" },
    { NULL, NULL }
};

static const struct {
    const char *flag;
    const char *key;
} args_bools[] = {
    { "--fake-sni-rotate", "fake_sni_rotate" },
    { "--fake-repeats-sni", "fake_sni_rotate" },
    { "--fake-quic-initial", "fake_quic_initial" },
    { "--split-rev", "split_reverse" },
    { "--fake-sni-auto", "fake_sni_auto" },
    { NULL, NULL }
};

static int args_needs_value(const char *flag)
{
    size_t i;

    if (flag == NULL) {
        return 0;
    }
    for (i = 0; args_numeric[i].flag != NULL; i++) {
        if (strcmp(flag, args_numeric[i].flag) == 0) {
            return 1;
        }
    }
    for (i = 0; args_strings[i].flag != NULL; i++) {
        if (strcmp(flag, args_strings[i].flag) == 0) {
            return 1;
        }
    }
    static const char *const with_value[] = {
        "-f", "--fake-count", "--desync", "--ttl", "--split-pos",
        "--fake-order", "--fake-payload", "--fake-flags", "--fooling",
        "--udp-fake-len", NULL
    };

    for (i = 0; with_value[i] != NULL; i++) {
        if (strcmp(flag, with_value[i]) == 0) {
            return 1;
        }
    }
    return 0;
}

static int args_apply_fooling(rv_profile *prof, const char *value,
                              const char *origin, unsigned long line)
{
    char buf[RV_MAX_STR];
    char *save = NULL;
    char *token;

    if (value == NULL || *value == '\0' || strlen(value) >= sizeof(buf)) {
        LOG_ERROR("%s:%lu: --fooling requires a list "
                  "(badsum,md5sig,ts,seq,rst,fin,decoy_syn,urg)", origin,
                  line);
        return -1;
    }
    rv_strlcpy(buf, sizeof(buf), value);
    for (token = strtok_r(buf, ",", &save); token != NULL;
         token = strtok_r(NULL, ",", &save)) {
        token = rv_trim(token);
        if (*token == '\0') {
            continue;
        }
        if (strcasecmp(token, "badsum") == 0) {
            if (profile_set_string(prof, "fake_bad_checksum", "true") < 0) {
                return -1;
            }
        } else if (strcasecmp(token, "md5sig") == 0) {
            if (profile_set_string(prof, "fake_md5sig", "true") < 0) {
                return -1;
            }
        } else if (strcasecmp(token, "ts") == 0) {
            /* PAWS: push the TCP timestamp back unless set explicitly. */
            if (profile_kv_get(prof, "fake_ts_offset") == NULL &&
                profile_set_string(prof, "fake_ts_offset", "-100000") < 0) {
                return -1;
            }
        } else if (strcasecmp(token, "seq") == 0) {
            const char *cur = profile_kv_get(prof, "fake_seq_offset");

            if ((cur == NULL || strcmp(cur, "0") == 0) &&
                profile_set_string(prof, "fake_seq_offset", "-10000") < 0) {
                return -1;
            }
        } else if (strcasecmp(token, "rst") == 0) {
            if (profile_set_string(prof, "fake_rst", "true") < 0) {
                return -1;
            }
        } else if (strcasecmp(token, "fin") == 0) {
            if (profile_set_string(prof, "fake_fin", "true") < 0) {
                return -1;
            }
        } else if (strcasecmp(token, "decoy_syn") == 0) {
            if (profile_set_string(prof, "decoy_syn", "true") < 0) {
                return -1;
            }
        } else if (strcasecmp(token, "urg") == 0) {
            if (profile_set_string(prof, "tcp_urg_oob", "true") < 0) {
                return -1;
            }
        } else {
            LOG_ERROR("%s:%lu: unknown --fooling value '%s'", origin, line,
                      token);
            return -1;
        }
    }
    return 0;
}


static int args_apply_flag_special(rv_profile *prof, const char *flag,
                                   const char *value, const char *origin,
                                   unsigned long line)
{
    if (strcmp(flag, "--fake-order") == 0) {
        if (value == NULL ||
            (strcasecmp(value, "before") != 0 &&
             strcasecmp(value, "between") != 0 &&
             strcasecmp(value, "after") != 0 &&
             strcasecmp(value, "interleave") != 0)) {
            LOG_ERROR("%s:%lu: --fake-order must be before|between|after|"
                      "interleave (got '%s')", origin, line,
                      value != NULL ? value : "");
            return -1;
        }
        return profile_set_string(prof, "fake_order", value);
    }
    if (strcmp(flag, "--fake-payload") == 0) {
        if (value == NULL ||
            (strcasecmp(value, "tls") != 0 &&
             strcasecmp(value, "http") != 0 &&
             strcasecmp(value, "random") != 0 &&
             strcasecmp(value, "zero") != 0)) {
            LOG_ERROR("%s:%lu: --fake-payload must be tls|http|random|zero "
                      "(got '%s')", origin, line,
                      value != NULL ? value : "");
            return -1;
        }
        return profile_set_string(prof, "fake_payload_type", value);
    }
    if (strcmp(flag, "--fake-flags") == 0) {
        const char *c;

        if (value == NULL || *value == '\0') {
            LOG_ERROR("%s:%lu: --fake-flags requires PA|A|FA|R|S", origin,
                      line);
            return -1;
        }
        for (c = value; *c != '\0'; c++) {
            if (strchr("PASFRU", toupper((unsigned char)*c)) == NULL) {
                LOG_ERROR("%s:%lu: invalid --fake-flags '%s' (P,A,S,F,R,U)",
                          origin, line, value);
                return -1;
            }
        }
        return profile_set_string(prof, "fake_flags", value);
    }
    if (strcmp(flag, "--fooling") == 0) {
        return args_apply_fooling(prof, value, origin, line);
    }
    if (strcmp(flag, "--seqovl-fake") == 0) {
        if (value == NULL || *value == '\0') {
            return profile_set_string(prof, "seqovl_fake", "568");
        }
        return args_set_int(prof, "seqovl_fake", value, 0, 65535, flag,
                            origin, line);
    }
    if (strcmp(flag, "--quic-crypto-split") == 0) {
        if (value != NULL && strcasecmp(value, "sni") == 0) {
            return profile_set_string(prof, "quic_crypto_split_sni", "true");
        }
        if (value != NULL && strcasecmp(value, "half") == 0) {
            return profile_set_string(prof, "quic_crypto_split_sni",
                                      "false");
        }
        LOG_ERROR("%s:%lu: --quic-crypto-split must be half|sni", origin,
                  line);
        return -1;
    }
    if (strcmp(flag, "--udp-fake-len") == 0) {
        char buf[64];
        char *dash;

        if (value == NULL || strlen(value) >= sizeof(buf)) {
            LOG_ERROR("%s:%lu: --udp-fake-len requires MIN-MAX", origin, line);
            return -1;
        }
        rv_strlcpy(buf, sizeof(buf), value);
        dash = strchr(buf, '-');
        if (dash != NULL) {
            *dash = '\0';
            if (args_set_int(prof, "udp_fake_len_min", rv_trim(buf), 8, 1472,
                             flag, origin, line) < 0 ||
                args_set_int(prof, "udp_fake_len_max", rv_trim(dash + 1),
                             8, 1472, flag, origin, line) < 0) {
                return -1;
            }
        } else if (args_set_int(prof, "udp_fake_len_min", buf, 8, 1472,
                                flag, origin, line) < 0 ||
                   profile_set_string(prof, "udp_fake_len_max", buf) < 0) {
            return -1;
        }
        return 0;
    }
    LOG_ERROR("%s:%lu: unknown flag '%s'", origin, line, flag);
    return -1;
}

static int args_apply_flag(rv_profile *prof, const char *flag,
                           const char *value, const char *origin,
                           unsigned long line)
{
    size_t i;

    if (flag == NULL) {
        return -1;
    }
    for (i = 0; args_numeric[i].flag != NULL; i++) {
        if (strcmp(flag, args_numeric[i].flag) == 0) {
            if (value == NULL) {
                LOG_ERROR("%s:%lu: %s requires a value", origin, line, flag);
                return -1;
            }
            return args_set_int(prof, args_numeric[i].key, value,
                                args_numeric[i].min, args_numeric[i].max,
                                flag, origin, line);
        }
    }
    for (i = 0; args_strings[i].flag != NULL; i++) {
        if (strcmp(flag, args_strings[i].flag) == 0) {
            if (value == NULL || *value == '\0') {
                LOG_ERROR("%s:%lu: %s requires a value", origin, line, flag);
                return -1;
            }
            return profile_set_string(prof, args_strings[i].key, value);
        }
    }
    for (i = 0; args_bools[i].flag != NULL; i++) {
        if (strcmp(flag, args_bools[i].flag) == 0) {
            return profile_set_string(prof, args_bools[i].key, "true");
        }
    }
    if (strcmp(flag, "-f") == 0 || strcmp(flag, "--fake-count") == 0) {
        if (value == NULL) {
            LOG_ERROR("%s:%lu: %s requires a value", origin, line, flag);
            return -1;
        }
        return args_set_int(prof, "fake_count", value, 1, 16, flag, origin,
                            line);
    }
    if (strcmp(flag, "--desync") == 0) {
        const char *strategy;

        if (value == NULL) {
            LOG_ERROR("%s:%lu: --desync requires a value", origin, line);
            return -1;
        }
        if (strcasecmp(value, "multisplit") == 0) {
            strategy = "multisplit";
        } else if (strcasecmp(value, "fakedsplit") == 0) {
            strategy = "fakedsplit";
        } else if (strcasecmp(value, "fake") == 0) {
            strategy = "fake";
        } else if (strcasecmp(value, "fake_session") == 0) {
            strategy = "fake_session";
        } else if (strcasecmp(value, "quic_crypto") == 0) {
            strategy = "quic_crypto_split";
        } else if (strcasecmp(value, "quic_block") == 0) {
            strategy = "quic_block";
        } else if (strcasecmp(value, "quic_fragment") == 0) {
            strategy = "quic_fragment";
        } else if (strcasecmp(value, "fake_quic_initial") == 0) {
            strategy = "fake_quic_initial";
        } else if (strcasecmp(value, "hostfakesplit") == 0) {
            strategy = "hostfakesplit";
        } else if (strcasecmp(value, "disorder") == 0) {
            strategy = "multisplit";
            if (profile_set_string(prof, "split_reverse", "true") < 0) {
                return -1;
            }
        } else {
            LOG_ERROR("%s:%lu: unknown --desync '%s'", origin, line, value);
            return -1;
        }
        return profile_set_string(prof, "strategy", strategy);
    }
    if (strcmp(flag, "--ttl") == 0) {
        if (value == NULL) {
            LOG_ERROR("%s:%lu: --ttl requires a value", origin, line);
            return -1;
        }
        if (strcasecmp(value, "auto") == 0) {
            return profile_set_string(prof, "fake_ttl", "auto");
        }
        return args_set_int(prof, "fake_ttl", value, 0, 255, flag, origin,
                            line);
    }
    if (strcmp(flag, "--split-pos") == 0) {
        if (value == NULL) {
            LOG_ERROR("%s:%lu: --split-pos requires a value", origin, line);
            return -1;
        }
        if (strcasecmp(value, "middle") == 0) {
            return profile_set_string(prof, "split_sni", "middle");
        }
        if (strcasecmp(value, "midsld") == 0) {
            return profile_set_string(prof, "split_sni", "midsld");
        }
        if (strcasecmp(value, "half") == 0 ||
            strcasecmp(value, "end-10") == 0 ||
            strcasecmp(value, "method+2") == 0) {
            return profile_set_string(prof, "split_sni", value);
        }
        if (strcasecmp(value, "sni-mid") == 0) {
            /* middle of the SNI host_name */
            return profile_set_string(prof, "split_sni", "middle");
        }
        if (strcasecmp(value, "random") == 0) {
            return profile_set_string(prof, "random_split", "true");
        }
        return args_set_int(prof, "split_pos", value, 0, 65535, flag, origin,
                            line);
    }
    return args_apply_flag_special(prof, flag, value, origin, line);
}

static rv_profile *config_profile_find(const rv_config *cfg, const char *name);

void rv_config_defaults(rv_config *cfg)
{
    if (cfg == NULL) {
        return;
    }
    memset(cfg, 0, sizeof(*cfg));

    rv_strlcpy(cfg->global.interface, sizeof(cfg->global.interface), "auto");
    cfg->global.send_interface[0] = '\0';
    cfg->global.tx_mark = RV_DEFAULT_TX_MARK;
    cfg->global.queue_num = 200;
    cfg->global.auto_hostlist = 0;
    rv_strlcpy(cfg->global.auto_hostlist_file,
               sizeof(cfg->global.auto_hostlist_file), "auto_hostlist.txt");
    cfg->global.auto_hostlist_ttl = 604800;
    cfg->global.auto_hostlist_profile[0] = '\0';
    cfg->global.auto_ttl = 1;
    rv_strlcpy(cfg->global.auto_ttl_targets,
               sizeof(cfg->global.auto_ttl_targets),
               "1.1.1.1,8.8.8.8");
    cfg->global.auto_ttl_max = 10;
    rv_strlcpy(cfg->global.sni_cache_file,
               sizeof(cfg->global.sni_cache_file),
               "/var/lib/rawveil/sni_cache.json");
    cfg->global.log_level = RV_LOG_INFO;
    rv_strlcpy(cfg->global.pid_file, sizeof(cfg->global.pid_file),
               RV_DEFAULT_PID_FILE);
    rv_strlcpy(cfg->global.stats_file, sizeof(cfg->global.stats_file),
               RV_DEFAULT_STATS_FILE);

    cfg->tracking.tcp_timeout = 300;
    cfg->tracking.udp_timeout = 30;
    cfg->tracking.max_entries = 65536;

    cfg->doh.enabled = 1;
    rv_strlcpy(cfg->doh.mode, sizeof(cfg->doh.mode), "system");
    rv_strlcpy(cfg->doh.endpoint, sizeof(cfg->doh.endpoint),
               "https://cloudflare-dns.com/dns-query");
    rv_strlcpy(cfg->doh.format, sizeof(cfg->doh.format), "json");
    cfg->doh.cache_ttl = 300;
    cfg->doh.negative_ttl = 60;
    cfg->doh.fallback_to_system = 0;
    rv_strlcpy(cfg->doh.bootstrap_ips, sizeof(cfg->doh.bootstrap_ips),
               "1.1.1.1, 1.0.0.1");
    rv_strlcpy(cfg->doh.listen, sizeof(cfg->doh.listen),
               "127.0.0.1:5353");
    rv_strlcpy(cfg->doh.servers, sizeof(cfg->doh.servers),
               "1.1.1.1#cloudflare-dns.com,9.9.9.9#dns.quad9.net");
    cfg->doh.strict = 1;
    cfg->doh.block_plain = 1;
    cfg->doh.block_other_dot = 0;
    cfg->doh.intercept_plain = 0;

    rv_strlcpy(cfg->security.drop_privileges_to,
               sizeof(cfg->security.drop_privileges_to), RV_PROGRAM_NAME);
    rv_strlcpy(cfg->security.required_caps,
               sizeof(cfg->security.required_caps),
               "CAP_NET_RAW,CAP_NET_ADMIN");
}

void rv_config_free(rv_config *cfg)
{
    size_t i;
    size_t j;

    if (cfg == NULL) {
        return;
    }
    for (i = 0; i < cfg->profile_count; i++) {
        rv_profile *prof = &cfg->profiles[i];
        for (j = 0; j < prof->kv_count; j++) {
            free(prof->kv[j].key);
            free(prof->kv[j].value);
        }
        free(prof->kv);
    }
    free(cfg->profiles);
    cfg->profiles = NULL;
    cfg->profile_count = 0;
    cfg->profile_cap = 0;
    free(cfg->routes);
    cfg->routes = NULL;
    cfg->route_count = 0;
    cfg->route_cap = 0;
}

static int set_string(char *dst, size_t dstsz, const char *value)
{
    if (value == NULL || strlen(value) >= dstsz) {
        return -1;
    }
    rv_strlcpy(dst, dstsz, value);
    return 0;
}

static int parse_long_value(const char *s, int base, long min, long max,
                            long *out)
{
    char *end = NULL;
    long v;

    if (s == NULL || *s == '\0' || out == NULL) {
        return -1;
    }
    errno = 0;
    v = strtol(s, &end, base);
    if (errno != 0 || end == s || *end != '\0' || v < min || v > max) {
        return -1;
    }
    *out = v;
    return 0;
}

static int parse_bool_value(const char *s, int *out)
{
    if (s == NULL || out == NULL) {
        return -1;
    }
    if (strcasecmp(s, "true") == 0 || strcasecmp(s, "yes") == 0 ||
        strcasecmp(s, "on") == 0 || strcmp(s, "1") == 0) {
        *out = 1;
        return 0;
    }
    if (strcasecmp(s, "false") == 0 || strcasecmp(s, "no") == 0 ||
        strcasecmp(s, "off") == 0 || strcmp(s, "0") == 0) {
        *out = 0;
        return 0;
    }
    return -1;
}

static rv_profile *config_profile_find(const rv_config *cfg, const char *name)
{
    size_t i;

    if (cfg == NULL || name == NULL) {
        return NULL;
    }
    for (i = 0; i < cfg->profile_count; i++) {
        if (strcmp(cfg->profiles[i].name, name) == 0) {
            return &cfg->profiles[i];
        }
    }
    return NULL;
}

static rv_profile *config_profile_create(rv_config *cfg, const char *name)
{
    rv_profile *profiles;
    size_t new_cap;

    if (cfg->profile_count >= RV_MAX_PROFILES) {
        return NULL;
    }
    if (cfg->profile_count == cfg->profile_cap) {
        new_cap = cfg->profile_cap == 0 ? RV_DEFAULT_PROFILE_CAP
                                        : cfg->profile_cap * 2;
        if (new_cap > RV_MAX_PROFILES) {
            new_cap = RV_MAX_PROFILES;
        }
        profiles = realloc(cfg->profiles, new_cap * sizeof(*profiles));
        if (profiles == NULL) {
            return NULL;
        }
        cfg->profiles = profiles;
        cfg->profile_cap = new_cap;
    }
    memset(&cfg->profiles[cfg->profile_count], 0, sizeof(rv_profile));
    rv_strlcpy(cfg->profiles[cfg->profile_count].name,
               sizeof(cfg->profiles[cfg->profile_count].name), name);
    cfg->profile_count++;
    return &cfg->profiles[cfg->profile_count - 1];
}

static rv_route *config_route_create(rv_config *cfg, const char *name)
{
    rv_route *route;

    if (cfg == NULL || name == NULL || *name == '\0' ||
        strlen(name) >= 64 || cfg->route_count >= RV_MAX_ROUTES) {
        return NULL;
    }
    if (cfg->route_count == cfg->route_cap) {
        size_t cap = cfg->route_cap == 0 ? 8 : cfg->route_cap * 2;
        rv_route *grown = realloc(cfg->routes, cap * sizeof(*grown));

        if (grown == NULL) {
            return NULL;
        }
        cfg->routes = grown;
        cfg->route_cap = cap;
    }
    route = &cfg->routes[cfg->route_count++];
    memset(route, 0, sizeof(*route));
    rv_strlcpy(route->name, sizeof(route->name), name);
    return route;
}

static int route_kv_set(rv_route *route, const char *key, const char *value)
{
    if (strcmp(key, "sni") == 0) {
        return set_string(route->sni, sizeof(route->sni), value);
    }
    if (strcmp(key, "profile") == 0) {
        return set_string(route->profile, sizeof(route->profile), value);
    }
    LOG_WARN("config: unknown key [route.%s] %s", route->name, key);
    return 0;
}

static int profile_kv_set(rv_profile *prof, const char *key, const char *value)
{
    rv_kv *kv;
    size_t new_cap;
    size_t i;

    for (i = 0; i < prof->kv_count; i++) {
        if (strcmp(prof->kv[i].key, key) == 0) {
            char *copy = strdup(value);
            if (copy == NULL) {
                return -1;
            }
            free(prof->kv[i].value);
            prof->kv[i].value = copy;
            return 0;
        }
    }

    if (prof->kv_count == prof->kv_cap) {
        new_cap = prof->kv_cap == 0 ? 8 : prof->kv_cap * 2;
        kv = realloc(prof->kv, new_cap * sizeof(*kv));
        if (kv == NULL) {
            return -1;
        }
        prof->kv = kv;
        prof->kv_cap = new_cap;
    }

    prof->kv[prof->kv_count].key = strdup(key);
    prof->kv[prof->kv_count].value = strdup(value);
    if (prof->kv[prof->kv_count].key == NULL ||
        prof->kv[prof->kv_count].value == NULL) {
        free(prof->kv[prof->kv_count].key);
        free(prof->kv[prof->kv_count].value);
        prof->kv[prof->kv_count].key = NULL;
        prof->kv[prof->kv_count].value = NULL;
        return -1;
    }
    prof->kv_count++;
    return 0;
}

static int config_profile_set(rv_config *cfg, const char *name,
                              const char *key, const char *value)
{
    rv_profile *prof = config_profile_find(cfg, name);

    if (prof == NULL) {
        if (cfg->profile_count >= RV_MAX_PROFILES) {
            return -1;
        }
        prof = config_profile_create(cfg, name);
        if (prof == NULL) {
            return -1;
        }
    }
    return profile_kv_set(prof, key, value);
}

const char *rv_config_profile_get(const rv_config *cfg, const char *profile,
                                  const char *key)
{
    const rv_profile *prof = config_profile_find(cfg, profile);
    size_t i;

    if (prof == NULL || key == NULL) {
        return NULL;
    }
    for (i = 0; i < prof->kv_count; i++) {
        if (strcmp(prof->kv[i].key, key) == 0) {
            return prof->kv[i].value;
        }
    }
    return NULL;
}

int rv_config_profile_get_bool(const rv_config *cfg, const char *profile,
                               const char *key, int def)
{
    const char *value = rv_config_profile_get(cfg, profile, key);
    int out;

    if (value == NULL || parse_bool_value(value, &out) < 0) {
        return def;
    }
    return out;
}

int rv_config_profile_get_int(const rv_config *cfg, const char *profile,
                              const char *key, int def)
{
    const char *value = rv_config_profile_get(cfg, profile, key);
    long out;

    if (value == NULL ||
        parse_long_value(value, 0, INT_MIN, INT_MAX, &out) < 0) {
        return def;
    }
    return (int)out;
}

typedef enum config_section {
    SEC_NONE = 0,
    SEC_GLOBAL,
    SEC_TRACKING,
    SEC_DOH,
    SEC_DNS,
    SEC_SECURITY,
    SEC_PROFILE,
    SEC_ROUTE,
    SEC_UNKNOWN
} config_section;

static void strip_comment(char *s)
{
    int in_quote = 0;
    char quote = '\0';
    size_t i;

    for (i = 0; s[i] != '\0'; i++) {
        if (in_quote) {
            if (s[i] == '\\' && s[i + 1] != '\0') {
                i++;
            } else if (s[i] == quote) {
                in_quote = 0;
            }
        } else if (s[i] == '"' || s[i] == '\'') {
            in_quote = 1;
            quote = s[i];
        } else if ((s[i] == '#' || s[i] == ';') &&
                   (i == 0 || s[i - 1] == ' ' || s[i - 1] == '\t')) {
            s[i] = '\0';
            return;
        }
    }
}

static char *unquote_value(char *value)
{
    size_t len;

    if (value == NULL) {
        return NULL;
    }
    len = strlen(value);
    if (len >= 2 && (value[0] == '"' || value[0] == '\'') &&
        value[len - 1] == value[0]) {
        value[len - 1] = '\0';
        return value + 1;
    }
    return value;
}

static int valid_profile_name(const char *name)
{
    size_t i;
    size_t len;

    if (name == NULL || *name == '\0') {
        return 0;
    }
    len = strlen(name);
    if (len >= RV_MAX_NAME) {
        return 0;
    }
    for (i = 0; i < len; i++) {
        unsigned char c = (unsigned char)name[i];
        if (!(isalnum(c) || c == '_' || c == '-')) {
            return 0;
        }
    }
    return 1;
}

int rv_config_apply_profile_override(rv_config *cfg, const char *spec)
{
    char lhs[RV_MAX_NAME + RV_MAX_STR];
    const char *eq;
    const char *value;
    char *dot;
    size_t lhs_len;

    if (cfg == NULL || spec == NULL) {
        return -1;
    }
    eq = strchr(spec, '=');
    if (eq == NULL || eq == spec || eq[1] == '\0') {
        return -1;
    }
    lhs_len = (size_t)(eq - spec);
    if (lhs_len >= sizeof(lhs)) {
        return -1;
    }
    memcpy(lhs, spec, lhs_len);
    lhs[lhs_len] = '\0';

    dot = strrchr(lhs, '.');
    if (dot == NULL || dot == lhs || dot[1] == '\0') {
        return -1;
    }
    *dot = '\0';
    if (!valid_profile_name(lhs)) {
        return -1;
    }
    value = eq + 1;
    return config_profile_set(cfg, lhs, dot + 1, value);
}

static int parse_int_setting(const char *key, const char *value, int base,
                             long min, long max, int *dst)
{
    long parsed;

    if (parse_long_value(value, base, min, max, &parsed) < 0) {
        LOG_ERROR("config: invalid integer for '%s': '%s'", key, value);
        return -1;
    }
    *dst = (int)parsed;
    return 0;
}

static int parse_bool_setting(const char *key, const char *value, int *dst)
{
    if (parse_bool_value(value, dst) < 0) {
        LOG_ERROR("config: invalid boolean for '%s': '%s'", key, value);
        return -1;
    }
    return 0;
}

static int assign_global(rv_config *cfg, const char *key, const char *value)
{
    if (strcmp(key, "interface") == 0) {
        return set_string(cfg->global.interface,
                          sizeof(cfg->global.interface), value);
    }
    if (strcmp(key, "send_interface") == 0) {
        if (*value == '\0') {
            cfg->global.send_interface[0] = '\0';
            return 0;
        }
        return set_string(cfg->global.send_interface,
                          sizeof(cfg->global.send_interface), value);
    }
    /* Legacy alias; the supported spelling is [dns] intercept_plain. */
    if (strcmp(key, "intercept_dns") == 0) {
        return parse_bool_setting(key, value, &cfg->doh.intercept_plain);
    }
    if (strcmp(key, "tx_mark") == 0) {
        long mark;

        if (parse_long_value(value, 0, 1, (long)UINT32_MAX, &mark) < 0) {
            LOG_ERROR("config: invalid tx_mark '%s'", value);
            return -1;
        }
        cfg->global.tx_mark = (uint32_t)mark;
        return 0;
    }
    if (strcmp(key, "auto_hostlist_profile") == 0) {
        return set_string(cfg->global.auto_hostlist_profile,
                          sizeof(cfg->global.auto_hostlist_profile), value);
    }
    if (strcmp(key, "auto_hostlist") == 0) {
        return parse_bool_setting(key, value, &cfg->global.auto_hostlist);
    }
    if (strcmp(key, "auto_hostlist_file") == 0) {
        return set_string(cfg->global.auto_hostlist_file,
                          sizeof(cfg->global.auto_hostlist_file), value);
    }
    if (strcmp(key, "auto_hostlist_ttl") == 0) {
        return parse_int_setting(key, value, 10, 60, 31536000,
                                 &cfg->global.auto_hostlist_ttl);
    }
    if (strcmp(key, "queue_num") == 0) {
        return parse_int_setting(key, value, 10, 1, 65535,
                                 &cfg->global.queue_num);
    }
    /* Old AF_PACKET knobs are accepted but ignored for compatibility. */
    if (strcmp(key, "threads") == 0 || strcmp(key, "buffer_size") == 0) {
        LOG_WARN("config: [global] %s is obsolete and ignored; "
                 "NFQUEUE sizing is managed automatically", key);
        return 0;
    }
    if (strcmp(key, "auto_ttl") == 0) {
        return parse_bool_setting(key, value, &cfg->global.auto_ttl);
    }
    if (strcmp(key, "auto_ttl_targets") == 0) {
        return set_string(cfg->global.auto_ttl_targets,
                          sizeof(cfg->global.auto_ttl_targets), value);
    }
    if (strcmp(key, "auto_ttl_max") == 0) {
        return parse_int_setting(key, value, 10, 1, 32,
                                 &cfg->global.auto_ttl_max);
    }
    if (strcmp(key, "sni_cache_file") == 0) {
        return set_string(cfg->global.sni_cache_file,
                          sizeof(cfg->global.sni_cache_file), value);
    }
    if (strcmp(key, "log_level") == 0) {
        if (rv_log_level_parse(value, &cfg->global.log_level) < 0) {
            LOG_ERROR("config: invalid log_level '%s'", value);
            return -1;
        }
        return 0;
    }
    if (strcmp(key, "pid_file") == 0) {
        return set_string(cfg->global.pid_file,
                          sizeof(cfg->global.pid_file), value);
    }
    if (strcmp(key, "stats_file") == 0) {
        return set_string(cfg->global.stats_file,
                          sizeof(cfg->global.stats_file), value);
    }
    if (strcmp(key, "default_profile") == 0) {
        return set_string(cfg->global.default_profile,
                          sizeof(cfg->global.default_profile), value);
    }
    if (strcmp(key, "mss") == 0) {
        long v;

        if (parse_long_value(value, 10, 0, 65535, &v) < 0) {
            return -1;
        }
        if (v != 0 && v < 536) {
            LOG_ERROR("config: mss must be 0 (off) or >= 536");
            return -1;
        }
        cfg->global.mss = (int)v;
        return 0;
    }
    LOG_WARN("config: unknown key [global] %s", key);
    return 0;
}

static int assign_tracking(rv_config *cfg, const char *key,
                           const char *value)
{
    if (strcmp(key, "tcp_timeout") == 0) {
        return parse_int_setting(key, value, 10, 1, 86400,
                                 &cfg->tracking.tcp_timeout);
    }
    if (strcmp(key, "udp_timeout") == 0) {
        return parse_int_setting(key, value, 10, 1, 86400,
                                 &cfg->tracking.udp_timeout);
    }
    if (strcmp(key, "max_entries") == 0) {
        return parse_int_setting(key, value, 10, 1, 10000000,
                                 &cfg->tracking.max_entries);
    }
    LOG_WARN("config: unknown key [tracking] %s", key);
    return 0;
}

static int assign_doh(rv_config *cfg, const char *key, const char *value)
{
    if (strcmp(key, "enabled") == 0) {
        return parse_bool_setting(key, value, &cfg->doh.enabled);
    }
    if (strcmp(key, "mode") == 0) {
        return set_string(cfg->doh.mode, sizeof(cfg->doh.mode), value);
    }
    if (strcmp(key, "endpoint") == 0) {
        return set_string(cfg->doh.endpoint, sizeof(cfg->doh.endpoint), value);
    }
    if (strcmp(key, "format") == 0) {
        return set_string(cfg->doh.format, sizeof(cfg->doh.format), value);
    }
    if (strcmp(key, "cache_ttl") == 0) {
        return parse_int_setting(key, value, 10, 0, 86400 * 30,
                                 &cfg->doh.cache_ttl);
    }
    if (strcmp(key, "negative_ttl") == 0) {
        return parse_int_setting(key, value, 10, 0, 86400,
                                 &cfg->doh.negative_ttl);
    }
    if (strcmp(key, "fallback_to_system") == 0) {
        return parse_bool_setting(key, value,
                                  &cfg->doh.fallback_to_system);
    }
    if (strcmp(key, "listen") == 0) {
        return set_string(cfg->doh.listen, sizeof(cfg->doh.listen), value);
    }
    if (strcmp(key, "servers") == 0) {
        return set_string(cfg->doh.servers, sizeof(cfg->doh.servers), value);
    }
    if (strcmp(key, "strict") == 0) {
        return parse_bool_setting(key, value, &cfg->doh.strict);
    }
    if (strcmp(key, "block_plain") == 0) {
        return parse_bool_setting(key, value, &cfg->doh.block_plain);
    }
    if (strcmp(key, "block_other_dot") == 0) {
        return parse_bool_setting(key, value, &cfg->doh.block_other_dot);
    }
    if (strcmp(key, "intercept_plain") == 0) {
        return parse_bool_setting(key, value, &cfg->doh.intercept_plain);
    }
    if (strcmp(key, "bootstrap_ips") == 0) {
        return set_string(cfg->doh.bootstrap_ips,
                          sizeof(cfg->doh.bootstrap_ips), value);
    }
    LOG_WARN("config: unknown key [doh] %s", key);
    return 0;
}

static int assign_security(rv_config *cfg, const char *key,
                           const char *value)
{
    if (strcmp(key, "drop_privileges_to") == 0) {
        return set_string(cfg->security.drop_privileges_to,
                          sizeof(cfg->security.drop_privileges_to), value);
    }
    if (strcmp(key, "required_caps") == 0) {
        return set_string(cfg->security.required_caps,
                          sizeof(cfg->security.required_caps), value);
    }
    LOG_WARN("config: unknown key [security] %s", key);
    return 0;
}

static int apply_setting(rv_config *cfg, config_section sec,
                         const char *key, const char *value)
{
    switch (sec) {
    case SEC_GLOBAL:
        return assign_global(cfg, key, value);
    case SEC_TRACKING:
        return assign_tracking(cfg, key, value);
    case SEC_DOH:
    case SEC_DNS:
        return assign_doh(cfg, key, value);
    case SEC_SECURITY:
        return assign_security(cfg, key, value);
    default:
        return 0;
    }
}


static size_t pipeline_step_count(const rv_profile *prof)
{
    size_t i;
    size_t n = 0;

    for (i = 0; i < prof->kv_count; i++) {
        if (strncmp(prof->kv[i].key, "step", 4) == 0) {
            n++;
        }
    }
    return n;
}


/* Turn "step = op:k=v:..." into a synthetic profile plus a stepN reference. */
static int expand_pipelines(rv_config *cfg)
{
    size_t i;

    for (i = 0; i < cfg->profile_count; i++) {
        size_t j;

        for (j = 0; j < cfg->profiles[i].kv_count; j++) {
            rv_profile *pipe = &cfg->profiles[i];
            const char *val = pipe->kv[j].value;
            char sub[96];
            char *spec;
            char *save = NULL;
            char *op;
            char *tok;
            rv_profile *step;

            if (strncmp(pipe->kv[j].key, "step", 4) != 0 ||
                val == NULL || strchr(val, ':') == NULL) {
                continue;
            }
            snprintf(sub, sizeof(sub), "%s__s%zu", pipe->name, j);
            if (config_profile_find(cfg, sub) != NULL) {
                continue; /* already expanded */
            }
            step = config_profile_create(cfg, sub);
            if (step == NULL) {
                return -1;
            }
            spec = strdup(val);
            if (spec == NULL) {
                return -1;
            }
            op = strtok_r(spec, ":", &save);
            if (op == NULL) {
                free(spec);
                return -1;
            }
            (void)profile_kv_set(step, "enabled", "true");
            (void)profile_kv_set(step, "filter_proto", "tcp");
            (void)profile_kv_set(step, "filter_ports", "443");
            (void)profile_kv_set(step, "filter_l7", "tls");
            if (strcasecmp(op, "fake") == 0) {
                (void)profile_kv_set(step, "strategy", "fake");
            } else if (strcasecmp(op, "split") == 0) {
                (void)profile_kv_set(step, "strategy", "multisplit");
            } else if (strcasecmp(op, "quic_block") == 0) {
                (void)profile_kv_set(step, "strategy", "quic_block");
                (void)profile_kv_set(step, "filter_proto", "udp");
                (void)profile_kv_set(step, "filter_l7", "quic_initial");
            } else if (strcasecmp(op, "pass") == 0) {
                (void)profile_kv_set(step, "strategy", "none");
            } else {
                LOG_ERROR("config: pipeline '%s': unknown step op '%s'",
                          pipe->name, op);
                free(spec);
                return -1;
            }
            while ((tok = strtok_r(NULL, ":", &save)) != NULL) {
                char *eq = strchr(tok, '=');
                const char *k;
                const char *v;

                if (eq == NULL) {
                    continue;
                }
                *eq = '\0';
                k = tok;
                v = eq + 1;
                if (strcasecmp(k, "blob") == 0) {
                    (void)profile_kv_set(step, "fake_blob", v);
                } else if (strcasecmp(k, "pattern") == 0) {
                    (void)profile_kv_set(step, "seqovl_pattern", "fake");
                    (void)profile_kv_set(step, "fake_blob", v);
                } else if (strcasecmp(k, "count") == 0) {
                    (void)profile_kv_set(step, "fake_count", v);
                } else if (strcasecmp(k, "ttl") == 0) {
                    (void)profile_kv_set(step, "fake_ttl", v);
                } else if (strcasecmp(k, "pos") == 0) {
                    (void)profile_kv_set(step, "split_pos", v);
                } else if (strcasecmp(k, "segments") == 0) {
                    (void)profile_kv_set(step, "segments", v);
                } else if (strcasecmp(k, "seqovl") == 0) {
                    (void)profile_kv_set(step, "seqovl", v);
                } else if (strcasecmp(k, "ip_id") == 0) {
                    (void)profile_kv_set(step, "ip_id", v);
                } else if (strcasecmp(k, "tcp_ts") == 0) {
                    (void)profile_kv_set(step, "fake_ts_offset", v);
                } else if (strcasecmp(k, "reverse") == 0) {
                    (void)profile_kv_set(step, "split_reverse", v);
                } else {
                    LOG_WARN("config: pipeline '%s': unknown step arg '%s'",
                             pipe->name, k);
                }
            }
            free(spec);
            /* Re-fetch: creating profiles may have moved the array. */
            pipe = &cfg->profiles[i];
            free(pipe->kv[j].value);
            pipe->kv[j].value = strdup(step->name);
            if (pipe->kv[j].value == NULL) {
                return -1;
            }
        }
        if (pipeline_step_count(&cfg->profiles[i]) > 0) {
            if (profile_kv_get(&cfg->profiles[i], "enabled") == NULL) {
                (void)profile_kv_set(&cfg->profiles[i], "enabled", "true");
            }
            if (profile_kv_get(&cfg->profiles[i], "strategy") == NULL) {
                (void)profile_kv_set(&cfg->profiles[i], "strategy", "none");
            }
        }
    }
    return 0;
}

static int validate_pipelines(rv_config *cfg)
{
    size_t i;
    size_t j;

    for (i = 0; i < cfg->profile_count; i++) {
        rv_profile *prof = &cfg->profiles[i];
        size_t steps = pipeline_step_count(prof);

        if (steps == 0) {
            continue;
        }
        if (steps > RV_MAX_STEPS) {
            LOG_ERROR("config: pipeline '%s' has %zu steps (max %d)",
                      prof->name, steps, RV_MAX_STEPS);
            return -1;
        }
        for (j = 0; j < prof->kv_count; j++) {
            const char *target;
            rv_profile *step_prof;

            if (strncmp(prof->kv[j].key, "step", 4) != 0) {
                continue;
            }
            target = prof->kv[j].value;
            step_prof = config_profile_find(cfg, target);
            if (step_prof == NULL) {
                LOG_ERROR("config: pipeline '%s' step '%s' refers to an "
                          "unknown profile", prof->name, target);
                return -1;
            }
            if (pipeline_step_count(step_prof) != 0) {
                LOG_ERROR("config: pipeline '%s' step '%s' is itself a "
                          "pipeline (nesting is not supported)",
                          prof->name, target);
                return -1;
            }
        }
        LOG_INFO("config: pipeline '%s' has %zu step(s)", prof->name, steps);
    }
    return 0;
}

static int validate_routes(rv_config *cfg)
{
    size_t i;

    for (i = 0; i < cfg->route_count; i++) {
        rv_route *route = &cfg->routes[i];

        if (route->sni[0] == '\0') {
            LOG_ERROR("config: [route.%s] has no sni=", route->name);
            return -1;
        }
        if (route->profile[0] == '\0') {
            LOG_ERROR("config: [route.%s] has no profile=", route->name);
            return -1;
        }
        if (config_profile_find(cfg, route->profile) == NULL) {
            LOG_ERROR("config: [route.%s] points to unknown profile '%s'",
                      route->name, route->profile);
            return -1;
        }
    }
    /* The same SNI in two routes would make the winner depend on file order. */
    for (i = 0; i < cfg->route_count; i++) {
        char list_a[RV_MAX_STR];
        char *tok_a;
        size_t j;

        rv_strlcpy(list_a, sizeof(list_a), cfg->routes[i].sni);
        for (tok_a = strtok(list_a, ", 	"); tok_a != NULL;
             tok_a = strtok(NULL, ", 	")) {
            for (j = i + 1; j < cfg->route_count; j++) {
                char list_b[RV_MAX_STR];
                char *tok_b;

                rv_strlcpy(list_b, sizeof(list_b), cfg->routes[j].sni);
                for (tok_b = strtok(list_b, ", 	"); tok_b != NULL;
                     tok_b = strtok(NULL, ", 	")) {
                    if (strcasecmp(tok_a, tok_b) == 0) {
                        LOG_ERROR("config: sni '%s' is routed twice "
                                  "([route.%s] and [route.%s])",
                                  tok_a, cfg->routes[i].name,
                                  cfg->routes[j].name);
                        return -1;
                    }
                }
            }
        }
    }
    return 0;
}

int rv_config_load(rv_config *cfg, const char *path, int required)
{
    FILE *fp;
    char *line = NULL;
    size_t line_cap = 0;
    ssize_t nread;
    unsigned long lineno = 0;
    config_section sec = SEC_NONE;
    rv_profile *cur_profile = NULL;
    rv_route *cur_route = NULL;
    int ret = 0;

    if (cfg == NULL || path == NULL || *path == '\0') {
        return -1;
    }

    fp = fopen(path, "r");
    if (fp == NULL) {
        if (errno == ENOENT && !required) {
            return 1;
        }
        LOG_ERROR("cannot open config '%s': %s", path, strerror(errno));
        return -1;
    }

    while ((nread = getline(&line, &line_cap, fp)) >= 0) {
        char *p;
        char *eq;
        char *key;
        char *value;

        lineno++;
        if ((size_t)nread > RV_CONFIG_LINE_MAX) {
            LOG_ERROR("%s:%lu: line too long", path, lineno);
            ret = -1;
            break;
        }

        strip_comment(line);
        p = rv_trim(line);
        if (*p == '\0') {
            continue;
        }

        if (*p == '[') {
            char *end = strchr(p, ']');
            char *after;
            char *name;

            if (end == NULL) {
                LOG_ERROR("%s:%lu: unterminated section header", path,
                          lineno);
                ret = -1;
                break;
            }
            after = rv_trim(end + 1);
            if (*after != '\0') {
                LOG_ERROR("%s:%lu: trailing data after section header",
                          path, lineno);
                ret = -1;
                break;
            }
            *end = '\0';
            name = rv_trim(p + 1);
            cur_profile = NULL;
            cur_route = NULL;

            if (strcmp(name, "global") == 0) {
                sec = SEC_GLOBAL;
            } else if (strcmp(name, "tracking") == 0) {
                sec = SEC_TRACKING;
            } else if (strcmp(name, "doh") == 0) {
                sec = SEC_DOH;
            } else if (strcmp(name, "dns") == 0) {
                sec = SEC_DNS;
            } else if (strcmp(name, "security") == 0) {
                sec = SEC_SECURITY;
            } else if (strncmp(name, "route.", 6) == 0) {
                cur_route = config_route_create(cfg, name + 6);
                if (cur_route == NULL) {
                    LOG_ERROR("%s:%lu: too many [route.*] sections", path,
                              lineno);
                    ret = -1;
                    break;
                }
                sec = SEC_ROUTE;
            } else if (strncmp(name, "pipeline.", 9) == 0) {
                const char *pname = name + 9;

                if (!valid_profile_name(pname)) {
                    LOG_ERROR("%s:%lu: invalid pipeline name '%s'", path,
                              lineno, pname);
                    ret = -1;
                    break;
                }
                cur_profile = config_profile_find(cfg, pname);
                if (cur_profile == NULL) {
                    cur_profile = config_profile_create(cfg, pname);
                }
                if (cur_profile == NULL) {
                    LOG_ERROR("%s:%lu: too many pipelines", path, lineno);
                    ret = -1;
                    break;
                }
                sec = SEC_PROFILE;
            } else if (strncmp(name, "profile.", 8) == 0) {
                const char *pname = name + 8;
                if (!valid_profile_name(pname)) {
                    LOG_ERROR("%s:%lu: invalid profile name '%s'", path,
                              lineno, pname);
                    ret = -1;
                    break;
                }
                cur_profile = config_profile_find(cfg, pname);
                if (cur_profile == NULL) {
                    cur_profile = config_profile_create(cfg, pname);
                }
                if (cur_profile == NULL) {
                    LOG_ERROR("%s:%lu: too many profiles", path, lineno);
                    ret = -1;
                    break;
                }
                sec = SEC_PROFILE;
            } else {
                LOG_WARN("%s:%lu: unknown section [%s], ignoring", path,
                         lineno, name);
                sec = SEC_UNKNOWN;
            }
            continue;
        }

        eq = strchr(p, '=');
        if (eq == NULL) {
            LOG_ERROR("%s:%lu: expected key=value", path, lineno);
            ret = -1;
            break;
        }
        *eq = '\0';
        key = rv_trim(p);
        value = unquote_value(rv_trim(eq + 1));
        if (*key == '\0' || strlen(key) >= RV_MAX_STR) {
            LOG_ERROR("%s:%lu: invalid key", path, lineno);
            ret = -1;
            break;
        }
        if (strlen(value) >= RV_CONFIG_LINE_MAX) {
            LOG_ERROR("%s:%lu: value too long", path, lineno);
            ret = -1;
            break;
        }

        if (sec == SEC_NONE) {
            LOG_ERROR("%s:%lu: key outside of a section", path, lineno);
            ret = -1;
            break;
        }
        if (sec == SEC_UNKNOWN) {
            continue;
        }
        if (sec == SEC_ROUTE) {
            if (cur_route == NULL || route_kv_set(cur_route, key, value) < 0) {
                LOG_ERROR("%s:%lu: invalid [route] key '%s'", path, lineno,
                          key);
                ret = -1;
                break;
            }
            continue;
        }
        if (sec == SEC_PROFILE) {
            if (strcmp(key, "step") == 0) {
                /* Inline pipeline step: keep them ordered as step1..stepN. */
                char numbered[32];
                size_t n = 1;

                for (;;) {
                    snprintf(numbered, sizeof(numbered), "step%zu", n);
                    if (profile_kv_get(cur_profile, numbered) == NULL) {
                        break;
                    }
                    n++;
                }
                key = numbered;
            }
            if (cur_profile == NULL ||
                profile_kv_set(cur_profile, key, value) < 0) {
                LOG_ERROR("%s:%lu: cannot store profile value", path,
                          lineno);
                ret = -1;
                break;
            }
            if (strcmp(key, "args") == 0) {
                char linebuf[24];

                (void)snprintf(linebuf, sizeof(linebuf), "%lu", lineno);
                if (profile_kv_set(cur_profile, "__args_line", linebuf) < 0) {
                    LOG_ERROR("%s:%lu: cannot store args line", path, lineno);
                    ret = -1;
                    break;
                }
            }
            continue;
        }
        if (apply_setting(cfg, sec, key, value) < 0) {
            LOG_ERROR("%s:%lu: invalid value for '%s'", path, lineno, key);
            ret = -1;
            break;
        }
    }

    if (ret == 0 && ferror(fp)) {
        LOG_ERROR("error reading config '%s': %s", path, strerror(errno));
        ret = -1;
    }
    if (ret == 0 && rv_config_expand_args(cfg, path) < 0) {
        ret = -1;
    }
    if (ret == 0 && expand_pipelines(cfg) < 0) {
        ret = -1;
    }
    if (ret == 0 && validate_routes(cfg) < 0) {
        ret = -1;
    }
    if (ret == 0 && validate_pipelines(cfg) < 0) {
        ret = -1;
    }

    free(line);
    fclose(fp);
    return ret;
}

int rv_config_validate(rv_config *cfg)
{
    int ok = 1;

    if (cfg == NULL) {
        return -1;
    }

    if (strlen(cfg->global.interface) >= RV_IFNAMSIZ) {
        LOG_ERROR("config: invalid interface name");
        ok = 0;
    }
    if (cfg->global.send_interface[0] != '\0' &&
        strlen(cfg->global.send_interface) >= RV_IFNAMSIZ) {
        LOG_ERROR("config: invalid send_interface name");
        ok = 0;
    }
    if (cfg->global.queue_num < 1 || cfg->global.queue_num > 65535) {
        LOG_ERROR("config: queue_num must be in [1, 65535]");
        ok = 0;
    }
    if (cfg->global.auto_ttl_max < 1 || cfg->global.auto_ttl_max > 32) {
        LOG_ERROR("config: auto_ttl_max must be in [1, 32]");
        ok = 0;
    }
    if (cfg->global.pid_file[0] == '\0') {
        LOG_ERROR("config: pid_file must not be empty");
        ok = 0;
    }
    if (cfg->global.stats_file[0] == '\0') {
        LOG_ERROR("config: stats_file must not be empty");
        ok = 0;
    }

    if (cfg->doh.enabled &&
        strcasecmp(cfg->doh.mode, "system") != 0 &&
        strcasecmp(cfg->doh.mode, "off") != 0 &&
        strcasecmp(cfg->doh.mode, "dot") != 0 &&
        strcasecmp(cfg->doh.mode, "doh") != 0) {
        LOG_ERROR("config: dns mode '%s' is invalid (off|system|dot|doh)",
                  cfg->doh.mode);
        ok = 0;
    }
    if (cfg->doh.enabled &&
        (strcasecmp(cfg->doh.mode, "dot") == 0 ||
         strcasecmp(cfg->doh.mode, "doh") == 0)) {
        if (cfg->doh.listen[0] == '\0' || cfg->doh.servers[0] == '\0') {
            LOG_ERROR("config: dns.listen and dns.servers must not be empty");
            ok = 0;
        }
    }
    if (cfg->doh.intercept_plain &&
        (!cfg->doh.enabled ||
         (strcasecmp(cfg->doh.mode, "dot") != 0 &&
          strcasecmp(cfg->doh.mode, "doh") != 0))) {
        LOG_ERROR("config: dns.intercept_plain requires enabled=true and "
                  "mode=dot|doh");
        ok = 0;
    }

    if (cfg->security.drop_privileges_to[0] != '\0') {
        /*
         * Old configs sometimes list only CAP_NET_RAW or still carry the
         * obsolete CAP_BPF.  Without raw sockets and nftables/NFQUEUE access
         * the daemon cannot work after the privilege drop, so the list is
         * completed automatically instead of refusing to start.
         */
        static const struct {
            const char *name;
            const char *why;
        } needed[] = {
            { "CAP_NET_RAW", "raw capture/TX" },
            { "CAP_NET_ADMIN", "nftables/NFQUEUE and SO_MARK" },
            { NULL, NULL }
        };
        size_t i;

        for (i = 0; needed[i].name != NULL; i++) {
            char *caps = cfg->security.required_caps;
            size_t capsz = sizeof(cfg->security.required_caps);
            size_t used = strlen(caps);
            int n;

            if (strstr(caps, needed[i].name) != NULL) {
                continue;
            }
            n = used == 0 ? snprintf(caps, capsz, "%s", needed[i].name)
                          : snprintf(caps + used, capsz - used, ",%s",
                                     needed[i].name);
            if (n <= 0 || (size_t)n >= capsz - used) {
                LOG_ERROR("config: required_caps is too long to add %s",
                          needed[i].name);
                ok = 0;
                break;
            }
            LOG_WARN("config: [security] required_caps did not include %s "
                     "(%s); added it automatically", needed[i].name,
                     needed[i].why);
        }
    }

    return ok ? 0 : -1;
}

/* ---------------------------------------------------------------------- */
/* Hybrid args expansion (stage chain)                                    */
/* ---------------------------------------------------------------------- */

#define RV_MAX_PROFILE_STAGES 8

static int args_apply_segment(rv_profile *prof, const char *text,
                              const char *origin, unsigned long line)
{
    char buf[RV_CONFIG_LINE_MAX];
    char *p;

    if (text == NULL || *text == '\0') {
        LOG_ERROR("%s:%lu: empty args segment", origin, line);
        return -1;
    }
    if (strlen(text) >= sizeof(buf)) {
        LOG_ERROR("%s:%lu: args value is too long", origin, line);
        return -1;
    }
    rv_strlcpy(buf, sizeof(buf), text);
    p = buf;

    while (*p != '\0') {
        char *start;
        char *eq = NULL;
        char *flag;
        char *value = NULL;

        while (*p == ' ' || *p == '\t') {
            p++;
        }
        if (*p == '\0') {
            break;
        }
        start = p;
        while (*p != '\0' && *p != ' ' && *p != '\t') {
            if (*p == '=' && eq == NULL) {
                eq = p;
            }
            p++;
        }
        if (*p != '\0') {
            *p = '\0';
            p++;
        }
        if (eq != NULL) {
            *eq = '\0';
            value = eq + 1;
        }
        flag = start;
        if (value == NULL && args_needs_value(flag)) {
            char *next;

            while (*p == ' ' || *p == '\t') {
                p++;
            }
            if (*p == '\0') {
                LOG_ERROR("%s:%lu: %s requires a value", origin, line, flag);
                return -1;
            }
            next = p;
            while (*p != '\0' && *p != ' ' && *p != '\t') {
                p++;
            }
            if (*p != '\0') {
                *p = '\0';
                p++;
            }
            value = next;
        }
        if (args_apply_flag(prof, flag, value, origin, line) < 0) {
            return -1;
        }
    }
    return 0;
}

int rv_config_expand_args(rv_config *cfg, const char *origin)
{
    size_t i = 0;

    if (cfg == NULL) {
        return -1;
    }
    if (origin == NULL) {
        origin = "<config>";
    }
    while (i < cfg->profile_count) {
        rv_profile *base = &cfg->profiles[i];
        const char *args_value = profile_kv_get(base, "args");
        char base_name[RV_MAX_NAME];
        char orig_next[RV_MAX_NAME] = "";
        char *raw;
        char *segments[RV_MAX_PROFILE_STAGES];
        size_t seg_count = 0;
        unsigned long line = 0;
        const char *line_text;
        int base_stage;
        size_t s;

        if (args_value == NULL) {
            i++;
            continue;
        }
        rv_strlcpy(base_name, sizeof(base_name), base->name);
        line_text = profile_kv_get(base, "__args_line");
        if (line_text != NULL) {
            line = strtoul(line_text, NULL, 10);
        }
        raw = strdup(args_value);
        if (raw == NULL) {
            return -1;
        }
        {
            const char *n = profile_kv_get(base, "next_on_fail");
            const char *f = profile_kv_get(base, "fallback");

            if (n != NULL) {
                rv_strlcpy(orig_next, sizeof(orig_next), n);
            } else if (f != NULL) {
                rv_strlcpy(orig_next, sizeof(orig_next), f);
            }
        }
        base_stage = rv_config_profile_get_int(cfg, base_name, "stage", 1);
        profile_kv_delete(base, "args");
        profile_kv_delete(base, "__args_line");
        profile_kv_delete(base, "fallback");
        {
            char *save = NULL;
            char *token;

            for (token = strtok_r(raw, "||", &save); token != NULL &&
                   seg_count < RV_MAX_PROFILE_STAGES;
                 token = strtok_r(NULL, "||", &save)) {
                segments[seg_count++] = rv_trim(token);
            }
        }
        if (seg_count == 0) {
            LOG_ERROR("%s:%lu: empty args value", origin, line);
            free(raw);
            return -1;
        }
        for (s = 0; s < seg_count; s++) {
            char target_name[RV_MAX_NAME];
            rv_profile *target;
            int last = s + 1 == seg_count;

            if (s == 0) {
                target = config_profile_find(cfg, base_name);
            } else {
                int n = snprintf(target_name, sizeof(target_name), "%s__%zu",
                                 base_name, s + 1);

                if (n < 0 || (size_t)n >= sizeof(target_name)) {
                    LOG_ERROR("%s:%lu: generated profile name is too long",
                              origin, line);
                    free(raw);
                    return -1;
                }
                if (config_profile_find(cfg, target_name) != NULL) {
                    LOG_ERROR("%s:%lu: generated profile '%s' already exists",
                              origin, line, target_name);
                    free(raw);
                    return -1;
                }
                if (cfg->profile_count >= RV_MAX_PROFILES) {
                    LOG_ERROR("%s:%lu: too many profiles", origin, line);
                    free(raw);
                    return -1;
                }
                if (config_profile_create(cfg, target_name) == NULL) {
                    free(raw);
                    return -1;
                }
                {
                    rv_profile *src = config_profile_find(cfg, base_name);

                    target = config_profile_find(cfg, target_name);
                    if (src == NULL || target == NULL ||
                        profile_kv_copy(target, src) < 0) {
                        free(raw);
                        return -1;
                    }
                }
            }
            if (target == NULL ||
                args_apply_segment(target, segments[s], origin, line) < 0) {
                free(raw);
                return -1;
            }
            {
                char num[16];

                (void)snprintf(num, sizeof(num), "%d",
                               base_stage + (int)s);
                if (profile_set_string(target, "stage", num) < 0) {
                    free(raw);
                    return -1;
                }
            }
            if (!last) {
                char next_name[RV_MAX_NAME];
                int n = snprintf(next_name, sizeof(next_name), "%s__%zu",
                                 base_name, s + 2);

                if (n < 0 || (size_t)n >= sizeof(next_name) ||
                    profile_set_string(target, "next_on_fail",
                                       next_name) < 0) {
                    free(raw);
                    return -1;
                }
            } else if (orig_next[0] != '\0') {
                if (profile_set_string(target, "next_on_fail",
                                       orig_next) < 0) {
                    free(raw);
                    return -1;
                }
            } else {
                profile_kv_delete(target, "next_on_fail");
            }
        }
        LOG_INFO("profile '%s': args expanded into %zu stage(s)", base_name,
                 seg_count);
        free(raw);
        i++;
    }
    return 0;
}

/* ---------------------------------------------------------------------- */
/* Zero-config CLI profiles                                               */
/* ---------------------------------------------------------------------- */

/* High enough to win over any sane file profile (score = priority * 1000). */
#define RV_CLI_PROFILE_PRIORITY 1000

static int cli_profile_set(rv_config *cfg, const char *name, int udp,
                           const char *on_verified, const char *on_rst,
                           const char *on_timeout, const char *args)
{
    rv_profile *prof = config_profile_find(cfg, name);
    char text[32];

    if (prof == NULL) {
        if (cfg->profile_count >= RV_MAX_PROFILES) {
            LOG_ERROR("zero-config: too many profiles to add '%s'", name);
            return -1;
        }
        prof = config_profile_create(cfg, name);
        if (prof == NULL) {
            return -1;
        }
    }
    (void)snprintf(text, sizeof(text), "%d", RV_CLI_PROFILE_PRIORITY);
    if (profile_kv_set(prof, "enabled", "true") < 0 ||
        profile_kv_set(prof, "filter_proto", udp ? "udp" : "tcp") < 0 ||
        profile_kv_set(prof, "filter_ports", "443") < 0 ||
        profile_kv_set(prof, "filter_l7", udp ? "quic" : "tls") < 0 ||
        profile_kv_set(prof, "priority", text) < 0 ||
        profile_kv_set(prof, "replace_original", "true") < 0 ||
        profile_kv_set(prof, "on_verified", on_verified) < 0 ||
        profile_kv_set(prof, "on_rst", on_rst) < 0 ||
        profile_kv_set(prof, "on_timeout", on_timeout) < 0 ||
        profile_kv_set(prof, "args", args) < 0) {
        return -1;
    }
    return 0;
}

int rv_config_cli_profiles(rv_config *cfg, const char *tls_args,
                           const char *quic_args, int quic_block)
{
    int have_tls = tls_args != NULL && *tls_args != '\0';
    int have_quic = quic_args != NULL && *quic_args != '\0';

    if (cfg == NULL) {
        return -1;
    }
    if (!have_tls && !have_quic && !quic_block) {
        return 0;
    }
    if (have_tls &&
        cli_profile_set(cfg, "cli_tls", 0, "bypass", "next", "bypass",
                        tls_args) < 0) {
        return -1;
    }
    if (have_tls) {
        LOG_INFO("zero-config: cli_tls profile (tcp/443, args=%s)", tls_args);
    }
    if (have_quic) {
        if (cli_profile_set(cfg, "cli_quic", 1, "bypass", "bypass", "bypass",
                            quic_args) < 0) {
            return -1;
        }
        LOG_INFO("zero-config: cli_quic profile (udp/443, args=%s)",
                 quic_args);
    } else if (quic_block) {
        if (cli_profile_set(cfg, "cli_quic", 1, "bypass", "bypass", "bypass",
                            "--desync=quic_block") < 0) {
            return -1;
        }
        LOG_INFO("zero-config: cli_quic blocks QUIC so browsers fall back "
                 "to TCP (use --quic-args=\"...\" to change)");
    }
    return rv_config_expand_args(cfg, "<cli zero-config>");
}

int rv_config_apply_dns_mode(rv_config *cfg, const char *mode)
{
    if (cfg == NULL) {
        return -1;
    }
    if (mode == NULL || *mode == '\0') {
        return 0;
    }
    if (strcasecmp(mode, "off") == 0) {
        cfg->doh.enabled = 0;
        cfg->doh.intercept_plain = 0;
        LOG_INFO("zero-config: built-in DNS proxy disabled");
        return 0;
    }
    if (strcasecmp(mode, "doh") != 0 && strcasecmp(mode, "dot") != 0) {
        LOG_ERROR("zero-config: unknown DNS mode '%s' (doh|dot|off)", mode);
        return -1;
    }
    cfg->doh.enabled = 1;
    /* Enforce encrypted DNS: plain queries are intercepted, never leaked to
     * the ISP resolver (that is the TLS-hijack vector for soundcloud/CDN). */
    cfg->doh.intercept_plain = 1;
    cfg->doh.strict = 1;
    cfg->doh.block_plain = 1;
    rv_strlcpy(cfg->doh.mode, sizeof(cfg->doh.mode),
               strcasecmp(mode, "doh") == 0 ? "doh" : "dot");
    if (cfg->doh.bootstrap_ips[0] == '\0') {
        rv_strlcpy(cfg->doh.bootstrap_ips,
                   sizeof(cfg->doh.bootstrap_ips), "1.1.1.1,1.0.0.1");
    }
    if (cfg->doh.listen[0] == '\0') {
        rv_strlcpy(cfg->doh.listen, sizeof(cfg->doh.listen),
                   "127.0.0.1:5353");
    }
    LOG_INFO("zero-config: DNS proxy enforced (mode=%s strict=1 "
             "block_plain=1 bootstrap=%s listen=%s)", cfg->doh.mode,
             cfg->doh.bootstrap_ips, cfg->doh.listen);
    return 0;
}



