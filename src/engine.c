/* Strategy engine: flow state machine, stage/profile selection,
 * RX analyser (ServerHello/RST/ICMP), SNI cache, Auto-TTL. */

#include "hostlist.h"
#include "dataphase.h"
#include "actions_internal.h"

static const char *resolve_blob_path(rv_engine *engine, const char *value,
                                     char *buf, size_t bufsz);

/* Loads the auto hostlist into memory once; lookups then avoid file I/O. */
static void hostlist_cache_open(rv_engine *engine)
{
    if (engine == NULL || engine->cfg == NULL ||
        !engine->cfg->global.auto_hostlist) {
        return;
    }
    (void)rv_hostlist_cache_init(&engine->hostlist,
                                 engine->cfg->global.auto_hostlist_file,
                                 (long)engine->cfg->global.auto_hostlist_ttl);
}



const char *profile_str(const rv_config *cfg, const char *name,
                               const char *key, const char *def)
{
    const char *value = rv_config_profile_get(cfg, name, key);
    return value != NULL ? value : def;
}

int profile_int_strict(const rv_config *cfg, const char *name,
                              const char *key, int def, int base,
                              long min, long max, int *out)
{
    const char *value = rv_config_profile_get(cfg, name, key);
    char *end = NULL;
    long parsed;

    if (value == NULL) {
        *out = def;
        return 0;
    }
    errno = 0;
    parsed = strtol(value, &end, base);
    if (errno != 0 || end == value || *end != '\0' ||
        parsed < min || parsed > max) {
        LOG_ERROR("profile '%s': invalid integer for '%s': '%s'",
                  name, key, value);
        return -1;
    }
    *out = (int)parsed;
    return 0;
}

int profile_bool_strict(const rv_config *cfg, const char *name,
                               const char *key, int def, int *out)
{
    const char *value = rv_config_profile_get(cfg, name, key);

    if (value == NULL) {
        *out = def;
        return 0;
    }
    if (strcasecmp(value, "true") == 0 || strcasecmp(value, "yes") == 0 ||
        strcasecmp(value, "on") == 0 || strcmp(value, "1") == 0) {
        *out = 1;
        return 0;
    }
    if (strcasecmp(value, "false") == 0 || strcasecmp(value, "no") == 0 ||
        strcasecmp(value, "off") == 0 || strcmp(value, "0") == 0) {
        *out = 0;
        return 0;
    }
    LOG_ERROR("profile '%s': invalid boolean for '%s': '%s'",
              name, key, value);
    return -1;
}

int profile_sni_mode(const rv_config *cfg, const char *name, int *out)
{
    const char *value = rv_config_profile_get(cfg, name, "split_sni");

    if (value == NULL) {
        *out = 0;
        return 0;
    }
    if (strcasecmp(value, "false") == 0 || strcasecmp(value, "no") == 0 ||
        strcasecmp(value, "off") == 0 || strcmp(value, "0") == 0) {
        *out = 0;
    } else if (strcasecmp(value, "true") == 0 ||
               strcasecmp(value, "yes") == 0 ||
               strcasecmp(value, "on") == 0 || strcmp(value, "1") == 0 ||
               strcasecmp(value, "middle") == 0) {
        *out = 2;
    } else if (strcasecmp(value, "start") == 0 ||
               strcasecmp(value, "before") == 0) {
        *out = 1;
    } else if (strcasecmp(value, "end") == 0 ||
               strcasecmp(value, "after") == 0) {
        *out = 3;
    } else if (strcasecmp(value, "midsld") == 0) {
        /* middle of the second-level domain (www.youtube.com -> youtube) */
        *out = 4;
    } else if (strcasecmp(value, "half") == 0) {
        *out = 6; /* middle of the whole payload */
    } else if (strcasecmp(value, "end-10") == 0) {
        *out = 7; /* ten bytes before the end of the payload */
    } else if (strcasecmp(value, "method+2") == 0) {
        *out = 8; /* just past "GET " / "POST " in a plain HTTP request */
    } else {
        LOG_ERROR("profile '%s': invalid split_sni '%s' "
                  "(false|start|middle|end|midsld|half|end-10|method+2)",
                  name, value);
        return -1;
    }
    return 0;
}

/*
 * Terminal transition of a failed stage.  "next" advances to the profile in
 * next_on_fail (or, without it, to the next stage by number); "bypass" hands
 * the flow back to the kernel; "block" keeps intercepting and drops it.
 */
int profile_terminal_action(const rv_config *cfg, const char *name,
                                   const char *key, rv_terminal_action def,
                                   rv_terminal_action *out)
{
    const char *value = rv_config_profile_get(cfg, name, key);

    if (value == NULL) {
        *out = def;
        return 0;
    }
    if (strcasecmp(value, "next") == 0 || strcasecmp(value, "stage") == 0) {
        *out = RV_TERMINAL_NEXT;
        return 0;
    }
    if (strcasecmp(value, "bypass") == 0 || strcasecmp(value, "off") == 0) {
        *out = RV_TERMINAL_BYPASS;
        return 0;
    }
    if (strcasecmp(value, "block") == 0 || strcasecmp(value, "drop") == 0) {
        *out = RV_TERMINAL_BLOCK;
        return 0;
    }
    LOG_ERROR("profile '%s': invalid %s '%s' (next|bypass|block)",
              name, key, value);
    return -1;
}

/* -1 = derive from the data-phase settings, 0 = bypass, 1 = capture. */
int profile_on_verified(const rv_config *cfg, const char *name,
                               int *out)
{
    const char *value = rv_config_profile_get(cfg, name, "on_verified");

    if (value == NULL) {
        *out = -1;
        return 0;
    }
    if (strcasecmp(value, "bypass") == 0 || strcasecmp(value, "off") == 0 ||
        strcasecmp(value, "false") == 0) {
        *out = 0;
        return 0;
    }
    if (strcasecmp(value, "capture") == 0 || strcasecmp(value, "on") == 0 ||
        strcasecmp(value, "true") == 0) {
        *out = 1;
        return 0;
    }
    LOG_ERROR("profile '%s': invalid on_verified '%s' (bypass|capture)",
              name, value);
    return -1;
}

const char *terminal_name(rv_terminal_action action)
{
    switch (action) {
    case RV_TERMINAL_BYPASS:
        return "bypass";
    case RV_TERMINAL_BLOCK:
        return "block";
    case RV_TERMINAL_NEXT:
    default:
        return "next";
    }
}

/* "PA"/"A"/"FA"/"R"/"S" -> TCP flag bits (0 = keep the captured flags). */
int parse_fake_flags(const char *text, int *out)
{
    int flags = 0;
    const char *c;

    if (out == NULL) {
        return -1;
    }
    if (text == NULL || *text == '\0') {
        *out = 0;
        return 0;
    }
    for (c = text; *c != '\0'; c++) {
        switch (toupper((unsigned char)*c)) {
        case 'F':
            flags |= 0x01; /* FIN */
            break;
        case 'S':
            flags |= 0x02; /* SYN */
            break;
        case 'R':
            flags |= 0x04; /* RST */
            break;
        case 'P':
            flags |= 0x08; /* PSH */
            break;
        case 'A':
            flags |= 0x10; /* ACK */
            break;
        case 'U':
            flags |= 0x20; /* URG */
            break;
        default:
            return -1;
        }
    }
    *out = flags;
    return 0;
}

int parse_fake_order(const char *text, rv_fake_order *out, int after)
{
    if (out == NULL) {
        return -1;
    }
    if (text == NULL) {
        *out = after ? RV_FAKE_ORDER_AFTER : RV_FAKE_ORDER_BEFORE;
        return 0;
    }
    if (strcasecmp(text, "before") == 0) {
        *out = RV_FAKE_ORDER_BEFORE;
    } else if (strcasecmp(text, "between") == 0) {
        *out = RV_FAKE_ORDER_BETWEEN;
    } else if (strcasecmp(text, "after") == 0) {
        *out = RV_FAKE_ORDER_AFTER;
    } else if (strcasecmp(text, "interleave") == 0) {
        *out = RV_FAKE_ORDER_INTERLEAVE;
    } else {
        return -1;
    }
    return 0;
}

int parse_payload_kind(const char *text, rv_fake_payload_kind *out)
{
    if (out == NULL) {
        return -1;
    }
    if (text == NULL || *text == '\0') {
        *out = RV_FAKE_PAYLOAD_AUTO;
    } else if (strcasecmp(text, "tls") == 0) {
        *out = RV_FAKE_PAYLOAD_TLS;
    } else if (strcasecmp(text, "http") == 0) {
        *out = RV_FAKE_PAYLOAD_HTTP;
    } else if (strcasecmp(text, "random") == 0) {
        *out = RV_FAKE_PAYLOAD_RANDOM;
    } else if (strcasecmp(text, "zero") == 0) {
        *out = RV_FAKE_PAYLOAD_ZERO;
    } else {
        return -1;
    }
    return 0;
}

int parse_strategy_name(const char *name, rv_strategy_kind *out)
{
    if (name == NULL) {
        return -1;
    }
    if (strcasecmp(name, "multisplit") == 0) {
        *out = RV_STRATEGY_MULTISPLIT;
    } else if (strcasecmp(name, "fake") == 0) {
        *out = RV_STRATEGY_FAKE;
    } else if (strcasecmp(name, "fakedsplit") == 0) {
        *out = RV_STRATEGY_FAKEDSPLIT;
    } else if (strcasecmp(name, "fake_session") == 0) {
        *out = RV_STRATEGY_FAKE_SESSION;
    } else if (strcasecmp(name, "fake_quic_initial") == 0) {
        *out = RV_STRATEGY_FAKE_QUIC_INITIAL;
    } else if (strcasecmp(name, "none") == 0 ||
               strcasecmp(name, "passthrough") == 0) {
        *out = RV_STRATEGY_NONE;
    } else if (strcasecmp(name, "quic_block") == 0 ||
               strcasecmp(name, "force_tcp") == 0) {
        *out = RV_STRATEGY_QUIC_BLOCK;
    } else if (strcasecmp(name, "quic_fragment") == 0 ||
               strcasecmp(name, "fragment") == 0) {
        *out = RV_STRATEGY_QUIC_FRAGMENT;
    } else if (strcasecmp(name, "quic_crypto_split") == 0 ||
               strcasecmp(name, "quic_crypto") == 0) {
        *out = RV_STRATEGY_QUIC_CRYPTO_SPLIT;
    } else if (strcasecmp(name, "hostfakesplit") == 0) {
        *out = RV_STRATEGY_HOSTFAKESPLIT;
    } else if (strcasecmp(name, "tls_ip_fragment") == 0) {
        *out = RV_STRATEGY_TLS_IP_FRAGMENT;
    } else {
        return -1;
    }
    return 0;
}

int parse_proto_name(const char *name)
{
    if (name == NULL || *name == '\0' || strcasecmp(name, "any") == 0) {
        return 0;
    }
    if (strcasecmp(name, "tcp") == 0) {
        return IPPROTO_TCP;
    }
    if (strcasecmp(name, "udp") == 0) {
        return IPPROTO_UDP;
    }
    return -1;
}

int parse_l7_mask(const char *text, unsigned *mask, int *is_any)
{
    char buf[RV_MAX_STR];
    char *save = NULL;
    char *token;
    unsigned result = 0;

    *mask = 0;
    *is_any = 1;
    if (text == NULL || *text == '\0') {
        return 0;
    }
    if (strlen(text) >= sizeof(buf)) {
        return -1;
    }
    rv_strlcpy(buf, sizeof(buf), text);
    *is_any = 0;

    for (token = strtok_r(buf, ",", &save); token != NULL;
         token = strtok_r(NULL, ",", &save)) {
        token = rv_trim(token);
        if (*token == '\0') {
            continue;
        }
        if (strcasecmp(token, "tls") == 0) {
            result |= RV_L7_TLS;
        } else if (strcasecmp(token, "quic") == 0) {
            result |= RV_L7_QUIC;
        } else if (strcasecmp(token, "quic_initial") == 0) {
            result |= RV_L7_QUIC | RV_L7_QUIC_INITIAL;
        } else if (strcasecmp(token, "stun") == 0) {
            result |= RV_L7_STUN;
        } else if (strcasecmp(token, "rtp") == 0) {
            result |= RV_L7_RTP;
        } else if (strcasecmp(token, "discord") == 0) {
            result |= RV_L7_RTP | RV_L7_STUN;
        } else {
            return -1;
        }
    }
    *mask = result;
    *is_any = result == 0;
    return 0;
}

int parse_ports(const char *text, rv_compiled_profile *profile)
{
    char buf[RV_MAX_STR];
    char *cur;

    if (text == NULL || *text == '\0') {
        return 0;
    }
    if (strlen(text) >= sizeof(buf)) {
        return -1;
    }
    rv_strlcpy(buf, sizeof(buf), text);
    cur = buf;

    while (*cur != '\0') {
        unsigned long lo;
        unsigned long hi;
        char *end = NULL;

        while (*cur == ',' || isspace((unsigned char)*cur)) {
            cur++;
        }
        if (*cur == '\0') {
            break;
        }
        if (!isdigit((unsigned char)*cur)) {
            return -1;
        }
        errno = 0;
        lo = strtoul(cur, &end, 10);
        if (errno != 0 || end == cur || lo > 65535u) {
            return -1;
        }
        cur = end;
        while (isspace((unsigned char)*cur)) {
            cur++;
        }
        hi = lo;
        if (*cur == '-') {
            cur++;
            while (isspace((unsigned char)*cur)) {
                cur++;
            }
            if (!isdigit((unsigned char)*cur)) {
                return -1;
            }
            errno = 0;
            hi = strtoul(cur, &end, 10);
            if (errno != 0 || end == cur || hi > 65535u || hi < lo) {
                return -1;
            }
            cur = end;
        }
        while (isspace((unsigned char)*cur)) {
            cur++;
        }
        if (*cur != '\0' && *cur != ',') {
            return -1;
        }
        if (profile->port_count >= RV_MAX_PORT_RANGES) {
            return -1;
        }
        profile->ports[profile->port_count].lo = (uint16_t)lo;
        profile->ports[profile->port_count].hi = (uint16_t)hi;
        profile->port_count++;
        if (*cur == ',') {
            cur++;
        }
    }
    return 0;
}

void ip_ranges_free(rv_compiled_profile *profile)
{
    free(profile->ip_ranges);
    profile->ip_ranges = NULL;
    profile->ip_range_count = 0;
}

int ip_range_add(rv_compiled_profile *profile, const char *line)
{
    char text[RV_MAX_LIST_LINE];
    char *slash;
    char *end = NULL;
    long prefix = -1;
    int family;
    uint8_t addr[16];
    uint8_t mask[16];
    size_t addr_len;
    size_t i;
    rv_ip_range *next;

    rv_strlcpy(text, sizeof(text), line);
    slash = strchr(text, '/');
    if (slash != NULL) {
        *slash++ = '\0';
        errno = 0;
        prefix = strtol(slash, &end, 10);
        if (errno != 0 || end == slash || *end != '\0') {
            return -1;
        }
    }
    if (inet_pton(AF_INET, rv_trim(text), addr) == 1) {
        family = AF_INET;
        addr_len = 4;
        if (prefix < 0) {
            prefix = 32;
        }
    } else if (inet_pton(AF_INET6, rv_trim(text), addr) == 1) {
        family = AF_INET6;
        addr_len = 16;
        if (prefix < 0) {
            prefix = 128;
        }
    } else {
        return -1;
    }
    if (prefix > (long)(addr_len * 8u)) {
        return -1;
    }
    if (profile->ip_range_count >= RV_MAX_IP_RANGES) {
        return -1;
    }
    memset(mask, 0, sizeof(mask));
    for (i = 0; i < addr_len; i++) {
        long bits = prefix - (long)(i * 8u);
        if (bits >= 8) {
            mask[i] = 0xffu;
        } else if (bits > 0) {
            mask[i] = (uint8_t)(0xffu << (8 - bits));
        }
    }
    next = realloc(profile->ip_ranges,
                   (profile->ip_range_count + 1) * sizeof(*next));
    if (next == NULL) {
        return -1;
    }
    profile->ip_ranges = next;
    profile->ip_ranges[profile->ip_range_count].family = family;
    memcpy(profile->ip_ranges[profile->ip_range_count].addr, addr,
           sizeof(addr));
    memcpy(profile->ip_ranges[profile->ip_range_count].mask, mask,
           sizeof(mask));
    profile->ip_range_count++;
    return 0;
}

int load_ip_list_files(rv_engine *engine, rv_compiled_profile *profile,
                              const char *value)
{
    char paths[RV_MAX_STR];
    char *save = NULL;
    char *token;
    int loaded = 0;

    if (value == NULL || *value == '\0') {
        return 0;
    }
    if (strlen(value) >= sizeof(paths)) {
        LOG_ERROR("profile '%s': ip_lists value is too long", profile->name);
        return -1;
    }
    rv_strlcpy(paths, sizeof(paths), value);
    for (token = strtok_r(paths, ",", &save); token != NULL;
         token = strtok_r(NULL, ",", &save)) {
        char path[RV_MAX_PATH];
        char line[RV_MAX_LIST_LINE];
        FILE *fp;
        int count = 0;

        token = rv_trim(token);
        if (*token == '\0') {
            continue;
        }
        if (token[0] == '/') {
            rv_strlcpy(path, sizeof(path), token);
        } else if (engine->base_dir[0] != '\0') {
            int n = snprintf(path, sizeof(path), "%s/%s",
                             engine->base_dir, token);
            if (n < 0 || (size_t)n >= sizeof(path)) {
                LOG_ERROR("profile '%s': IP list path is too long",
                          profile->name);
                return -1;
            }
        } else {
            rv_strlcpy(path, sizeof(path), token);
        }
        fp = fopen(path, "r");
        if (fp == NULL) {
            LOG_ERROR("profile '%s': cannot open IP list '%s': %s",
                      profile->name, path, strerror(errno));
            return -1;
        }
        while (fgets(line, sizeof(line), fp) != NULL) {
            char *comment = strchr(line, '#');
            char *trimmed;

            if (comment != NULL) {
                *comment = '\0';
            }
            trimmed = rv_trim(line);
            if (*trimmed == '\0') {
                continue;
            }
            if (ip_range_add(profile, trimmed) < 0) {
                LOG_ERROR("profile '%s': invalid IP/CIDR '%s'",
                          profile->name, trimmed);
                fclose(fp);
                return -1;
            }
            count++;
        }
        fclose(fp);
        loaded += count;
        LOG_INFO("profile '%s': loaded %d IP/CIDR entries from %s",
                 profile->name, count, path);
    }
    if (loaded == 0) {
        LOG_WARN("profile '%s': IP lists matched no entries", profile->name);
    }
    return 0;
}

int ip_ranges_match(const rv_compiled_profile *profile,
                           int family, const uint8_t *dst)
{
    size_t i;
    size_t len = family == AF_INET ? 4u : 16u;

    if (profile->ip_range_count == 0) {
        return 1;
    }
    if (family != AF_INET && family != AF_INET6) {
        return 0;
    }
    for (i = 0; i < profile->ip_range_count; i++) {
        const rv_ip_range *range = &profile->ip_ranges[i];
        size_t j;
        int match = 1;

        if (range->family != family) {
            continue;
        }
        for (j = 0; j < len; j++) {
            if ((dst[j] & range->mask[j]) != range->addr[j]) {
                match = 0;
                break;
            }
        }
        if (match) {
            return 1;
        }
    }
    return 0;
}

void list_patterns_free(rv_compiled_profile *profile)
{
    size_t i;

    for (i = 0; i < profile->list_pattern_count; i++) {
        free(profile->list_patterns[i]);
    }
    free(profile->list_patterns);
    profile->list_patterns = NULL;
    profile->list_pattern_count = 0;
}

int list_patterns_add(rv_compiled_profile *profile, const char *line)
{
    char normalized[RV_MAX_LIST_LINE];
    char **next;
    size_t len;

    if (profile->list_pattern_count >= RV_MAX_LIST_PATTERNS) {
        LOG_ERROR("profile '%s': too many list patterns", profile->name);
        return -1;
    }
    rv_strlcpy(normalized, sizeof(normalized), line);
    len = strlen(normalized);
    while (len > 0 &&
           (normalized[len - 1] == ' ' || normalized[len - 1] == '\t' ||
            normalized[len - 1] == '\r' || normalized[len - 1] == '\n')) {
        normalized[--len] = '\0';
    }
    if (len > 0 && normalized[len - 1] == '.') {
        normalized[--len] = '\0';
    }
    if (len > 1 && normalized[0] == '.') {
        memmove(normalized, normalized + 1, len);
        len--;
    }
    if (len == 0 || strchr(normalized, '/') != NULL) {
        return 0;
    }
    next = realloc(profile->list_patterns,
                   (profile->list_pattern_count + 1) * sizeof(*next));
    if (next == NULL) {
        return -1;
    }
    profile->list_patterns = next;
    profile->list_patterns[profile->list_pattern_count] = strdup(normalized);
    if (profile->list_patterns[profile->list_pattern_count] == NULL) {
        return -1;
    }
    profile->list_pattern_count++;
    return 0;
}

int load_list_files(rv_engine *engine, rv_compiled_profile *profile,
                           const char *value)
{
    char paths[RV_MAX_STR];
    char *save = NULL;
    char *token;
    int loaded = 0;

    if (value == NULL || *value == '\0') {
        return 0;
    }
    if (strlen(value) >= sizeof(paths)) {
        LOG_ERROR("profile '%s': lists value is too long", profile->name);
        return -1;
    }
    rv_strlcpy(paths, sizeof(paths), value);
    for (token = strtok_r(paths, ",", &save); token != NULL;
         token = strtok_r(NULL, ",", &save)) {
        char path[RV_MAX_PATH];
        char line[RV_MAX_LIST_LINE];
        FILE *fp;
        int count = 0;

        token = rv_trim(token);
        if (*token == '\0') {
            continue;
        }
        if (token[0] == '/') {
            rv_strlcpy(path, sizeof(path), token);
        } else if (engine->base_dir[0] != '\0') {
            int n = snprintf(path, sizeof(path), "%s/%s",
                             engine->base_dir, token);
            if (n < 0 || (size_t)n >= sizeof(path)) {
                LOG_ERROR("profile '%s': list path is too long: %s",
                          profile->name, token);
                return -1;
            }
        } else {
            rv_strlcpy(path, sizeof(path), token);
        }
        fp = fopen(path, "r");
        if (fp == NULL) {
            LOG_ERROR("profile '%s': cannot open list '%s': %s",
                      profile->name, path, strerror(errno));
            return -1;
        }
        while (fgets(line, sizeof(line), fp) != NULL) {
            char *comment = strchr(line, '#');
            char *trimmed;

            if (comment != NULL) {
                *comment = '\0';
            }
            trimmed = rv_trim(line);
            if (*trimmed == '\0') {
                continue;
            }
            if (list_patterns_add(profile, trimmed) < 0) {
                LOG_ERROR("profile '%s': cannot add list entry '%s'",
                          profile->name, trimmed);
                fclose(fp);
                return -1;
            }
            count++;
        }
        fclose(fp);
        loaded += count;
        LOG_INFO("profile '%s': loaded %d entries from %s",
                 profile->name, count, path);
    }
    if (loaded == 0) {
        LOG_WARN("profile '%s': lists matched no entries", profile->name);
    }
    return 0;
}

void free_profile_payloads(rv_compiled_profile *profiles, size_t count)
{
    size_t i;

    for (i = 0; i < count; i++) {
        size_t k;

        /*
         * Rotating blobs: fake_blobs[0] aliases fake_payload, so it is freed
         * once, through fake_payload below.  The rest would otherwise leak
         * (up to 3 x RV_MAX_FAKE_PAYLOAD per profile on every reload).
         */
        for (k = 0; k < sizeof(profiles[i].fake_blobs) /
                            sizeof(profiles[i].fake_blobs[0]); k++) {
            if (profiles[i].fake_blobs[k] != NULL &&
                profiles[i].fake_blobs[k] != profiles[i].fake_payload) {
                free(profiles[i].fake_blobs[k]);
            }
            profiles[i].fake_blobs[k] = NULL;
            profiles[i].fake_blob_lens[k] = 0;
        }
        profiles[i].fake_blob_count = 0;
        free(profiles[i].fake_payload);
        profiles[i].fake_payload = NULL;
        profiles[i].fake_payload_len = 0;
        free(profiles[i].udp_fake_payload);
        profiles[i].udp_fake_payload = NULL;
        profiles[i].udp_fake_payload_len = 0;
        free(profiles[i].udp_fake2_payload);
        profiles[i].udp_fake2_payload = NULL;
        profiles[i].udp_fake2_payload_len = 0;
        list_patterns_free(&profiles[i]);
        ip_ranges_free(&profiles[i]);
    }
}

int compile_one_profile(rv_engine *engine, const rv_config *cfg,
                               const rv_profile *src,
                               rv_compiled_profile *profile)
{
    const char *strategy_name;
    const char *value;
    int proto;
    int enabled;

    memset(profile, 0, sizeof(*profile));
    profile->fallback_index = -1;
    if (profile_bool_strict(cfg, src->name, "enabled", 0, &enabled) < 0) {
        return -1;
    }
    if (!enabled) {
        return 0;
    }
    rv_strlcpy(profile->name, sizeof(profile->name), src->name);

    value = profile_str(cfg, src->name, "filter_proto", "any");
    proto = parse_proto_name(value);
    if (proto < 0) {
        LOG_ERROR("profile '%s': invalid filter_proto '%s'",
                  src->name, value);
        return -1;
    }
    profile->proto = proto;

    if (parse_ports(profile_str(cfg, src->name, "filter_ports", ""),
                    profile) < 0) {
        LOG_ERROR("profile '%s': invalid filter_ports", src->name);
        return -1;
    }
    if (parse_l7_mask(profile_str(cfg, src->name, "filter_l7", ""),
                      &profile->l7_mask, &profile->l7_any) < 0) {
        LOG_ERROR("profile '%s': invalid filter_l7", src->name);
        return -1;
    }

    strategy_name = profile_str(cfg, src->name, "strategy", "");
    if (*strategy_name == '\0' ||
        parse_strategy_name(strategy_name, &profile->strategy) < 0) {
        LOG_ERROR("profile '%s': invalid strategy '%s'",
                  src->name, strategy_name);
        return -1;
    }

    if (profile_int_strict(cfg, src->name, "split_pos", 1, 10,
                           0, 65535, &profile->split_pos) < 0 ||
        profile_int_strict(cfg, src->name, "seqovl", 0, 10,
                           0, 65535, &profile->seqovl) < 0 ||
        profile_int_strict(cfg, src->name, "segments", 2, 10,
                           2, RV_MAX_SEGMENTS, &profile->segments) < 0 ||
        profile_sni_mode(cfg, src->name, &profile->split_sni_mode) < 0 ||
        profile_bool_strict(cfg, src->name, "split_reverse", 0,
                            &profile->split_reverse) < 0 ||
        profile_bool_strict(cfg, src->name, "split_all", 0,
                            &profile->split_all) < 0 ||
        profile_bool_strict(cfg, src->name, "split_extra_one", 0,
                            &profile->split_extra_one) < 0 ||
        profile_int_strict(cfg, src->name, "desync_data_packets", 0, 10,
                           0, 1000000,
                           &profile->desync_data_packets) < 0 ||
        profile_int_strict(cfg, src->name, "desync_data_bytes", 0, 10,
                           0, INT_MAX, &profile->desync_data_bytes) < 0 ||
        profile_int_strict(cfg, src->name, "desync_data_start", 0, 10,
                           0, INT_MAX, &profile->desync_data_start) < 0 ||
        profile_bool_strict(cfg, src->name, "fake_bad_checksum", 0,
                            &profile->fake_bad_checksum) < 0 ||
        profile_bool_strict(cfg, src->name, "fake_md5sig", 0,
                            &profile->fake_md5sig) < 0 ||
        profile_int_strict(cfg, src->name, "fake_seq_offset", 0, 0,
                           INT_MIN, INT_MAX,
                           &profile->fake_seq_offset) < 0 ||
        profile_int_strict(cfg, src->name, "wssize", 0, 0,
                           0, 65535, &profile->wssize) < 0 ||
        profile_int_strict(cfg, src->name, "fake_count", 1, 10,
                           1, RV_MAX_FAKE_COUNT,
                           &profile->fake_count) < 0 ||
        profile_int_strict(cfg, src->name, "udp_fake2_count", 0, 10,
                           0, 64, &profile->udp_fake2_count) < 0 ||
        profile_int_strict(cfg, src->name, "session_freeze_after", 1, 10,
                           0, 1000000,
                           &profile->session_freeze_after) < 0 ||
        profile_int_strict(cfg, src->name, "tcp_ack_offset", 0, 0,
                           INT_MIN, INT_MAX,
                           &profile->tcp_ack_offset) < 0 ||
        profile_int_strict(cfg, src->name, "grease_flood", 0, 10,
                           0, 128, &profile->grease_flood) < 0 ||
        profile_int_strict(cfg, src->name, "tls_record_split", 0, 10,
                           0, 16, &profile->tls_record_split) < 0 ||
        profile_int_strict(cfg, src->name, "tls_record_chunk_size", 0, 10,
                           0, 65535, &profile->tls_record_chunk_size) < 0 ||
        profile_int_strict(cfg, src->name, "split_jitter_us", 0, 10,
                           0, 1000000, &profile->split_jitter_us) < 0 ||
        profile_bool_strict(cfg, src->name, "fake_rst", 0,
                            &profile->fake_rst) < 0 ||
        profile_bool_strict(cfg, src->name, "fake_fin", 0,
                            &profile->fake_fin) < 0 ||
        profile_bool_strict(cfg, src->name, "decoy_syn", 0,
                            &profile->decoy_syn) < 0 ||
        profile_bool_strict(cfg, src->name, "tcp_urg_oob", 0,
                            &profile->tcp_urg_oob) < 0 ||
        profile_bool_strict(cfg, src->name, "random_split", 0,
                            &profile->random_split) < 0 ||
        profile_int_strict(cfg, src->name, "random_padding", 0, 10,
                           0, 4096, &profile->random_padding) < 0 ||
        profile_bool_strict(cfg, src->name, "replace_original", 1,
                            &profile->replace_original) < 0 ||
        profile_bool_strict(cfg, src->name, "fake_before", 1,
                            &profile->fake_before) < 0 ||
        profile_int_strict(cfg, src->name, "priority", 0, 10,
                           -1000000, 1000000, &profile->priority) < 0 ||
        profile_int_strict(cfg, src->name, "frag_pos", 24, 10,
                           8, 65535, &profile->frag_pos) < 0 ||
        profile_int_strict(cfg, src->name, "frag_count", 2, 10,
                           2, 8, &profile->frag_count) < 0 ||
        profile_bool_strict(cfg, src->name, "frag_reverse", 0,
                            &profile->frag_reverse) < 0 ||
        profile_int_strict(cfg, src->name, "frag_size", 256, 10,
                           8, 1400, &profile->frag_size) < 0 ||
        profile_int_strict(cfg, src->name, "stage", 1, 10,
                           1, 1000, &profile->stage) < 0 ||
        profile_int_strict(cfg, src->name, "timeout_ms", 2000, 10,
                           0, 600000, &profile->timeout_ms) < 0) {
        return -1;
    }
    if (profile_terminal_action(cfg, src->name, "on_rst", RV_TERMINAL_NEXT,
                                &profile->on_rst) < 0 ||
        profile_terminal_action(cfg, src->name, "on_timeout",
                                RV_TERMINAL_NEXT,
                                &profile->on_timeout) < 0) {
        return -1;
    }
    {
        int on_verified = -1;

        if (profile_on_verified(cfg, src->name, &on_verified) < 0) {
            return -1;
        }
        if (on_verified < 0) {
            /* Backwards compatible default: data-phase profiles keep the
             * flow in the TC path, handshake-only profiles release it. */
            on_verified = (profile->split_all ||
                           profile->desync_data_packets > 0 ||
                           profile->desync_data_bytes > 0) ? 1 : 0;
        }
        profile->data_escalate = 0;
        profile->data_slow_kbps = 32u;
        profile->data_min_bytes = 200000ull;
        {
            const char *esc = profile_str(cfg, src->name, "data_escalate",
                                          "false");
            const char *slow = profile_str(cfg, src->name, "data_slow_kbps",
                                           "32");
            const char *mins = profile_str(cfg, src->name, "data_min_bytes",
                                           "200000");

            profile->data_escalate = (strcmp(esc, "true") == 0 ||
                                      strcmp(esc, "yes") == 0 ||
                                      strcmp(esc, "on") == 0 ||
                                      strcmp(esc, "1") == 0);
            profile->data_slow_kbps = (unsigned)strtoul(slow, NULL, 10);
            profile->data_min_bytes = strtoull(mins, NULL, 10);
            LOG_INFO("profile '%s': data_escalate=%d slow_kbps=%u min=%llu",
                     src->name, profile->data_escalate,
                     profile->data_slow_kbps, profile->data_min_bytes);
        }
        profile->on_verified_capture = on_verified;
        if (on_verified && !profile->split_all &&
            profile->desync_data_packets == 0 &&
            profile->desync_data_bytes == 0) {
            LOG_WARN("profile '%s': on_verified=capture without data-phase "
                     "rules; the flow stays intercepted without further "
                     "transformations", src->name);
        }
        if (!on_verified && (profile->split_all ||
                             profile->desync_data_packets > 0 ||
                             profile->desync_data_bytes > 0)) {
            LOG_WARN("profile '%s': on_verified=bypass overrides "
                     "split_all/desync_data_*: data-phase desync is disabled",
                     src->name);
        }
    }
    value = profile_str(cfg, src->name, "fake_flags", "");
    if (parse_fake_flags(value, &profile->fake_flags) < 0) {
        LOG_ERROR("profile '%s': invalid fake_flags '%s' (P,A,S,F,R,U)",
                  src->name, value);
        return -1;
    }
    value = profile_str(cfg, src->name, "fake_order", NULL);
    if (parse_fake_order(value, &profile->fake_order,
                         !profile->fake_before) < 0) {
        LOG_ERROR("profile '%s': invalid fake_order '%s' "
                  "(before|between|after|interleave)", src->name, value);
        return -1;
    }
    value = profile_str(cfg, src->name, "fake_payload_type", "");
    if (parse_payload_kind(value, &profile->fake_payload_kind) < 0) {
        LOG_ERROR("profile '%s': invalid fake_payload_type '%s' "
                  "(tls|http|random|zero)", src->name, value);
        return -1;
    }
    {
        const char *ipid = profile_str(cfg, src->name, "ip_id", "off");

        if (strcasecmp(ipid, "zero") == 0) {
            profile->ip_id_zero = 1;
        } else if (*ipid != '\0' && strcasecmp(ipid, "off") != 0) {
            LOG_ERROR("profile '%s': ip_id must be 'off' or 'zero'",
                      src->name);
            return -1;
        }
    }
    {
        int pad_min = 0;
        int pad_max = 0;

        if (profile_int_strict(cfg, src->name, "udp_pad_min", 0, 10, 0, 65535,
                               &pad_min) < 0 ||
            profile_int_strict(cfg, src->name, "udp_pad_max", 0, 10, 0, 65535,
                               &pad_max) < 0) {
            return -1;
        }
        if (pad_max > 0 && pad_max < pad_min) {
            LOG_ERROR("profile '%s': udp_pad_max < udp_pad_min", src->name);
            return -1;
        }
        profile->udp_pad_min = (unsigned)pad_min;
        profile->udp_pad_max = (unsigned)pad_max;
    }
    if (profile_int_strict(cfg, src->name, "fake_ts_offset", 0, 10,
                           INT_MIN, INT_MAX, &profile->fake_ts_offset) < 0 ||
        profile_int_strict(cfg, src->name, "fake_len", 0, 10,
                           0, RV_MAX_FAKE_PAYLOAD, &profile->fake_len) < 0 ||
        profile_int_strict(cfg, src->name, "ttl_min", 0, 10, 0, 255,
                           &profile->ttl_min) < 0 ||
        profile_int_strict(cfg, src->name, "ttl_max", 0, 10, 0, 255,
                           &profile->ttl_max) < 0 ||
        profile_int_strict(cfg, src->name, "wssize_min", 0, 10, 0, 65535,
                           &profile->wssize_min) < 0 ||
        profile_int_strict(cfg, src->name, "wssize_max", 0, 10, 0, 65535,
                           &profile->wssize_max) < 0 ||
        profile_int_strict(cfg, src->name, "udp_fake_len_min", 0, 10, 0, 1472,
                           &profile->udp_fake_len_min) < 0 ||
        profile_int_strict(cfg, src->name, "udp_fake_len_max", 0, 10, 0, 1472,
                           &profile->udp_fake_len_max) < 0 ||
        profile_int_strict(cfg, src->name, "quic_ttl", 0, 10, 0, 255,
                           &profile->quic_ttl) < 0 ||
        profile_bool_strict(cfg, src->name, "fake_sni_rotate", 0,
                            &profile->fake_sni_rotate) < 0 ||
        profile_bool_strict(cfg, src->name, "fake_quic_initial", 0,
                            &profile->fake_quic_initial) < 0) {
        return -1;
    }
    if ((profile->ttl_min > 0 && profile->ttl_max > 0 &&
         profile->ttl_min > profile->ttl_max) ||
        (profile->wssize_max > 0 && profile->wssize_min > profile->wssize_max) ||
        (profile->udp_fake_len_max > 0 &&
         profile->udp_fake_len_min > profile->udp_fake_len_max)) {
        LOG_ERROR("profile '%s': min/max range is inverted", src->name);
        return -1;
    }
    {
        const char *pat = profile_str(cfg, src->name, "seqovl_pattern", "zero");

        if (strcasecmp(pat, "fake") == 0) {
            profile->seqovl_pattern_fake = 1;
        } else if (*pat != '\0' && strcasecmp(pat, "zero") != 0) {
            LOG_ERROR("profile '%s': seqovl_pattern must be 'zero' or 'fake'",
                      src->name);
            return -1;
        }
    }
    if (profile_bool_strict(cfg, src->name, "fake_tls_rnd", 0,
                            &profile->fake_tls_rnd) < 0 ||
        profile_bool_strict(cfg, src->name, "fake_tls_dupsid", 0,
                            &profile->fake_tls_dupsid) < 0) {
        return -1;
    }
    value = profile_str(cfg, src->name, "sni_mangle", "off");
    if (*value == '\0' || strcasecmp(value, "off") == 0) {
        profile->sni_mangle_case = 0;
    } else if (strcasecmp(value, "case") == 0) {
        profile->sni_mangle_case = 1;
    } else {
        LOG_ERROR("profile '%s': sni_mangle must be off|case (got '%s')",
                  src->name, value);
        return -1;
    }
    if (profile_int_strict(cfg, src->name, "seqovl_fake", 0, 10, 0, 65535,
                           &profile->seqovl_fake) < 0 ||
        profile_int_strict(cfg, src->name, "fake_quic_repeats", 0, 10,
                           0, 64, &profile->fake_quic_repeats) < 0 ||
        profile_bool_strict(cfg, src->name, "fake_sni_auto", 0,
                            &profile->fake_sni_auto) < 0 ||
        profile_bool_strict(cfg, src->name, "quic_crypto_split_sni", 0,
                            &profile->quic_crypto_split_sni) < 0) {
        return -1;
    }
    profile->hostfake = profile->strategy == RV_STRATEGY_HOSTFAKESPLIT;
    if (profile->fake_quic_initial && profile->fake_quic_repeats == 0) {
        profile->fake_quic_repeats = 6;
    }
    {
        char resolved[RV_MAX_PATH];
        const char *want = profile_str(cfg, src->name, "udp_fake_blob", "");
        const char *path = resolve_blob_path(engine, want, resolved,
                                             sizeof(resolved));

        rv_strlcpy(profile->udp_fake_blob, sizeof(profile->udp_fake_blob),
                   path != NULL ? path : "");
    }
    {
        char resolved[RV_MAX_PATH];
        const char *want = profile_str(cfg, src->name, "udp_fake2_blob", "");
        const char *path = resolve_blob_path(engine, want, resolved,
                                             sizeof(resolved));

        rv_strlcpy(profile->udp_fake2_blob, sizeof(profile->udp_fake2_blob),
                   path != NULL ? path : "");
    }
    value = profile_str(cfg, src->name, "fake_ttl", "0");
    if (strcasecmp(value, "auto") == 0) {
        profile->fake_ttl = 0;
        profile->fake_ttl_auto = 1;
    } else if (profile_int_strict(cfg, src->name, "fake_ttl", 0, 10,
                                  0, 255, &profile->fake_ttl) < 0) {
        return -1;
    }
    rv_strlcpy(profile->filter_sni, sizeof(profile->filter_sni),
               profile_str(cfg, src->name, "filter_sni", ""));
    rv_strlcpy(profile->filter_sni_exclude,
               sizeof(profile->filter_sni_exclude),
               profile_str(cfg, src->name, "filter_sni_exclude", ""));
    if (load_list_files(engine, profile,
                        profile_str(cfg, src->name, "lists",
                                    profile_str(cfg, src->name, "hostlist",
                                                profile_str(cfg, src->name,
                                                            "filter_lists", "")))) < 0) {
        return -1;
    }
    if (load_ip_list_files(engine, profile,
                           profile_str(cfg, src->name, "ip_lists",
                                       profile_str(cfg, src->name,
                                                   "filter_ips", ""))) < 0) {
        return -1;
    }
    /* next_on_fail is the scenario spelling; fallback stays as an alias. */
    rv_strlcpy(profile->fallback, sizeof(profile->fallback),
               profile_str(cfg, src->name, "next_on_fail",
                           profile_str(cfg, src->name, "fallback", "")));
    rv_strlcpy(profile->fake_sni, sizeof(profile->fake_sni),
               profile_str(cfg, src->name, "fake_sni", ""));
    rv_strlcpy(profile->seqovl_sni, sizeof(profile->seqovl_sni),
               profile_str(cfg, src->name, "seqovl_sni", ""));
    rv_strlcpy(profile->split_positions, sizeof(profile->split_positions),
               profile_str(cfg, src->name, "split_positions", ""));

    if ((profile->split_sni_mode != 0 || profile->fake_sni[0] != '\0') &&
        (profile->strategy == RV_STRATEGY_QUIC_BLOCK ||
         profile->strategy == RV_STRATEGY_QUIC_FRAGMENT ||
         profile->strategy == RV_STRATEGY_QUIC_CRYPTO_SPLIT)) {
        LOG_ERROR("profile '%s': split_sni/fake_sni require a TCP strategy",
                  src->name);
        return -1;
    }
    /*
     * Make the first emitted segment avoid a complete SNI:
     * before-SNI split needs normal order; after-SNI split needs reverse.
     */
    /*
     * disorder_order = reverse | rotate | custom:2,0,1
     * Gives explicit control over the emission permutation: a stateless DPI
     * that inspects only the first segment can be fed an arbitrary slice, not
     * just the tail (split_reverse) or the head.
     */
    {
        const char *ackd = profile_str(cfg, src->name, "ack_disorder", "");
        {
            const char *fpr = profile_str(cfg, src->name,
                                         "quic_fingerprint_rotate", "false");

            profile->quic_fingerprint_rotate =
                (strcmp(fpr, "true") == 0 || strcmp(fpr, "yes") == 0 ||
                 strcmp(fpr, "on") == 0 || strcmp(fpr, "1") == 0);
            const char *crev = profile_str(cfg, src->name,
                                           "quic_crypto_reverse", "false");

            profile->quic_crypto_reverse =
                (strcmp(crev, "true") == 0 || strcmp(crev, "yes") == 0 ||
                 strcmp(crev, "on") == 0 || strcmp(crev, "1") == 0);
            const char *vnm = profile_str(cfg, src->name, "quic_vn", "off");

            profile->quic_vn = 0;
            if (strcmp(vnm, "decoy") == 0) {
                profile->quic_vn = 1;
            } else if (strcmp(vnm, "only") == 0) {
                profile->quic_vn = 2;
            } else if (strcmp(vnm, "off") != 0 && vnm[0] != '\0') {
                LOG_WARN("profile '%s': quic_vn must be off|decoy|only "
                         "(got '%s')", src->name, vnm);
            }
            const char *rot = profile_str(cfg, src->name,
                                          "quic_dcid_rotate", "false");

            profile->quic_dcid_rotate = (strcmp(rot, "true") == 0 ||
                                         strcmp(rot, "yes") == 0 ||
                                         strcmp(rot, "on") == 0 ||
                                         strcmp(rot, "1") == 0);
        }
        const char *bsq = profile_str(cfg, src->name, "badseq", "");

        profile->ack_mode = 0;
        profile->ack_delta = 1;
        profile->badseq_delta = 0;
        if (strncmp(ackd, "plus", 4) == 0 ||
            strncmp(ackd, "minus", 5) == 0) {
            const char *arg = strchr(ackd, ':') != NULL ? strchr(ackd, ':') + 1
                                                        : "1";
            long v = strtol(arg, NULL, 10);

            profile->ack_mode = ackd[0] == 'p' ? 1 : 2;
            profile->ack_delta = v > 0 ? (unsigned)v : 1u;
        } else if (strcmp(ackd, "alternate") == 0 ||
                   strncmp(ackd, "alternate:", 10) == 0) {
            const char *arg = strchr(ackd, ':') != NULL ? strchr(ackd, ':') + 1
                                                        : "1";
            long v = strtol(arg, NULL, 10);

            profile->ack_mode = 3;
            profile->ack_delta = v > 0 ? (unsigned)v : 1u;
        } else if (ackd[0] != '\0') {
            LOG_WARN("profile '%s': ack_disorder must be "
                     "plus:N|minus:N|alternate[:N] (got '%s')", src->name,
                     ackd);
        }
        if (bsq[0] != '\0') {
            long v = strtol(bsq, NULL, 10);

            profile->badseq_delta = v > 0 ? (unsigned)v : 0;
            if (profile->badseq_delta > 0 && profile->fake_bad_checksum == 0) {
                profile->fake_bad_checksum = 1;
                LOG_INFO("profile '%s': badseq enabled badsum automatically",
                         src->name);
            }
        }
        const char *psh = profile_str(cfg, src->name, "psh_disorder", "");

        profile->psh_mode = 0;
        if (strcmp(psh, "first") == 0) {
            profile->psh_mode = 1;
        } else if (strcmp(psh, "none") == 0) {
            profile->psh_mode = 2;
        } else if (psh[0] != '\0' && strcmp(psh, "false") != 0) {
            LOG_WARN("profile '%s': psh_disorder must be first|none "
                     "(got '%s')", src->name, psh);
        }
    }
    {
        const char *order = profile_str(cfg, src->name, "disorder_order", "");

        profile->split_order_len = 0;
        if (strcmp(order, "reverse") == 0) {
            profile->split_reverse = 1;
        } else if (strcmp(order, "rotate") == 0) {
            int k;

            for (k = 0; k < profile->segments; k++) {
                profile->split_order[k] =
                    (unsigned char)((k + 1) % profile->segments);
            }
            profile->split_order_len = profile->segments;
        } else if (strncmp(order, "custom:", 7) == 0) {
            char list[64];
            char *save = NULL;
            char *tok;
            int k = 0;

            rv_strlcpy(list, sizeof(list), order + 7);
            for (tok = strtok_r(list, ",", &save);
                 tok != NULL && k < 8; tok = strtok_r(NULL, ",", &save)) {
                long v = strtol(rv_trim(tok), NULL, 10);

                if (v < 0) {
                    v = 0;
                }
                profile->split_order[k++] = (unsigned char)v;
            }
            profile->split_order_len = k;
            if (k == 0) {
                LOG_ERROR("profile '%s': disorder_order has no indices",
                          src->name);
                return -1;
            }
            {
                int a;
                int b;

                for (a = 0; a < k; a++) {
                    if ((int)profile->split_order[a] >= profile->segments) {
                        LOG_ERROR("profile '%s': disorder_order index %u is "
                                  "outside 0..%d", src->name,
                                  profile->split_order[a],
                                  profile->segments - 1);
                        return -1;
                    }
                    for (b = a + 1; b < k; b++) {
                        if (profile->split_order[a] == profile->split_order[b]) {
                            LOG_ERROR("profile '%s': disorder_order repeats "
                                      "index %u", src->name,
                                      profile->split_order[a]);
                            return -1;
                        }
                    }
                }
                if (k != profile->segments) {
                    LOG_ERROR("profile '%s': disorder_order has %d indices, "
                              "expected %d (one per segment)", src->name, k,
                              profile->segments);
                    return -1;
                }
            }
        } else if (order[0] != '\0') {
            LOG_WARN("profile '%s': disorder_order must be "
                     "reverse|rotate|custom:i,j,k (got '%s')",
                     src->name, order);
        }
    }

    if (profile->split_sni_mode == 1 && profile->split_reverse) {
        LOG_WARN("profile '%s': split_sni=start with split_reverse would "
                 "send the hostname first; forcing split_reverse=false",
                 src->name);
        profile->split_reverse = 0;
    } else if (profile->split_sni_mode == 3 && !profile->split_reverse) {
        LOG_WARN("profile '%s': split_sni=end with normal order would send "
                 "the full SNI first; forcing split_reverse=true", src->name);
        profile->split_reverse = 1;
    }
    if (profile->strategy == RV_STRATEGY_QUIC_FRAGMENT) {
        if (profile->frag_pos % 8 != 0) {
            LOG_ERROR("profile '%s': frag_pos must be a multiple of 8",
                      src->name);
            return -1;
        }
        if (profile->frag_count != 2) {
            LOG_ERROR("profile '%s': only frag_count=2 is implemented",
                      src->name);
            return -1;
        }
    }
    if (profile->frag_size % 8 != 0) {
        LOG_ERROR("profile '%s': frag_size must be a multiple of 8",
                  src->name);
        return -1;
    }
    if (profile->strategy == RV_STRATEGY_TLS_IP_FRAGMENT &&
        profile->frag_size < 24) {
        LOG_ERROR("profile '%s': tls_ip_fragment needs frag_size >= 24",
                  src->name);
        return -1;
    }

    if (profile->split_pos < 0 || profile->split_pos > 65535 ||
        profile->seqovl < 0 || profile->seqovl > 65535) {
        LOG_ERROR("profile '%s': split_pos/seqovl out of range", src->name);
        return -1;
    }
    if (profile->segments < 2 || profile->segments > RV_MAX_SEGMENTS) {
        LOG_ERROR("profile '%s': segments must be in [2, %d]",
                  src->name, RV_MAX_SEGMENTS);
        return -1;
    }
    if (profile->fake_count < 1 ||
        profile->fake_count > RV_MAX_FAKE_COUNT) {
        LOG_ERROR("profile '%s': fake_count must be in [1, %d]",
                  src->name, RV_MAX_FAKE_COUNT);
        return -1;
    }
    if (profile->session_freeze_after < 0 ||
        profile->session_freeze_after > 1000000) {
        LOG_ERROR("profile '%s': session_freeze_after out of range",
                  src->name);
        return -1;
    }
    if (profile->fake_ttl < 0 || profile->fake_ttl > 255) {
        LOG_ERROR("profile '%s': fake_ttl must be in [0, 255]", src->name);
        return -1;
    }
    if ((profile->strategy == RV_STRATEGY_MULTISPLIT ||
         profile->strategy == RV_STRATEGY_FAKEDSPLIT ||
         profile->strategy == RV_STRATEGY_TLS_IP_FRAGMENT) &&
        profile->proto != IPPROTO_TCP) {
        LOG_ERROR("profile '%s': %s requires filter_proto=tcp",
                  src->name, strategy_name);
        return -1;
    }
    if ((profile->strategy == RV_STRATEGY_FAKE_SESSION ||
         profile->strategy == RV_STRATEGY_FAKE_QUIC_INITIAL ||
         profile->strategy == RV_STRATEGY_QUIC_BLOCK ||
         profile->strategy == RV_STRATEGY_QUIC_FRAGMENT ||
         profile->strategy == RV_STRATEGY_QUIC_CRYPTO_SPLIT) &&
        profile->proto != IPPROTO_UDP) {
        LOG_ERROR("profile '%s': %s requires filter_proto=udp",
                  src->name, strategy_name);
        return -1;
    }
    if ((profile->strategy == RV_STRATEGY_MULTISPLIT ||
         profile->strategy == RV_STRATEGY_FAKEDSPLIT ||
         profile->strategy == RV_STRATEGY_TLS_IP_FRAGMENT) &&
        profile->proto == IPPROTO_UDP) {
        LOG_ERROR("profile '%s': %s requires a TCP profile",
                  src->name, strategy_name);
        return -1;
    }

    {
        const char *blob = profile_str(cfg, src->name, "fake_blob", "");
        const char *legacy = profile_str(cfg, src->name, "fake_payload", "");

        if (blob[0] == '\0' && legacy[0] != '\0' &&
            (strcasecmp(legacy, "tls") == 0 ||
             strcasecmp(legacy, "http") == 0 ||
             strcasecmp(legacy, "random") == 0 ||
             strcasecmp(legacy, "zero") == 0)) {
            /* Legacy key reused as a payload type: nothing to load. */
            if (parse_payload_kind(legacy, &profile->fake_payload_kind) < 0) {
                LOG_ERROR("profile '%s': invalid fake_payload '%s'",
                          src->name, legacy);
                return -1;
            }
            legacy = "";
        }
        {
            char resolved[RV_MAX_PATH];
            const char *want = blob[0] != '\0' ? blob : legacy;
            const char *path = resolve_blob_path(engine, want, resolved,
                                                 sizeof(resolved));

            load_fake_payload(engine, profile, path);
        }
    }
    if (profile->udp_fake_blob[0] != '\0' ||
        profile->udp_fake2_blob[0] != '\0') {
        load_udp_fake(engine, profile);
    }
    if (profile->fake_payload == NULL || profile->fake_payload_len == 0) {
        LOG_ERROR("profile '%s': cannot create fake payload", src->name);
        return -1;
    }
    /*
     * A fake with a different payload and the same sequence number can be
     * accepted by the real server as valid stream data.  Move it outside the
     * receive window unless the user explicitly chose a bad checksum.
     */
    if (profile->proto == IPPROTO_TCP &&
        (profile->fake_sni[0] != '\0' || profile->fake_payload_from_file ||
         profile->fake_payload_kind != RV_FAKE_PAYLOAD_AUTO ||
         profile->fake_sni_rotate) &&
        profile->fake_seq_offset == 0 && !profile->fake_bad_checksum) {
        profile->fake_seq_offset = -10000;
        LOG_INFO("profile '%s': fake payload differs from the real stream; "
                 "using fake_seq_offset=-10000 to keep it out of the TCP "
                 "window", profile->name);
    }

    LOG_INFO("profile '%s': strategy=%s proto=%s ports=%zu l7=0x%x "
             "split=%d seqovl=%d segments=%d split_sni=%d "
             "split_reverse=%d split_all=%d split_extra_one=%d "
             "desync_data=%d fakes=%d freeze=%d replace_original=%d "
             "fake_ttl=%d fake_badsum=%d fake_md5sig=%d fake_seqoff=%d "
             "wssize=%d",
             profile->name, strategy_name,
             profile->proto == IPPROTO_TCP ? "tcp" :
             (profile->proto == IPPROTO_UDP ? "udp" : "any"),
             profile->port_count, profile->l7_mask, profile->split_pos,
             profile->seqovl, profile->segments, profile->split_sni_mode,
             profile->split_reverse, profile->split_all,
             profile->split_extra_one, profile->desync_data_packets,
             profile->fake_count, profile->session_freeze_after,
             profile->replace_original,
             profile->fake_ttl, profile->fake_bad_checksum,
             profile->fake_md5sig, profile->fake_seq_offset,
             profile->wssize);
    LOG_INFO("profile '%s': policy stage=%d timeout_ms=%d on_verified=%s "
             "on_rst=%s on_timeout=%s next_on_fail=%s",
             profile->name, profile->stage, profile->timeout_ms,
             profile->on_verified_capture ? "capture" : "bypass",
             terminal_name(profile->on_rst),
             terminal_name(profile->on_timeout),
             profile->fallback[0] != '\0' ? profile->fallback : "-");
    return 1;
}

static int resolve_pipeline_steps(rv_engine *engine, const rv_config *cfg)
{
    size_t i;

    for (i = 0; i < engine->profile_count; i++) {
        engine->profiles[i].is_step = 0;
    }
    for (i = 0; i < cfg->profile_count; i++) {
        const rv_profile *src = &cfg->profiles[i];
        rv_compiled_profile *prof = find_profile_by_name(engine, src->name);
        size_t j;
        size_t n = 0;

        if (prof == NULL) {
            continue;
        }
        prof->step_count = 0;
        for (j = 0; j < src->kv_count; j++) {
            rv_compiled_profile *target;
            size_t k;

            if (strncmp(src->kv[j].key, "step", 4) != 0) {
                continue;
            }
            target = find_profile_by_name(engine, src->kv[j].value);
            if (target == NULL) {
                LOG_ERROR("pipeline '%s': unknown step '%s'", src->name,
                          src->kv[j].value);
                return -1;
            }
            for (k = 0; k < engine->profile_count; k++) {
                if (target == &engine->profiles[k] && n < RV_MAX_STEPS) {
                    prof->step_idx[n++] = (int)k;
                    engine->profiles[k].is_step = 1;
                }
            }
        }
        if (n > 0) {
            prof->step_count = n;
            LOG_INFO("pipeline '%s': %zu step(s)", prof->name, n);
        }
    }
    return 0;
}

static int compile_routes(rv_engine *engine, const rv_config *cfg)
{
    size_t i;

    free(engine->routes);
    engine->routes = NULL;
    engine->route_count = 0;
    engine->default_route_profile = NULL;

    if (cfg->route_count > 0) {
        engine->routes = calloc(cfg->route_count, sizeof(*engine->routes));
        if (engine->routes == NULL) {
            return -1;
        }
        for (i = 0; i < cfg->route_count; i++) {
            const rv_route *src = &cfg->routes[i];
            rv_compiled_profile *profile =
                find_profile_by_name(engine, src->profile);

            if (profile == NULL) {
                LOG_WARN("route '%s': unknown profile '%s', ignored",
                         src->name, src->profile);
                continue;
            }
            rv_strlcpy(engine->routes[engine->route_count].sni,
                       sizeof(engine->routes[engine->route_count].sni),
                       src->sni);
            engine->routes[engine->route_count].profile = profile;
            engine->route_count++;
            LOG_INFO("route: %s -> %s", src->sni, src->profile);
        }
    }
    if (cfg->global.default_profile[0] != '\0') {
        engine->default_route_profile =
            find_profile_by_name(engine, cfg->global.default_profile);
        if (engine->default_route_profile == NULL) {
            LOG_WARN("default_profile '%s' does not exist; ignored",
                     cfg->global.default_profile);
        } else {
            LOG_INFO("route: default -> %s", cfg->global.default_profile);
        }
    }
    return 0;
}

/*
 * Named blobs: "fake_blob = zero4" resolves to etc/blobs/zero4.bin (checked
 * next to the config and one level up), so configs no longer need absolute
 * paths or grab-hello by hand.  An explicit path is used as-is.
 */
static const char *resolve_blob_path(rv_engine *engine, const char *value,
                                     char *buf, size_t bufsz)
{
    static const char *suffixes[] = { "%s/%s.bin", "%s/../blobs/%s.bin",
                                      "%s/blobs/%s.bin", "%s/../blobs/%s" };
    size_t i;

    if (value == NULL || *value == '\0' || strchr(value, '/') != NULL) {
        return value;
    }
    if (engine->base_dir[0] != '\0') {
        for (i = 0; i < sizeof(suffixes) / sizeof(suffixes[0]); i++) {
            int n;

            if (i == 0) {
                n = snprintf(buf, bufsz, "%s/%s.bin", engine->base_dir,
                             value);
            } else {
                n = snprintf(buf, bufsz, suffixes[i], engine->base_dir, value);
            }
            if (n > 0 && (size_t)n < bufsz && access(buf, R_OK) == 0) {
                /*
                 * load_fake_payload() prepends engine->base_dir to every
                 * relative path, so a relative candidate such as
                 * "etc/presets/../blobs/google_ch.bin" would be resolved
                 * twice and never open.  Hand it an absolute path; if
                 * realpath() fails (e.g. race), keep the relative candidate.
                 */
                char *abs = realpath(buf, NULL);

                if (abs != NULL) {
                    size_t abs_len = strlen(abs);

                    if (abs_len < bufsz) {
                        memcpy(buf, abs, abs_len + 1);
                    }
                    free(abs);
                }
                LOG_DEBUG("blob '%s' -> %s", value, buf);
                return buf;
            }
        }
    }
    return value;
}

int compile_profiles(rv_engine *engine, const rv_config *cfg,
                            rv_compiled_profile **out, size_t *out_count)
{
    rv_compiled_profile *profiles;
    size_t capacity;
    size_t i;
    size_t count = 0;

    capacity = cfg->profile_count > 0 ? cfg->profile_count : 1;
    profiles = calloc(capacity, sizeof(*profiles));
    if (profiles == NULL) {
        return -1;
    }
    for (i = 0; i < cfg->profile_count; i++) {
        int rc = compile_one_profile(engine, cfg, &cfg->profiles[i],
                                     &profiles[count]);
        if (rc < 0) {
            free_profile_payloads(profiles, count + 1);
            free(profiles);
            return -1;
        }
        if (rc > 0) {
            count++;
        }
    }
    /*
     * Resolve the explicit stage chain once: the packet path must never look
     * profiles up by name.
     */
    for (i = 0; i < count; i++) {
        size_t j;

        profiles[i].fallback_index = -1;
        if (profiles[i].fallback[0] == '\0') {
            continue;
        }
        for (j = 0; j < count; j++) {
            if (strcmp(profiles[j].name, profiles[i].fallback) == 0) {
                profiles[i].fallback_index = (int)j;
                break;
            }
        }
        if (profiles[i].fallback_index < 0) {
            /* Common when a stage is disabled for a test run via --profile. */
            LOG_INFO("profile '%s': next_on_fail '%s' is not enabled; "
                     "stage ordering will be used instead",
                     profiles[i].name, profiles[i].fallback);
        }
    }
    if (count == 0) {
        LOG_WARN("no enabled strategy profiles; only packet logging and "
                 "loop suppression are active");
    }
    *out = profiles;
    *out_count = count;
    return 0;
}

rv_engine *engine_create_common(const rv_config *cfg,
                                       const char *ifname,
                                       const char *base_dir,
                                       int open_sender,
                                       char *err, size_t errlen)
{
    rv_engine *engine;
    rv_compiled_profile *profiles = NULL;
    size_t profile_count = 0;
    size_t i;

    if (err != NULL && errlen > 0) {
        err[0] = '\0';
    }
    if (cfg == NULL || (open_sender && ifname == NULL)) {
        (void)snprintf(err, errlen, "invalid engine arguments");
        return NULL;
    }

    engine = calloc(1, sizeof(*engine));
    if (engine == NULL) {
        (void)snprintf(err, errlen, "out of memory");
        return NULL;
    }
    engine->cfg = cfg;
    hostlist_cache_open(engine);
    /* TC egress suppresses the original before userspace sees it. */
    engine->redirect_original = 1;
    rv_strlcpy(engine->base_dir, sizeof(engine->base_dir),
               base_dir != NULL ? base_dir : "");

    if (compile_profiles(engine, cfg, &profiles, &profile_count) < 0) {
        (void)snprintf(err, errlen, "cannot compile strategy profiles");
        rv_engine_destroy(engine);
        return NULL;
    }
    engine->profiles = profiles;
    engine->profile_count = profile_count;
    if (resolve_pipeline_steps(engine, cfg) < 0) {
        (void)snprintf(err, errlen, "cannot resolve pipeline steps");
        rv_engine_destroy(engine);
        return NULL;
    }
    if (compile_routes(engine, cfg) < 0) {
        (void)snprintf(err, errlen, "cannot build [route] table");
        rv_engine_destroy(engine);
        return NULL;
    }
    (void)sni_cache_load(engine);

    if (open_sender) {
        engine->sender = rv_sender_create(ifname, cfg->global.tx_mark,
                                          err, errlen);
        if (engine->sender == NULL) {
            rv_engine_destroy(engine);
            return NULL;
        }
    }
    engine->tracker = rv_tracker_create(cfg->tracking.max_entries,
                                        cfg->tracking.tcp_timeout,
                                        cfg->tracking.udp_timeout);
    if (engine->tracker == NULL) {
        (void)snprintf(err, errlen, "cannot create connection tracker");
        rv_engine_destroy(engine);
        return NULL;
    }

    for (i = 0; i < RV_MAX_TX_BATCH; i++) {
        engine->tx_bufs[i] = malloc(RV_MAX_FRAME);
        if (engine->tx_bufs[i] == NULL) {
            (void)snprintf(err, errlen, "out of memory");
            rv_engine_destroy(engine);
            return NULL;
        }
    }

    LOG_INFO("strategies: %zu profile(s), %zu TX buffers, tracker "
             "max_entries=%d%s", profile_count, (size_t)RV_MAX_TX_BATCH,
             cfg->tracking.max_entries, open_sender ? "" : " (offline)");
    return engine;
}

rv_engine *rv_engine_create(const rv_config *cfg, const char *ifname,
                            const char *base_dir, char *err, size_t errlen)
{
    return engine_create_common(cfg, ifname, base_dir, 1, err, errlen);
}

rv_engine *rv_engine_create_offline(const rv_config *cfg,
                                    const char *base_dir,
                                    char *err, size_t errlen)
{
    return engine_create_common(cfg, NULL, base_dir, 0, err, errlen);
}

int rv_engine_reload(rv_engine *engine, const rv_config *cfg,
                     char *err, size_t errlen)
{
    rv_compiled_profile *profiles = NULL;
    size_t profile_count = 0;

    if (engine == NULL || cfg == NULL) {
        (void)snprintf(err, errlen, "invalid engine reload arguments");
        return -1;
    }
    if (compile_profiles(engine, cfg, &profiles, &profile_count) < 0) {
        (void)snprintf(err, errlen, "cannot compile strategy profiles");
        return -1;
    }

    free_profile_payloads(engine->profiles, engine->profile_count);
    free(engine->routes);
    free(engine->profiles);
    engine->profiles = profiles;
    engine->profile_count = profile_count;
    engine->cfg = cfg;
    hostlist_cache_open(engine);
    engine->redirect_original = 1;
    engine->sni_cache_count = 0;
    memset(engine->sni_cache, 0, sizeof(engine->sni_cache));
    engine->auto_ttl_hop = 0;
    (void)sni_cache_load(engine);
    rv_tracker_clear(engine->tracker);
    engine->timers_armed = 0;
    LOG_INFO("strategies: reloaded %zu profile(s)", profile_count);
    return 0;
}

void rv_engine_destroy(rv_engine *engine)
{
    /* Creation can fail before any field is set; the caller still destroys. */
    if (engine == NULL) {
        return;
    }
    if (engine->cfg != NULL && engine->cfg->global.sni_cache_file[0] != '\0') {
        char fpath[RV_MAX_PATH];
        if (snprintf(fpath, sizeof(fpath), "%s.fake_sni",
                     engine->cfg->global.sni_cache_file) > 0) {
            (void)rv_fake_sni_state_save(fpath);
        }
    }
    size_t i;

    sni_cache_save(engine);
    free_profile_payloads(engine->profiles, engine->profile_count);
    free(engine->profiles);
    for (i = 0; i < RV_MAX_TX_BATCH; i++) {
        free(engine->tx_bufs[i]);
    }
    rv_tracker_destroy(engine->tracker);
    rv_sender_destroy(engine->sender);
    rv_hostlist_cache_free(&engine->hostlist);
    free(engine);
}

int tx_add_l3(rv_engine *engine,
                     const uint8_t *l3, size_t l3_len)
{
    uint8_t *buf;

    if (engine->tx_count >= RV_MAX_TX_BATCH || l3 == NULL ||
        l3_len > RV_MAX_FRAME) {
        return -1;
    }
    buf = engine->tx_bufs[engine->tx_count];
    memcpy(buf, l3, l3_len);
    engine->tx_frames[engine->tx_count].data = buf;
    engine->tx_frames[engine->tx_count].len = l3_len;
    engine->tx_count++;
    return 0;
}

int tx_add_tcp(rv_engine *engine, const uint8_t *orig,
                      size_t orig_len, const rv_packet *pkt,
                      uint32_t seq, uint32_t ack, uint8_t flags,
                      const uint8_t *payload, size_t payload_len,
                      uint8_t ttl_override)
{
    size_t l3_len;
    uint8_t *buf;

    if (engine->tx_count >= RV_MAX_TX_BATCH) {
        return -1;
    }
    buf = engine->tx_bufs[engine->tx_count];
    if (rv_build_tcp_l3(orig, orig_len, pkt, seq, ack, flags,
                        payload, payload_len, ttl_override,
                        buf, RV_MAX_FRAME, &l3_len) < 0) {
        return -1;
    }
    if (engine->tx_window != 0) {
        if (rv_tcp_set_window(buf, l3_len, pkt, engine->tx_window) < 0) {
            return -1;
        }
    }
    engine->tx_frames[engine->tx_count].data = buf;
    engine->tx_frames[engine->tx_count].len = l3_len;
    engine->tx_count++;
    return 0;
}

int tx_add_udp(rv_engine *engine, const uint8_t *orig,
                      size_t orig_len, const rv_packet *pkt,
                      const uint8_t *payload, size_t payload_len,
                      uint8_t ttl_override)
{
    size_t l3_len;
    uint8_t *buf;

    if (engine->tx_count >= RV_MAX_TX_BATCH) {
        return -1;
    }
    buf = engine->tx_bufs[engine->tx_count];
    if (rv_build_udp_l3(orig, orig_len, pkt, payload, payload_len,
                        ttl_override, buf, RV_MAX_FRAME, &l3_len) < 0) {
        return -1;
    }
    engine->tx_frames[engine->tx_count].data = buf;
    engine->tx_frames[engine->tx_count].len = l3_len;
    engine->tx_count++;
    return 0;
}

int tx_flush(rv_engine *engine)
{
    size_t count = engine->tx_count;
    int sent;

    if (count == 0) {
        return 0;
    }
    if (engine->sender == NULL) {
        engine->stats.injected_frames += (uint64_t)count;
        engine->tx_count = 0;
        return 0;
    }
    if (engine->tx_jitter_us > 0 && count > 1) {
        size_t i;
        int total = 0;

        for (i = 0; i < count; i++) {
            struct timespec ts;
            int one;

            one = rv_sender_send_batch(engine->sender,
                                       &engine->tx_frames[i], 1);
            if (one < 0) {
                break;
            }
            total += one;
            if (i + 1 < count) {
                ts.tv_sec = 0;
                ts.tv_nsec = (long)engine->tx_jitter_us * 1000L;
                nanosleep(&ts, NULL);
            }
        }
        engine->stats.injected_frames += (uint64_t)total;
        if ((size_t)total != count) {
            engine->stats.send_errors++;
        }
        engine->tx_count = 0;
        return (size_t)total == count ? 0 : -1;
    }
    sent = rv_sender_send_batch(engine->sender, engine->tx_frames, count);
    if (sent < 0) {
        engine->stats.send_errors++;
        LOG_ERROR("strategy send failed: %s", strerror(errno));
        engine->tx_count = 0;
        return -1;
    }
    engine->stats.injected_frames += (uint64_t)sent;
    if ((size_t)sent < count) {
        engine->stats.send_errors++;
        LOG_WARN("strategy send: %d of %zu frames accepted", sent, count);
    }
    LOG_DEBUG("strategy send: %d/%zu frames", sent, count);
    engine->tx_count = 0;
    return (size_t)sent == count ? 0 : -1;
}

int port_match(const rv_compiled_profile *profile, uint16_t port)
{
    size_t i;

    if (profile->port_count == 0) {
        return 1;
    }
    for (i = 0; i < profile->port_count; i++) {
        if (port >= profile->ports[i].lo && port <= profile->ports[i].hi) {
            return 1;
        }
    }
    return 0;
}

int glob_match_ci(const char *pattern, const char *text)
{
    while (*pattern != '\0') {
        if (*pattern == '*') {
            while (*pattern == '*') {
                pattern++;
            }
            if (*pattern == '\0') {
                return 1;
            }
            while (*text != '\0') {
                if (glob_match_ci(pattern, text)) {
                    return 1;
                }
                text++;
            }
            return 0;
        }
        if (*pattern == '?') {
            if (*text == '\0') {
                return 0;
            }
            pattern++;
            text++;
            continue;
        }
        if (*text == '\0' ||
            tolower((unsigned char)*pattern) !=
                tolower((unsigned char)*text)) {
            return 0;
        }
        pattern++;
        text++;
    }
    return *text == '\0';
}

int sni_token_matches(const char *token, const char *sni)
{
    size_t token_len;
    size_t sni_len;

    if (token == NULL || sni == NULL || *token == '\0' || *sni == '\0') {
        return 0;
    }
    if (strchr(token, '*') != NULL || strchr(token, '?') != NULL) {
        return glob_match_ci(token, sni);
    }
    token_len = strlen(token);
    sni_len = strlen(sni);
    if (token_len == sni_len && strcasecmp(token, sni) == 0) {
        return 1;
    }
    if (sni_len > token_len &&
        sni[sni_len - token_len - 1] == '.' &&
        strcasecmp(sni + sni_len - token_len, token) == 0) {
        return 1;
    }
    return 0;
}

int sni_list_matches(const char *list, const char *sni)
{
    char buf[RV_MAX_FILTER_SNI];
    char *save = NULL;
    char *token;

    if (list == NULL || *list == '\0' || sni == NULL || *sni == '\0') {
        return 0;
    }
    rv_strlcpy(buf, sizeof(buf), list);
    for (token = strtok_r(buf, ",", &save); token != NULL;
         token = strtok_r(NULL, ",", &save)) {
        token = rv_trim(token);
        if (sni_token_matches(token, sni)) {
            return 1;
        }
    }
    return 0;
}

int sni_patterns_match(const rv_compiled_profile *profile,
                              const char *sni)
{
    size_t i;

    if (profile->list_pattern_count == 0 || sni == NULL || *sni == '\0') {
        return 0;
    }
    for (i = 0; i < profile->list_pattern_count; i++) {
        if (sni_token_matches(profile->list_patterns[i], sni)) {
            return 1;
        }
    }
    return 0;
}

int profile_matches(const rv_compiled_profile *profile,
                           const rv_packet *pkt, unsigned l7,
                           const char *sni)
{
    if (profile->is_step) {
        /* Pipeline steps run in order under their pipeline, never on their
         * own: otherwise a step profile would also match and shadow it. */
        return 0;
    }
    if (profile->proto != 0 && profile->proto != pkt->proto) {
        return 0;
    }
    if (!port_match(profile, pkt->dport)) {
        return 0;
    }
    if (profile->ip_range_count > 0 &&
        !ip_ranges_match(profile, pkt->family, pkt->dst)) {
        return 0;
    }
    if (profile->filter_sni[0] != '\0' || profile->list_pattern_count > 0) {
        int matched = 0;

        if (sni == NULL || *sni == '\0') {
            return 0;
        }
        if (profile->filter_sni[0] != '\0' &&
            sni_list_matches(profile->filter_sni, sni)) {
            matched = 1;
        }
        if (profile->list_pattern_count > 0 &&
            sni_patterns_match(profile, sni)) {
            matched = 1;
        }
        if (!matched) {
            return 0;
        }
    }
    if (profile->filter_sni_exclude[0] != '\0' && sni != NULL &&
        sni_list_matches(profile->filter_sni_exclude, sni)) {
        return 0;
    }
    if (!profile->l7_any) {
        if ((profile->l7_mask & RV_L7_QUIC_INITIAL) != 0) {
            if ((l7 & RV_L7_QUIC_INITIAL) == 0) {
                return 0;
            }
        } else if ((l7 & profile->l7_mask) == 0) {
            return 0;
        }
    }
    return 1;
}

int profile_score(const rv_compiled_profile *profile,
                         const rv_packet *pkt, unsigned l7,
                         const char *sni)
{
    int score = profile->priority * 1000;

    if ((profile->filter_sni[0] != '\0' || profile->list_pattern_count > 0) &&
        sni != NULL && *sni != '\0') {
        score += 100;
    }
    if (profile->ip_range_count > 0 &&
        ip_ranges_match(profile, pkt->family, pkt->dst)) {
        score += 100;
    }
    if (!profile->l7_any && (l7 & profile->l7_mask) != 0) {
        score += 50;
    }
    if (profile->proto != 0) {
        score += 10;
    }
    if (profile->port_count > 0) {
        score += 5;
    }
    (void)pkt;
    return score;
}

rv_sni_cache_entry *sni_cache_find(rv_engine *engine,
                                          const char *sni, int create)
{
    size_t i;

    if (sni == NULL || *sni == '\0') {
        return NULL;
    }
    for (i = 0; i < engine->sni_cache_count; i++) {
        if (strcasecmp(engine->sni_cache[i].sni, sni) == 0) {
            return &engine->sni_cache[i];
        }
    }
    if (!create || engine->sni_cache_count >= RV_SNI_CACHE_MAX) {
        return NULL;
    }
    i = engine->sni_cache_count++;
    memset(&engine->sni_cache[i], 0, sizeof(engine->sni_cache[i]));
    rv_strlcpy(engine->sni_cache[i].sni,
               sizeof(engine->sni_cache[i].sni), sni);
    engine->sni_cache[i].verified_profile = -1;
    return &engine->sni_cache[i];
}

rv_compiled_profile *find_profile(rv_engine *engine,
                                         const rv_packet *pkt,
                                         const rv_tracker_view *view,
                                         unsigned l7, const char *sni)
{
    /*
     * Auto hostlist: a domain learned from failed handshakes is routed to the
     * profile named by [global] auto_hostlist_profile.  Checked before the
     * static rules because such a profile carries no lists of its own; manual
     * profiles still win when they match, since they are returned first below
     * only when the learned set does not contain this SNI.
     */
    if (engine != NULL && engine->cfg != NULL &&
        engine->cfg->global.auto_hostlist &&
        engine->cfg->global.auto_hostlist_profile[0] != '\0' &&
        sni != NULL && *sni != '\0' &&
        rv_hostlist_cache_contains(&engine->hostlist, sni)) {
        rv_compiled_profile *learned =
            find_profile_by_name(engine,
                                 engine->cfg->global.auto_hostlist_profile);

        if (learned != NULL && profile_matches(learned, pkt, l7, sni)) {
            LOG_DEBUG("auto hostlist: sni=%s -> profile=%s", sni,
                      learned->name);
            return learned;
        }
    }

    /*
     * Static [route.*] rules win over everything: if the user wrote
     * "sni = X -> profile Y", no scoring or learned entry may override it.
     */
    if (sni != NULL && *sni != '\0') {
        size_t r;

        for (r = 0; r < engine->route_count; r++) {
            if (sni_list_matches(engine->routes[r].sni, sni) &&
                profile_matches(engine->routes[r].profile, pkt, l7, sni)) {
                LOG_DEBUG("route: sni=%s -> profile=%s", sni,
                          engine->routes[r].profile->name);
                return engine->routes[r].profile;
            }
        }
        if (engine->default_route_profile != NULL &&
            profile_matches(engine->default_route_profile, pkt, l7, sni)) {
            return engine->default_route_profile;
        }
    }

    rv_compiled_profile *best = NULL;
    rv_sni_cache_entry *cache = sni_cache_find(engine, sni, 0);
    uint64_t failed = view != NULL ? view->failed_profiles : 0;
    int best_score = 0;
    size_t i;

    if (cache != NULL) {
        failed |= cache->failed_profiles;
        if (cache->verified_profile >= 0 &&
            (size_t)cache->verified_profile < engine->profile_count) {
            rv_compiled_profile *verified =
                &engine->profiles[cache->verified_profile];
            /*
             * The cache is advisory.  A broad "all TLS" profile must not
             * permanently shadow a more specific SNI/list profile after a
             * previous run happened to verify the broad one.
             */
            if ((failed & (1ULL << cache->verified_profile)) == 0 &&
                profile_matches(verified, pkt, l7, sni) &&
                (verified->filter_sni[0] != '\0' ||
                 verified->list_pattern_count > 0)) {
                int cached_score = profile_score(verified, pkt, l7, sni);
                int better = 0;

                /*
                 * A stale cache entry must not shadow a newly configured,
                 * more specific profile (for example googlevideo_tls after
                 * youtube_tls was verified during an earlier run).
                 */
                for (i = 0; i < engine->profile_count; i++) {
                    rv_compiled_profile *candidate = &engine->profiles[i];

                    if (i == (size_t)cache->verified_profile ||
                        (failed & (1ULL << i)) != 0 ||
                        !profile_matches(candidate, pkt, l7, sni)) {
                        continue;
                    }
                    if (profile_score(candidate, pkt, l7, sni) >
                        cached_score) {
                        better = 1;
                        break;
                    }
                }
                if (!better) {
                    return verified;
                }
            }
        }
    }
    if (view != NULL && view->profile_index >= 0 &&
        (size_t)view->profile_index < engine->profile_count &&
        (failed & (1ULL << view->profile_index)) == 0) {
        rv_compiled_profile *locked =
            &engine->profiles[view->profile_index];
        if (profile_matches(locked, pkt, l7, sni)) {
            return locked;
        }
    }
    for (i = 0; i < engine->profile_count; i++) {
        rv_compiled_profile *profile = &engine->profiles[i];
        int score;

        if ((failed & (1ULL << i)) != 0 ||
            !profile_matches(profile, pkt, l7, sni)) {
            continue;
        }
        score = profile_score(profile, pkt, l7, sni);
        if (best == NULL || score > best_score) {
            best = profile;
            best_score = score;
        }
    }
    return best;
}

rv_compiled_profile *find_profile_by_name(rv_engine *engine,
                                                 const char *name)
{
    size_t i;

    if (name == NULL || *name == '\0') {
        return NULL;
    }
    for (i = 0; i < engine->profile_count; i++) {
        if (strcmp(engine->profiles[i].name, name) == 0) {
            return &engine->profiles[i];
        }
    }
    return NULL;
}

int json_string_field(const char *line, const char *field,
                             char *out, size_t outsz)
{
    char needle[64];
    const char *p;
    const char *end;

    snprintf(needle, sizeof(needle), "\"%s\":\"", field);
    p = strstr(line, needle);
    if (p == NULL) {
        return -1;
    }
    p += strlen(needle);
    end = strchr(p, '"');
    if (end == NULL || (size_t)(end - p) >= outsz) {
        return -1;
    }
    memcpy(out, p, (size_t)(end - p));
    out[end - p] = '\0';
    return 0;
}

int sni_cache_load(rv_engine *engine)
{
    const char *path;
    FILE *fp;
    char line[1024];

    if (engine == NULL || engine->cfg == NULL ||
        engine->cfg->global.sni_cache_file[0] == '\0') {
        return 0;
    }
    path = engine->cfg->global.sni_cache_file;
    fp = fopen(path, "r");
    if (fp == NULL) {
        return 0;
    }
    while (fgets(line, sizeof(line), fp) != NULL) {
        char sni[RV_TLS_SNI_MAX];
        char profile[RV_MAX_NAME];
        char *ttl_text;
        rv_compiled_profile *found;
        rv_sni_cache_entry *cache;
        unsigned ttl = 0;

        if (json_string_field(line, "sni", sni, sizeof(sni)) < 0 ||
            json_string_field(line, "profile", profile,
                              sizeof(profile)) < 0) {
            continue;
        }
        ttl_text = strstr(line, "\"ttl\":");
        if (ttl_text != NULL) {
            ttl = (unsigned)strtoul(ttl_text + 6, NULL, 10);
        }
        found = find_profile_by_name(engine, profile);
        if (found == NULL) {
            continue;
        }
        cache = sni_cache_find(engine, sni, 1);
        if (cache == NULL) {
            continue;
        }
        cache->verified_profile = (int)(found - engine->profiles);
        rv_strlcpy(cache->verified_name, sizeof(cache->verified_name),
                   profile);
        cache->ttl = ttl;
        cache->updated = time(NULL);
        if (ttl > engine->auto_ttl_hop) {
            engine->auto_ttl_hop = ttl;
        }
    }
    fclose(fp);
    LOG_INFO("sni-cache: loaded %zu verified strategy entr%s from %s",
             engine->sni_cache_count,
             engine->sni_cache_count == 1 ? "y" : "ies", path);
    return 0;
}

void sni_cache_save(rv_engine *engine)
{
    const char *path;
    char tmp[RV_MAX_PATH + 8];
    char dir[RV_MAX_PATH];
    char *slash;
    FILE *fp;
    size_t i;
    int first = 1;

    if (engine == NULL || engine->cfg == NULL ||
        engine->cfg->global.sni_cache_file[0] == '\0') {
        return;
    }
    path = engine->cfg->global.sni_cache_file;
    rv_strlcpy(tmp, sizeof(tmp), path);
    if (strlen(tmp) + 4 >= sizeof(tmp)) {
        return;
    }
    strcat(tmp, ".tmp");
    rv_strlcpy(dir, sizeof(dir), path);
    slash = strrchr(dir, '/');
    if (slash != NULL && slash != dir) {
        *slash = '\0';
        (void)mkdir(dir, 0755);
    }
    fp = fopen(tmp, "w");
    if (fp == NULL) {
        LOG_WARN("sni-cache: cannot write %s: %s", tmp, strerror(errno));
        return;
    }
    if (fprintf(fp, "{\"version\":1,\"entries\":[\n") < 0) {
        fclose(fp);
        unlink(tmp);
        return;
    }
    for (i = 0; i < engine->sni_cache_count; i++) {
        rv_sni_cache_entry *entry = &engine->sni_cache[i];

        if (entry->verified_name[0] == '\0') {
            continue;
        }
        if (!first && fprintf(fp, ",\n") < 0) {
            break;
        }
        first = 0;
        if (fprintf(fp, "{\"sni\":\"%s\",\"profile\":\"%s\",\"ttl\":%u}",
                    entry->sni, entry->verified_name, entry->ttl) < 0) {
            break;
        }
    }
    if (fprintf(fp, "\n]}\n") < 0 || fclose(fp) != 0 ||
        rename(tmp, path) != 0) {
        unlink(tmp);
        LOG_WARN("sni-cache: cannot atomically replace %s: %s", path,
                 strerror(errno));
        return;
    }
    LOG_DEBUG("sni-cache: saved %zu entries to %s",
              engine->sni_cache_count, path);
    engine->sni_cache_saved_at = time(NULL);
    engine->sni_cache_dirty = 0;
}

/*
 * Writing the whole cache file on every ServerHello is unnecessary: a busy
 * page produces dozens of handshakes per second.  Mark the cache dirty and
 * flush at most once per RV_SNI_CACHE_SAVE_INTERVAL seconds; destroy/reload
 * still force a save.
 */
#define RV_SNI_CACHE_SAVE_INTERVAL 5

void sni_cache_flush_if_due(rv_engine *engine, time_t now)
{
    if (engine == NULL || !engine->sni_cache_dirty) {
        return;
    }
    if (engine->sni_cache_saved_at != 0 &&
        now - engine->sni_cache_saved_at < RV_SNI_CACHE_SAVE_INTERVAL) {
        return;
    }
    sni_cache_save(engine);
}

size_t tcp_max_payload(rv_engine *engine, const rv_packet *pkt)
{
    unsigned int mtu = rv_sender_mtu(engine->sender);
    size_t overhead = pkt->l3_hdr_len + pkt->l4_hdr_len;

    if (mtu <= overhead + 1) {
        return 1;
    }
    return (size_t)mtu - overhead;
}

int send_tcp_chunks(rv_engine *engine, const uint8_t *frame,
                           size_t frame_len, const rv_packet *pkt,
                           uint32_t seq, uint32_t ack, uint8_t flags,
                           const uint8_t *payload, size_t payload_len,
                           uint8_t ttl_override)
{
    size_t max_payload = tcp_max_payload(engine, pkt);
    size_t offset = 0;

    if (max_payload > 60000) {
        max_payload = 60000;
    }
    if (payload_len == 0) {
        return tx_add_tcp(engine, frame, frame_len, pkt, seq, ack, flags,
                          payload, 0, ttl_override);
    }

    while (offset < payload_len) {
        size_t chunk = payload_len - offset;
        uint8_t chunk_flags = flags;

        if (chunk > max_payload) {
            chunk = max_payload;
        }
        if (offset + chunk < payload_len) {
            chunk_flags &= (uint8_t)~0x08u; /* clear PSH */
        }
        if (tx_add_tcp(engine, frame, frame_len, pkt,
                       seq + (uint32_t)offset, ack, chunk_flags,
                       payload + offset, chunk, ttl_override) < 0) {
            return -1;
        }
        offset += chunk;
    }
    return 0;
}

int send_original_tcp(rv_engine *engine, const uint8_t *frame,
                             size_t frame_len, const rv_packet *pkt)
{
    if (send_tcp_chunks(engine, frame, frame_len, pkt,
                        pkt->tcp_seq, pkt->tcp_ack, pkt->tcp_flags,
                        frame + pkt->payload_off, pkt->payload_len, 0) < 0) {
        return -1;
    }
    engine->stats.resent_frames++;
    return 0;
}

int udp_original_fits(rv_engine *engine, const rv_packet *pkt)
{
    unsigned int mtu;
    size_t need;

    if (engine == NULL || pkt == NULL) {
        return 0;
    }
    mtu = rv_sender_mtu(engine->sender);
    need = pkt->l3_hdr_len + pkt->l4_hdr_len + pkt->payload_len;
    return need <= mtu;
}

/*
 * Rebuild and re-send the captured UDP datagram as one L3 frame.  A captured
 * GSO super-packet (or a coalesced QUIC datagram) may be larger than the
 * uplink MTU; IPPROTO_RAW then fails with EMSGSIZE.  Instead of dropping the
 * real datagram (which the fake strategy just suppressed), return -2 and let
 * the caller ACCEPT the original: the kernel still has it and will segment the
 * GSO packet correctly.
 */
int send_original_udp(rv_engine *engine, const uint8_t *frame,
                             size_t frame_len, const rv_packet *pkt)
{
    if (!udp_original_fits(engine, pkt)) {
        char dst[INET6_ADDRSTRLEN];

        format_ip(pkt->family, pkt->dst, dst, sizeof(dst));
        LOG_WARN("strategy: UDP original does not fit MTU (payload=%zu "
                 "l3=%zu l4=%zu mtu=%u dst=%s); leaving it to the kernel",
                 pkt->payload_len, pkt->l3_hdr_len, pkt->l4_hdr_len,
                 rv_sender_mtu(engine->sender), dst);
        return -2;
    }
    if (tx_add_udp(engine, frame, frame_len, pkt,
                   frame + pkt->payload_off, pkt->payload_len, 0) < 0) {
        return -1;
    }
    engine->stats.resent_frames++;
    return 0;
}

const char *strategy_name_of(rv_strategy_kind kind)
{
    switch (kind) {
    case RV_STRATEGY_MULTISPLIT:
        return "multisplit";
    case RV_STRATEGY_FAKE:
        return "fake";
    case RV_STRATEGY_FAKEDSPLIT:
        return "fakedsplit";
    case RV_STRATEGY_FAKE_SESSION:
        return "fake_session";
    case RV_STRATEGY_FAKE_QUIC_INITIAL:
        return "fake_quic_initial";
    case RV_STRATEGY_QUIC_BLOCK:
        return "quic_block";
    case RV_STRATEGY_QUIC_FRAGMENT:
        return "quic_fragment";
    case RV_STRATEGY_QUIC_CRYPTO_SPLIT:
        return "quic_crypto_split";
    case RV_STRATEGY_HOSTFAKESPLIT:
        return "hostfakesplit";
    case RV_STRATEGY_TLS_IP_FRAGMENT:
        return "tls_ip_fragment";
    case RV_STRATEGY_NONE:
        return "none";
    default:
        return "none";
    }
}

void format_ip(int family, const uint8_t *addr,
                      char *buf, size_t buflen)
{
    if (inet_ntop(family, addr, buf, (socklen_t)buflen) == NULL) {
        rv_strlcpy(buf, buflen, "?");
    }
}

/*
 * Stable per-flow seed for SNI case mangle: a retransmitted ClientHello of the
 * same flow must look identical, while different flows should get different
 * case patterns.  FNV-1a over the flow key, mixed with the engine's padding
 * seed (both are process-local, so this never leaks across runs).
 */
static uint32_t flow_mangle_seed(const rv_flow_key *key, uint32_t pad_seed)
{
    uint32_t h = 2166136261u;
    size_t i;

    h = (h ^ (uint32_t)key->family) * 16777619u;
    h = (h ^ (uint32_t)key->proto) * 16777619u;
    h = (h ^ (uint32_t)key->sport) * 16777619u;
    h = (h ^ (uint32_t)key->dport) * 16777619u;
    for (i = 0; i < sizeof(key->src); i++) {
        h = (h ^ key->src[i]) * 16777619u;
    }
    for (i = 0; i < sizeof(key->dst); i++) {
        h = (h ^ key->dst[i]) * 16777619u;
    }
    return h ^ pad_seed;
}

int apply_tcp_strategy(rv_engine *engine, rv_compiled_profile *profile,
                              const rv_flow_key *key, rv_tracker_view *view,
                              const uint8_t *frame, size_t frame_len,
                              const rv_packet *pkt)
{
    const uint8_t *payload = frame + pkt->payload_off;
    rv_tls_info tls;
    rv_packet work_pkt;
    uint8_t work_frame[RV_MAX_FRAME];
    uint8_t rebuilt[RV_MAX_FRAME];
    int tls_rc;
    int is_tls;
    int target;
    int action = 0;
    size_t split_pos = (size_t)profile->split_pos;

    /*
     * --wssize-min/--wssize-max pick a random window inside the range: a
     * fluctuating window defeats adaptive shapers that track a constant
     * receive window.  It is also used while the flow is throttled.
     */
    engine->tx_window = (uint16_t)profile->wssize;
    if (profile->wssize_max > 0 &&
        profile->wssize_max >= profile->wssize_min) {
        int lo = profile->wssize_min > 0 ? profile->wssize_min : 1;
        int hi = profile->wssize_max;
        int span = hi - lo + 1;

        engine->tx_window = (uint16_t)(lo + (int)(rand() % span));
    }
    if (view->throttled && view->throttle_wssize > 0 &&
        profile->wssize_max == 0) {
        engine->tx_window = (uint16_t)view->throttle_wssize;
    }
    memset(&tls, 0, sizeof(tls));
    tls_rc = rv_tls_parse_client_hello(payload, pkt->payload_len, &tls);
    is_tls = tls_rc == 1 || rv_l7_tls_clienthello_start(payload,
                                                        pkt->payload_len);
    target = is_tls && (profile->l7_any ||
                        (profile->l7_mask & RV_L7_TLS) != 0);
    engine->tx_jitter_us = (unsigned)profile->split_jitter_us;

    /*
     * Opt-in SNI case randomization (sni_mangle = case).  This is decided
     * after profile matching/tracking (which must keep seeing the real SNI)
     * and before any fake/split action, so every action below operates on the
     * same case-mangled ClientHello.  Same length, so TCP sequence numbers
     * and TLS length fields are untouched.  Only a complete, parsed ClientHello
     * with an SNI in-bounds is mangled.
     */
    if (profile->sni_mangle_case && target && tls_rc == 1 && tls.has_sni &&
        pkt->payload_off <= frame_len &&
        pkt->payload_len <= frame_len - pkt->payload_off &&
        frame_len <= sizeof(work_frame)) {
        uint32_t seed = flow_mangle_seed(key, engine->pad_seed);

        memcpy(work_frame, frame, frame_len);
        if (rv_tls_mangle_sni_case(work_frame + pkt->payload_off,
                                   pkt->payload_len, &tls, seed) == 0) {
            work_pkt = *pkt;
            frame = work_frame;
            payload = frame + work_pkt.payload_off;
            pkt = &work_pkt;
            memset(&tls, 0, sizeof(tls));
            (void)rv_tls_parse_client_hello(payload, pkt->payload_len, &tls);
            LOG_DEBUG("profile '%s': SNI case-mangled to '%s' (seed=%08x)",
                      profile->name, tls.has_sni ? tls.sni : "?", seed);
        }
    }

    /*
     * Experimental tls_ip_fragment: replace the TCP segment with IP fragments
     * of the complete, checksummed segment.  Do it before any fake/split
     * action; on success the fragments are the only emission (return 1), on
     * failure fall through so the original is sent unfragmented later.
     * Retransmissions are fragmented again (tracking is not marked handled),
     * otherwise a retransmitted ClientHello would leak in one piece.
     */
    if (profile->strategy == RV_STRATEGY_TLS_IP_FRAGMENT && target) {
        if (send_tcp_ip_fragments(engine, profile, frame, frame_len, pkt) == 0) {
            engine->stats.strategy_packets++;
            LOG_INFO("strategy tls_ip_fragment profile=%s: ClientHello split "
                     "into %d-byte IP fragments%s", profile->name,
                     profile->frag_size,
                     profile->frag_reverse ? " (reverse order)" : "");
            return 1;
        }
        LOG_WARN("profile '%s': tls_ip_fragment failed, sending the original "
                 "unfragmented", profile->name);
        engine->tx_count = 0;
    }

    if (target && !view->handled) {
        if (send_tcb_decoys(engine, profile, frame, frame_len, pkt) < 0) {
            return -1;
        }
        if (send_oob_client_hello(engine, profile, frame, frame_len,
                                  pkt, &tls) < 0) {
            return -1;
        }
    }

    if (target && !view->handled && profile->seqovl_sni[0] != '\0' &&
        tls.has_sni) {
        rv_tls_rebuild_options options;
        int poison_len;

        memset(&options, 0, sizeof(options));
        options.decoy_sni = profile->seqovl_sni;
        poison_len = rv_tls_rebuild_client_hello(payload, pkt->payload_len,
                                                 &options, rebuilt,
                                                 sizeof(rebuilt));
        if (poison_len > 0 &&
            send_tcp_chunks(engine, frame, frame_len, pkt,
                            pkt->tcp_seq, pkt->tcp_ack, pkt->tcp_flags,
                            rebuilt, (size_t)poison_len,
                            effective_fake_ttl(engine, profile)) == 0 &&
            send_tcp_chunks(engine, frame, frame_len, pkt,
                            pkt->tcp_seq - (uint32_t)profile->seqovl,
                            pkt->tcp_ack, pkt->tcp_flags,
                            payload, pkt->payload_len,
                            effective_fake_ttl(engine, profile)) == 0) {
            LOG_INFO("profile '%s': seqovl_sni poison split (decoy=%s, "
                     "overlap=%d)", profile->name, profile->seqovl_sni,
                     profile->seqovl);
            return 1;
        }
        engine->tx_count = 0;
    }

    if (target && pkt->payload_len > 0 &&
        (profile->grease_flood > 0 || profile->random_padding > 0 ||
         profile->tls_record_split > 0 || profile->tls_record_chunk_size > 0)) {
        rv_tls_rebuild_options options;
        int rebuilt_len;

        memset(&options, 0, sizeof(options));
        options.grease_count = profile->grease_flood;
        options.padding_max = profile->random_padding;
        rebuilt_len = rv_tls_rebuild_client_hello(payload, pkt->payload_len,
                                                  &options, rebuilt,
                                                   sizeof(rebuilt));
        if (rebuilt_len > 0 &&
            (size_t)rebuilt_len <= RV_MAX_FRAME &&
            pkt->payload_off + (size_t)rebuilt_len <= sizeof(work_frame)) {
            memcpy(work_frame, frame, pkt->payload_off);
            memcpy(work_frame + pkt->payload_off, rebuilt,
                   (size_t)rebuilt_len);
            work_pkt = *pkt;
            work_pkt.payload_len = (size_t)rebuilt_len;
            frame = work_frame;
            frame_len = pkt->payload_off + (size_t)rebuilt_len;
            pkt = &work_pkt;
            payload = frame + pkt->payload_off;
            memset(&tls, 0, sizeof(tls));
            (void)rv_tls_parse_client_hello(payload, pkt->payload_len, &tls);

            if (profile->tls_record_split > 0 ||
                profile->tls_record_chunk_size > 0) {
                int split_len = rv_tls_record_split(
                    payload, pkt->payload_len, profile->tls_record_split,
                    profile->tls_record_chunk_size, rebuilt, sizeof(rebuilt));

                if (split_len > 0 &&
                    pkt->payload_off + (size_t)split_len <= sizeof(work_frame)) {
                    memcpy(work_frame + pkt->payload_off, rebuilt,
                           (size_t)split_len);
                    work_pkt.payload_len = (size_t)split_len;
                    frame_len = pkt->payload_off + (size_t)split_len;
                    payload = frame + pkt->payload_off;
                }
            }
        }
    }

    /*
     * Random split inside the SNI host_name.  rv_tls_parse_client_hello()
     * reports sni_offset relative to the TCP payload (record header included),
     * so it must not be mixed with pkt->payload_off, which is an absolute
     * frame offset (Ethernet + IP + TCP).  Subtracting the frame offset moved
     * the cut before the SNI instead of inside it.
     */
    if (target && profile->random_split && tls.has_sni &&
        tls.sni_len > 1 && tls.sni_offset > 0 &&
        tls.sni_offset + tls.sni_len <= pkt->payload_len) {
        size_t span = tls.sni_len - 1;

        split_pos = tls.sni_offset + 1 + (size_t)(rand() % span);
        if (split_pos >= pkt->payload_len) {
            split_pos = pkt->payload_len - 1;
        }
    }

    /*
     * Split in the middle of the SNI host_name instead of the fixed byte
     * offset.  This keeps the complete domain out of both TCP segments,
     * which defeats DPI that only parses the first segment but does not
     * reassemble the stream.
     */
    if (target && profile->split_sni_mode >= 1 &&
        profile->split_sni_mode <= 4 && tls.has_sni &&
        tls.sni_len > 0 && tls.sni_offset < pkt->payload_len) {
        size_t candidate = tls.sni_offset;

        if (profile->split_sni_mode == 2) {
            candidate = tls.sni_offset + (tls.sni_len + 1) / 2;
        } else if (profile->split_sni_mode == 3) {
            candidate = tls.sni_offset + tls.sni_len;
        } else if (profile->split_sni_mode == 4) {
            candidate = tls.sni_offset + sni_midsld_offset(tls.sni);
        }
        if (candidate > 0 && candidate < pkt->payload_len) {
            split_pos = candidate;
            LOG_DEBUG("profile '%s': SNI-aware split mode=%d at %zu "
                      "(sni=%s offset=%zu len=%zu)",
                      profile->name, profile->split_sni_mode, split_pos,
                      tls.sni, tls.sni_offset, tls.sni_len);
        }
    }
    /*
     * Payload-relative cut positions.  These do not depend on a parsed SNI, so
     * they also work for plain HTTP: method+2 puts the cut right after the
     * request method, which is where several DPIs stop matching.
     */
    if (target && (profile->split_sni_mode == 6 ||
                   profile->split_sni_mode == 7 ||
                   profile->split_sni_mode == 8)) {
        const uint8_t *payload = frame + pkt->payload_off;
        size_t candidate = split_pos;

        if (profile->split_sni_mode == 6) {
            candidate = pkt->payload_len / 2;
        } else if (profile->split_sni_mode == 7) {
            candidate = pkt->payload_len > 12 ? pkt->payload_len - 10 : 1;
        } else {
            size_t k;

            for (k = 0; k + 1 < pkt->payload_len; k++) {
                if (payload[k] == ' ') {
                    candidate = k + 2;
                    break;
                }
            }
        }
        if (candidate > 0 && candidate < pkt->payload_len) {
            split_pos = candidate;
            LOG_DEBUG("profile '%s': payload-relative split mode=%d at %zu "
                      "(len=%zu)", profile->name, profile->split_sni_mode,
                      split_pos, (size_t)pkt->payload_len);
        }
    }
    /*
     * A fixed split at byte 1 combined with reverse order sends almost the
     * entire ClientHello (including a complete SNI) first.  Move the split
     * past the fixed TLS header in that case.
     */
    if (target && tls.has_sni && profile->split_sni_mode == 0 &&
        profile->split_reverse && split_pos < 5 &&
        pkt->payload_len > 5) {
        split_pos = 5;
    }

    /*
     * A retransmitted ClientHello on a flow whose ServerHello was already
     * observed must not be split again.  The kernel retransmits because the
     * raw split was not acknowledged as expected; re-splitting it creates an
     * endless 500 ms loop.  Re-emit the original bytes and let the server's
     * ACK close the retransmission locally.
     */
    if (target && view->handled &&
        view->rx_state == RV_FLOW_RX_VERIFIED_OK &&
        profile->replace_original && engine->redirect_original) {
        if (send_original_tcp(engine, frame, frame_len, pkt) == 0) {
            LOG_DEBUG("profile '%s': verified flow, re-sent original "
                      "retransmitted ClientHello", profile->name);
            return 1;
        }
        engine->tx_count = 0;
    }

    /*
     * Before verification, a retransmitted ClientHello must be split again so
     * a lost first attempt does not leak the full SNI to DPI.  The budget is
     * bounded: reversed/disorder splits make the server send duplicate ACKs,
     * which can trigger fast retransmits, and re-splitting every one of them
     * turns a slow handshake into a multi-second storm.  After the budget the
     * original in-order payload is sent so the handshake can finish.
     */
    if (target && view->handled && profile->replace_original &&
        (profile->strategy == RV_STRATEGY_MULTISPLIT ||
         profile->strategy == RV_STRATEGY_FAKEDSPLIT)) {
        int resplits = rv_tracker_inc_resplits(engine->tracker, key);

        if (resplits > RV_MAX_RESPLITS) {
            engine->stats.resplit_capped++;
            if (send_original_tcp(engine, frame, frame_len, pkt) == 0) {
                LOG_DEBUG("profile '%s': re-split budget exhausted, sent "
                          "original ClientHello (seq=%u len=%zu sni=%s)",
                          profile->name, pkt->tcp_seq, pkt->payload_len,
                          tls.has_sni ? tls.sni : "?");
                return 1;
            }
            engine->tx_count = 0;
        } else if (send_tcp_splits(engine, profile, split_pos,
                                   frame, frame_len, pkt) == 0) {
            LOG_DEBUG("profile '%s': re-split retransmitted ClientHello "
                      "(seq=%u len=%zu attempt=%d sni=%s)", profile->name,
                      pkt->tcp_seq, pkt->payload_len, resplits,
                      tls.has_sni ? tls.sni : "?");
            return 1;
        } else {
            engine->tx_count = 0;
        }
    }

    if (target && !view->handled && profile->seqovl_fake > 0 &&
        pkt->payload_len > 0) {
        if (send_seqovl_fake_prefix(engine, profile, frame, frame_len,
                                    pkt) < 0) {
            return -1;
        }
    }

    if (target && !view->handled) {
        switch (profile->strategy) {
        case RV_STRATEGY_MULTISPLIT:
            if (profile->replace_original) {
                action = send_tcp_splits(engine, profile, split_pos,
                                         frame, frame_len,
                                         pkt) == 0 ? 1 : -1;
            }
            break;
        case RV_STRATEGY_FAKE:
            action = 0;
            if (profile->fake_order != RV_FAKE_ORDER_AFTER) {
                action = send_tcp_fakes(engine, profile, frame, frame_len,
                                        pkt) == 0 ? 1 : -1;
            }
            if (action >= 0 && profile->replace_original &&
                engine->redirect_original) {
                action = send_original_tcp(engine, frame, frame_len,
                                           pkt) == 0 ? 1 : -1;
            }
            if (action >= 0 && profile->fake_order == RV_FAKE_ORDER_AFTER) {
                action = send_tcp_fakes(engine, profile, frame, frame_len,
                                        pkt) == 0 ? 1 : -1;
            }
            break;
        case RV_STRATEGY_NONE:
        case RV_STRATEGY_TLS_IP_FRAGMENT:
            /* tls_ip_fragment is handled above; reaching here means its
             * build failed and the original should be sent unfragmented. */
            action = 0;
            break;
        case RV_STRATEGY_HOSTFAKESPLIT:
            action = 0;
            if (send_tcp_fakes(engine, profile, frame, frame_len, pkt) < 0) {
                action = -1;
            } else if (profile->replace_original) {
                action = send_tcp_splits(engine, profile, split_pos, frame,
                                         frame_len, pkt) == 0 ? 1 : -1;
            } else {
                action = 1;
            }
            break;
        case RV_STRATEGY_FAKEDSPLIT:
            action = 0;
            if (profile->replace_original) {
                action = send_fakedsplit(engine, profile, split_pos,
                                         frame, frame_len, pkt) == 0 ? 1 : -1;
            } else {
                action = send_tcp_fakes(engine, profile, frame, frame_len,
                                        pkt) == 0 ? 1 : -1;
            }
            break;
        default:
            action = -1;
            break;
        }

        if (action < 0) {
            /*
             * Stage failure.  The caller translates this into the profile's
             * on_rst/on_timeout-style transition (next stage, bypass or
             * block) so the policy lives in exactly one place.
             */
            return -1;
        }

        if (action > 0) {
            char src[INET6_ADDRSTRLEN];
            char dst[INET6_ADDRSTRLEN];

            format_ip(pkt->family, pkt->src, src, sizeof(src));
            format_ip(pkt->family, pkt->dst, dst, sizeof(dst));
            rv_tracker_set_flags(engine->tracker, key, 1, 0);
            engine->stats.strategy_packets++;
            if (tls.has_sni) {
                LOG_INFO("strategy %s profile=%s %s:%u -> %s:%u sni=%s",
                         strategy_name_of(profile->strategy), profile->name,
                         src, (unsigned)pkt->sport, dst,
                         (unsigned)pkt->dport, tls.sni);
            } else {
                LOG_INFO("strategy %s profile=%s %s:%u -> %s:%u "
                         "(SNI unavailable)",
                         strategy_name_of(profile->strategy), profile->name,
                         src, (unsigned)pkt->sport, dst,
                         (unsigned)pkt->dport);
            }
            return 1;
        }
    }

    /*
     * Zapret's cutoff analogue: desync only the first N outgoing packets of
     * the flow.  Unlike split_all this does not split every HTTP/2 data
     * packet forever, so TCP/HTTP2 remain stable.
     */
    if (pkt->payload_len > 0 && profile->replace_original) {
        uint64_t data_index = view->data_packets;
        uint64_t bytes_before = view->payload_bytes -
                                (uint64_t)pkt->payload_len;
        int in_packet_window =
            profile->desync_data_packets == 0 ||
            data_index <= (uint64_t)profile->desync_data_packets;
        int in_byte_window =
            profile->desync_data_bytes == 0 ||
            bytes_before < (uint64_t)profile->desync_data_bytes;
        int after_start =
            bytes_before >= (uint64_t)profile->desync_data_start;

        if ((profile->desync_data_packets > 0 ||
             profile->desync_data_bytes > 0) &&
            in_packet_window && in_byte_window && after_start) {
            if (send_tcp_splits(engine, profile, split_pos,
                                frame, frame_len, pkt) == 0) {
                return 1;
            }
            engine->tx_count = 0;
        }
    }

    /*
     * Optional Zapret-style data desync: split every packet with TCP
     * payload, not only the first ClientHello.  This prevents DPI from
     * classifying the application-data phase by a complete TLS record.
     */
    if (profile->split_all && pkt->payload_len > 0 &&
        profile->replace_original) {
        if (send_tcp_splits(engine, profile, split_pos,
                            frame, frame_len, pkt) == 0) {
            return 1;
        }
        engine->tx_count = 0;
    }

    if (view->throttled && pkt->payload_len > 0 &&
        profile->replace_original) {
        if (send_tcp_splits(engine, profile, split_pos,
                            frame, frame_len, pkt) == 0) {
            LOG_DEBUG("profile '%s': throttled data-phase soft split",
                      profile->name);
            return 1;
        }
        engine->tx_count = 0;
    }

    if (profile->replace_original && engine->redirect_original) {
        if (send_original_tcp(engine, frame, frame_len, pkt) < 0) {
            return -1;
        }
        return 1;
    }
    return 0;
}

/*
 * Send the original UDP datagram, or remember that the kernel should deliver
 * it (oversized/GSO).  Returns 0 when it was sent or deferred to the kernel,
 * -1 on a real build error.
 */
static int udp_original_send_or_keep(rv_engine *engine,
                                     const uint8_t *frame, size_t frame_len,
                                     const rv_packet *pkt, int *sent_original)
{
    int rc = send_original_udp(engine, frame, frame_len, pkt);

    if (rc == -2) {
        engine->keep_original = 1;
        *sent_original = 1;
        return 0;
    }
    if (rc < 0) {
        return -1;
    }
    *sent_original = 1;
    return 0;
}

int apply_udp_strategy(rv_engine *engine, rv_compiled_profile *profile,
                              const rv_flow_key *key, rv_tracker_view *view,
                              const uint8_t *frame, size_t frame_len,
                              const rv_packet *pkt)
{
    const uint8_t *payload = frame + pkt->payload_off;
    unsigned detected = rv_l7_detect_udp(payload, pkt->payload_len);
    int target = profile->l7_any ||
                 (detected & profile->l7_mask) != 0;
    int within_session = 0;
    int sent_original = 0;
    int action = 0;

    if (target && profile->strategy == RV_STRATEGY_QUIC_BLOCK) {
        char dst[INET6_ADDRSTRLEN];
        rv_quic_info qinfo;

        memset(&qinfo, 0, sizeof(qinfo));
        format_ip(pkt->family, pkt->dst, dst, sizeof(dst));
        /*
         * Never swallow the datagram silently.  A dropped Initial makes the
         * browser sit out its whole QUIC handshake timeout (seconds) before it
         * falls back to TCP - the classic "the video starts after 10 seconds"
         * symptom.  Answering with a version negotiation packet that offers no
         * versions tells the client to abandon QUIC immediately (RFC 9000 6.2)
         * and use TCP, where the desync actually applies.
         */
        if (rv_quic_parse(payload, pkt->payload_len, &qinfo) == 1 &&
            qinfo.is_initial && qinfo.dcid_len > 0 && qinfo.scid_len > 0) {
            uint8_t vn[64];
            size_t vn_len = rv_quic_build_vn_no_support(
                qinfo.scid, qinfo.scid_len, qinfo.dcid, qinfo.dcid_len,
                vn, sizeof(vn));

            if (vn_len > 0 &&
                tx_add_udp(engine, frame, frame_len, pkt, vn, vn_len,
                           effective_fake_ttl(engine, profile)) == 0) {
                LOG_DEBUG("profile '%s': told %s:%u that QUIC is unsupported "
                          "(VN without versions, %zu bytes)",
                          profile->name, dst, (unsigned)pkt->dport, vn_len);
            }
        }
        engine->stats.dropped_packets++;
        LOG_INFO("strategy quic_block profile=%s dst=%s:%u l7=0x%x "
                 "(TCP fallback signalled)", profile->name, dst,
                 (unsigned)pkt->dport, detected);
        return 1;
    }

    /*
     * --fake-quic-initial is a modifier: it prepends a decoy Initial to
     * whatever the profile's own strategy emits.  Only a real client Initial
     * is used as a template (its DCID/version), so the decoy looks native.
     */
    if (target && profile->fake_quic_initial) {
        rv_quic_info qinfo;

        memset(&qinfo, 0, sizeof(qinfo));
        if (rv_quic_parse(payload, pkt->payload_len, &qinfo) == 1 &&
            qinfo.is_initial) {
            if (send_quic_fake_initial(engine, profile, frame, frame_len,
                                       pkt, &qinfo) < 0) {
                engine->tx_count = 0;
            }
        }
    }

    if (target && profile->strategy == RV_STRATEGY_QUIC_FRAGMENT) {
        if (send_udp_fragments(engine, profile, frame, frame_len, pkt) == 0) {
            char dst[INET6_ADDRSTRLEN];

            format_ip(pkt->family, pkt->dst, dst, sizeof(dst));
            engine->stats.strategy_packets++;
            LOG_INFO("strategy quic_fragment profile=%s dst=%s:%u l7=0x%x",
                     profile->name, dst, (unsigned)pkt->dport, detected);
            return 1;
        }
        LOG_WARN("profile '%s': QUIC fragmentation failed, resending "
                 "original datagram", profile->name);
        engine->tx_count = 0;
    }

    if (target && profile->strategy == RV_STRATEGY_QUIC_CRYPTO_SPLIT) {
        if (send_udp_crypto_split(engine, profile, frame, frame_len, pkt) == 0) {
            char dst[INET6_ADDRSTRLEN];

            format_ip(pkt->family, pkt->dst, dst, sizeof(dst));
            engine->stats.strategy_packets++;
            LOG_INFO("strategy quic_crypto_split profile=%s dst=%s:%u "
                     "l7=0x%x", profile->name, dst, (unsigned)pkt->dport,
                     detected);
            return 1;
        }
        /* Safe fallback for unknown versions/malformed Initials. */
        if (send_udp_fragments(engine, profile, frame, frame_len, pkt) == 0) {
            engine->stats.strategy_packets++;
            LOG_WARN("profile '%s': QUIC crypto split unavailable; "
                     "fell back to quic_fragment", profile->name);
            return 1;
        }
        LOG_WARN("profile '%s': QUIC crypto split failed, resending "
                 "original datagram", profile->name);
        engine->tx_count = 0;
    }

    if (target && !view->frozen) {
        uint64_t freeze = (uint64_t)profile->session_freeze_after;

        within_session = freeze > 0 && view->packets_seen <= freeze;
        if (!within_session) {
            rv_tracker_set_flags(engine->tracker, key, 0, 1);
            view->frozen = 1;
        }
    }

    if (target && within_session &&
        (profile->strategy == RV_STRATEGY_FAKE_SESSION ||
         profile->strategy == RV_STRATEGY_FAKE_QUIC_INITIAL ||
         profile->strategy == RV_STRATEGY_FAKE)) {
        if (!profile->fake_before && profile->replace_original &&
            engine->redirect_original) {
            if (udp_original_send_or_keep(engine, frame, frame_len, pkt,
                                          &sent_original) < 0) {
                action = -1;
            }
        }
        if (action >= 0) {
            action = send_udp_fakes(engine, profile, frame, frame_len,
                                    pkt) == 0 ? 1 : -1;
        }
        if (action >= 0 && profile->fake_before &&
            profile->replace_original && !sent_original &&
            engine->redirect_original) {
            if (udp_original_send_or_keep(engine, frame, frame_len, pkt,
                                          &sent_original) < 0) {
                action = -1;
            }
        }
        if (action >= 0 && view->packets_seen >=
                          (uint64_t)profile->session_freeze_after) {
            rv_tracker_set_flags(engine->tracker, key, 0, 1);
            view->frozen = 1;
        }
        if (action > 0) {
            char src[INET6_ADDRSTRLEN];
            char dst[INET6_ADDRSTRLEN];

            format_ip(pkt->family, pkt->src, src, sizeof(src));
            format_ip(pkt->family, pkt->dst, dst, sizeof(dst));
            engine->stats.strategy_packets++;
            LOG_INFO("strategy %s profile=%s %s:%u -> %s:%u l7=0x%x "
                     "packet=%llu/%d",
                     strategy_name_of(profile->strategy), profile->name,
                     src, (unsigned)pkt->sport, dst,
                     (unsigned)pkt->dport, detected,
                     (unsigned long long)view->packets_seen,
                     profile->session_freeze_after);
        }
    }

    if (action < 0) {
        LOG_WARN("profile '%s': UDP fake build failed, resending original",
                 profile->name);
        engine->tx_count = 0;
        action = 0;
        sent_original = 0;
    }

    if (profile->replace_original && !sent_original &&
        engine->redirect_original) {
        if (udp_original_send_or_keep(engine, frame, frame_len, pkt,
                                      &sent_original) < 0) {
            return -1;
        }
    }
    return (action > 0 || sent_original) ? 1 : 0;
}

void fill_flow_key(rv_flow_key *key, const rv_packet *pkt)
{
    size_t alen = pkt->family == AF_INET ? 4u : 16u;

    memset(key, 0, sizeof(*key));
    key->family = pkt->family;
    key->proto = pkt->proto;
    memcpy(key->src, pkt->src, alen);
    memcpy(key->dst, pkt->dst, alen);
    key->sport = pkt->sport;
    key->dport = pkt->dport;
}

int resend_original(rv_engine *engine, const uint8_t *frame,
                           size_t frame_len, const rv_packet *pkt)
{
    if (pkt->proto == IPPROTO_TCP) {
        return send_original_tcp(engine, frame, frame_len, pkt);
    }
    if (pkt->proto == IPPROTO_UDP) {
        return send_original_udp(engine, frame, frame_len, pkt);
    }
    return -1;
}

int passthrough_unhandled(rv_engine *engine, const rv_packet *pkt,
                                 const uint8_t *frame, size_t frame_len)
{
    if (!engine->redirect_original) {
        return 0;
    }
    engine->tx_count = 0;
    if (pkt->proto == IPPROTO_TCP) {
        /* Captured GSO/TSO segments can be larger than the uplink MTU.  Do
         * not hand them to IPPROTO_RAW as one frame (EMSGSIZE); rebuild TCP
         * chunks from the original headers instead. */
        if (send_original_tcp(engine, frame, frame_len, pkt) < 0) {
            return 0;
        }
    } else if (pkt->proto == IPPROTO_UDP) {
        /*
         * Do not resend the raw captured L3 buffer here.  A locally generated
         * UDP packet may have CHECKSUM_PARTIAL at TC egress; rebuilding the
         * UDP datagram recomputes both IP and UDP checksums.
         */
        if (send_original_udp(engine, frame, frame_len, pkt) < 0) {
            return 0;
        }
    } else {
        return 0;
    }
    (void)tx_flush(engine);
    engine->stats.passthrough_frames++;
    return 1;
}

unsigned detect_packet_l7(const rv_packet *pkt, const uint8_t *frame,
                                 char *sni, size_t snilen)
{
    unsigned l7 = 0;

    if (sni != NULL && snilen > 0) {
        sni[0] = '\0';
    }
    if (pkt->payload_len == 0) {
        return 0;
    }
    if (pkt->proto == IPPROTO_TCP) {
        rv_tls_info tls;
        const uint8_t *payload = frame + pkt->payload_off;
        int rc = rv_tls_parse_client_hello(payload, pkt->payload_len, &tls);

        if (rc == 1 || rv_l7_tls_clienthello_start(payload,
                                                   pkt->payload_len)) {
            l7 |= RV_L7_TLS;
        }
        if (rc == 1 && tls.has_sni && sni != NULL && snilen > 0) {
            rv_strlcpy(sni, snilen, tls.sni);
        }
    } else if (pkt->proto == IPPROTO_UDP) {
        l7 = rv_l7_detect_udp(frame + pkt->payload_off, pkt->payload_len);
    }
    return l7;
}

void autottl_probe_target(rv_engine *engine, const char *text)
{
    struct sockaddr_in sin4;
    struct sockaddr_in6 sin6;
    struct sockaddr *addr;
    socklen_t addrlen;
    int fd;
    int family;
    int ttl;

    memset(&sin4, 0, sizeof(sin4));
    memset(&sin6, 0, sizeof(sin6));
    if (inet_pton(AF_INET, text, &sin4.sin_addr) == 1) {
        family = AF_INET;
        sin4.sin_family = AF_INET;
        sin4.sin_port = htons(33434);
        addr = (struct sockaddr *)&sin4;
        addrlen = sizeof(sin4);
    } else if (inet_pton(AF_INET6, text, &sin6.sin6_addr) == 1) {
        family = AF_INET6;
        sin6.sin6_family = AF_INET6;
        sin6.sin6_port = htons(33434);
        addr = (struct sockaddr *)&sin6;
        addrlen = sizeof(sin6);
    } else {
        return;
    }
    fd = socket(family, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (fd < 0) {
        return;
    }
    for (ttl = 1; ttl <= engine->cfg->global.auto_ttl_max; ttl++) {
        if (family == AF_INET) {
            (void)setsockopt(fd, IPPROTO_IP, IP_TTL, &ttl, sizeof(ttl));
        } else {
            (void)setsockopt(fd, IPPROTO_IPV6, IPV6_UNICAST_HOPS,
                             &ttl, sizeof(ttl));
        }
        (void)sendto(fd, "RV", 2, 0, addr, addrlen);
    }
    close(fd);
}

int rv_engine_start_autottl(rv_engine *engine)
{
    char targets[RV_MAX_STR];
    char *save = NULL;
    char *token;
    int sent = 0;

    if (engine == NULL || !engine->cfg->global.auto_ttl) {
        return 0;
    }
    rv_strlcpy(targets, sizeof(targets),
               engine->cfg->global.auto_ttl_targets);
    for (token = strtok_r(targets, ",", &save); token != NULL;
         token = strtok_r(NULL, ",", &save)) {
        token = rv_trim(token);
        if (*token == '\0') {
            continue;
        }
        autottl_probe_target(engine, token);
        sent++;
    }
    engine->auto_ttl_updated = time(NULL);
    LOG_INFO("autottl: sent TTL probes 1..%d to %d target(s)",
             engine->cfg->global.auto_ttl_max, sent);
    return sent > 0 ? 0 : -1;
}

unsigned rv_engine_auto_ttl(const rv_engine *engine)
{
    return engine != NULL ? engine->auto_ttl_hop : 0;
}

int rv_engine_keep_original(rv_engine *engine)
{
    return engine != NULL ? engine->keep_original : 0;
}

const char *failure_name(rv_failure_kind kind)
{
    switch (kind) {
    case RV_FAILURE_RST:
        return "rst";
    case RV_FAILURE_TIMEOUT:
        return "timeout";
    case RV_FAILURE_BUILD:
    default:
        return "build";
    }
}

uint64_t monotonic_ms(void)
{
    struct timespec ts;

    if (clock_gettime(CLOCK_MONOTONIC, &ts) < 0) {
        return 0;
    }
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)ts.tv_nsec / 1000000ULL;
}

rv_compiled_profile *profile_by_index(rv_engine *engine, int index)
{
    if (engine == NULL || index < 0 ||
        (size_t)index >= engine->profile_count) {
        return NULL;
    }
    return &engine->profiles[index];
}

int profile_index_of(rv_engine *engine,
                            const rv_compiled_profile *profile)
{
    if (engine == NULL || profile == NULL) {
        return -1;
    }
    return (int)(profile - engine->profiles);
}

/* Keep the armed-timer counter in sync when a stage deadline is dropped. */
void engine_timer_disarm(rv_engine *engine,
                                const rv_tracker_view *view)
{
    if (view != NULL && view->stage_deadline_ms != 0 &&
        engine->timers_armed > 0) {
        engine->timers_armed--;
    }
}

/* A minimal packet description reconstructed from the tracked flow. */
void packet_from_key(const rv_flow_key *key, rv_packet *pkt)
{
    memset(pkt, 0, sizeof(*pkt));
    pkt->family = key->family;
    pkt->proto = key->proto;
    pkt->has_ports = 1;
    memcpy(pkt->src, key->src, sizeof(pkt->src));
    memcpy(pkt->dst, key->dst, sizeof(pkt->dst));
    pkt->sport = key->sport;
    pkt->dport = key->dport;
}

/* Data-phase transformations still requested for this flow? */
int data_phase_active(const rv_compiled_profile *profile,
                             const rv_tracker_view *view)
{
    int packets_left = 1;
    int bytes_left = 1;

    if (profile->split_all) {
        return 1;
    }
    if (view->throttled) {
        return 1;
    }
    if (profile->desync_data_packets == 0 &&
        profile->desync_data_bytes == 0) {
        return 0;
    }
    /*
     * apply_tcp_strategy() splits data only while BOTH windows allow it
     * (packet count AND byte count).  Release the flow as soon as one budget
     * is exhausted: otherwise the remaining packets stay in CAPTURE (userspace
     * round-trip, extra latency) without any transformation.
     */
    if (profile->desync_data_packets > 0) {
        packets_left = view->data_packets <=
                       (uint64_t)profile->desync_data_packets;
    }
    if (profile->desync_data_bytes > 0) {
        bytes_left = view->payload_bytes <=
                     (uint64_t)profile->desync_data_bytes;
    }
    return packets_left && bytes_left;
}

/*
 * Next profile after a failed stage.  The explicit next_on_fail chain wins;
 * otherwise the lowest stage number greater than the current one, and only
 * then the legacy "best remaining score" fallback.
 */
rv_compiled_profile *find_next_profile(rv_engine *engine,
                                              const rv_packet *pkt,
                                              const rv_tracker_view *view,
                                              unsigned l7, const char *sni,
                                              int current)
{
    rv_compiled_profile *best = NULL;
    uint64_t failed = view != NULL ? view->failed_profiles : 0;
    int best_stage = 0;
    int best_score = 0;
    int cur_stage = 0;
    size_t i;

    if (engine == NULL || pkt == NULL) {
        return NULL;
    }
    if (current >= 0 && (size_t)current < engine->profile_count) {
        int fb = engine->profiles[current].fallback_index;

        cur_stage = engine->profiles[current].stage;
        if (fb >= 0 && (size_t)fb < engine->profile_count &&
            (failed & (1ULL << fb)) == 0) {
            rv_compiled_profile *cand = &engine->profiles[fb];

            if (profile_matches(cand, pkt, l7, sni)) {
                return cand;
            }
        }
    }
    for (i = 0; i < engine->profile_count; i++) {
        rv_compiled_profile *cand = &engine->profiles[i];
        int score;

        if ((int)i == current || (failed & (1ULL << i)) != 0 ||
            cand->stage <= cur_stage ||
            !profile_matches(cand, pkt, l7, sni)) {
            continue;
        }
        score = profile_score(cand, pkt, l7, sni);
        if (best == NULL || cand->stage < best_stage ||
            (cand->stage == best_stage && score > best_score)) {
            best = cand;
            best_stage = cand->stage;
            best_score = score;
        }
    }
    if (best != NULL) {
        return best;
    }
    /* Last resort: keep the legacy behaviour for flat configurations. */
    for (i = 0; i < engine->profile_count; i++) {
        rv_compiled_profile *cand = &engine->profiles[i];
        int score;

        if ((int)i == current || (failed & (1ULL << i)) != 0 ||
            !profile_matches(cand, pkt, l7, sni)) {
            continue;
        }
        score = profile_score(cand, pkt, l7, sni);
        if (best == NULL || score > best_score) {
            best = cand;
            best_score = score;
        }
    }
    return best;
}

/*
 * Apply the stage-failure policy of "from": remember the failure, then advance
 * to the next stage, hand the flow back to the kernel, or block it.  This is
 * the only place where a working profile can be replaced.
 */
/*
 * Auto hostlist: remember an SNI that exhausted every stage.  Never learn from
 * flows we desynchronised ourselves (view->handled) and never learn plain IP
 * literals - rv_hostlist_learn() rejects anything that is not a hostname.
 */
static void auto_hostlist_note_failure(rv_engine *engine,
                                      const rv_tracker_view *view)
{
    if (engine == NULL || view == NULL || engine->cfg == NULL) {
        return;
    }
    if (!engine->cfg->global.auto_hostlist) {
        return;
    }
    if (view->sni[0] == '\0' || view->handled) {
        return;
    }
    if (engine->cfg->global.auto_hostlist_file[0] == '\0') {
        return;
    }
    (void)rv_hostlist_cache_learn(&engine->hostlist, view->sni);
    (void)rv_hostlist_cache_flush(&engine->hostlist, (long)time(NULL),
                                  RV_HOSTLIST_FLUSH_INTERVAL);
}

rv_flow_disposition flow_advance(rv_engine *engine,
                                        const rv_flow_key *key,
                                        rv_tracker_view *view,
                                        rv_compiled_profile *from,
                                        rv_failure_kind kind,
                                        uint64_t now_ms)
{
    rv_terminal_action terminal = RV_TERMINAL_NEXT;
    rv_compiled_profile *next = NULL;
    rv_packet pkt;
    int from_index;
    int next_index;
    char src[INET6_ADDRSTRLEN];
    char dst[INET6_ADDRSTRLEN];

    if (engine == NULL || key == NULL || view == NULL || from == NULL) {
        return RV_FLOW_DISPOSITION_BYPASS;
    }
    from_index = profile_index_of(engine, from);
    if (kind == RV_FAILURE_RST) {
        terminal = from->on_rst;
        from->rsts++;
    } else if (kind == RV_FAILURE_TIMEOUT) {
        terminal = from->on_timeout;
        from->timeouts++;
    }

    if (from_index >= 0) {
        rv_tracker_mark_profile_failed(engine->tracker, key,
                                       (unsigned)from_index);
        view->failed_profiles |= 1ULL << from_index;
        /*
         * Persist the verdict only when another stage will actually be
         * tried.  With on_rst/on_timeout=bypass an RST or a timeout proves
         * nothing about the strategy (the port may be closed, the server may
         * reset for its own reasons), and storing it in the persistent cache
         * would slowly blacklist every profile for that SNI and turn the host
         * into a permanent bypass.  No cache entry is created on bypass.
         */
        if (terminal == RV_TERMINAL_NEXT && view->sni[0] != '\0') {
            rv_sni_cache_entry *cache = sni_cache_find(engine, view->sni, 1);

            if (cache != NULL) {
                cache->failed_profiles |= 1ULL << from_index;
                cache->updated = time(NULL);
            }
        }
    }
    format_ip(key->family, key->src, src, sizeof(src));
    format_ip(key->family, key->dst, dst, sizeof(dst));
    engine_timer_disarm(engine, view);

    if (terminal == RV_TERMINAL_BLOCK) {
        rv_tracker_clear_deadline(engine->tracker, key);
        rv_tracker_set_flags(engine->tracker, key, 0, 0);
        rv_tracker_set_state(engine->tracker, key, RV_FLOW_RX_NONE);
        rv_tracker_set_blocked(engine->tracker, key, 1);
        view->blocked = 1;
        view->handled = 0;
        view->stage_deadline_ms = 0;
        engine->stats.stage_blocks++;
        LOG_WARN("policy: %s -> block (profile=%s %s:%u -> %s:%u sni=%s)",
                 failure_name(kind), from->name, src, (unsigned)key->sport,
                 dst, (unsigned)key->dport,
                 view->sni[0] != '\0' ? view->sni : "-");
        return RV_FLOW_DISPOSITION_BLOCK;
    }
    if (terminal == RV_TERMINAL_NEXT) {
        packet_from_key(key, &pkt);
        next = find_next_profile(engine, &pkt, view, view->l7, view->sni,
                                 from_index);
    }
    if (next != NULL) {
        next_index = profile_index_of(engine, next);
        rv_tracker_set_flags(engine->tracker, key, 0, 0);
        rv_tracker_set_state(engine->tracker, key, RV_FLOW_RX_NONE);
        rv_tracker_set_stage(engine->tracker, key, next_index, next->stage,
                             now_ms, 0);
        rv_tracker_set_attempt_seq(engine->tracker, key, 0);
        rv_tracker_set_meta(engine->tracker, key, view->l7, view->sni,
                            next_index);
        view->profile_index = next_index;
        view->handled = 0;
        view->frozen = 0;
        view->stage = next->stage;
        view->stage_started_ms = now_ms;
        view->stage_deadline_ms = 0;
        view->attempt_seq = 0;
        view->rx_state = RV_FLOW_RX_NONE;
        view->bypassed = 0;
        engine->stats.stage_advances++;
        LOG_WARN("policy: %s -> stage %d profile=%s (from %s) sni=%s",
                 failure_name(kind), next->stage, next->name, from->name,
                 view->sni[0] != '\0' ? view->sni : "-");
        return RV_FLOW_DISPOSITION_CAPTURE;
    }
    rv_tracker_clear_deadline(engine->tracker, key);
    rv_tracker_set_flags(engine->tracker, key, 0, 0);
    rv_tracker_set_state(engine->tracker, key, RV_FLOW_RX_NONE);
    rv_tracker_set_bypassed(engine->tracker, key, 1);
    view->bypassed = 1;
    view->handled = 0;
    view->stage_deadline_ms = 0;
    engine->stats.flow_bypasses++;
    if (kind == RV_FAILURE_RST || kind == RV_FAILURE_TIMEOUT) {
        auto_hostlist_note_failure(engine, view);
    }
    LOG_WARN("policy: %s -> bypass (no further stage for %s:%u -> %s:%u "
             "sni=%s, last profile %s)",
             failure_name(kind), src, (unsigned)key->sport, dst,
             (unsigned)key->dport, view->sni[0] != '\0' ? view->sni : "-",
             from->name);
    return RV_FLOW_DISPOSITION_BYPASS;
}

/*
 * Arm the stage timer for a fresh attempt.  A retransmission of the same
 * ClientHello (same TCP seq) keeps the original deadline, so a looping peer
 * cannot postpone the timeout forever.
 */
void arm_stage(rv_engine *engine, const rv_flow_key *key,
                      rv_tracker_view *view, rv_compiled_profile *profile,
                      uint32_t seq, uint64_t now_ms)
{
    uint64_t deadline;
    int index;

    if (profile->timeout_ms <= 0) {
        if (view->stage_deadline_ms != 0 && engine->timers_armed > 0) {
            engine->timers_armed--;
        }
        rv_tracker_clear_deadline(engine->tracker, key);
        view->stage_deadline_ms = 0;
        return;
    }
    index = profile_index_of(engine, profile);
    if (view->stage_deadline_ms != 0 && view->profile_index == index &&
        view->attempt_seq == seq) {
        return;
    }
    deadline = now_ms + (uint64_t)profile->timeout_ms;
    rv_tracker_set_stage(engine->tracker, key, index, profile->stage, now_ms,
                         deadline);
    /* Persist the attempt so a retransmit of the same ClientHello keeps both
     * the deadline and the re-split budget instead of re-arming them. */
    rv_tracker_set_attempt_seq(engine->tracker, key, seq);
    if (view->stage_deadline_ms == 0) {
        engine->timers_armed++;
    }
    view->profile_index = index;
    view->stage = profile->stage;
    view->stage_started_ms = now_ms;
    view->stage_deadline_ms = deadline;
    view->attempt_seq = seq;
    profile->attempts++;
}

rv_flow_disposition rv_engine_on_rx(rv_engine *engine,
                                    const rv_rx_event *event)
{
    /* --fake-sni-auto: candidate health from real RX feedback. */
    if (event != NULL && event->type == RV_RX_SERVER_HELLO) {
        rv_fake_sni_mark_last(1);
    } else if (event != NULL && event->type == RV_RX_RST) {
        rv_fake_sni_mark_last(0);
    }
    rv_flow_key key;
    rv_tracker_view view;
    rv_compiled_profile *profile;

    if (engine == NULL || event == NULL) {
        return RV_FLOW_DISPOSITION_UNCHANGED;
    }
    if (event->type == RV_RX_ICMP_TIME_EXCEEDED) {
        if (event->inner_ttl > 0 &&
            event->inner_ttl <= engine->cfg->global.auto_ttl_max) {
            unsigned hop = (unsigned)event->inner_ttl + 1u;

            if (hop > engine->auto_ttl_hop) {
                engine->auto_ttl_hop = hop;
                engine->auto_ttl_updated = time(NULL);
                LOG_INFO("autottl: calibrated hop_ttl=%u from ICMP "
                         "inner_ttl=%u", hop, event->inner_ttl);
            }
        }
        return RV_FLOW_DISPOSITION_UNCHANGED;
    }
    if (event->proto != IPPROTO_TCP) {
        return RV_FLOW_DISPOSITION_UNCHANGED;
    }
    memset(&key, 0, sizeof(key));
    key.family = (int)event->family;
    key.proto = (int)event->proto;
    memcpy(key.src, event->dst, sizeof(key.src));
    memcpy(key.dst, event->src, sizeof(key.dst));
    key.sport = event->dport;
    key.dport = event->sport;
    if (!rv_tracker_get(engine->tracker, &key, &view)) {
        return RV_FLOW_DISPOSITION_UNCHANGED;
    }
    profile = profile_by_index(engine, view.profile_index);
    if (profile == NULL || view.blocked) {
        return RV_FLOW_DISPOSITION_UNCHANGED;
    }
    if (event->type == RV_RX_SERVER_HELLO) {
        rv_tracker_set_state(engine->tracker, &key, RV_FLOW_RX_VERIFIED_OK);
        rv_tracker_clear_deadline(engine->tracker, &key);
        engine_timer_disarm(engine, &view);
        engine->stats.verified_flows++;
        profile->successes++;
        if (view.sni[0] != '\0') {
            rv_sni_cache_entry *cache = sni_cache_find(engine, view.sni, 1);

            if (cache != NULL) {
                cache->verified_profile = view.profile_index;
                rv_strlcpy(cache->verified_name, sizeof(cache->verified_name),
                           profile->name);
                cache->ttl = engine->auto_ttl_hop;
                cache->updated = time(NULL);
                /* Written at most once per few seconds; see below. */
                engine->sni_cache_dirty = 1;
            }
        }
        /*
         * No file I/O in the packet path: the cache is flushed by
         * rv_engine_service(), which runs between packet batches instead of
         * inside the NFQUEUE callback.
         */
        view.rx_state = RV_FLOW_RX_VERIFIED_OK;
        view.stage_deadline_ms = 0;
        LOG_INFO("policy: server_hello -> verified (profile=%s stage=%d "
                 "sni=%s) -> %s", profile->name, profile->stage,
                 view.sni[0] != '\0' ? view.sni : "-",
                 profile->on_verified_capture &&
                         data_phase_active(profile, &view)
                     ? "capture" : "bypass");
        if (profile->on_verified_capture &&
            data_phase_active(profile, &view)) {
            return RV_FLOW_DISPOSITION_CAPTURE;
        }
        rv_tracker_set_bypassed(engine->tracker, &key, 1);
        return RV_FLOW_DISPOSITION_BYPASS;
    }
    if (event->type == RV_RX_RST) {
        /*
         * A RST after a verified handshake is a normal connection teardown,
         * not a strategy failure.  Same for flows the policy already
         * released.
         */
        if (view.rx_state == RV_FLOW_RX_VERIFIED_OK || view.bypassed) {
            return RV_FLOW_DISPOSITION_UNCHANGED;
        }
        rv_tracker_set_state(engine->tracker, &key, RV_FLOW_RX_FAILED_RST);
        return flow_advance(engine, &key, &view, profile, RV_FAILURE_RST,
                            monotonic_ms());
    }
    return RV_FLOW_DISPOSITION_UNCHANGED;
}

int rv_engine_handle_rx_stats(rv_engine *engine, const rv_flow_key *key,
                              uint64_t bytes, uint64_t packets, time_t now)
{
    int throttled = 0;

    if (engine == NULL || key == NULL) {
        return -1;
    }
    (void)rv_tracker_update_rx(engine->tracker, key, bytes, packets, now,
                               &throttled);
    {
        int act = rv_tracker_take_dp_action(engine->tracker, key);

        if (act == (int)RV_DATAPHASE_TIGHTEN) {
            (void)rv_tracker_apply_dp_tighten(engine->tracker, key);
            LOG_INFO("rx: slow data phase -> wssize tightened");
        } else if (act == (int)RV_DATAPHASE_STAGE) {
            rv_tracker_view view;

            if (rv_tracker_get(engine->tracker, key, &view)) {
                rv_compiled_profile *prof =
                    profile_by_index(engine, view.profile_index);

                if (prof != NULL) {
                    (void)flow_advance(engine, key, &view, prof,
                                       RV_FAILURE_TIMEOUT, monotonic_ms());
                }
            }
        }
    }
    if (throttled) {
        rv_tracker_view view;

        if (rv_tracker_get(engine->tracker, key, &view) &&
            view.throttled) {
            LOG_INFO("rx: data-phase throttling detected for sni=%s "
                     "profile=%d (bytes=%llu packets=%llu), applying "
                     "wssize=%d",
                     view.sni[0] != '\0' ? view.sni : "?",
                     view.profile_index,
                     (unsigned long long)bytes,
                     (unsigned long long)packets,
                     view.throttle_wssize);
        }
    }
    return throttled;
}

rv_flow_disposition rv_engine_on_packet(rv_engine *engine,
                                        const rv_packet *pkt,
                                        const uint8_t *frame, size_t frame_len)
{
    rv_flow_key key;
    rv_tracker_view view;
    rv_compiled_profile *profile;
    unsigned l7;
    char sni[RV_TLS_SNI_MAX];
    int client_hello;
    int action;
    int track_rc;
    int profile_index;
    int frozen_before;
    uint64_t now_ms;

    if (engine == NULL || pkt == NULL || frame == NULL) {
        return RV_FLOW_DISPOSITION_BYPASS;
    }
    engine->keep_original = 0;
    if (pkt->family == 0) {
        return RV_FLOW_DISPOSITION_BYPASS;
    }
    if (!pkt->has_ports ||
        (pkt->proto != IPPROTO_TCP && pkt->proto != IPPROTO_UDP)) {
        (void)passthrough_unhandled(engine, pkt, frame, frame_len);
        return RV_FLOW_DISPOSITION_BYPASS;
    }
    if (pkt->truncated || pkt->ip_fragmented) {
        engine->stats.skipped_truncated++;
        LOG_DEBUG("strategy: passing %s packet through "
                  "(truncated=%d fragmented=%d)",
                  pkt->proto == IPPROTO_TCP ? "TCP" : "UDP",
                  pkt->truncated, pkt->ip_fragmented);
        (void)passthrough_unhandled(engine, pkt, frame, frame_len);
        return RV_FLOW_DISPOSITION_BYPASS;
    }

    now_ms = monotonic_ms();
    memset(&view, 0, sizeof(view));
    fill_flow_key(&key, pkt);
    l7 = detect_packet_l7(pkt, frame, sni, sizeof(sni));
    client_hello = pkt->proto == IPPROTO_TCP && pkt->payload_len > 0 &&
                   pkt->payload_off + pkt->payload_len <= frame_len &&
                   rv_l7_tls_clienthello_start(frame + pkt->payload_off,
                                                pkt->payload_len);
    track_rc = rv_tracker_touch_ex(engine->tracker, &key, time(NULL),
                                   pkt->payload_len, &view);
    if (track_rc >= 0) {
        if (l7 == 0) {
            l7 = view.l7;
        }
        if (sni[0] == '\0') {
            rv_strlcpy(sni, sizeof(sni), view.sni);
        }
        if (view.blocked) {
            /* The stage policy decided to drop this flow. */
            engine->stats.blocked_packets++;
            engine->tx_count = 0;
            return RV_FLOW_DISPOSITION_BLOCK;
        }
        if (view.bypassed) {
            /*
             * The policy already released this flow (no further stage or
             * verified handshake with on_verified=bypass).  If a packet is
             * still captured, re-emit it and keep the flow out of the policy
             * until it expires.
             */
            (void)passthrough_unhandled(engine, pkt, frame, frame_len);
            return RV_FLOW_DISPOSITION_BYPASS;
        }
    }
    /*
     * Session freeze is decided while the datagram is handled; keep the
     * packet that triggered the freeze under control and release only the
     * following ones.
     */
    frozen_before = view.frozen;

    profile = find_profile(engine, pkt, track_rc >= 0 ? &view : NULL,
                           l7, sni);
    if (profile == NULL) {
        LOG_DEBUG("strategy: no profile for %s dport=%u l7=0x%x sni=%s",
                  pkt->proto == IPPROTO_TCP ? "tcp" : "udp",
                  (unsigned)pkt->dport, l7, sni[0] != '\0' ? sni : "-");
        (void)passthrough_unhandled(engine, pkt, frame, frame_len);
        return RV_FLOW_DISPOSITION_BYPASS;
    }
    engine->stats.matched_packets++;
    engine->tx_count = 0;
    profile_index = profile_index_of(engine, profile);
    rv_tracker_set_meta(engine->tracker, &key, l7, sni, profile_index);
    if (profile->data_escalate) {
        (void)rv_tracker_init_dp(engine->tracker, &key, 1,
                                 profile->data_slow_kbps,
                                 profile->data_min_bytes);
        LOG_INFO("dataphase: enabled profile=%s slow_kbps=%u min_bytes=%llu",
                 profile->name, profile->data_slow_kbps,
                 profile->data_min_bytes);
    }

    if (track_rc < 0) {
        LOG_WARN("connection tracker is full; resending original packet");
        if (profile->replace_original && engine->redirect_original &&
            resend_original(engine, frame, frame_len, pkt) == 0) {
            (void)tx_flush(engine);
        } else {
            (void)passthrough_unhandled(engine, pkt, frame, frame_len);
        }
        return RV_FLOW_DISPOSITION_BYPASS;
    }

    if (pkt->proto == IPPROTO_TCP) {
        if (profile->step_count > 0) {
            size_t si;

            action = 0;
            for (si = 0; si < profile->step_count; si++) {
                int one = apply_tcp_pipeline_step(
                    engine, &engine->profiles[profile->step_idx[si]],
                    &key, &view, frame, frame_len, pkt);

                if (one < 0) {
                    action = one;
                    break;
                }
                if (one > action) {
                    action = one;
                }
            }
            if (action > 0) {
                /* The pipeline is one logical action: mark the flow handled
                 * once, after every step had a chance to emit its frames. */
                rv_tracker_set_flags(engine->tracker, &key, 1, 0);
                engine->stats.strategy_packets++;
                LOG_INFO("pipeline %s: %zu step(s) applied to first "
                         "ClientHello", profile->name, profile->step_count);
            }
        } else {
            action = apply_tcp_strategy(engine, profile, &key, &view,
                                        frame, frame_len, pkt);
        }
    } else {
        action = apply_udp_strategy(engine, profile, &key, &view,
                                    frame, frame_len, pkt);
    }
    if (action < 0) {
        /* Action could not be built: this is a stage failure, not a bypass. */
        engine->tx_count = 0;
        return flow_advance(engine, &key, &view, profile, RV_FAILURE_BUILD,
                            now_ms);
    }
    if (engine->tx_count > 0 && tx_flush(engine) < 0) {
        /* Nothing could be emitted; do not black-hole the flow. */
        rv_tracker_set_bypassed(engine->tracker, &key, 1);
        return RV_FLOW_DISPOSITION_BYPASS;
    }
    if (pkt->proto == IPPROTO_TCP && action > 0) {
        if (client_hello) {
            arm_stage(engine, &key, &view, profile, pkt->tcp_seq, now_ms);
        }
        if (view.rx_state != RV_FLOW_RX_VERIFIED_OK) {
            rv_tracker_set_state(engine->tracker, &key,
                                 RV_FLOW_RX_SENT_DESYNC);
            view.rx_state = RV_FLOW_RX_SENT_DESYNC;
        }
    }

    if (pkt->proto == IPPROTO_UDP) {
        return frozen_before ? RV_FLOW_DISPOSITION_BYPASS
                             : RV_FLOW_DISPOSITION_CAPTURE;
    }
    if (view.rx_state == RV_FLOW_RX_VERIFIED_OK) {
        if (!profile->on_verified_capture ||
            !data_phase_active(profile, &view)) {
            rv_tracker_set_bypassed(engine->tracker, &key, 1);
            return RV_FLOW_DISPOSITION_BYPASS;
        }
        return RV_FLOW_DISPOSITION_CAPTURE;
    }
    /*
     * Handshake pending: stay in the TC path so a ClientHello retransmit can
     * be re-processed by the next stage and the stage deadline can fire.
     */
    return RV_FLOW_DISPOSITION_CAPTURE;
}

void rv_engine_expire(rv_engine *engine, time_t now)
{
    if (engine != NULL) {
        rv_tracker_expire(engine->tracker, now);
    }
}

void rv_engine_get_stats(rv_engine *engine, rv_engine_stats *out)
{
    if (out == NULL) {
        return;
    }
    if (engine == NULL) {
        memset(out, 0, sizeof(*out));
        return;
    }
    *out = engine->stats;
}

size_t rv_engine_tracker_count(rv_engine *engine)
{
    return engine != NULL ? rv_tracker_count(engine->tracker) : 0;
}

int rv_engine_flow_view(rv_engine *engine, const rv_flow_key *key,
                        rv_tracker_view *out)
{
    if (engine == NULL || key == NULL || out == NULL) {
        return 0;
    }
    return rv_tracker_get(engine->tracker, key, out);
}

int rv_engine_verified_profile_for_sni(rv_engine *engine, const char *sni)
{
    rv_sni_cache_entry *entry;

    if (engine == NULL || sni == NULL) {
        return -1;
    }
    entry = sni_cache_find(engine, sni, 0);
    return entry != NULL ? entry->verified_profile : -1;
}

uint32_t rv_engine_service(rv_engine *engine, uint64_t now_ms)
{
    rv_tracker_timer expired[64];
    const size_t batch = sizeof(expired) / sizeof(expired[0]);
    uint64_t nearest = UINT64_MAX;
    size_t n;

    if (engine == NULL) {
        return 0;
    }
    /* Persist learned SNI decisions here, between packet batches. */
    if (engine->cfg != NULL) {
        sni_cache_flush_if_due(engine, time(NULL));
    }
    if (engine->timers_armed == 0) {
        return 0;
    }
    for (;;) {
        size_t i;

        nearest = UINT64_MAX;
        n = rv_tracker_collect_timers(engine->tracker, now_ms, expired, batch,
                                      &nearest);
        if (n > 0 && engine->timers_armed >= n) {
            engine->timers_armed -= n;
        } else if (n > 0) {
            engine->timers_armed = 0;
        }
        for (i = 0; i < n; i++) {
            rv_tracker_view view;
            rv_compiled_profile *profile;

            if (!rv_tracker_get(engine->tracker, &expired[i].key, &view)) {
                continue;
            }
            profile = profile_by_index(engine, expired[i].profile_index);
            /* Ignore stale timers of a flow that already advanced. */
            if (profile == NULL || view.blocked ||
                view.rx_state == RV_FLOW_RX_VERIFIED_OK ||
                view.profile_index != expired[i].profile_index) {
                continue;
            }
            engine->stats.stage_timeouts++;
            (void)flow_advance(engine, &expired[i].key, &view, profile,
                               RV_FAILURE_TIMEOUT, now_ms);
        }
        if (n < batch) {
            break;
        }
    }
    if (nearest == UINT64_MAX) {
        /* A full scan proved that no stage timer is armed: heal the counter. */
        engine->timers_armed = 0;
        return 0;
    }
    if (nearest <= now_ms) {
        return 0;
    }
    if (nearest - now_ms > 60000ULL) {
        return 60000;
    }
    return (uint32_t)(nearest - now_ms);
}

size_t rv_engine_profile_stats(rv_engine *engine, rv_profile_stats_row *rows,
                               size_t max)
{
    size_t count;
    size_t i;

    if (engine == NULL || rows == NULL || max == 0) {
        return 0;
    }
    count = engine->profile_count < max ? engine->profile_count : max;
    for (i = 0; i < count; i++) {
        const rv_compiled_profile *profile = &engine->profiles[i];

        rv_strlcpy(rows[i].name, sizeof(rows[i].name), profile->name);
        rows[i].stage = profile->stage;
        rows[i].index = (int)i;
        rows[i].attempts = profile->attempts;
        rows[i].successes = profile->successes;
        rows[i].rsts = profile->rsts;
        rows[i].timeouts = profile->timeouts;
    }
    return count;
}

int rv_engine_profile_info(rv_engine *engine, size_t index,
                           rv_profile_info *out)
{
    const rv_compiled_profile *profile;

    if (engine == NULL || out == NULL || index >= engine->profile_count) {
        return 0;
    }
    profile = &engine->profiles[index];
    memset(out, 0, sizeof(*out));
    rv_strlcpy(out->name, sizeof(out->name), profile->name);
    rv_strlcpy(out->strategy, sizeof(out->strategy),
               strategy_name_of(profile->strategy));
    out->stage = profile->stage;
    out->segments = profile->segments;
    out->split_sni_mode = profile->split_sni_mode;
    out->split_pos = (int)profile->split_pos;
    out->seqovl = profile->seqovl;
    out->fake_count = profile->fake_count;
    out->fake_ttl = profile->fake_ttl;
    out->fake_ttl_auto = profile->fake_ttl_auto;
    out->fake_flags = profile->fake_flags;
    out->fake_order = (int)profile->fake_order;
    out->fake_ts_offset = profile->fake_ts_offset;
    out->fake_seq_offset = profile->fake_seq_offset;
    out->fake_sni_rotate = profile->fake_sni_rotate;
    out->fake_payload_kind = (int)profile->fake_payload_kind;
    out->fake_len = profile->fake_len;
    out->ttl_min = profile->ttl_min;
    out->ttl_max = profile->ttl_max;
    out->wssize = profile->wssize;
    out->wssize_min = profile->wssize_min;
    out->wssize_max = profile->wssize_max;
    out->desync_data_packets = profile->desync_data_packets;
    out->grease_flood = profile->grease_flood;
    out->tls_record_split = profile->tls_record_split;
    out->random_padding = profile->random_padding;
    out->split_jitter_us = profile->split_jitter_us;
    out->fake_quic_initial = profile->fake_quic_initial;
    out->quic_ttl = profile->quic_ttl;
    out->hostfake = profile->hostfake;
    out->seqovl_fake = profile->seqovl_fake;
    out->fake_sni_auto = profile->fake_sni_auto;
    out->fake_quic_repeats = profile->fake_quic_repeats;
    out->quic_crypto_split_sni = profile->quic_crypto_split_sni;
    out->udp_fake_len_min = profile->udp_fake_len_min;
    out->udp_fake_len_max = profile->udp_fake_len_max;
    out->on_verified_capture = profile->on_verified_capture;
    out->on_rst = (int)profile->on_rst;
    out->on_timeout = (int)profile->on_timeout;
    out->fallback_index = profile->fallback_index;
    return 1;
}
