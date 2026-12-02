#include "hostlist.h"

#include "log.h"

#include <ctype.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <time.h>
#include <unistd.h>

#define RV_HOSTLIST_NAME_MAX 256
#define RV_HOSTLIST_LINE_MAX 300

int rv_hostlist_valid_domain(const char *domain)
{
    size_t len;
    size_t label = 0;
    const char *c;

    if (domain == NULL) {
        return 0;
    }
    len = strlen(domain);
    if (len < 3 || len >= RV_HOSTLIST_NAME_MAX) {
        return 0;
    }
    /* IPv4/IPv6 literals are not hostnames. */
    if (strchr(domain, ':') != NULL) {
        return 0;
    }
    for (c = domain; *c != '\0'; c++) {
        if (*c == '.') {
            if (label == 0) {
                return 0; /* empty label: ".x" or "a..b" */
            }
            label = 0;
            continue;
        }
        if (!(isalnum((unsigned char)*c) || *c == '-')) {
            return 0; /* underscores and friends are not valid here */
        }
        label++;
    }
    if (label == 0) {
        return 0;
    }
    /* Must have a dot and not end with a digit-only TLD (looks like an IP). */
    if (strchr(domain, '.') == NULL) {
        return 0;
    }
    c = strrchr(domain, '.') + 1;
    while (*c != '\0') {
        if (!isalpha((unsigned char)*c)) {
            return 0;
        }
        c++;
    }
    return 1;
}

/* Iterate live entries; returns the number of live lines, -1 on read error. */
static int hostlist_scan(const char *path, long ttl_seconds,
                         int (*visit)(const char *name, long ts, void *ctx),
                         void *ctx)
{
    FILE *fp;
    char line[RV_HOSTLIST_LINE_MAX];
    long now = (long)time(NULL);
    int live = 0;

    fp = fopen(path, "r");
    if (fp == NULL) {
        return -1;
    }
    while (fgets(line, sizeof(line), fp) != NULL) {
        char *sep;
        char *end = NULL;
        long ts;

        line[strcspn(line, "\r\n")] = '\0';
        if (line[0] == '\0' || line[0] == '#') {
            continue;
        }
        sep = strpbrk(line, " \t");
        if (sep == NULL) {
            continue;
        }
        *sep++ = '\0';
        errno = 0;
        ts = strtol(sep, &end, 10);
        if (errno != 0 || end == sep) {
            continue;
        }
        if (ttl_seconds > 0 && now - ts > ttl_seconds) {
            continue;
        }
        if (!rv_hostlist_valid_domain(line)) {
            continue;
        }
        live++;
        if (visit != NULL && visit(line, ts, ctx) != 0) {
            break;
        }
    }
    fclose(fp);
    return live;
}

struct contains_ctx {
    const char *domain;
    int found;
};

static int contains_visit(const char *name, long ts, void *ctx)
{
    struct contains_ctx *state = ctx;
    size_t nlen;
    size_t dlen;

    (void)ts;
    if (strcasecmp(name, state->domain) == 0) {
        state->found = 1;
        return 1;
    }
    /* The stored entry may be a parent of the queried host:
     * "youtube.com" covers "www.youtube.com", never "evilyoutube.com". */
    nlen = strlen(name);
    dlen = strlen(state->domain);
    if (dlen > nlen + 1 && state->domain[dlen - nlen - 1] == '.' &&
        strcasecmp(state->domain + dlen - nlen, name) == 0) {
        state->found = 1;
        return 1;
    }
    return 0;
}

int rv_hostlist_contains(const char *path, const char *domain,
                         long ttl_seconds)
{
    struct contains_ctx state = { domain, 0 };

    if (path == NULL || !rv_hostlist_valid_domain(domain)) {
        return 0;
    }
    if (hostlist_scan(path, ttl_seconds, contains_visit, &state) < 0) {
        return 0;
    }
    return state.found;
}

int rv_hostlist_count(const char *path, long ttl_seconds)
{
    return hostlist_scan(path, ttl_seconds, NULL, NULL);
}

struct rewrite_ctx {
    FILE *out;
    const char *domain;
    long now;
    size_t skip;      /* drop this many live entries (oldest first)   */
    size_t written;
    int updated;
};

static int rewrite_visit(const char *name, long ts, void *ctx)
{
    struct rewrite_ctx *state = ctx;

    if (strcasecmp(name, state->domain) == 0) {
        ts = state->now;
        state->updated = 1;
    }
    if (state->skip > 0) {
        state->skip--;
        return 0;
    }
    if (fprintf(state->out, "%s %ld\n", name, ts) < 0) {
        return 1;
    }
    state->written++;
    return 0;
}

/* ------------------------------------------------------------------ */
/* In-memory cache                                                     */
/* ------------------------------------------------------------------ */

static int cache_reserve(rv_hostlist_cache *cache, size_t need)
{
    char *names;
    long *stamps;
    size_t slots = cache->slots == 0 ? 64 : cache->slots;

    if (need <= cache->slots) {
        return 0;
    }
    while (slots < need) {
        slots *= 2;
    }
    names = realloc(cache->names, slots * RV_HOSTLIST_NAME_MAX);
    if (names == NULL) {
        return -1;
    }
    cache->names = names;
    stamps = realloc(cache->stamps, slots * sizeof(*stamps));
    if (stamps == NULL) {
        return -1;
    }
    cache->stamps = stamps;
    cache->slots = slots;
    return 0;
}

static char *cache_name(rv_hostlist_cache *cache, size_t index)
{
    return cache->names + index * RV_HOSTLIST_NAME_MAX;
}

static const char *cache_cname(const rv_hostlist_cache *cache, size_t index)
{
    return cache->names + index * RV_HOSTLIST_NAME_MAX;
}

static int domain_matches(const char *stored, const char *query)
{
    size_t nlen = strlen(stored);
    size_t dlen = strlen(query);

    if (strcasecmp(stored, query) == 0) {
        return 1;
    }
    /* Parent matches subdomains on a label boundary. */
    return dlen > nlen + 1 && query[dlen - nlen - 1] == '.' &&
           strcasecmp(query + dlen - nlen, stored) == 0;
}

void rv_hostlist_cache_free(rv_hostlist_cache *cache)
{
    if (cache == NULL) {
        return;
    }
    free(cache->names);
    free(cache->stamps);
    memset(cache, 0, sizeof(*cache));
}

int rv_hostlist_cache_init(rv_hostlist_cache *cache, const char *path,
                           long ttl_seconds)
{
    if (cache == NULL || path == NULL) {
        return -1;
    }
    memset(cache, 0, sizeof(*cache));
    snprintf(cache->path, sizeof(cache->path), "%s", path);
    cache->ttl = ttl_seconds;
    return rv_hostlist_cache_reload(cache);
}

int rv_hostlist_cache_reload(rv_hostlist_cache *cache)
{
    FILE *fp;
    char line[RV_HOSTLIST_LINE_MAX];
    long now = (long)time(NULL);

    if (cache == NULL || cache->path[0] == '\0') {
        return -1;
    }
    if (cache->dirty) {
        /* Unsaved learned entries win over the file: flush, then reload. */
        (void)rv_hostlist_cache_flush(cache, now, 0);
    }
    cache->count = 0;
    fp = fopen(cache->path, "r");
    if (fp == NULL) {
        return 0;
    }
    while (fgets(line, sizeof(line), fp) != NULL) {
        char *sep;
        long ts;

        line[strcspn(line, "\r\n")] = '\0';
        if (line[0] == '\0' || line[0] == '#') {
            continue;
        }
        sep = strpbrk(line, " \t");
        if (sep == NULL) {
            continue;
        }
        *sep = '\0';
        ts = strtol(sep + 1, NULL, 10);
        if (cache->ttl > 0 && now - ts > cache->ttl) {
            continue;
        }
        if (!rv_hostlist_valid_domain(line)) {
            continue;
        }
        if (cache->count >= RV_HOSTLIST_CACHE_MAX) {
            break;
        }
        if (cache_reserve(cache, cache->count + 1) < 0) {
            break;
        }
        {
            char *dst = cache_name(cache, cache->count);
            size_t n = strlen(line);

            if (n >= RV_HOSTLIST_NAME_MAX) {
                n = RV_HOSTLIST_NAME_MAX - 1;
            }
            memcpy(dst, line, n);
            dst[n] = '\0';
        }
        cache->stamps[cache->count] = ts;
        cache->count++;
    }
    fclose(fp);
    return 0;
}

int rv_hostlist_cache_contains(const rv_hostlist_cache *cache,
                               const char *domain)
{
    size_t i;

    if (cache == NULL || domain == NULL || *domain == '\0' ||
        cache->count == 0) {
        return 0;
    }
    for (i = 0; i < cache->count; i++) {
        if (domain_matches(cache_cname(cache, i), domain)) {
            return 1;
        }
    }
    return 0;
}

int rv_hostlist_cache_learn(rv_hostlist_cache *cache, const char *domain)
{
    size_t i;
    size_t oldest = 0;

    if (cache == NULL || !rv_hostlist_valid_domain(domain)) {
        return -1;
    }
    for (i = 0; i < cache->count; i++) {
        if (strcasecmp(cache_cname(cache, i), domain) == 0) {
            cache->stamps[i] = (long)time(NULL);
            cache->dirty = 1;
            return 0;
        }
    }
    if (cache->count >= RV_HOSTLIST_CACHE_MAX) {
        for (i = 1; i < cache->count; i++) {
            if (cache->stamps[i] < cache->stamps[oldest]) {
                oldest = i;
            }
        }
        i = oldest;
    } else {
        if (cache_reserve(cache, cache->count + 1) < 0) {
            return -1;
        }
        i = cache->count++;
    }
    snprintf(cache_name(cache, i), RV_HOSTLIST_NAME_MAX, "%s", domain);
    cache->stamps[i] = (long)time(NULL);
    cache->dirty = 1;
    return 1;
}

int rv_hostlist_cache_flush(rv_hostlist_cache *cache, long now, long interval)
{
    char tmp[520];
    FILE *fp;
    size_t i;

    if (cache == NULL || cache->path[0] == '\0' || !cache->dirty) {
        return 0;
    }
    if (interval > 0 && cache->last_flush > 0 &&
        now - cache->last_flush < interval) {
        return 0; /* too soon: keep it dirty */
    }
    if (snprintf(tmp, sizeof(tmp), "%s.tmp", cache->path) < 0 ||
        strlen(tmp) >= sizeof(tmp)) {
        return -1;
    }
    fp = fopen(tmp, "w");
    if (fp == NULL) {
        return -1;
    }
    for (i = 0; i < cache->count; i++) {
        if (fprintf(fp, "%s %ld\n", cache_cname(cache, i), cache->stamps[i]) <
            0) {
            fclose(fp);
            (void)unlink(tmp);
            return -1;
        }
    }
    fclose(fp);
    if (rename(tmp, cache->path) != 0) {
        (void)unlink(tmp);
        return -1;
    }
    cache->dirty = 0;
    cache->last_flush = now;
    return 1;
}

int rv_hostlist_learn(const char *path, const char *domain, long ttl_seconds,
                      size_t max_entries)
{

    char tmp[512];
    struct rewrite_ctx state;
    int live;

    if (path == NULL || !rv_hostlist_valid_domain(domain)) {
        return -1;
    }
    if (max_entries == 0) {
        max_entries = RV_HOSTLIST_MAX_ENTRIES;
    }
    if (snprintf(tmp, sizeof(tmp), "%s.tmp", path) < 0 ||
        strlen(tmp) >= sizeof(tmp)) {
        return -1;
    }
    live = hostlist_scan(path, ttl_seconds, NULL, NULL);
    if (live < 0) {
        live = 0; /* no file yet */
    }

    state.out = fopen(tmp, "w");
    if (state.out == NULL) {
        LOG_WARN("hostlist: cannot write '%s': %s", tmp, strerror(errno));
        return -1;
    }
    state.domain = domain;
    state.now = (long)time(NULL);
    /* Keep the newest entries: drop the oldest when above the cap. */
    state.skip = (size_t)live >= max_entries ? (size_t)live - max_entries + 1
                                             : 0;
    state.written = 0;
    state.updated = 0;
    if (hostlist_scan(path, ttl_seconds, rewrite_visit, &state) < 0) {
        /* first entry: file does not exist yet */
    }
    if (!state.updated) {
        if (fprintf(state.out, "%s %ld\n", domain, state.now) < 0) {
            fclose(state.out);
            (void)unlink(tmp);
            return -1;
        }
        state.written++;
    }
    fclose(state.out);
    if (rename(tmp, path) != 0) {
        LOG_WARN("hostlist: cannot replace '%s': %s", path, strerror(errno));
        (void)unlink(tmp);
        return -1;
    }
    LOG_INFO("hostlist: %s %s (entries=%zu)", state.updated ? "refreshed"
                                                           : "learned",
             domain, state.written);
    return state.updated ? 0 : 1;
}
