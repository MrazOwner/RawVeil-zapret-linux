#ifndef RV_HOSTLIST_H
#define RV_HOSTLIST_H

#include <stddef.h>

/*
 * Auto hostlist: domains learned from failed TLS handshakes, stored in a
 * plain text file ("domain<space>unix_ts" per line), bounded by TTL and by a
 * maximum entry count.  Self-contained: no engine dependency, so it can be
 * unit-tested and wired into the engine separately.
 */
#define RV_HOSTLIST_MAX_ENTRIES 4096
#define RV_HOSTLIST_DEFAULT_TTL 604800L /* 7 days */

/* Reject noise: no empty labels, no IPs, no underscores, len 3..253. */
int rv_hostlist_valid_domain(const char *domain);

/*
 * Insert or refresh `domain` with the current timestamp.  Expired entries and
 * invalid names are dropped, the oldest entries are trimmed to max_entries
 * (0 = RV_HOSTLIST_MAX_ENTRIES).  The file is rewritten atomically.
 * Returns 1 when the domain was added, 0 when it was refreshed, -1 on error.
 */
int rv_hostlist_learn(const char *path, const char *domain, long ttl_seconds,
                      size_t max_entries);

/* 1 when the domain is present and not older than ttl_seconds.  A learned
 * parent domain also matches its subdomains on a label boundary. */
int rv_hostlist_contains(const char *path, const char *domain,
                         long ttl_seconds);

/* Number of live (non-expired) entries; -1 when the file cannot be read. */
int rv_hostlist_count(const char *path, long ttl_seconds);

/*
 * In-memory mirror of the hostlist file.  Selection runs for every new flow,
 * so reading the file each time is wasteful: load once, search in memory, and
 * flush writes at most once per interval (same idea as the SNI cache).
 */
#define RV_HOSTLIST_FLUSH_INTERVAL 5
#define RV_HOSTLIST_CACHE_MAX RV_HOSTLIST_MAX_ENTRIES

typedef struct rv_hostlist_cache {
    char path[512];
    long ttl;
    char *names;    /* count * RV_HOSTLIST_NAME_MAX bytes, flat buffer */
    long *stamps;
    size_t count;
    size_t slots;   /* allocated capacity */
    int dirty;      /* memory differs from disk */
    long last_flush;
} rv_hostlist_cache;

/* Loads the file (missing file is not an error: the cache starts empty). */
int rv_hostlist_cache_init(rv_hostlist_cache *cache, const char *path,
                           long ttl_seconds);
void rv_hostlist_cache_free(rv_hostlist_cache *cache);
/* Re-reads the file, dropping pending in-memory changes only if clean. */
int rv_hostlist_cache_reload(rv_hostlist_cache *cache);
/* Memory-only lookup with parent-domain matching; no file I/O. */
int rv_hostlist_cache_contains(const rv_hostlist_cache *cache,
                               const char *domain);
/* Memory-only learn: refreshes or inserts, evicts the oldest at the cap. */
int rv_hostlist_cache_learn(rv_hostlist_cache *cache, const char *domain);
/* Writes the file when dirty and at least interval seconds have passed. */
int rv_hostlist_cache_flush(rv_hostlist_cache *cache, long now, long interval);

#endif /* RV_HOSTLIST_H */
