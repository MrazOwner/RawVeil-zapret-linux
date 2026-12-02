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

#endif /* RV_HOSTLIST_H */
