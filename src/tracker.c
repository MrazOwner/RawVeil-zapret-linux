#include "tracker.h"
#include "common.h"

#include <netinet/in.h>
#include <pthread.h>
#include <stdlib.h>
#include <string.h>

#define RV_TRACKER_MIN_BUCKETS 256u
#define RV_TRACKER_MAX_BUCKETS 65536u
#define RV_TRACKER_ENTRIES_PER_BUCKET 16u
#define RV_RX_WARMUP_BYTES 32768ull
#define RV_RX_MIN_RATE 32768ull
/* Recovery needs a clearly higher rate, otherwise the flag would flap. */
#define RV_RX_RECOVER_RATE 131072ull
#define RV_THROTTLE_WSSIZE 4096

typedef struct tracker_entry {
    rv_flow_key key;
    rv_tracker_view view;
    struct tracker_entry *next;
} tracker_entry;

typedef struct tracker_bucket {
    tracker_entry *head;
    pthread_mutex_t lock;
} tracker_bucket;

struct rv_tracker {
    tracker_bucket *buckets;
    size_t bucket_count;
    size_t max_entries;
    int tcp_timeout;
    int udp_timeout;
    pthread_mutex_t meta;
    size_t count;
    /* Flows with a stage deadline armed; guard for the timer scan. */
    size_t armed;
    /* Earliest armed deadline (monotonic ms), UINT64_MAX when none. */
    uint64_t next_deadline_ms;
};

static size_t addr_len(int family)
{
    return family == AF_INET ? 4u : 16u;
}

static uint64_t hash_key(const rv_flow_key *key)
{
    uint64_t hash = 1469598103934665603ULL;
    size_t len = addr_len(key->family);
    size_t i;

    hash ^= (uint64_t)(unsigned)key->family;
    hash *= 1099511628211ULL;
    hash ^= (uint64_t)(unsigned)key->proto;
    hash *= 1099511628211ULL;
    for (i = 0; i < len; i++) {
        hash ^= key->src[i];
        hash *= 1099511628211ULL;
        hash ^= key->dst[i];
        hash *= 1099511628211ULL;
    }
    hash ^= (uint64_t)key->sport;
    hash *= 1099511628211ULL;
    hash ^= (uint64_t)key->dport;
    hash *= 1099511628211ULL;
    return hash;
}

static int key_equal(const rv_flow_key *a, const rv_flow_key *b)
{
    return a->family == b->family && a->proto == b->proto &&
           a->sport == b->sport && a->dport == b->dport &&
           memcmp(a->src, b->src, addr_len(a->family)) == 0 &&
           memcmp(a->dst, b->dst, addr_len(a->family)) == 0;
}

static size_t next_power_of_two(size_t value)
{
    size_t result = RV_TRACKER_MIN_BUCKETS;

    while (result < value && result < RV_TRACKER_MAX_BUCKETS) {
        result <<= 1;
    }
    return result;
}

rv_tracker *rv_tracker_create(int max_entries, int tcp_timeout,
                              int udp_timeout)
{
    rv_tracker *tracker;
    size_t i;
    size_t wanted;

    if (max_entries < 1) {
        return NULL;
    }
    tracker = calloc(1, sizeof(*tracker));
    if (tracker == NULL) {
        return NULL;
    }
    wanted = (size_t)max_entries / RV_TRACKER_ENTRIES_PER_BUCKET + 1u;
    tracker->bucket_count = next_power_of_two(wanted);
    tracker->max_entries = (size_t)max_entries;
    tracker->tcp_timeout = tcp_timeout;
    tracker->udp_timeout = udp_timeout;
    tracker->next_deadline_ms = UINT64_MAX;
    tracker->buckets = calloc(tracker->bucket_count,
                              sizeof(*tracker->buckets));
    if (tracker->buckets == NULL) {
        free(tracker);
        return NULL;
    }
    for (i = 0; i < tracker->bucket_count; i++) {
        if (pthread_mutex_init(&tracker->buckets[i].lock, NULL) != 0) {
            while (i > 0) {
                i--;
                pthread_mutex_destroy(&tracker->buckets[i].lock);
            }
            free(tracker->buckets);
            free(tracker);
            return NULL;
        }
    }
    if (pthread_mutex_init(&tracker->meta, NULL) != 0) {
        for (i = 0; i < tracker->bucket_count; i++) {
            pthread_mutex_destroy(&tracker->buckets[i].lock);
        }
        free(tracker->buckets);
        free(tracker);
        return NULL;
    }
    return tracker;
}

void rv_tracker_destroy(rv_tracker *tracker)
{
    size_t i;

    if (tracker == NULL) {
        return;
    }
    for (i = 0; i < tracker->bucket_count; i++) {
        tracker_entry *entry = tracker->buckets[i].head;
        while (entry != NULL) {
            tracker_entry *next = entry->next;
            free(entry);
            entry = next;
        }
        pthread_mutex_destroy(&tracker->buckets[i].lock);
    }
    pthread_mutex_destroy(&tracker->meta);
    free(tracker->buckets);
    free(tracker);
}

void rv_tracker_clear(rv_tracker *tracker)
{
    size_t i;

    if (tracker == NULL) {
        return;
    }
    for (i = 0; i < tracker->bucket_count; i++) {
        tracker_entry *entry;
        pthread_mutex_lock(&tracker->buckets[i].lock);
        entry = tracker->buckets[i].head;
        tracker->buckets[i].head = NULL;
        pthread_mutex_unlock(&tracker->buckets[i].lock);
        while (entry != NULL) {
            tracker_entry *next = entry->next;
            free(entry);
            entry = next;
        }
    }
    pthread_mutex_lock(&tracker->meta);
    tracker->count = 0;
    tracker->armed = 0;
    tracker->next_deadline_ms = UINT64_MAX;
    pthread_mutex_unlock(&tracker->meta);
}

static int entry_expired(const rv_tracker *tracker,
                         const tracker_entry *entry, time_t now)
{
    int timeout = entry->key.proto == IPPROTO_TCP
                      ? tracker->tcp_timeout : tracker->udp_timeout;
    return timeout > 0 && now - entry->view.last_seen > timeout;
}

int rv_tracker_touch_ex(rv_tracker *tracker, const rv_flow_key *key,
                        time_t now, size_t payload_len,
                        rv_tracker_view *out)
{
    size_t idx;
    tracker_bucket *bucket;
    tracker_entry *entry;
    int is_new = 0;

    if (tracker == NULL || key == NULL || out == NULL) {
        return -1;
    }
    idx = (size_t)hash_key(key) & (tracker->bucket_count - 1);
    bucket = &tracker->buckets[idx];

    pthread_mutex_lock(&bucket->lock);
    for (entry = bucket->head; entry != NULL; entry = entry->next) {
        if (key_equal(&entry->key, key)) {
            if (entry_expired(tracker, entry, now)) {
                if (entry->view.stage_deadline_ms != 0 && tracker->armed > 0) {
                    tracker->armed--;
                }
                memset(&entry->view, 0, sizeof(entry->view));
                entry->view.first_seen = now;
                entry->view.profile_index = -1;
                is_new = 1;
            }
            entry->view.packets_seen++;
            if (payload_len > 0) {
                entry->view.data_packets++;
                entry->view.payload_bytes += payload_len;
            }
            entry->view.last_seen = now;
            *out = entry->view;
            pthread_mutex_unlock(&bucket->lock);
            return is_new;
        }
    }

    pthread_mutex_lock(&tracker->meta);
    if (tracker->count >= tracker->max_entries) {
        /*
         * The table is saturated.  Evicting only from the target bucket left
         * every new flow in an empty bucket unanswered (touch returned -1 and
         * the packet was passed through untouched) — new connections stalled
         * while old state stayed forever.  Probe neighbouring buckets instead
         * so a saturated table still accepts new flows.
         */
        size_t probe;
        int evicted = 0;

        for (probe = 1; probe <= tracker->bucket_count && !evicted; probe++) {
            tracker_bucket *victim =
                &tracker->buckets[(idx + probe) & (tracker->bucket_count - 1)];

            if (victim == bucket) {
                continue;
            }
            pthread_mutex_lock(&victim->lock);
            if (victim->head != NULL) {
                tracker_entry *dead = victim->head;

                victim->head = dead->next;
                if (dead->view.stage_deadline_ms != 0 && tracker->armed > 0) {
                    tracker->armed--;
                }
                tracker->count--;
                free(dead);
                evicted = 1;
            }
            pthread_mutex_unlock(&victim->lock);
        }
        if (!evicted) {
            pthread_mutex_unlock(&tracker->meta);
            pthread_mutex_unlock(&bucket->lock);
            return -1;
        }
    }

    entry = calloc(1, sizeof(*entry));
    if (entry == NULL) {
        pthread_mutex_unlock(&tracker->meta);
        pthread_mutex_unlock(&bucket->lock);
        return -1;
    }
    entry->key = *key;
    entry->view.packets_seen = 1;
    entry->view.first_seen = now;
    entry->view.last_seen = now;
    entry->view.profile_index = -1;
    if (payload_len > 0) {
        entry->view.data_packets = 1;
        entry->view.payload_bytes = payload_len;
    }
    entry->next = bucket->head;
    bucket->head = entry;
    tracker->count++;
    *out = entry->view;
    pthread_mutex_unlock(&tracker->meta);
    pthread_mutex_unlock(&bucket->lock);
    return 1;
}

int rv_tracker_touch(rv_tracker *tracker, const rv_flow_key *key,
                     time_t now, rv_tracker_view *out)
{
    return rv_tracker_touch_ex(tracker, key, now, 0, out);
}

int rv_tracker_get(rv_tracker *tracker, const rv_flow_key *key,
                   rv_tracker_view *out)
{
    size_t idx;
    tracker_bucket *bucket;
    tracker_entry *entry;
    int found = 0;

    if (tracker == NULL || key == NULL || out == NULL) {
        return 0;
    }
    idx = (size_t)hash_key(key) & (tracker->bucket_count - 1);
    bucket = &tracker->buckets[idx];
    pthread_mutex_lock(&bucket->lock);
    for (entry = bucket->head; entry != NULL; entry = entry->next) {
        if (key_equal(&entry->key, key)) {
            *out = entry->view;
            found = 1;
            break;
        }
    }
    pthread_mutex_unlock(&bucket->lock);
    return found;
}

void rv_tracker_set_meta(rv_tracker *tracker, const rv_flow_key *key,
                         unsigned l7, const char *sni, int profile_index)
{
    size_t idx;
    tracker_bucket *bucket;
    tracker_entry *entry;

    if (tracker == NULL || key == NULL) {
        return;
    }
    idx = (size_t)hash_key(key) & (tracker->bucket_count - 1);
    bucket = &tracker->buckets[idx];
    pthread_mutex_lock(&bucket->lock);
    for (entry = bucket->head; entry != NULL; entry = entry->next) {
        if (key_equal(&entry->key, key)) {
            entry->view.l7 = l7;
            entry->view.profile_index = profile_index;
            if (sni != NULL) {
                rv_strlcpy(entry->view.sni, sizeof(entry->view.sni), sni);
            }
            break;
        }
    }
    pthread_mutex_unlock(&bucket->lock);
}

void rv_tracker_set_flags(rv_tracker *tracker, const rv_flow_key *key,
                          int handled, int frozen)
{
    size_t idx;
    tracker_bucket *bucket;
    tracker_entry *entry;

    if (tracker == NULL || key == NULL) {
        return;
    }
    idx = (size_t)hash_key(key) & (tracker->bucket_count - 1);
    bucket = &tracker->buckets[idx];

    pthread_mutex_lock(&bucket->lock);
    for (entry = bucket->head; entry != NULL; entry = entry->next) {
        if (key_equal(&entry->key, key)) {
            entry->view.handled = handled;
            entry->view.frozen = frozen;
            break;
        }
    }
    pthread_mutex_unlock(&bucket->lock);
}

void rv_tracker_set_state(rv_tracker *tracker, const rv_flow_key *key,
                          unsigned state)
{
    size_t idx;
    tracker_bucket *bucket;
    tracker_entry *entry;

    if (tracker == NULL || key == NULL) {
        return;
    }
    idx = (size_t)hash_key(key) & (tracker->bucket_count - 1);
    bucket = &tracker->buckets[idx];
    pthread_mutex_lock(&bucket->lock);
    for (entry = bucket->head; entry != NULL; entry = entry->next) {
        if (key_equal(&entry->key, key)) {
            entry->view.rx_state = state;
            break;
        }
    }
    pthread_mutex_unlock(&bucket->lock);
}

static tracker_entry *entry_lookup_locked(tracker_bucket *bucket,
                                          const rv_flow_key *key)
{
    tracker_entry *entry;

    for (entry = bucket->head; entry != NULL; entry = entry->next) {
        if (key_equal(&entry->key, key)) {
            return entry;
        }
    }
    return NULL;
}

void rv_tracker_set_stage(rv_tracker *tracker, const rv_flow_key *key,
                          int profile_index, unsigned stage,
                          uint64_t started_ms, uint64_t deadline_ms)
{
    size_t idx;
    tracker_bucket *bucket;
    tracker_entry *entry;

    if (tracker == NULL || key == NULL) {
        return;
    }
    idx = (size_t)hash_key(key) & (tracker->bucket_count - 1);
    bucket = &tracker->buckets[idx];
    pthread_mutex_lock(&bucket->lock);
    entry = entry_lookup_locked(bucket, key);
    if (entry != NULL) {
        int was_armed = entry->view.stage_deadline_ms != 0;

        entry->view.profile_index = profile_index;
        entry->view.stage = stage;
        entry->view.stage_started_ms = started_ms;
        entry->view.stage_deadline_ms = deadline_ms;
        entry->view.bypassed = 0;
        entry->view.resplits = 0;
        if (!was_armed && deadline_ms != 0) {
            tracker->armed++;
        } else if (was_armed && deadline_ms == 0 && tracker->armed > 0) {
            tracker->armed--;
        }
        if (deadline_ms != 0 && deadline_ms < tracker->next_deadline_ms) {
            tracker->next_deadline_ms = deadline_ms;
        }
    }
    pthread_mutex_unlock(&bucket->lock);
}

void rv_tracker_clear_deadline(rv_tracker *tracker, const rv_flow_key *key)
{
    size_t idx;
    tracker_bucket *bucket;
    tracker_entry *entry;

    if (tracker == NULL || key == NULL) {
        return;
    }
    idx = (size_t)hash_key(key) & (tracker->bucket_count - 1);
    bucket = &tracker->buckets[idx];
    pthread_mutex_lock(&bucket->lock);
    entry = entry_lookup_locked(bucket, key);
    if (entry != NULL) {
        if (entry->view.stage_deadline_ms != 0 && tracker->armed > 0) {
            tracker->armed--;
        }
        entry->view.stage_deadline_ms = 0;
    }
    pthread_mutex_unlock(&bucket->lock);
}

void rv_tracker_set_attempt_seq(rv_tracker *tracker, const rv_flow_key *key,
                                uint32_t seq)
{
    size_t idx;
    tracker_bucket *bucket;
    tracker_entry *entry;

    if (tracker == NULL || key == NULL) {
        return;
    }
    idx = (size_t)hash_key(key) & (tracker->bucket_count - 1);
    bucket = &tracker->buckets[idx];
    pthread_mutex_lock(&bucket->lock);
    entry = entry_lookup_locked(bucket, key);
    if (entry != NULL) {
        entry->view.attempt_seq = seq;
    }
    pthread_mutex_unlock(&bucket->lock);
}

int rv_tracker_inc_resplits(rv_tracker *tracker, const rv_flow_key *key)
{
    size_t idx;
    tracker_bucket *bucket;
    tracker_entry *entry;
    int value = -1;

    if (tracker == NULL || key == NULL) {
        return -1;
    }
    idx = (size_t)hash_key(key) & (tracker->bucket_count - 1);
    bucket = &tracker->buckets[idx];
    pthread_mutex_lock(&bucket->lock);
    entry = entry_lookup_locked(bucket, key);
    if (entry != NULL) {
        entry->view.resplits++;
        value = (int)entry->view.resplits;
    }
    pthread_mutex_unlock(&bucket->lock);
    return value;
}

void rv_tracker_set_resplits(rv_tracker *tracker, const rv_flow_key *key,
                             uint32_t value)
{
    size_t idx;
    tracker_bucket *bucket;
    tracker_entry *entry;

    if (tracker == NULL || key == NULL) {
        return;
    }
    idx = (size_t)hash_key(key) & (tracker->bucket_count - 1);
    bucket = &tracker->buckets[idx];
    pthread_mutex_lock(&bucket->lock);
    entry = entry_lookup_locked(bucket, key);
    if (entry != NULL) {
        entry->view.resplits = value;
    }
    pthread_mutex_unlock(&bucket->lock);
}

void rv_tracker_set_blocked(rv_tracker *tracker, const rv_flow_key *key,
                            int blocked)
{
    size_t idx;
    tracker_bucket *bucket;
    tracker_entry *entry;

    if (tracker == NULL || key == NULL) {
        return;
    }
    idx = (size_t)hash_key(key) & (tracker->bucket_count - 1);
    bucket = &tracker->buckets[idx];
    pthread_mutex_lock(&bucket->lock);
    entry = entry_lookup_locked(bucket, key);
    if (entry != NULL) {
        entry->view.blocked = blocked;
    }
    pthread_mutex_unlock(&bucket->lock);
}

void rv_tracker_set_bypassed(rv_tracker *tracker, const rv_flow_key *key,
                             int bypassed)
{
    size_t idx;
    tracker_bucket *bucket;
    tracker_entry *entry;

    if (tracker == NULL || key == NULL) {
        return;
    }
    idx = (size_t)hash_key(key) & (tracker->bucket_count - 1);
    bucket = &tracker->buckets[idx];
    pthread_mutex_lock(&bucket->lock);
    entry = entry_lookup_locked(bucket, key);
    if (entry != NULL) {
        entry->view.bypassed = bypassed;
    }
    pthread_mutex_unlock(&bucket->lock);
}

size_t rv_tracker_collect_timers(rv_tracker *tracker, uint64_t now_ms,
                                 rv_tracker_timer *out, size_t max,
                                 uint64_t *nearest_ms)
{
    size_t written = 0;
    size_t i;
    uint64_t nearest = UINT64_MAX;

    if (nearest_ms != NULL) {
        *nearest_ms = UINT64_MAX;
    }
    if (tracker == NULL || out == NULL || max == 0) {
        return 0;
    }
    for (i = 0; i < tracker->bucket_count; i++) {
        tracker_bucket *bucket = &tracker->buckets[i];
        tracker_entry *entry;

        pthread_mutex_lock(&bucket->lock);
        for (entry = bucket->head; entry != NULL; entry = entry->next) {
            uint64_t deadline = entry->view.stage_deadline_ms;

            if (deadline == 0) {
                continue;
            }
            if (deadline > now_ms) {
                if (deadline < nearest) {
                    nearest = deadline;
                }
                continue;
            }
            if (written >= max) {
                /* Report the rest on the next call; keep the timer armed. */
                nearest = now_ms;
                continue;
            }
            out[written].key = entry->key;
            out[written].profile_index = entry->view.profile_index;
            out[written].stage = entry->view.stage;
            out[written].deadline_ms = deadline;
            entry->view.stage_deadline_ms = 0;
            if (tracker->armed > 0) {
                tracker->armed--;
            }
            written++;
        }
        pthread_mutex_unlock(&bucket->lock);
        if (nearest == now_ms && written >= max) {
            break; /* the caller re-runs the scan immediately */
        }
    }
    tracker->next_deadline_ms = nearest;
    if (nearest_ms != NULL) {
        *nearest_ms = nearest;
    }
    return written;
}

void rv_tracker_set_retransmits(rv_tracker *tracker, const rv_flow_key *key,
                                unsigned retransmits)
{
    size_t idx;
    tracker_bucket *bucket;
    tracker_entry *entry;

    if (tracker == NULL || key == NULL) {
        return;
    }
    idx = (size_t)hash_key(key) & (tracker->bucket_count - 1);
    bucket = &tracker->buckets[idx];
    pthread_mutex_lock(&bucket->lock);
    for (entry = bucket->head; entry != NULL; entry = entry->next) {
        if (key_equal(&entry->key, key)) {
            entry->view.retransmits = retransmits;
            break;
        }
    }
    pthread_mutex_unlock(&bucket->lock);
}

void rv_tracker_mark_profile_failed(rv_tracker *tracker,
                                    const rv_flow_key *key,
                                    unsigned profile_index)
{
    size_t idx;
    tracker_bucket *bucket;
    tracker_entry *entry;

    if (tracker == NULL || key == NULL || profile_index >= 64u) {
        return;
    }
    idx = (size_t)hash_key(key) & (tracker->bucket_count - 1);
    bucket = &tracker->buckets[idx];
    pthread_mutex_lock(&bucket->lock);
    for (entry = bucket->head; entry != NULL; entry = entry->next) {
        if (key_equal(&entry->key, key)) {
            entry->view.failed_profiles |= 1ULL << profile_index;
            break;
        }
    }
    pthread_mutex_unlock(&bucket->lock);
}

int rv_tracker_update_rx(rv_tracker *tracker, const rv_flow_key *key,
                         uint64_t bytes, uint64_t packets, time_t now,
                         int *throttled)
{
    size_t idx;
    tracker_bucket *bucket;
    tracker_entry *entry;
    int detected = 0;

    if (throttled != NULL) {
        *throttled = 0;
    }
    if (tracker == NULL || key == NULL) {
        return -1;
    }
    idx = (size_t)hash_key(key) & (tracker->bucket_count - 1);
    bucket = &tracker->buckets[idx];
    pthread_mutex_lock(&bucket->lock);
    for (entry = bucket->head; entry != NULL; entry = entry->next) {
        if (key_equal(&entry->key, key)) {
            uint64_t delta = bytes >= entry->view.rx_bytes
                               ? bytes - entry->view.rx_bytes : bytes;
            time_t elapsed = entry->view.rx_last_time > 0
                               ? now - entry->view.rx_last_time : 0;

            {
                rv_dataphase_action act = rv_dataphase_observe(
                    &entry->view.dp, bytes, (long)now);

                if (act != RV_DATAPHASE_NONE) {
                    entry->view.dp_action = (int)act;
                }
            }
            entry->view.rx_bytes = bytes;
            entry->view.rx_packets = packets;
            entry->view.rx_last_time = now;
            if (entry->view.throttled) {
                /*
                 * Anti-shaping must not stay latched forever: once the
                 * data-phase rate clearly recovers, drop the flag so the
                 * engine stops forcing the tiny TCP window.  A conservative
                 * hysteresis (RV_RX_RECOVER_RATE) avoids flapping.
                 */
                if (elapsed > 0 &&
                    delta / (uint64_t)elapsed >= RV_RX_RECOVER_RATE) {
                    entry->view.throttled = 0;
                    entry->view.throttle_wssize = 0;
                } else {
                    detected = 1;
                }
            } else if (entry->view.rx_state == RV_FLOW_RX_VERIFIED_OK &&
                       bytes >= RV_RX_WARMUP_BYTES && elapsed > 0 &&
                       delta / (uint64_t)elapsed < RV_RX_MIN_RATE) {
                entry->view.throttled = 1;
                entry->view.throttle_wssize = RV_THROTTLE_WSSIZE;
                detected = 1;
            }
            break;
        }
    }
    pthread_mutex_unlock(&bucket->lock);
    if (throttled != NULL) {
        *throttled = detected;
    }
    return 0;
}

void rv_tracker_expire(rv_tracker *tracker, time_t now)
{
    size_t i;
    size_t removed_total = 0;

    if (tracker == NULL) {
        return;
    }
    for (i = 0; i < tracker->bucket_count; i++) {
        tracker_bucket *bucket = &tracker->buckets[i];
        tracker_entry *prev = NULL;
        tracker_entry *entry;
        size_t removed = 0;

        pthread_mutex_lock(&bucket->lock);
        entry = bucket->head;
        while (entry != NULL) {
            tracker_entry *next = entry->next;
            if (entry_expired(tracker, entry, now)) {
                if (entry->view.stage_deadline_ms != 0 && tracker->armed > 0) {
                    tracker->armed--;
                }
                if (prev == NULL) {
                    bucket->head = next;
                } else {
                    prev->next = next;
                }
                free(entry);
                removed++;
            } else {
                prev = entry;
            }
            entry = next;
        }
        pthread_mutex_unlock(&bucket->lock);
        removed_total += removed;
    }

    if (removed_total > 0) {
        pthread_mutex_lock(&tracker->meta);
        if (tracker->count >= removed_total) {
            tracker->count -= removed_total;
        } else {
            tracker->count = 0;
        }
        pthread_mutex_unlock(&tracker->meta);
        if (tracker->armed == 0) {
            tracker->next_deadline_ms = UINT64_MAX;
        }
    }
}

size_t rv_tracker_count(rv_tracker *tracker)
{
    size_t count;

    if (tracker == NULL) {
        return 0;
    }
    pthread_mutex_lock(&tracker->meta);
    count = tracker->count;
    pthread_mutex_unlock(&tracker->meta);
    return count;
}

size_t rv_tracker_armed_count(rv_tracker *tracker)
{
    return tracker != NULL ? tracker->armed : 0;
}

uint64_t rv_tracker_next_deadline(rv_tracker *tracker)
{
    return tracker != NULL ? tracker->next_deadline_ms : UINT64_MAX;
}

/* Locate a live entry under its bucket lock; NULL when the flow is unknown. */
static tracker_entry *entry_lookup(rv_tracker *tracker,
                                   const rv_flow_key *key,
                                   tracker_bucket **bucket_out)
{
    tracker_bucket *bucket;
    tracker_entry *entry;

    if (tracker == NULL || key == NULL) {
        return NULL;
    }
    bucket = &tracker->buckets[(size_t)hash_key(key) &
                               (tracker->bucket_count - 1)];
    pthread_mutex_lock(&bucket->lock);
    for (entry = bucket->head; entry != NULL; entry = entry->next) {
        if (key_equal(&entry->key, key)) {
            if (bucket_out != NULL) {
                *bucket_out = bucket;
            }
            return entry;
        }
    }
    pthread_mutex_unlock(&bucket->lock);
    return NULL;
}

int rv_tracker_init_dp(rv_tracker *tracker, const rv_flow_key *key,
                       int enabled, unsigned slow_kbps,
                       unsigned long long min_bytes)
{
    tracker_bucket *bucket = NULL;
    tracker_entry *entry = entry_lookup(tracker, key, &bucket);

    if (entry == NULL) {
        return -1;
    }
    rv_dataphase_init(&entry->view.dp, enabled, slow_kbps, min_bytes);
    entry->view.dp_action = 0;
    pthread_mutex_unlock(&bucket->lock);
    return 0;
}

int rv_tracker_take_dp_action(rv_tracker *tracker, const rv_flow_key *key)
{
    tracker_bucket *bucket = NULL;
    tracker_entry *entry = entry_lookup(tracker, key, &bucket);
    int action;

    if (entry == NULL) {
        return 0;
    }
    action = entry->view.dp_action;
    entry->view.dp_action = 0;
    pthread_mutex_unlock(&bucket->lock);
    return action;
}

int rv_tracker_apply_dp_tighten(rv_tracker *tracker, const rv_flow_key *key)
{
    tracker_bucket *bucket = NULL;
    tracker_entry *entry = entry_lookup(tracker, key, &bucket);

    if (entry == NULL) {
        return -1;
    }
    entry->view.throttled = 1;
    entry->view.throttle_wssize = 4096;
    pthread_mutex_unlock(&bucket->lock);
    return 0;
}
