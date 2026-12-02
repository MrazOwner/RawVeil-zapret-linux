#include "hostlist.h"

#include <stdio.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

static int failures;

static void check(int condition, const char *name)
{
    if (condition) {
        printf("ok:   %s\n", name);
    } else {
        printf("FAIL: %s\n", name);
        failures++;
    }
}

int main(void)
{
    const char *path = "/tmp/rv-hostlist-cache.test";
    rv_hostlist_cache cache;
    FILE *fp;

    remove(path);
    remove("/tmp/rv-hostlist-cache.test.tmp");

    check(rv_hostlist_cache_init(&cache, path, 3600) == 0,
          "cache: init on a missing file succeeds");
    check(cache.count == 0, "cache: starts empty");
    check(rv_hostlist_cache_contains(&cache, "a.example.com") == 0,
          "cache: empty cache misses");

    /* memory-only learn + lookup, no file until flush */
    check(rv_hostlist_cache_learn(&cache, "a.example.com") == 1,
          "cache: learn inserts a new entry");
    check(rv_hostlist_cache_contains(&cache, "a.example.com") == 1,
          "cache: contains finds it in memory");
    check(rv_hostlist_cache_contains(&cache, "www.a.example.com") == 1,
          "cache: parent matches subdomain");
    check(rv_hostlist_count(path, 3600) == -1,
          "cache: nothing written before flush");
    check(rv_hostlist_cache_learn(&cache, "a.example.com") == 0,
          "cache: learn refreshes without duplicating");
    check(cache.count == 1, "cache: still one entry");

    check(rv_hostlist_cache_flush(&cache, 100, 0) == 1,
          "cache: flush writes the file");
    check(cache.dirty == 0, "cache: flush clears the dirty flag");
    check(rv_hostlist_count(path, 3600) == 1,
          "cache: file now holds the entry");

    /* interval gate */
    check(rv_hostlist_cache_learn(&cache, "b.example.com") == 1,
          "cache: second learn");
    check(rv_hostlist_cache_flush(&cache, 102, RV_HOSTLIST_FLUSH_INTERVAL) == 0,
          "cache: flush too soon is skipped");
    check(cache.dirty == 1, "cache: still dirty after a skipped flush");
    check(rv_hostlist_cache_flush(&cache, 110, RV_HOSTLIST_FLUSH_INTERVAL) == 1,
          "cache: flush after the interval writes");
    check(rv_hostlist_count(path, 3600) == 2, "cache: both entries persisted");

    /* external change is picked up by reload */
    fp = fopen(path, "w");
    if (fp != NULL) {
        (void)fprintf(fp, "external.example.com %ld\n",
                      (long)time(NULL) - 10);
        fclose(fp);
    }
    check(rv_hostlist_cache_reload(&cache) == 0, "cache: reload succeeds");
    check(rv_hostlist_cache_contains(&cache, "external.example.com") == 1,
          "cache: reload picks up an external entry");
    check(rv_hostlist_cache_contains(&cache, "a.example.com") == 0,
          "cache: reload drops entries no longer on disk");

    /* invalid input */
    check(rv_hostlist_cache_learn(&cache, "bad_name") == -1,
          "cache: invalid domain rejected");
    check(rv_hostlist_cache_contains(&cache, "") == 0,
          "cache: empty query misses");

    rv_hostlist_cache_free(&cache);
    check(cache.names == NULL && cache.count == 0, "cache: free resets state");
    remove(path);
    remove("/tmp/rv-hostlist-cache.test.tmp");
    printf("%s (%d failure(s))\n", failures == 0 ? "PASS" : "FAIL", failures);
    return failures == 0 ? 0 : 1;
}
