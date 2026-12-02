#include "hostlist.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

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

static long long now_minus(long seconds)
{
    return (long long)time(NULL) - seconds;
}

int main(void)
{
    const char *path = "/tmp/rv-hostlist.test";
    FILE *fp;

    remove(path);

    /* 1. valid/invalid names */
    check(rv_hostlist_valid_domain("soundcloud.com") == 1,
          "valid: soundcloud.com");
    check(rv_hostlist_valid_domain("*.cdn.example.org") == 0,
          "invalid: glob is not a learned domain");
    check(rv_hostlist_valid_domain("127.0.0.1") == 0, "invalid: IPv4 literal");
    check(rv_hostlist_valid_domain("a_b.com") == 0, "invalid: underscore");
    check(rv_hostlist_valid_domain("nodot") == 0, "invalid: single label");

    /* 2. learn + contains */
    check(rv_hostlist_learn(path, "soundcloud.com", 3600, 0) == 1,
          "learn adds a new domain");
    check(rv_hostlist_contains(path, "soundcloud.com", 3600) == 1,
          "contains finds the learned domain");
    check(rv_hostlist_contains(path, "SoundCloud.com", 3600) == 1,
          "contains is case-insensitive");
    check(rv_hostlist_contains(path, "other.com", 3600) == 0,
          "contains rejects unknown domain");
    check(rv_hostlist_learn(path, "soundcloud.com", 3600, 0) == 0,
          "learning the same domain refreshes it");
    check(rv_hostlist_count(path, 3600) == 1, "refresh does not duplicate");
    /* 2b. suffix matching on a label boundary */
    check(rv_hostlist_contains(path, "www.soundcloud.com", 3600) == 1,
          "learned parent matches a subdomain");
    check(rv_hostlist_contains(path, "api.eu.soundcloud.com", 3600) == 1,
          "learned parent matches a deep subdomain");
    check(rv_hostlist_contains(path, "evilsoundcloud.com", 3600) == 0,
          "no match without a label boundary");
    check(rv_hostlist_contains(path, ".soundcloud.com", 3600) == 0,
          "leading-dot query is not a valid domain");

    /* 3. TTL: write an old entry by hand */
    fp = fopen(path, "w");
    if (fp != NULL) {
        (void)fprintf(fp, "old.example.com %lld\n", now_minus(7200));
        (void)fprintf(fp, "fresh.example.com %lld\n", now_minus(60));
        fclose(fp);
    }
    check(rv_hostlist_contains(path, "old.example.com", 3600) == 0,
          "expired entry is ignored");
    check(rv_hostlist_contains(path, "fresh.example.com", 3600) == 1,
          "fresh entry is used");
    check(rv_hostlist_count(path, 3600) == 1, "count only counts live entries");
    check(rv_hostlist_count(path, 86400) == 2, "larger TTL keeps both");

    /* 4. cap: keep the newest max_entries */
    fp = fopen(path, "w");
    if (fp != NULL) {
        (void)fprintf(fp, "a.example.com %lld\n", now_minus(300));
        (void)fprintf(fp, "b.example.com %lld\n", now_minus(200));
        (void)fprintf(fp, "c.example.com %lld\n", now_minus(100));
        fclose(fp);
    }
    check(rv_hostlist_learn(path, "d.example.com", 3600, 2) == 1,
          "learn on a full list succeeds");
    check(rv_hostlist_count(path, 3600) == 2, "cap trims the list");
    check(rv_hostlist_contains(path, "d.example.com", 3600) == 1,
          "newest domain survives the trim");
    check(rv_hostlist_contains(path, "a.example.com", 3600) == 0,
          "oldest domain is dropped");

    /* 5. invalid input is rejected, file untouched */
    check(rv_hostlist_learn(path, "bad_name", 3600, 0) == -1,
          "invalid domain is rejected");
    check(rv_hostlist_contains(path, "", 3600) == 0,
          "empty domain is not contained");

    remove(path);
    remove("/tmp/rv-hostlist.test.tmp");
    printf("%s (%d failure(s))\n", failures == 0 ? "PASS" : "FAIL", failures);
    return failures == 0 ? 0 : 1;
}
