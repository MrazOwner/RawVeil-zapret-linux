/* Round-robin selection of the rotating fake ClientHello blobs. */
#include "actions_internal.h"

#include <stdio.h>
#include <string.h>

static int failures;

static void check(int cond, const char *name)
{
    if (cond) {
        printf("ok:   %s\n", name);
    } else {
        printf("FAIL: %s\n", name);
        failures++;
    }
}

int main(void)
{
    rv_compiled_profile p;
    uint8_t a[] = { 0xaa, 0x01, 0x02 };
    uint8_t b[] = { 0xbb, 0x03 };
    uint8_t c[] = { 0xcc, 0x04, 0x05, 0x06 };
    const uint8_t *first;
    const uint8_t *second;
    const uint8_t *third;
    const uint8_t *fourth;
    size_t len = 0;

    memset(&p, 0, sizeof(p));

    /* single payload: returned unchanged, no rotation */
    p.fake_payload = a;
    p.fake_payload_len = sizeof(a);
    p.fake_blob_count = 0;
    first = rv_fake_blob(&p, &len);
    check(first == a && len == sizeof(a),
          "single payload is used as-is");

    /* two blobs alternate a, b, a, b */
    p.fake_blob_count = 2;
    p.fake_blobs[0] = a; p.fake_blob_lens[0] = sizeof(a);
    p.fake_blobs[1] = b; p.fake_blob_lens[1] = sizeof(b);
    first = rv_fake_blob(&p, &len);
    check(first == a && len == sizeof(a), "rotate: first call -> blob 1");
    second = rv_fake_blob(&p, &len);
    check(second == b && len == sizeof(b), "rotate: second call -> blob 2");
    third = rv_fake_blob(&p, &len);
    check(third == a, "rotate: third call wraps to blob 1");
    fourth = rv_fake_blob(&p, &len);
    check(fourth == b, "rotate: fourth call -> blob 2");

    /* three blobs: every entry is visited and the cycle repeats */
    p.fake_blob_count = 3;
    p.fake_blobs[2] = c;
    p.fake_blob_lens[2] = sizeof(c);
    first = rv_fake_blob(&p, &len);
    second = rv_fake_blob(&p, &len);
    third = rv_fake_blob(&p, &len);
    fourth = rv_fake_blob(&p, &len);
    check(first != NULL && second != NULL && third != NULL &&
              first != second && first != third && second != third,
          "three: all configured blobs are visited");
    check(fourth == first, "three: the cycle repeats from the start");

    printf("%s (%d failure(s))\n", failures == 0 ? "PASS" : "FAIL", failures);
    return failures == 0 ? 0 : 1;
}
