#include "tracker.h"

#include <netinet/in.h>
#include <stdio.h>
#include <string.h>

static int failures;

static void key4(rv_flow_key *key, int proto, uint16_t sport, uint16_t dport)
{
    memset(key, 0, sizeof(*key));
    key->family = AF_INET;
    key->proto = proto;
    key->src[0] = 10;
    key->src[3] = 1;
    key->dst[0] = 1;
    key->dst[1] = 1;
    key->dst[2] = 1;
    key->dst[3] = 1;
    key->sport = sport;
    key->dport = dport;
}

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
    rv_tracker *tracker = rv_tracker_create(8, 10, 5);
    rv_flow_key key;
    rv_tracker_view view;
    int throttled = 0;
    if (tracker == NULL) {
        printf("FAIL: tracker create\n");
        return 1;
    }
    key4(&key, 6, 12345, 443);
    check(rv_tracker_touch(tracker, &key, 1000, &view) == 1,
          "new flow");
    check(view.packets_seen == 1 && !view.handled && !view.frozen,
          "new flow state");
    check(rv_tracker_touch(tracker, &key, 1001, &view) == 0,
          "existing flow");
    check(view.packets_seen == 2, "packet counter");

    rv_tracker_set_flags(tracker, &key, 1, 0);
    check(rv_tracker_touch(tracker, &key, 1002, &view) == 0 &&
          view.handled && view.packets_seen == 3,
          "flags preserved");
    check(rv_tracker_count(tracker) == 1, "tracker count");

    rv_tracker_set_state(tracker, &key, RV_FLOW_RX_SENT_DESYNC);
    check(rv_tracker_touch(tracker, &key, 1003, &view) == 0 &&
          view.rx_state == RV_FLOW_RX_SENT_DESYNC,
          "SENT_DESYNC state preserved");
    rv_tracker_mark_profile_failed(tracker, &key, 0);
    check(rv_tracker_touch(tracker, &key, 1004, &view) == 0 &&
          (view.failed_profiles & 1u) != 0,
          "failed profile recorded");
    rv_tracker_set_state(tracker, &key, RV_FLOW_RX_VERIFIED_OK);
    check(rv_tracker_touch(tracker, &key, 1005, &view) == 0 &&
          view.rx_state == RV_FLOW_RX_VERIFIED_OK,
          "VERIFIED_OK state preserved");

    rv_tracker_expire(tracker, 1015); /* tcp_timeout=10, last_seen=1005 */
    check(rv_tracker_count(tracker) == 1, "not expired at boundary");
    rv_tracker_expire(tracker, 1016);
    check(rv_tracker_count(tracker) == 0, "expired by timeout");

    key4(&key, 17, 5000, 50001);
    check(rv_tracker_touch(tracker, &key, 2000, &view) == 1,
          "new UDP flow");
    rv_tracker_set_flags(tracker, &key, 0, 1);
    check(rv_tracker_touch(tracker, &key, 2001, &view) == 0 && view.frozen,
          "frozen flag preserved");
    rv_tracker_expire(tracker, 2007); /* udp_timeout=5 */
    check(rv_tracker_count(tracker) == 0, "UDP timeout");

    /* Anti-shaping detector: warm-up, detection and recovery. */
    key4(&key, 6, 33333, 443);
    check(rv_tracker_touch(tracker, &key, 4000, &view) == 1,
          "new flow for rx stats");
    rv_tracker_set_state(tracker, &key, RV_FLOW_RX_VERIFIED_OK);
    check(rv_tracker_update_rx(tracker, &key, 40000, 40, 4000,
                               &throttled) == 0 &&
          throttled == 0,
          "no throttling during warm-up");
    check(rv_tracker_update_rx(tracker, &key, 40100, 41, 4002,
                               &throttled) == 0 &&
          throttled == 1,
          "data-phase throttling detected");
    check(rv_tracker_get(tracker, &key, &view) && view.throttled &&
          view.throttle_wssize == 4096,
          "throttled flow exposes wssize");
    check(rv_tracker_update_rx(tracker, &key, 440100, 42, 4003,
                               &throttled) == 0 &&
          throttled == 0,
          "throttling cleared after rate recovery");
    check(rv_tracker_get(tracker, &key, &view) && !view.throttled &&
          view.throttle_wssize == 0,
          "recovered flow drops wssize");
    rv_tracker_expire(tracker, 4014);

    {
        int i;
        for (i = 0; i < 40; i++) {
            key4(&key, 6, (uint16_t)(20000 + i), 443);
            (void)rv_tracker_touch(tracker, &key, 3000 + i, &view);
        }
        check(rv_tracker_count(tracker) <= 8, "max_entries enforced");
    }

    {
        rv_tracker_timer timers[8];
        uint64_t nearest = 0;
        size_t got;

        key4(&key, 6, 41000, 443);
        (void)rv_tracker_touch(tracker, &key, 5000, &view);
        rv_tracker_set_stage(tracker, &key, 0, 0, 5000000, 5000500);
        check(rv_tracker_armed_count(tracker) == 1,
              "stage timer arms the counter");
        check(rv_tracker_next_deadline(tracker) == 5000500,
              "earliest deadline is published");
        rv_tracker_clear_deadline(tracker, &key);
        check(rv_tracker_armed_count(tracker) == 0,
              "clearing the deadline disarms the counter");
        rv_tracker_set_stage(tracker, &key, 0, 0, 6000000, 6000600);
        check(rv_tracker_armed_count(tracker) == 1, "stage timer re-armed");
        got = rv_tracker_collect_timers(tracker, 6000700, timers, 8, &nearest);
        check(got == 1 && timers[0].deadline_ms == 6000600,
              "expired stage timer collected");
        check(rv_tracker_armed_count(tracker) == 0,
              "collecting a timer disarms the counter");
        rv_tracker_set_stage(tracker, &key, 0, 0, 7000000, 7000700);
        rv_tracker_expire(tracker, 100000);
        check(rv_tracker_armed_count(tracker) == 0,
              "expiring the flow disarms the counter");
        check(rv_tracker_next_deadline(tracker) == UINT64_MAX,
              "no deadline after expiry");
    }

    rv_tracker_clear(tracker);
    check(rv_tracker_count(tracker) == 0, "clear");
    rv_tracker_destroy(tracker);

    if (failures != 0) {
        printf("%d tracker test(s) failed\n", failures);
        return 1;
    }
    printf("all tracker tests passed\n");
    return 0;
}
