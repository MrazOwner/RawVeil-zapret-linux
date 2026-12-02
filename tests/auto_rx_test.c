#include "config.h"
#include "rx_event.h"
#include "packet.h"
#include "strategies.h"
#include "tracker.h"

#include <arpa/inet.h>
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

static void put16(uint8_t *p, uint16_t v)
{
    p[0] = (uint8_t)(v >> 8);
    p[1] = (uint8_t)(v & 0xffu);
}

static void put24(uint8_t *p, size_t v)
{
    p[0] = (uint8_t)((v >> 16) & 0xffu);
    p[1] = (uint8_t)((v >> 8) & 0xffu);
    p[2] = (uint8_t)(v & 0xffu);
}

static size_t build_client_hello(uint8_t *buf, size_t bufsz,
                                 const char *hostname)
{
    size_t p = 5;
    size_t hs_start = p;
    size_t body_start;
    size_t ext_total;
    size_t ext_data;
    size_t ext_len_pos;
    size_t host_len = strlen(hostname);

    if (bufsz < 128 + host_len) {
        return 0;
    }
    memset(buf, 0, bufsz);
    buf[0] = 0x16;
    buf[1] = 0x03;
    buf[2] = 0x01;
    p += 4;
    body_start = p;
    put16(buf + p, 0x0303);
    p += 2;
    for (int i = 0; i < 32; i++) {
        buf[p++] = (uint8_t)(i + 1);
    }
    buf[p++] = 0;
    put16(buf + p, 2);
    p += 2;
    put16(buf + p, 0x1301);
    p += 2;
    buf[p++] = 1;
    buf[p++] = 0;
    ext_total = p;
    p += 2;
    ext_data = p;
    put16(buf + p, 0x0000);
    p += 2;
    ext_len_pos = p;
    p += 2;
    put16(buf + p, (uint16_t)(1 + 2 + host_len));
    p += 2;
    buf[p++] = 0;
    put16(buf + p, (uint16_t)host_len);
    p += 2;
    memcpy(buf + p, hostname, host_len);
    p += host_len;
    put16(buf + ext_len_pos, (uint16_t)(p - (ext_len_pos + 2)));
    put16(buf + ext_total, (uint16_t)(p - ext_data));
    buf[hs_start] = 0x01;
    put24(buf + hs_start + 1, p - body_start);
    put16(buf + 3, (uint16_t)(p - 5));
    return p;
}

static size_t make_tcp_frame(uint8_t *frame, const uint8_t *payload,
                             size_t payload_len)
{
    uint8_t *ip = frame + 14;
    uint8_t *tcp = ip + 20;

    memset(frame, 0, 1024);
    put16(frame + 12, 0x0800);
    ip[0] = 0x45;
    put16(ip + 2, (uint16_t)(20 + 20 + payload_len));
    ip[8] = 64;
    ip[9] = 6;
    ip[12] = 10;
    ip[15] = 1;
    ip[16] = 1;
    ip[19] = 2;
    put16(tcp, 44444);
    put16(tcp + 2, 443);
    tcp[4] = 0;
    tcp[6] = 0x03;
    tcp[7] = 0xe8;
    tcp[8] = 0;
    tcp[10] = 0x07;
    tcp[11] = 0xd0;
    tcp[12] = 5 << 4;
    tcp[13] = 0x18;
    put16(tcp + 14, 65535);
    memcpy(tcp + 20, payload, payload_len);
    return 14 + 20 + 20 + payload_len;
}


int main(void)
{
    rv_config cfg;
    rv_engine *engine;
    rv_flow_key key;
    rv_tracker_view view;
    rv_rx_event event;
    rv_packet pkt;
    uint8_t hello[512];
    uint8_t frame[1024];
    char err[256];
    size_t hello_len;
    size_t frame_len;
    int first_profile;
    int second_profile;

    unlink("/tmp/rawveil-auto-rx-cache.json");
    rv_config_defaults(&cfg);
    if (rv_config_load(&cfg, "tests/auto_rx_test.conf", 1) < 0) {
        printf("FAIL: cannot load tests/auto_rx_test.conf\n");
        rv_config_free(&cfg);
        return 1;
    }
    err[0] = '\0';
    engine = rv_engine_create_offline(&cfg, ".", err, sizeof(err));
    check(engine != NULL, "create offline engine for RX tests");
    if (engine == NULL) {
        printf("error: %s\n", err);
        rv_config_free(&cfg);
        return 1;
    }
    hello_len = build_client_hello(hello, sizeof(hello), "fallback.test");
    frame_len = make_tcp_frame(frame, hello, hello_len);
    check(rv_packet_parse(&pkt, frame, frame_len) == 1,
          "parse ClientHello frame");
    check(rv_engine_on_packet(engine, &pkt, frame, frame_len) ==
              RV_FLOW_DISPOSITION_CAPTURE,
          "apply first strategy");

    memset(&key, 0, sizeof(key));
    key.family = AF_INET;
    key.proto = 6;
    memcpy(key.src, pkt.src, 4);
    memcpy(key.dst, pkt.dst, 4);
    key.sport = pkt.sport;
    key.dport = pkt.dport;
    check(rv_engine_flow_view(engine, &key, &view) == 1,
          "read tracked flow");
    first_profile = view.profile_index;
    check(first_profile >= 0, "first profile selected");

    memset(&event, 0, sizeof(event));
    event.type = RV_RX_RST;
    event.family = AF_INET;
    event.proto = 6;
    memcpy(event.src, pkt.dst, 4);
    memcpy(event.dst, pkt.src, 4);
    event.sport = pkt.dport;
    event.dport = pkt.sport;
    check(rv_engine_on_rx(engine, &event) == RV_FLOW_DISPOSITION_CAPTURE,
          "process TCP RST event (advance stage)");
    check(rv_engine_flow_view(engine, &key, &view) == 1 &&
          view.stage == 2 && view.profile_index != first_profile,
          "RST advanced the flow to stage 2");

    check(rv_engine_on_packet(engine, &pkt, frame, frame_len) ==
              RV_FLOW_DISPOSITION_CAPTURE,
          "retry with next strategy");
    check(rv_engine_flow_view(engine, &key, &view) == 1,
          "read flow after fallback");
    second_profile = view.profile_index;
    check(second_profile >= 0 && second_profile != first_profile,
          "profile switched after RST");

    memset(&event, 0, sizeof(event));
    event.type = RV_RX_SERVER_HELLO;
    event.family = AF_INET;
    event.proto = 6;
    memcpy(event.src, pkt.dst, 4);
    memcpy(event.dst, pkt.src, 4);
    event.sport = pkt.dport;
    event.dport = pkt.sport;
    check(rv_engine_on_rx(engine, &event) == RV_FLOW_DISPOSITION_BYPASS,
          "process ServerHello event (verified -> bypass)");
    check(rv_engine_flow_view(engine, &key, &view) == 1 &&
          view.rx_state == RV_FLOW_RX_VERIFIED_OK,
          "flow marked VERIFIED_OK");

    {
        time_t now = time(NULL);

        check(rv_engine_handle_rx_stats(engine, &key, 40000, 40, now) == 0,
              "ingress stats warm-up");
        check(rv_engine_handle_rx_stats(engine, &key, 40100, 41, now + 2) == 1,
              "data-phase throttling detected");
        check(rv_engine_flow_view(engine, &key, &view) == 1 &&
              view.throttled && view.throttle_wssize == 4096,
              "dynamic wssize applied to flow");
    }

    memset(&event, 0, sizeof(event));
    event.type = RV_RX_ICMP_TIME_EXCEEDED;
    event.inner_ttl = 4;
    check(rv_engine_on_rx(engine, &event) == RV_FLOW_DISPOSITION_UNCHANGED,
          "process ICMP Time Exceeded event");
    check(rv_engine_auto_ttl(engine) == 5,
          "Auto-TTL derives hop_ttl=inner_ttl+1");
    check(rv_engine_verified_profile_for_sni(engine, "fallback.test") ==
          second_profile,
          "verified SNI strategy cached in memory");

    /*
     * Scenario stage timers: a ClientHello that never receives a ServerHello
     * must advance stage 1 -> stage 2 -> bypass using monotonic deadlines
     * (the old hardcoded two-second heuristic is gone).
     */
    {
        rv_flow_key tkey;
        rv_tracker_view tview;
        int t_first_profile;

        hello_len = build_client_hello(hello, sizeof(hello), "timeout.test");
        frame_len = make_tcp_frame(frame, hello, hello_len);
        /* Distinct flow: the previous tests used source port 44444. */
        frame[14 + 20] = 0x9a;
        frame[14 + 21] = 0xbc;
        check(rv_packet_parse(&pkt, frame, frame_len) == 1,
              "scenario: parse timeout ClientHello");
        check(rv_engine_on_packet(engine, &pkt, frame, frame_len) ==
                  RV_FLOW_DISPOSITION_CAPTURE,
              "scenario: stage 1 applied");
        memset(&tkey, 0, sizeof(tkey));
        tkey.family = AF_INET;
        tkey.proto = 6;
        memcpy(tkey.src, pkt.src, 4);
        memcpy(tkey.dst, pkt.dst, 4);
        tkey.sport = pkt.sport;
        tkey.dport = pkt.dport;
        check(rv_engine_flow_view(engine, &tkey, &tview) == 1 &&
              tview.stage == 1 && tview.stage_deadline_ms != 0,
              "scenario: stage timer armed");
        t_first_profile = tview.profile_index;
        check(rv_engine_service(engine, 0) != 0,
              "scenario: service reports a pending deadline");
        check(rv_engine_service(engine, (uint64_t)-1) == 0,
              "scenario: expired deadlines are consumed");
        check(rv_engine_flow_view(engine, &tkey, &tview) == 1 &&
              tview.stage == 2 && tview.profile_index != t_first_profile,
              "scenario: timeout advanced stage 1 -> stage 2");
        check(rv_engine_on_packet(engine, &pkt, frame, frame_len) ==
                  RV_FLOW_DISPOSITION_CAPTURE,
              "scenario: stage 2 re-applied after timeout");
        (void)rv_engine_service(engine, (uint64_t)-1);
        check(rv_engine_flow_view(engine, &tkey, &tview) == 1 &&
              tview.bypassed,
              "scenario: final stage timeout -> bypass");
    }

    rv_engine_destroy(engine);
    engine = rv_engine_create_offline(&cfg, ".", err, sizeof(err));
    check(engine != NULL, "reload offline engine for SNI cache");
    if (engine != NULL) {
        check(rv_engine_verified_profile_for_sni(engine, "fallback.test") ==
              second_profile,
              "verified SNI strategy restored from disk");
        rv_engine_destroy(engine);
    }
    rv_config_free(&cfg);
    if (failures != 0) {
        printf("%d RX/auto-fallback test(s) failed\n", failures);
        return 1;
    }
    printf("all RX/auto-fallback tests passed\n");
    return 0;
}
