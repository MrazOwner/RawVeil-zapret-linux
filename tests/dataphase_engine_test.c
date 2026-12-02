/* Data-phase escalation end to end: slow stream -> wssize tightened -> stage. */
#include "config.h"
#include "dataphase.h"
#include "packet.h"
#include "strategies.h"
#include "tracker.h"

#include <arpa/inet.h>
#include <stdio.h>
#include <string.h>
#include <time.h>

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

static void put16(uint8_t *p, uint16_t v)
{
    p[0] = (uint8_t)(v >> 8);
    p[1] = (uint8_t)(v & 0xffu);
}

static size_t build_hello(uint8_t *buf, size_t sz, const char *host)
{
    size_t p = 5, hs = p, body, ext, data, lenpos, hl = strlen(host);

    memset(buf, 0, sz);
    buf[0] = 0x16; buf[1] = 0x03; buf[2] = 0x01;
    p += 4; body = p;
    put16(buf + p, 0x0303); p += 2;
    for (int i = 0; i < 32; i++) buf[p++] = (uint8_t)(i + 1);
    buf[p++] = 0; put16(buf + p, 2); p += 2;
    put16(buf + p, 0x1301); p += 2;
    buf[p++] = 1; buf[p++] = 0;
    ext = p; p += 2; data = p;
    put16(buf + p, 0x0000); p += 2;
    lenpos = p; p += 2;
    put16(buf + p, (uint16_t)(3 + hl)); p += 2;
    buf[p++] = 0; put16(buf + p, (uint16_t)hl); p += 2;
    memcpy(buf + p, host, hl); p += hl;
    put16(buf + lenpos, (uint16_t)(p - (lenpos + 2)));
    put16(buf + ext, (uint16_t)(p - data));
    buf[hs] = 0x01;
    buf[hs + 1] = (uint8_t)((p - body) >> 16);
    buf[hs + 2] = (uint8_t)((p - body) >> 8);
    buf[hs + 3] = (uint8_t)(p - body);
    put16(buf + 3, (uint16_t)(p - 5));
    return p;
}

static size_t make_frame(uint8_t *f, uint16_t sport, const uint8_t *pl,
                         size_t plen)
{
    uint8_t *ip = f + 14, *tcp = ip + 20;

    memset(f, 0, 768);
    put16(f + 12, 0x0800);
    ip[0] = 0x45;
    put16(ip + 2, (uint16_t)(40 + plen));
    ip[8] = 64; ip[9] = 6; ip[12] = 10; ip[15] = 1; ip[16] = 1; ip[19] = 2;
    put16(tcp, sport); put16(tcp + 2, 443);
    tcp[12] = 5 << 4; tcp[13] = 0x18;
    put16(tcp + 14, 65535);
    memcpy(tcp + 20, pl, plen);
    return 14 + 40 + plen;
}

int main(void)
{
    rv_config cfg;
    rv_engine *engine;
    rv_packet pkt;
    rv_flow_key key;
    rv_tracker_view view;
    uint8_t hello[512], frame[768];
    size_t hl, fl;
    char err[256];
    time_t t;
    int first;

    rv_config_defaults(&cfg);
    if (rv_config_load(&cfg, "tests/dataphase_engine.conf", 1) < 0) {
        printf("FAIL: cannot load conf\n");
        return 1;
    }
    engine = rv_engine_create_offline(&cfg, ".", err, sizeof(err));
    if (engine == NULL) {
        printf("FAIL: engine: %s\n", err);
        return 1;
    }

    hl = build_hello(hello, sizeof(hello), "dp.test");
    fl = make_frame(frame, 45001, hello, hl);
    check(rv_packet_parse(&pkt, frame, fl) == 1, "dp: parse ClientHello");
    check(rv_engine_on_packet(engine, &pkt, frame, fl) ==
              RV_FLOW_DISPOSITION_CAPTURE,
          "dp: first profile applied");
    memset(&key, 0, sizeof(key));
    key.family = pkt.family; key.proto = pkt.proto;
    memcpy(key.src, pkt.src, 4); memcpy(key.dst, pkt.dst, 4);
    key.sport = pkt.sport; key.dport = pkt.dport;
    check(rv_engine_flow_view(engine, &key, &view) == 1 &&
              view.profile_index >= 0, "dp: flow tracked");
    first = view.profile_index;

    t = time(NULL);
    (void)rv_engine_handle_rx_stats(engine, &key, 0, 1, t);
    check(rv_engine_handle_rx_stats(engine, &key, 500000, 100, t + 1) == 0,
          "dp: burst fills min_bytes without escalating");
    check(rv_engine_handle_rx_stats(engine, &key, 500500, 101, t + 2) == 0,
          "dp: first slow window is only observed");
    (void)rv_engine_handle_rx_stats(engine, &key, 501000, 102, t + 3);
    check(rv_engine_flow_view(engine, &key, &view) == 1 && view.throttled == 1 &&
              view.throttle_wssize == 4096,
          "dp: two slow windows tighten wssize");

    (void)rv_engine_handle_rx_stats(engine, &key, 501500, 103, t + 4);
    (void)rv_engine_handle_rx_stats(engine, &key, 502000, 104, t + 5);
    check(rv_engine_flow_view(engine, &key, &view) == 1 &&
              view.profile_index != first,
          "dp: still slow -> next stage selected");

    /* a healthy flow must never escalate */
    fl = make_frame(frame, 45002, hello, hl);
    check(rv_packet_parse(&pkt, frame, fl) == 1, "dp: parse fast ClientHello");
    (void)rv_engine_on_packet(engine, &pkt, frame, fl);
    memset(&key, 0, sizeof(key));
    key.family = pkt.family; key.proto = pkt.proto;
    memcpy(key.src, pkt.src, 4); memcpy(key.dst, pkt.dst, 4);
    key.sport = pkt.sport; key.dport = pkt.dport;
    (void)rv_engine_handle_rx_stats(engine, &key, 0, 1, t);
    (void)rv_engine_handle_rx_stats(engine, &key, 500000, 100, t + 1);
    (void)rv_engine_handle_rx_stats(engine, &key, 5500000, 900, t + 2);
    (void)rv_engine_handle_rx_stats(engine, &key, 10500000, 1800, t + 3);
    check(rv_engine_flow_view(engine, &key, &view) == 1 && view.throttled == 0,
          "dp: fast flow stays untouched");

    printf("%s (%d failure(s))\n", failures == 0 ? "PASS" : "FAIL", failures);
    return failures == 0 ? 0 : 1;
}
