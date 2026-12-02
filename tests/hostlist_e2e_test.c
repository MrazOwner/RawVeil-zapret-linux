/* End-to-end hostlist test: a terminal RST makes the SNI learnable, and the
 * next flow with the same SNI is routed to [global] auto_hostlist_profile. */
#include "config.h"
#include "hostlist.h"
#include "packet.h"
#include "rx_event.h"
#include "strategies.h"
#include "tracker.h"

#include <arpa/inet.h>
#include <stdio.h>
#include <string.h>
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

static size_t make_tcp_frame(uint8_t *frame, uint16_t sport, uint16_t dport,
                             const uint8_t *payload, size_t payload_len,
                             uint32_t seq, uint32_t ack)
{
    uint8_t *ip = frame + 14;
    uint8_t *tcp = ip + 20;

    memset(frame, 0, 768);
    put16(frame + 12, 0x0800);
    ip[0] = 0x45;
    put16(ip + 2, (uint16_t)(20 + 20 + payload_len));
    put16(ip + 4, 0x2222);
    ip[8] = 64;
    ip[9] = 6;
    ip[12] = 10;
    ip[15] = 1;
    ip[16] = 1;
    ip[19] = 2;
    put16(tcp, sport);
    put16(tcp + 2, dport);
    tcp[4] = (uint8_t)(seq >> 24);
    tcp[5] = (uint8_t)(seq >> 16);
    tcp[6] = (uint8_t)(seq >> 8);
    tcp[7] = (uint8_t)seq;
    tcp[8] = (uint8_t)(ack >> 24);
    tcp[9] = (uint8_t)(ack >> 16);
    tcp[10] = (uint8_t)(ack >> 8);
    tcp[11] = (uint8_t)ack;
    tcp[12] = 5 << 4;
    tcp[13] = 0x18;
    put16(tcp + 14, 65535);
    memcpy(tcp + 20, payload, payload_len);
    return 14 + 20 + 20 + payload_len;
}

int main(void)
{
    const char *cache = "/tmp/rv-e2e-hostlist.txt";
    rv_config cfg;
    rv_engine *engine;
    rv_packet pkt;
    rv_packet pkt2;
    rv_rx_event event;
    rv_flow_key key;
    uint8_t hello[512];
    uint8_t frame[768];
    uint8_t frame2[768];
    size_t hello_len;
    size_t frame_len;
    size_t frame2_len;
    char err[256];
    int first_disposition;
    int first_profile = -1;

    (void)unlink(cache);
    rv_config_defaults(&cfg);
    if (rv_config_load(&cfg, "tests/hostlist_e2e.conf", 1) < 0) {
        printf("FAIL: cannot load tests/hostlist_e2e.conf\n");
        rv_config_free(&cfg);
        return 1;
    }
    err[0] = '\0';
    engine = rv_engine_create_offline(&cfg, ".", err, sizeof(err));
    if (engine == NULL) {
        printf("FAIL: offline engine: %s\n", err);
        rv_config_free(&cfg);
        return 1;
    }

    /* 1. Handshake through the victim profile. */
    hello_len = build_client_hello(hello, sizeof(hello), "e2e.test");
    frame_len = make_tcp_frame(frame, 44444, 443, hello, hello_len, 1000, 2000);
    check(rv_packet_parse(&pkt, frame, frame_len) == 1,
          "e2e: parse ClientHello");
    first_disposition = (int)rv_engine_on_packet(engine, &pkt, frame, frame_len);
    check(first_disposition == (int)RV_FLOW_DISPOSITION_CAPTURE,
          "e2e: victim profile applied (CAPTURE)");
    check(rv_hostlist_contains(cache, "e2e.test", 3600) == 0,
          "e2e: nothing learned before the failure");
    memset(&key, 0, sizeof(key));
    key.family = pkt.family;
    key.proto = pkt.proto;
    memcpy(key.src, pkt.src, 4);
    memcpy(key.dst, pkt.dst, 4);
    key.sport = pkt.sport;
    key.dport = pkt.dport;
    {
        rv_tracker_view first_view;

        check(rv_engine_flow_view(engine, &key, &first_view) == 1 &&
              first_view.profile_index >= 0,
              "e2e: first flow profile recorded");
        first_profile = first_view.profile_index;
    }

    /* 2. Terminal RST: no next stage -> bypass + learn. */
    memset(&event, 0, sizeof(event));
    event.type = RV_RX_RST;
    event.family = AF_INET;
    event.proto = 6;
    memcpy(event.src, pkt.dst, 4);
    memcpy(event.dst, pkt.src, 4);
    event.sport = pkt.dport;
    event.dport = pkt.sport;
    check(rv_engine_on_rx(engine, &event) == RV_FLOW_DISPOSITION_BYPASS,
          "e2e: terminal RST ends in BYPASS");
    check(rv_hostlist_contains(cache, "e2e.test", 3600) == 1,
          "e2e: failed SNI learned into the hostlist");
    check(rv_hostlist_count(cache, 3600) == 1,
          "e2e: exactly one entry learned");

    /* 3. A new flow to the same SNI goes to the auto_hostlist profile. */
    frame2_len = make_tcp_frame(frame2, 44555, 443, hello, hello_len, 3000,
                                4000);
    check(rv_packet_parse(&pkt2, frame2, frame2_len) == 1,
          "e2e: parse second ClientHello");
    (void)rv_engine_on_packet(engine, &pkt2, frame2, frame2_len);
    memset(&key, 0, sizeof(key));
    key.family = pkt2.family;
    key.proto = pkt2.proto;
    memcpy(key.src, pkt2.src, 4);
    memcpy(key.dst, pkt2.dst, 4);
    key.sport = pkt2.sport;
    key.dport = pkt2.dport;
    {
        rv_tracker_view view;

        check(rv_engine_flow_view(engine, &key, &view) == 1,
              "e2e: second flow tracked");
        check(view.profile_index >= 0 && view.profile_index != first_profile,
              "e2e: learned SNI routed to the auto hostlist profile");
    }

    /* 4. Non-TLS feedback must not add entries. */
    {
        uint8_t stun[20];

        memset(stun, 0, sizeof(stun));
        put16(stun, 0x0001);
        put16(stun + 2, 0);
        put16(stun + 4, 0x2112);
        put16(stun + 6, 0xa442);
        frame_len = make_tcp_frame(frame, 44666, 443, stun, sizeof(stun),
                                   5000, 6000);
        if (rv_packet_parse(&pkt, frame, frame_len) == 1) {
            (void)rv_engine_on_packet(engine, &pkt, frame, frame_len);
        }
        memset(&event, 0, sizeof(event));
        event.type = RV_RX_RST;
        event.family = AF_INET;
        event.proto = 6;
        memcpy(event.src, pkt.dst, 4);
        memcpy(event.dst, pkt.src, 4);
        event.sport = pkt.dport;
        event.dport = pkt.sport;
        (void)rv_engine_on_rx(engine, &event);
    }
    check(rv_hostlist_count(cache, 3600) == 1,
          "e2e: non-TLS flow learned nothing");

    (void)unlink(cache);
    printf("%s (%d failure(s))\n", failures == 0 ? "PASS" : "FAIL", failures);
    return failures == 0 ? 0 : 1;
}
