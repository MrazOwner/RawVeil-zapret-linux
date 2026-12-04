/*
 * Offline probe for a real config file: feeds one TLS ClientHello and prints
 * what the engine actually emitted.  Usage:
 *
 *   ./build/pipeline_probe_test <cfg> <base_dir> <sni>
 *
 * Used to check that a [pipeline.*] config still produces split segments (and
 * not only fakes or nothing at all).
 */
#include "config.h"
#include "packet.h"
#include "strategies.h"

#include <stdio.h>
#include <string.h>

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

static size_t make_tcp_frame(uint8_t *frame, uint16_t dport,
                             const uint8_t *payload, size_t payload_len,
                             uint32_t seq, uint32_t ack)
{
    uint8_t *ip = frame + 14;
    uint8_t *tcp = ip + 20;

    memset(frame, 0, 1200);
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
    put16(tcp, 44444);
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

int main(int argc, char **argv)
{
    rv_config cfg;
    rv_engine *engine;
    rv_engine_stats st;
    rv_packet pkt;
    uint8_t hello[512];
    uint8_t frame[1200];
    size_t hello_len;
    size_t frame_len;
    char err[512];
    int rc;

    if (argc < 4) {
        printf("usage: %s <cfg> <base_dir> <sni>\n", argv[0]);
        return 2;
    }
    rv_config_defaults(&cfg);
    if (rv_config_load(&cfg, argv[1], 1) < 0) {
        printf("FAIL: cannot load %s\n", argv[1]);
        return 1;
    }
    engine = rv_engine_create_offline(&cfg, argv[2], err, sizeof(err));
    if (engine == NULL) {
        printf("FAIL: engine: %s\n", err);
        return 1;
    }
    hello_len = build_client_hello(hello, sizeof(hello), argv[3]);
    frame_len = make_tcp_frame(frame, 443, hello, hello_len, 1000, 2000);
    if (rv_packet_parse(&pkt, frame, frame_len) != 1) {
        printf("FAIL: cannot parse the probe frame\n");
        return 1;
    }
    memset(&st, 0, sizeof(st));
    rc = rv_engine_on_packet(engine, &pkt, frame, frame_len);
    rv_engine_get_stats(engine, &st);
    {
        rv_profile_stats_row rows[64];
        size_t n = rv_engine_profile_stats(engine, rows, 64);
        size_t i;

        for (i = 0; i < n; i++) {
            if (rows[i].attempts > 0) {
                printf("  step: %-24s stage=%d attempts=%llu\n",
                       rows[i].name, rows[i].stage,
                       (unsigned long long)rows[i].attempts);
            }
        }
    }
    printf("disposition=%d matched=%llu strategy=%llu injected=%llu "
           "skipped=%llu passthrough=%llu flows=%zu armed=%zu\n",
           rc,
           (unsigned long long)st.matched_packets,
           (unsigned long long)st.strategy_packets,
           (unsigned long long)st.injected_frames,
           (unsigned long long)st.skipped_truncated,
           (unsigned long long)st.passthrough_frames,
           rv_engine_tracker_count(engine),
           rv_engine_armed_count(engine));
    rv_engine_destroy(engine);
    rv_config_free(&cfg);
    return 0;
}
