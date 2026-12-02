/*
 * Strategy engine tests for the hybrid "args" profile format:
 *   - compiled profile metadata (fake flags/order/offsets, TTL clamp,
 *     fake-quic-initial, wssize range),
 *   - interleaved fake/segment emission,
 *   - TCP timestamp (PAWS) shift from netbuild,
 *   - decoy QUIC Initial emission.
 */
#include "actions_internal.h"
#include "config.h"
#include "netbuild.h"
#include "packet.h"
#include "quic.h"
#include "strategies.h"

#include <stdio.h>
#include <string.h>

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

static void put32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);
    p[3] = (uint8_t)v;
}

/* Minimal but valid ClientHello with an SNI extension. */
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
    int i;

    if (bufsz < 160 + host_len) {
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
    for (i = 0; i < 32; i++) {
        buf[p++] = (uint8_t)(i + 1);
    }
    buf[p++] = 32;
    for (i = 0; i < 32; i++) {
        buf[p++] = (uint8_t)(0x40 + i);
    }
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

    memset(frame, 0, 1024);
    put16(frame + 12, 0x0800);
    ip[0] = 0x45;
    put16(ip + 2, (uint16_t)(20 + 20 + payload_len));
    put16(ip + 4, 0x4444);
    ip[8] = 64;
    ip[9] = 6;
    ip[12] = 10;
    ip[15] = 1;
    ip[16] = 1;
    ip[19] = 9;
    put16(tcp, 44444);
    put16(tcp + 2, dport);
    put32(tcp + 4, seq);
    put32(tcp + 8, ack);
    tcp[12] = 5 << 4;
    tcp[13] = 0x18;
    put16(tcp + 14, 65535);
    memcpy(tcp + 20, payload, payload_len);
    return 14 + 20 + 20 + payload_len;
}

/* TCP frame carrying a Timestamp option (kind 8) for the PAWS test. */
static size_t make_tcp_frame_ts(uint8_t *frame, uint16_t dport,
                                uint32_t tsval, uint32_t tsecr)
{
    uint8_t *ip = frame + 14;
    uint8_t *tcp = ip + 20;
    uint8_t *opt = tcp + 20;

    memset(frame, 0, 256);
    put16(frame + 12, 0x0800);
    ip[0] = 0x45;
    put16(ip + 2, (uint16_t)(20 + 32 + 8));
    put16(ip + 4, 0x5555);
    ip[8] = 64;
    ip[9] = 6;
    ip[12] = 10;
    ip[15] = 1;
    ip[16] = 1;
    ip[19] = 10;
    put16(tcp, 44444);
    put16(tcp + 2, dport);
    put32(tcp + 4, 1000);
    put32(tcp + 8, 2000);
    tcp[12] = 8 << 4; /* 32-byte header: 12 bytes of options + data offset */
    tcp[13] = 0x18;
    put16(tcp + 14, 65535);
    opt[0] = 0x01; /* NOP */
    opt[1] = 0x01; /* NOP */
    opt[2] = 0x08; /* TSopt */
    opt[3] = 0x0a;
    put32(opt + 4, tsval);
    put32(opt + 8, tsecr);
    memset(tcp + 32, 0x7a, 8);
    return 14 + 20 + 32 + 8;
}

static size_t make_udp_frame(uint8_t *frame, uint16_t dport,
                             const uint8_t *payload, size_t payload_len)
{
    uint8_t *ip = frame + 14;
    uint8_t *udp = ip + 20;

    memset(frame, 0, 1600);
    put16(frame + 12, 0x0800);
    ip[0] = 0x45;
    put16(ip + 2, (uint16_t)(20 + 8 + payload_len));
    put16(ip + 4, 0x6666);
    ip[8] = 64;
    ip[9] = 17;
    ip[12] = 10;
    ip[15] = 1;
    ip[16] = 1;
    ip[19] = 11;
    put16(udp, 51000);
    put16(udp + 2, dport);
    put16(udp + 4, (uint16_t)(8 + payload_len));
    memcpy(udp + 8, payload, payload_len);
    return 14 + 20 + 8 + payload_len;
}

static int find_test_profile(rv_engine *engine, const char *name,
                        rv_profile_info *out)
{
    size_t i;

    for (i = 0; i < 64; i++) {
        rv_profile_info info;

        if (!rv_engine_profile_info(engine, i, &info)) {
            break;
        }
        if (strcmp(info.name, name) == 0) {
            if (out != NULL) {
                *out = info;
            }
            return 1;
        }
    }
    return 0;
}

int main(void)
{
    rv_config cfg;
    rv_engine *engine;
    rv_engine_stats before;
    rv_engine_stats after;
    rv_profile_info info;
    rv_packet pkt;
    uint8_t hello[512];
    uint8_t frame[1700];
    uint8_t ts_frame[256];
    uint8_t quic[1300];
    uint8_t crypto[64];
    uint8_t dcid[8];
    size_t hello_len;
    size_t frame_len;
    size_t quic_len = 0;
    char err[256];
    int i;

    rv_config_defaults(&cfg);
    if (rv_config_load(&cfg, "tests/strategies_test.conf", 1) < 0) {
        printf("FAIL: cannot load tests/strategies_test.conf\n");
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

    /* 1. Compiled metadata of the hybrid profile. */
    if (!find_test_profile(engine, "st_hybrid", &info)) {
        printf("FAIL: st_hybrid profile not compiled\n");
        rv_engine_destroy(engine);
        rv_config_free(&cfg);
        return 1;
    }
    check(strcmp(info.strategy, "fakedsplit") == 0,
          "hybrid: strategy compiled");
    check(info.fake_count == 2, "hybrid: --fake-count");
    check(info.fake_order == 3, "hybrid: --fake-order=interleave");
    check(info.fake_payload_kind == 1, "hybrid: --fake-payload=tls");
    check(info.fake_sni_rotate == 1, "hybrid: --fake-sni-rotate");
    check(info.fake_flags == 0x18, "hybrid: --fake-flags=PA");
    check(info.fake_ts_offset == -100000, "hybrid: --fake-ts-offset (PAWS)");
    check(info.ttl_min == 3 && info.ttl_max == 7, "hybrid: --ttl-min/max");
    check(info.wssize_min == 1000 && info.wssize_max == 4000,
          "hybrid: --wssize-min/max");
    check(info.desync_data_packets == 2, "hybrid: --post-hello-split");
    check(info.segments == 2, "hybrid: --splits");
    check(info.split_sni_mode == 2, "hybrid: --split-pos=middle");
    check(info.on_verified_capture == 1, "hybrid: on_verified=capture kept");

    if (!find_test_profile(engine, "st_quic", &info)) {
        printf("FAIL: st_quic profile not compiled\n");
        rv_engine_destroy(engine);
        rv_config_free(&cfg);
        return 1;
    }
    check(strcmp(info.strategy, "quic_crypto_split") == 0,
          "quic: strategy compiled");
    check(info.fake_quic_initial == 1, "quic: --fake-quic-initial");

    /* Step 3: new profile keys. */
    if (find_test_profile(engine, "st_step3", &info)) {
        check(strcmp(info.strategy, "hostfakesplit") == 0,
              "step3: --desync=hostfakesplit");
        check(info.hostfake == 1, "step3: hostfake flag compiled");
        check(info.seqovl_fake == 100, "step3: --seqovl-fake=100");
        check(info.fake_sni_auto == 1, "step3: --fake-sni-auto");
    } else {
        check(0, "step3: st_step3 profile compiled");
    }
    if (find_test_profile(engine, "st_quic3", &info)) {
        check(info.fake_quic_repeats == 3, "step3: --fake-quic-repeats=3");
    } else {
        check(0, "step3: st_quic3 profile compiled");
    }

    /* Unit: same-length hostfake SNI + auto-selection bookkeeping. */
    {
        char name[64];
        const char *first;

        rv_tls_fake_sni_for_len(17, name, sizeof(name));
        check(strlen(name) == 17, "step3: hostfakesplit SNI keeps length");
        rv_tls_fake_sni_for_len(6, name, sizeof(name));
        check(strcmp(name, "vk.com") == 0,
              "step3: hostfakesplit uses a dictionary entry");
        rv_fake_sni_reset();
        first = rv_fake_sni_pick(0, 1);
        check(strcmp(first, "vk.com") == 0, "step3: auto pick starts at vk.com");
        rv_fake_sni_mark(0, 0);
        check(strcmp(rv_fake_sni_pick(0, 1), "vk.com") != 0,
              "step3: blocked candidate is skipped");
        check(rv_fake_sni_bad_mask() == 1u, "step3: bad mask tracks the entry");
        rv_fake_sni_reset();
        check(strcmp(rv_fake_sni_pick(0, 1), "vk.com") == 0,
              "step3: reset restores the candidate");
    }

    check(find_test_profile(engine, "st_quic", &info) &&
              info.quic_ttl == 4, "quic: --quic-ttl");

    /* 2. Interleaved emission: 2 fakes + 2 segments = 4 frames. */
    hello_len = build_client_hello(hello, sizeof(hello), "www.youtube.com");
    frame_len = make_tcp_frame(frame, 443, hello, hello_len, 1000, 2000);
    check(rv_packet_parse(&pkt, frame, frame_len) == 1,
          "parse hybrid ClientHello frame");
    rv_engine_get_stats(engine, &before);
    check(rv_engine_on_packet(engine, &pkt, frame, frame_len) ==
              RV_FLOW_DISPOSITION_CAPTURE,
          "hybrid ClientHello handled");
    rv_engine_get_stats(engine, &after);
    check(after.injected_frames - before.injected_frames == 4,
          "hybrid: interleave emits fake/segment/fake/segment");

    /*
     * 3. PAWS: shifting the TCP timestamp backwards must change the TSval and
     *    recompute the checksum (netbuild, used by --fake-ts-offset).
     */
    frame_len = make_tcp_frame_ts(ts_frame, 443, 1000000, 1234);
    check(rv_packet_parse(&pkt, ts_frame, frame_len) == 1,
          "parse frame with TCP timestamp option");
    {
        /* netbuild works on IP-start frames (IPPROTO_RAW); skip Ethernet. */
        uint8_t *tcp = ts_frame + 14 + pkt.l3_hdr_len;
        uint16_t csum_before = (uint16_t)((tcp[16] << 8) | tcp[17]);

        check(rv_tcp_shift_timestamp(ts_frame + 14, frame_len - 14, &pkt,
                                     -100000) == 0,
              "rv_tcp_shift_timestamp succeeds on TSopt");
        {
            uint32_t shifted = ((uint32_t)tcp[24] << 24) |
                               ((uint32_t)tcp[25] << 16) |
                               ((uint32_t)tcp[26] << 8) |
                               (uint32_t)tcp[27];
            uint16_t csum_after = (uint16_t)((tcp[16] << 8) | tcp[17]);

            check(shifted == 900000u, "PAWS: TSval shifted back");
            check(csum_after != csum_before,
                  "PAWS: TCP checksum recomputed");
        }
        check(rv_tcp_shift_timestamp(ts_frame + 14, frame_len - 14, &pkt,
                                     -2000000) == 0,
              "PAWS: large negative offset accepted");
        {
            uint32_t shifted = ((uint32_t)tcp[24] << 24) |
                               ((uint32_t)tcp[25] << 16) |
                               ((uint32_t)tcp[26] << 8) |
                               (uint32_t)tcp[27];

            check(shifted == 0, "PAWS: timestamp floored at zero");
        }
    }

    /* 4. Decoy QUIC Initial is emitted before the real Initial. */
    memset(crypto, 0x33, sizeof(crypto));
    for (i = 0; i < (int)sizeof(dcid); i++) {
        dcid[i] = (uint8_t)(0x10 + i);
    }
    if (rv_quic_initial_encode_crypto(dcid, sizeof(dcid), RV_QUIC_VERSION_1,
                                      crypto, sizeof(crypto), quic,
                                      sizeof(quic), &quic_len) == 0 &&
        quic_len > 0) {
        frame_len = make_udp_frame(frame, 443, quic, quic_len);
        check(rv_packet_parse(&pkt, frame, frame_len) == 1,
              "parse QUIC Initial frame");
        rv_engine_get_stats(engine, &before);
        check(rv_engine_on_packet(engine, &pkt, frame, frame_len) ==
                  RV_FLOW_DISPOSITION_CAPTURE,
              "QUIC Initial handled");
        rv_engine_get_stats(engine, &after);
        check(after.injected_frames >= before.injected_frames + 2,
              "quic: decoy Initial + strategy frames emitted");
    } else {
        printf("skip: QUIC Initial builder unavailable\n");
    }

    rv_engine_destroy(engine);
    rv_config_free(&cfg);
    remove("/tmp/rawveil-strategies-test-sni-cache.json");

    printf("%s (%d failure(s))\n", failures == 0 ? "PASS" : "FAIL", failures);
    return failures == 0 ? 0 : 1;
}
