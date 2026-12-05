#include "actions_internal.h"
#include "config.h"
#include "packet.h"
#include "strategies.h"
#include "tls_parser.h"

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

static uint16_t get16(const uint8_t *p)
{
    return (uint16_t)(((uint16_t)p[0] << 8) | p[1]);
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

static size_t make_udp_frame(uint8_t *frame, uint16_t dport,
                             const uint8_t *payload, size_t payload_len)
{
    uint8_t *ip = frame + 14;
    uint8_t *udp = ip + 20;

    memset(frame, 0, 256);
    put16(frame + 12, 0x0800);
    ip[0] = 0x45;
    put16(ip + 2, (uint16_t)(20 + 8 + payload_len));
    put16(ip + 4, 0x3333);
    ip[8] = 64;
    ip[9] = 17;
    ip[12] = 10;
    ip[15] = 1;
    ip[16] = 1;
    ip[19] = 2;
    put16(udp, 5000);
    put16(udp + 2, dport);
    put16(udp + 4, (uint16_t)(8 + payload_len));
    memcpy(udp + 8, payload, payload_len);
    return 14 + 20 + 8 + payload_len;
}

int main(void)
{
    rv_config cfg;
    rv_engine *engine;
    rv_engine_stats before;
    rv_engine_stats after;
    rv_packet pkt;
    rv_flow_key key;
    uint8_t hello[512];
    uint8_t frame[768];
    uint8_t qframe[1600];
    uint8_t quic[1200];
    uint8_t stun[20];
    size_t hello_len;
    size_t frame_len;
    char err[256];
    int i;

    rv_config_defaults(&cfg);
    if (rv_config_load(&cfg, "tests/engine_test.conf", 1) < 0) {
        printf("FAIL: cannot load tests/engine_test.conf\n");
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

    hello_len = build_client_hello(hello, sizeof(hello), "another.test");
    frame_len = make_tcp_frame(frame, 443, hello, hello_len, 1000, 2000);
    check(rv_packet_parse(&pkt, frame, frame_len) == 1,
          "parse TLS/TCP frame");
    memset(&key, 0, sizeof(key));
    key.family = pkt.family;
    key.proto = pkt.proto;
    memcpy(key.src, pkt.src, 4);
    memcpy(key.dst, pkt.dst, 4);
    key.sport = pkt.sport;
    key.dport = pkt.dport;

    rv_engine_get_stats(engine, &before);
    check(rv_engine_on_packet(engine, &pkt, frame, frame_len) ==
              RV_FLOW_DISPOSITION_CAPTURE,
          "handle TLS ClientHello (handshake pending -> CAPTURE)");
    rv_engine_get_stats(engine, &after);
    check(after.strategy_packets == before.strategy_packets + 1,
          "TCP strategy applied once");
    check(after.injected_frames >= before.injected_frames + 2,
          "multisplit emitted segments");
    check(rv_engine_tracker_count(engine) == 1, "TCP flow tracked");
    {
        rv_tracker_view view;

        check(rv_engine_flow_view(engine, &key, &view) == 1 &&
              view.profile_index >= 0 && view.stage == 1 &&
              view.stage_deadline_ms != 0,
              "stage 1 locked with an armed timer");
    }

    rv_engine_get_stats(engine, &before);
    check(rv_engine_on_packet(engine, &pkt, frame, frame_len) ==
              RV_FLOW_DISPOSITION_CAPTURE,
          "handle retransmitted ClientHello");
    rv_engine_get_stats(engine, &after);
    check(after.strategy_packets == before.strategy_packets,
          "strategy not repeated for handled flow");
    check(after.injected_frames > before.injected_frames,
          "handled flow is re-emitted");

    /*
     * Retransmit storm protection: re-splitting a retransmitted ClientHello is
     * bounded, after which the original in-order payload is emitted as a
     * single frame so the handshake can complete.
     */
    {
        int saw_single = 0;
        int k;

        for (k = 0; k < 4; k++) {
            uint64_t delta;

            rv_engine_get_stats(engine, &before);
            check(rv_engine_on_packet(engine, &pkt, frame, frame_len) ==
                      RV_FLOW_DISPOSITION_CAPTURE,
                  "handle ClientHello retransmit (bounded re-split)");
            rv_engine_get_stats(engine, &after);
            delta = after.injected_frames - before.injected_frames;
            if (delta == 1) {
                saw_single = 1;
            }
        }
        check(saw_single, "re-split budget exhausted -> original ClientHello");
        check(after.resplit_capped >= 1, "re-split budget counter");
    }

    {
        uint8_t data[64];

        memset(data, 0x5a, sizeof(data));
        frame_len = make_tcp_frame(frame, 443, data, sizeof(data),
                                   5000, 6000);
        check(rv_packet_parse(&pkt, frame, frame_len) == 1,
              "parse TLS application-data frame");
        rv_engine_get_stats(engine, &before);
        check(rv_engine_on_packet(engine, &pkt, frame, frame_len) ==
                  RV_FLOW_DISPOSITION_CAPTURE,
              "handle TLS application data");
        rv_engine_get_stats(engine, &after);
        check(after.injected_frames == before.injected_frames + 2,
              "data-phase desync emits two segments");
    }

    /* A more specific filter_sni profile (strategy=none) must win over the
     * broad TCP/443 profile and must not split the ClientHello. */
    hello_len = build_client_hello(hello, sizeof(hello), "engine.test");
    frame_len = make_tcp_frame(frame, 443, hello, hello_len, 3000, 4000);
    frame[14 + 20] = 0xad;
    frame[14 + 21] = 0x01;
    check(rv_packet_parse(&pkt, frame, frame_len) == 1,
          "parse SNI-specific frame");
    rv_engine_get_stats(engine, &before);
    check(rv_engine_on_packet(engine, &pkt, frame, frame_len) ==
              RV_FLOW_DISPOSITION_CAPTURE,
          "handle SNI-specific ClientHello");
    rv_engine_get_stats(engine, &after);
    check(after.strategy_packets == before.strategy_packets,
          "SNI-specific strategy=none selected");
    check(after.injected_frames == before.injected_frames + 1,
          "strategy=none emits only the original");

    memset(stun, 0, sizeof(stun));
    stun[1] = 0x01;
    stun[4] = 0x21;
    stun[5] = 0x12;
    stun[6] = 0xa4;
    stun[7] = 0x42;
    frame_len = make_udp_frame(frame, 50010, stun, sizeof(stun));
    check(rv_packet_parse(&pkt, frame, frame_len) == 1,
          "parse STUN/UDP frame");

    for (i = 0; i < 3; i++) {
        rv_flow_disposition disposition;

        rv_engine_get_stats(engine, &before);
        disposition = rv_engine_on_packet(engine, &pkt, frame, frame_len);
        rv_engine_get_stats(engine, &after);
        if (i < 2) {
            check(disposition == RV_FLOW_DISPOSITION_CAPTURE,
                  "UDP session stays captured during the freeze window");
            check(after.strategy_packets == before.strategy_packets + 1,
                  "fake_session applied during freeze window");
            check(after.injected_frames == before.injected_frames + 3,
                  "fake_session emitted fakes + original");
        } else {
            check(disposition == RV_FLOW_DISPOSITION_BYPASS,
                  "frozen UDP session is handed back to the kernel");
            check(after.strategy_packets == before.strategy_packets,
                  "fake_session frozen after threshold");
            check(after.injected_frames == before.injected_frames + 1,
                  "frozen flow only re-emits original");
        }
    }

    /* No matching profile in redirect mode must pass the frame through. */
    frame_len = make_tcp_frame(frame, 446, hello, 16, 5000, 6000);
    check(rv_packet_parse(&pkt, frame, frame_len) == 1,
          "parse unhandled TCP frame");
    rv_engine_get_stats(engine, &before);
    check(rv_engine_on_packet(engine, &pkt, frame, frame_len) ==
              RV_FLOW_DISPOSITION_BYPASS,
          "unhandled frame passed through");
    rv_engine_get_stats(engine, &after);
    check(after.passthrough_frames == before.passthrough_frames + 1 &&
          after.injected_frames == before.injected_frames + 1,
          "raw passthrough emitted one frame");

    /* QUIC Initial → quic_fragment emits two IP fragments, no duplicate. */
    memset(quic, 0, sizeof(quic));
    quic[0] = 0xc0;
    quic[1] = 0;
    quic[2] = 0;
    quic[3] = 0;
    quic[4] = 1;
    quic[5] = 8;
    for (i = 0; i < 8; i++) {
        quic[6 + i] = (uint8_t)(i + 1);
    }
    quic[14] = 0;
    quic[15] = 0;
    quic[16] = 0x40u | (((sizeof(quic) - 18u) >> 8) & 0x3fu);
    quic[17] = (uint8_t)((sizeof(quic) - 18u) & 0xffu);
    quic[18] = 0;
    frame_len = make_udp_frame(qframe, 443, quic, sizeof(quic));
    check(rv_packet_parse(&pkt, qframe, frame_len) == 1,
          "parse QUIC/UDP frame");
    rv_engine_get_stats(engine, &before);
    check(rv_engine_on_packet(engine, &pkt, qframe, frame_len) ==
              RV_FLOW_DISPOSITION_CAPTURE,
          "handle QUIC Initial");
    rv_engine_get_stats(engine, &after);
    check(after.strategy_packets == before.strategy_packets + 1,
          "quic_fragment strategy applied");
    check(after.fragmented_packets == before.fragmented_packets + 1,
          "QUIC datagram fragmented");
    check(after.injected_frames == before.injected_frames + 2,
          "quic_fragment emitted two fragments");

    /*
     * fake_sni must work when the ClientHello record is incomplete: a large
     * (Chrome-like) ClientHello spans several TCP segments, so the captured
     * payload is only the first part of the TLS record.  The length-changing
     * rebuild cannot handle that; the in-place SNI substitution must still
     * produce the fake frames.
     */
    {
        uint8_t big[4096];
        rv_tls_rebuild_options opts;
        rv_tls_info partial;
        int big_len;
        size_t cut;

        memset(&opts, 0, sizeof(opts));
        opts.padding_max = 64;
        hello_len = build_client_hello(hello, sizeof(hello), "fake.test");
        big_len = rv_tls_rebuild_client_hello(hello, hello_len, &opts, big,
                                              sizeof(big));
        check(big_len > (int)hello_len, "padding grows fake.test ClientHello");
        /* Cut inside the padding: record incomplete, SNI still present. */
        cut = (size_t)big_len - 8;
        check(rv_tls_parse_client_hello(big, cut, &partial) == 1 &&
              partial.has_sni &&
              partial.sni_offset + partial.sni_len <= cut,
              "partial record still exposes the SNI");
        frame_len = make_tcp_frame(frame, 443, big, cut, 7000, 8000);
        /* Distinct flow (the previous TCP tests used source port 44444). */
        frame[14 + 20] = 0x12;
        frame[14 + 21] = 0x34;
        check(rv_packet_parse(&pkt, frame, frame_len) == 1,
              "parse partial ClientHello segment");
        rv_engine_get_stats(engine, &before);
        check(rv_engine_on_packet(engine, &pkt, frame, frame_len) ==
                  RV_FLOW_DISPOSITION_CAPTURE,
              "handle partial ClientHello with fake_sni");
        rv_engine_get_stats(engine, &after);
        /* 2 fakes + 2 split segments; without the in-place fallback only the
         * split would be emitted (2 frames). */
        check(after.injected_frames >= before.injected_frames + 4,
              "fake frames sent for a partial ClientHello record");
    }

    check(rv_engine_tracker_count(engine) == 6, "TCP and UDP flows tracked");
    rv_engine_get_stats(engine, &after);
    /* 8 original matches + 4 bounded-retransmit calls + 1 partial hello. */
    check(after.matched_packets == 13, "matched packet counter");
    check(after.send_errors == 0, "no offline send errors");

    check(rv_engine_keep_original(engine) == 0,
          "normal-size UDP original keeps keep_original clear");

    /*
     * Oversized UDP original: a fake_session profile gets a >MTU STUN
     * datagram.  The fakes must still be sent, the original must not be
     * rebuilt (EMSGSIZE) and keep_original must be set so capture_process()
     * hands the captured packet back to the kernel (NF_ACCEPT/GSO segment).
     */
    {
        uint8_t big_stun[2000];
        uint8_t big_frame[4096];

        memset(big_stun, 0, sizeof(big_stun));
        big_stun[1] = 0x01;
        big_stun[4] = 0x21;
        big_stun[5] = 0x12;
        big_stun[6] = 0xa4;
        big_stun[7] = 0x42;
        frame_len = make_udp_frame(big_frame, 54443, big_stun,
                                   sizeof(big_stun));
        check(rv_packet_parse(&pkt, big_frame, frame_len) == 1,
              "parse oversized STUN/UDP frame");
        check(!udp_original_fits(engine, &pkt),
              "oversized UDP original detected (> MTU)");
        rv_engine_get_stats(engine, &before);
        check(rv_engine_on_packet(engine, &pkt, big_frame, frame_len) ==
                  RV_FLOW_DISPOSITION_CAPTURE,
              "oversized UDP original is not a build failure");
        rv_engine_get_stats(engine, &after);
        check(rv_engine_keep_original(engine) == 1,
              "oversized UDP original asks capture to keep it");
        check(after.injected_frames == before.injected_frames + 2,
              "only fakes were injected for the oversized original");
        check(after.resent_frames == before.resent_frames,
              "oversized UDP original was not rebuilt");
    }

    check(find_profile_by_name(engine, "sni_case") != NULL &&
              find_profile_by_name(engine, "sni_case")->sni_mangle_case == 1,
          "config: sni_mangle=case sets the profile flag");

    {
        /* The mangled ClientHello must actually be what gets emitted, with
         * the same length and only the SNI letter case changed. */
        rv_compiled_profile *casep =
            find_profile_by_name(engine, "sni_case");
        rv_flow_key mkey;
        rv_tracker_view mview;
        rv_tls_info before_tls;
        rv_tls_info emitted_tls;
        uint8_t orig_payload[512];
        size_t orig_len;

        hello_len = build_client_hello(hello, sizeof(hello), "mangle.test");
        frame_len = make_tcp_frame(frame, 443, hello, hello_len, 9100, 9200);
        orig_len = hello_len;
        memcpy(orig_payload, hello, orig_len);
        check(rv_packet_parse(&pkt, frame, frame_len) == 1 &&
                  rv_tls_parse_client_hello(hello, hello_len,
                                            &before_tls) == 1 &&
                  before_tls.has_sni,
              "mangle engine: source ClientHello parses");
        memset(&mview, 0, sizeof(mview));
        mview.profile_index = -1;
        fill_flow_key(&mkey, &pkt);
        engine->tx_count = 0;
        check(casep != NULL &&
                  apply_tcp_strategy(engine, casep, &mkey, &mview, frame,
                                     frame_len, &pkt) == 1 &&
                  engine->tx_count > 0,
              "mangle engine: strategy emits a frame");
        if (engine->tx_count > 0) {
            const uint8_t *f = engine->tx_frames[0].data;
            size_t flen = engine->tx_frames[0].len;
            size_t poff = pkt.l3_hdr_len + pkt.l4_hdr_len;

            check(flen == poff + orig_len &&
                      rv_tls_parse_client_hello(f + poff, orig_len,
                                                &emitted_tls) == 1 &&
                      emitted_tls.has_sni &&
                      strcasecmp(emitted_tls.sni, "mangle.test") == 0 &&
                      memcmp(f + poff, orig_payload, orig_len) != 0,
                  "mangle engine: emitted ClientHello is case-mangled");
        }
        engine->tx_count = 0;
    }

    /*
     * Unknown sni_mangle values must be rejected at engine compile time, and
     * the opt-in youtube-case preset must load/compile offline and route
     * youtube.com to the case-mangled profile.
     */
    {
        static const char bad_path[] =
            "/tmp/rawveil-engine-test-bad-sni-mangle.conf";
        rv_config bad;
        rv_config ycfg;
        rv_engine *yeng;
        FILE *fp;
        char yerr[256];

        fp = fopen(bad_path, "w");
        if (fp != NULL) {
            (void)fputs("[global]\ninterface = lo\n"
                        "[profile.bad]\nenabled = true\n"
                        "filter_proto = tcp\nfilter_ports = 443\n"
                        "filter_l7 = tls\nstrategy = none\n"
                        "sni_mangle = bogus\n", fp);
            fclose(fp);
        }
        rv_config_defaults(&bad);
        check(rv_config_load(&bad, bad_path, 1) == 0,
              "config: sni_mangle bogus loads (engine must reject)");
        check(rv_engine_create_offline(&bad, ".", yerr,
                                       sizeof(yerr)) == NULL,
              "config: unknown sni_mangle rejected by engine");
        rv_config_free(&bad);
        (void)remove(bad_path);

        rv_config_defaults(&ycfg);
        check(rv_config_load(&ycfg, "etc/presets/youtube-case.conf", 1) == 0 &&
                  rv_config_validate(&ycfg) == 0,
              "youtube-case.conf: loads/validates offline");
        yeng = rv_engine_create_offline(&ycfg, "etc/presets", yerr,
                                        sizeof(yerr));
        check(yeng != NULL, "youtube-case.conf: offline engine compiles");
        if (yeng != NULL) {
            rv_compiled_profile *casep =
                find_profile_by_name(yeng, "youtube_web_case");

            check(casep != NULL && casep->sni_mangle_case == 1,
                  "youtube-case.conf: youtube_web_case has sni_mangle=case");
            hello_len = build_client_hello(hello, sizeof(hello),
                                           "www.youtube.com");
            frame_len = make_tcp_frame(frame, 443, hello, hello_len,
                                       9000, 9100);
            if (rv_packet_parse(&pkt, frame, frame_len) == 1) {
                int l7 = (int)detect_packet_l7(&pkt, frame, NULL, 0);

                check(find_profile(yeng, &pkt, NULL, (unsigned)l7,
                                   "www.youtube.com") == casep,
                      "youtube-case.conf: route picks youtube_web_case");
            } else {
                check(0, "youtube-case.conf: route test frame parses");
            }
            rv_engine_destroy(yeng);
        }
        rv_config_free(&ycfg);
    }

    /* ------------------------------------------------------------------ */
    /* Experimental tls_ip_fragment (TCP/IP fragmentation of ClientHello).  */
    /* ------------------------------------------------------------------ */
    {
        rv_compiled_profile *ipf = find_profile_by_name(engine, "ipfrag");
        rv_flow_key ikey;
        rv_tracker_view iview;
        static char long_host[201];
        size_t i2;

        for (i2 = 0; i2 < sizeof(long_host) - 1; i2++) {
            long_host[i2] = (char)('a' + (i2 % 26));
        }
        long_host[sizeof(long_host) - 1] = '\0';

        check(ipf != NULL && ipf->strategy == RV_STRATEGY_TLS_IP_FRAGMENT &&
                  ipf->frag_size == 256,
              "config: strategy tls_ip_fragment and frag_size parsed");

        hello_len = build_client_hello(hello, sizeof(hello), long_host);
        frame_len = make_tcp_frame(frame, 443, hello, hello_len, 11000, 12000);
        check(rv_packet_parse(&pkt, frame, frame_len) == 1,
              "ipfrag: parse big ClientHello frame");
        memset(&iview, 0, sizeof(iview));
        iview.profile_index = -1;
        fill_flow_key(&ikey, &pkt);
        engine->tx_count = 0;
        check(ipf != NULL &&
                  apply_tcp_strategy(engine, ipf, &ikey, &iview, frame,
                                     frame_len, &pkt) == 1 &&
                  engine->tx_count == 2,
              "ipfrag: ClientHello emitted as two IP fragments");
        if (engine->tx_count == 2) {
            const uint8_t *f0 = engine->tx_frames[0].data;
            const uint8_t *f1 = engine->tx_frames[1].data;
            size_t l0 = engine->tx_frames[0].len;
            size_t l1 = engine->tx_frames[1].len;

            check(l0 == 20 + 256 && l1 > 20 && l1 < l0 &&
                      (f0[0] >> 4) == 4 && f0[9] == 6 && f1[9] == 6 &&
                      get16(f0 + 4) == get16(f1 + 4) &&
                      (get16(f0 + 6) & 0x2000u) != 0 &&
                      (get16(f0 + 6) & 0x1fffu) == 0 &&
                      (get16(f1 + 6) & 0x2000u) == 0 &&
                      (get16(f1 + 6) & 0x1fffu) == 32,
                  "ipfrag: fragment IP fields/MF/offset");
        }
        engine->tx_count = 0;
    }

    {
        /* frag_size validation + TCP-only enforcement. */
        static const char bad_size_path[] =
            "/tmp/rawveil-engine-test-bad-frag-size.conf";
        static const char bad_proto_path[] =
            "/tmp/rawveil-engine-test-bad-frag-proto.conf";
        rv_config bad;
        FILE *fp;

        fp = fopen(bad_size_path, "w");
        if (fp != NULL) {
            (void)fputs("[global]\ninterface = lo\n"
                        "[profile.bad]\nenabled = true\n"
                        "filter_proto = tcp\nfilter_ports = 443\n"
                        "filter_l7 = tls\nstrategy = tls_ip_fragment\n"
                        "frag_size = 250\n", fp);
            fclose(fp);
        }
        rv_config_defaults(&bad);
        check(rv_config_load(&bad, bad_size_path, 1) == 0,
              "ipfrag: config with frag_size=250 loads");
        check(rv_engine_create_offline(&bad, ".", err, sizeof(err)) == NULL,
              "ipfrag: non-multiple-of-8 frag_size rejected");
        rv_config_free(&bad);
        (void)remove(bad_size_path);

        fp = fopen(bad_proto_path, "w");
        if (fp != NULL) {
            (void)fputs("[global]\ninterface = lo\n"
                        "[profile.bad]\nenabled = true\n"
                        "filter_proto = udp\nfilter_ports = 443\n"
                        "filter_l7 = quic_initial\n"
                        "strategy = tls_ip_fragment\nfrag_size = 256\n",
                        fp);
            fclose(fp);
        }
        rv_config_defaults(&bad);
        check(rv_config_load(&bad, bad_proto_path, 1) == 0,
              "ipfrag: UDP config loads");
        check(rv_engine_create_offline(&bad, ".", err, sizeof(err)) == NULL,
              "ipfrag: UDP profile rejected (TCP-only)");
        rv_config_free(&bad);
        (void)remove(bad_proto_path);
    }

    {
        /* The experimental preset must load/compile offline and route
         * soundcloud.com/youtube.com to the tls_ipfrag profile. */
        rv_config ycfg;
        rv_engine *yeng;
        rv_compiled_profile *ipf;
        rv_compiled_profile *picked;
        char yerr[256];
        int l7;

        rv_config_defaults(&ycfg);
        check(rv_config_load(&ycfg, "etc/presets/tls-ipfrag-test.conf", 1) == 0 &&
                  rv_config_validate(&ycfg) == 0,
              "ipfrag preset: loads/validates offline");
        yeng = rv_engine_create_offline(&ycfg, "etc/presets", yerr,
                                        sizeof(yerr));
        check(yeng != NULL, "ipfrag preset: offline engine compiles");
        if (yeng != NULL) {
            ipf = find_profile_by_name(yeng, "tls_ipfrag");
            check(ipf != NULL &&
                      ipf->strategy == RV_STRATEGY_TLS_IP_FRAGMENT &&
                      ipf->frag_size == 256,
                  "ipfrag preset: profile strategy/frag_size");
            hello_len = build_client_hello(hello, sizeof(hello),
                                           "soundcloud.com");
            frame_len = make_tcp_frame(frame, 443, hello, hello_len,
                                       13000, 14000);
            if (rv_packet_parse(&pkt, frame, frame_len) == 1) {
                l7 = (int)detect_packet_l7(&pkt, frame, NULL, 0);
                picked = find_profile(yeng, &pkt, NULL, (unsigned)l7,
                                      "soundcloud.com");
                check(ipf != NULL && picked == ipf,
                      "ipfrag preset: route picks tls_ipfrag");
                hello_len = build_client_hello(hello, sizeof(hello),
                                               "r1---sn.googlevideo.com");
                frame_len = make_tcp_frame(frame, 443, hello, hello_len,
                                           15000, 16000);
                if (rv_packet_parse(&pkt, frame, frame_len) == 1) {
                    l7 = (int)detect_packet_l7(&pkt, frame, NULL, 0);
                    picked = find_profile(yeng, &pkt, NULL, (unsigned)l7,
                                          "r1---sn.googlevideo.com");
                    check(ipf != NULL && picked == ipf,
                          "ipfrag preset: wildcard googlevideo route");
                } else {
                    check(0, "ipfrag preset: wildcard frame parses");
                }
            } else {
                check(0, "ipfrag preset: route test frame parses");
            }
            rv_engine_destroy(yeng);
        }
        rv_config_free(&ycfg);
    }

    rv_engine_destroy(engine);
    rv_config_free(&cfg);

    if (failures != 0) {
        printf("%d engine test(s) failed\n", failures);
        return 1;
    }
    printf("all engine tests passed\n");
    return 0;
}
