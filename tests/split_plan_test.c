/* Emit-order permutation of the split plan (reverse/rotate/custom), plus the
 * seqovl prefix (plan fields + offline emit path). */
#include "actions_internal.h"
#include "packet.h"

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

static int plan_order(const rv_tcp_plan *plan, size_t idx)
{
    return idx < plan->count ? (int)plan->logical[idx] : -1;
}


static uint32_t be32(const uint8_t *p)
{
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

static uint16_t be16(const uint8_t *p)
{
    return (uint16_t)(((uint16_t)p[0] << 8) | (uint16_t)p[1]);
}

static size_t read_test_file(const char *path, uint8_t *buf, size_t cap)
{
    FILE *fp = fopen(path, "rb");
    size_t n;

    if (fp == NULL) {
        return 0;
    }
    n = fread(buf, 1, cap, fp);
    fclose(fp);
    return n;
}

/* Synthetic Ethernet + IPv4 + TCP frame with 100 bytes of payload. */
static size_t build_test_frame(uint8_t *frame, size_t cap)
{
    const size_t l2 = 14, l3 = 20, l4 = 20, plen = 100;
    const size_t total = l2 + l3 + l4 + plen;
    const size_t tcp = l2 + l3;
    size_t i;

    if (total > cap) {
        return 0;
    }
    memset(frame, 0, cap);
    frame[12] = 0x08;
    frame[13] = 0x00;
    frame[l2] = 0x45;
    frame[l2 + 2] = (uint8_t)((l3 + l4 + plen) >> 8);
    frame[l2 + 3] = (uint8_t)(l3 + l4 + plen);
    frame[l2 + 4] = 0x12; /* non-zero IPv4 ID: copied by rv_build_tcp_l3 */
    frame[l2 + 5] = 0x34;
    frame[l2 + 8] = 64;
    frame[l2 + 9] = IPPROTO_TCP;
    frame[l2 + 12] = 10;
    frame[l2 + 15] = 1;
    frame[l2 + 16] = 10;
    frame[l2 + 19] = 2;
    frame[tcp] = 0x30;
    frame[tcp + 1] = 0x39;
    frame[tcp + 2] = 0x01;
    frame[tcp + 3] = 0xbb;
    frame[tcp + 6] = 0x03;
    frame[tcp + 7] = 0xe8; /* seq = 1000 */
    frame[tcp + 12] = 0x50;
    frame[tcp + 13] = 0x18; /* PSH|ACK */
    for (i = 0; i < plen; i++) {
        frame[tcp + l4 + i] = (uint8_t)i;
    }
    return total;
}

/* Synthetic Ethernet + IPv4 + UDP frame carrying one datagram. */
static size_t build_test_udp_frame(uint8_t *frame, size_t cap,
                                   const uint8_t *payload,
                                   size_t payload_len)
{
    const size_t l2 = 14, l3 = 20, l4 = 8;
    const size_t total = l2 + l3 + l4 + payload_len;
    const size_t udp = l2 + l3;
    size_t i;

    if (total > cap) {
        return 0;
    }
    memset(frame, 0, cap);
    frame[12] = 0x08;
    frame[13] = 0x00;
    frame[l2] = 0x45;
    frame[l2 + 2] = (uint8_t)((l3 + l4 + payload_len) >> 8);
    frame[l2 + 3] = (uint8_t)(l3 + l4 + payload_len);
    frame[l2 + 4] = 0x12; /* non-zero IPv4 ID */
    frame[l2 + 5] = 0x34;
    frame[l2 + 8] = 64;
    frame[l2 + 9] = IPPROTO_UDP;
    frame[l2 + 12] = 10;
    frame[l2 + 15] = 1;
    frame[l2 + 16] = 10;
    frame[l2 + 19] = 2;
    frame[udp] = 0x30;
    frame[udp + 1] = 0x39; /* sport 12345 */
    frame[udp + 2] = 0x01;
    frame[udp + 3] = 0xbb; /* dport 443 */
    frame[udp + 4] = (uint8_t)((l4 + payload_len) >> 8);
    frame[udp + 5] = (uint8_t)(l4 + payload_len);
    for (i = 0; i < payload_len; i++) {
        frame[udp + l4 + i] = payload[i];
    }
    return total;
}

/* Synthetic Ethernet + IPv4 + TCP frame with an arbitrary payload. */
static size_t build_tcp_payload_frame(uint8_t *frame, size_t cap,
                                      const uint8_t *payload,
                                      size_t payload_len)
{
    const size_t l2 = 14, l3 = 20, l4 = 20;
    const size_t total = l2 + l3 + l4 + payload_len;
    const size_t tcp = l2 + l3;
    size_t i;

    if (total > cap) {
        return 0;
    }
    memset(frame, 0, cap);
    frame[12] = 0x08;
    frame[13] = 0x00;
    frame[l2] = 0x45;
    frame[l2 + 2] = (uint8_t)((l3 + l4 + payload_len) >> 8);
    frame[l2 + 3] = (uint8_t)(l3 + l4 + payload_len);
    frame[l2 + 8] = 64;
    frame[l2 + 9] = IPPROTO_TCP;
    frame[l2 + 12] = 10;
    frame[l2 + 15] = 1;
    frame[l2 + 16] = 10;
    frame[l2 + 19] = 2;
    frame[tcp] = 0x30;
    frame[tcp + 1] = 0x39; /* sport 12345 */
    frame[tcp + 2] = 0x01;
    frame[tcp + 3] = 0xbb; /* dport 443 */
    frame[tcp + 4] = 0;    /* seq = 0x000003e8 */
    frame[tcp + 5] = 0;
    frame[tcp + 6] = 0x03;
    frame[tcp + 7] = 0xe8;
    frame[tcp + 8] = 0;    /* ack = 0x000007d0 */
    frame[tcp + 9] = 0;
    frame[tcp + 10] = 0x07;
    frame[tcp + 11] = 0xd0;
    frame[tcp + 12] = 0x50;
    frame[tcp + 13] = 0x18; /* PSH|ACK */
    for (i = 0; i < payload_len; i++) {
        frame[tcp + l4 + i] = payload[i];
    }
    return total;
}

/* Check one queued TX frame: L3 IPv4+TCP (20+20 bytes of header).
 * expect_prefix: seqovl pattern must be prepended and seq shifted by ovl. */
static void check_tx_segment(const rv_engine *engine, size_t idx,
                             size_t expect_len, uint32_t expect_seq,
                             int expect_prefix, const uint8_t *pat,
                             size_t pat_len, uint8_t orig_byte)
{
    char label[160];
    const uint8_t *f;
    size_t i;
    int len_ok;
    int seq_ok;
    int byte_ok = 1;
    size_t actual_len = 0;
    uint32_t actual_seq = 0;

    if (idx >= engine->tx_count) {
        (void)snprintf(label, sizeof(label), "tx[%zu] was emitted", idx);
        check(0, label);
        return;
    }
    f = engine->tx_frames[idx].data;
    actual_len = engine->tx_frames[idx].len;
    actual_seq = be32(f + 24);
    len_ok = actual_len == expect_len;
    seq_ok = actual_seq == expect_seq;
    if (expect_prefix) {
        for (i = 0; i < 40; i++) {
            if (f[40 + i] != pat[i % pat_len]) {
                byte_ok = 0;
            }
        }
        if (f[40 + 40] != orig_byte) {
            byte_ok = 0;
        }
    } else if (f[40] != orig_byte) {
        byte_ok = 0;
    }
    (void)snprintf(label, sizeof(label),
                   "tx[%zu]: len=%zu (want %zu), seq=%u (want %u), %s, "
                   "payload=%s", idx, actual_len, expect_len,
                   (unsigned)actual_seq, (unsigned)expect_seq,
                   expect_prefix ? "with ovl prefix" : "plain",
                   byte_ok ? "ok" : "wrong");
    check(len_ok && seq_ok && byte_ok, label);
}

int main(void)
{
    rv_compiled_profile p;
    rv_tcp_plan plan;

    memset(&p, 0, sizeof(p));
    p.segments = 3;

    /* normal order */
    check(build_tcp_plan(&p, 1, 100, &plan) == 0 && plan.count == 3,
          "plan: three segments built");
    check(plan_order(&plan, 0) == 0 && plan_order(&plan, 1) == 1 &&
              plan_order(&plan, 2) == 2,
          "plan: default order is 0,1,2");

    /* reverse */
    p.split_reverse = 1;
    check(build_tcp_plan(&p, 1, 100, &plan) == 0, "plan: reverse built");
    check(plan_order(&plan, 0) == 2 && plan_order(&plan, 1) == 1 &&
              plan_order(&plan, 2) == 0,
          "plan: reverse is 2,1,0");

    /* rotate: 1,2,0 */
    p.split_reverse = 0;
    p.split_order[0] = 1;
    p.split_order[1] = 2;
    p.split_order[2] = 0;
    p.split_order_len = 3;
    check(build_tcp_plan(&p, 1, 100, &plan) == 0, "plan: rotate built");
    check(plan_order(&plan, 0) == 1 && plan_order(&plan, 1) == 2 &&
              plan_order(&plan, 2) == 0,
          "plan: rotate is 1,2,0");

    /* custom: 2,0,1 */
    p.split_order[0] = 2;
    p.split_order[1] = 0;
    p.split_order[2] = 1;
    check(build_tcp_plan(&p, 1, 100, &plan) == 0, "plan: custom built");
    check(plan_order(&plan, 0) == 2 && plan_order(&plan, 1) == 0 &&
              plan_order(&plan, 2) == 1,
          "plan: custom is 2,0,1");

    /* four segments, custom 3,1,0,2 */
    p.segments = 4;
    p.split_order[0] = 3;
    p.split_order[1] = 1;
    p.split_order[2] = 0;
    p.split_order[3] = 2;
    p.split_order_len = 4;
    check(build_tcp_plan(&p, 1, 100, &plan) == 0 && plan.count == 4,
          "plan: four segments built");
    check(plan_order(&plan, 0) == 3 && plan_order(&plan, 1) == 1 &&
              plan_order(&plan, 2) == 0 && plan_order(&plan, 3) == 2,
          "plan: custom is 3,1,0,2");

    /* psh/ack modifiers are carried into the plan */
    p.psh_mode = 1;
    p.ack_mode = 3;
    p.ack_delta = 7;
    p.badseq_delta = 50;
    check(build_tcp_plan(&p, 1, 100, &plan) == 0 && plan.psh_mode == 1 &&
              plan.ack_mode == 3 && plan.ack_delta == 7 &&
              plan.badseq_delta == 50,
          "plan: psh/ack/badseq carried over");


    /* ---- seqovl: plan fields must be populated (dead-code regression) ---- */
    {
        uint8_t ovl_pat[4] = { 0xaa, 0xbb, 0xcc, 0xdd };

        memset(&p, 0, sizeof(p));
        p.segments = 2;
        p.seqovl = 40;
        p.seqovl_pattern_fake = 1;
        p.fake_payload = ovl_pat;
        p.fake_payload_len = sizeof(ovl_pat);
        check(build_tcp_plan(&p, 1, 100, &plan) == 0,
              "plan: seqovl profile built");
        check(plan.ovl_len == 40,
              "plan: seqovl length carried");
        check(plan.ovl_pat == ovl_pat && plan.ovl_pat_len == sizeof(ovl_pat),
              "plan: seqovl fake pattern carried");

        p.seqovl_pattern_fake = 0;
        check(build_tcp_plan(&p, 1, 100, &plan) == 0 && plan.ovl_len == 40 &&
                  plan.ovl_pat == NULL && plan.ovl_pat_len == 0,
              "plan: seqovl without pattern is zero-filled");

        memset(&p, 0, sizeof(p));
        p.segments = 2;
        check(build_tcp_plan(&p, 1, 100, &plan) == 0 && plan.ovl_len == 0 &&
                  plan.ovl_pat == NULL && plan.ovl_pat_len == 0,
              "plan: ordinary split has no seqovl");
    }

    /* ---- seqovl: offline emit path (first segment len +ovl, seq -ovl) ---- */
    {
        uint8_t frame[256];
        uint8_t ovl_pat[4] = { 0xaa, 0xbb, 0xcc, 0xdd };
        rv_packet pkt;
        rv_engine engine;
        size_t frame_len;
        size_t i;
        int bufs_ok = 1;
        int payload_ok = 1;

        frame_len = build_test_frame(frame, sizeof(frame));
        check(frame_len > 0 &&
                  rv_packet_parse(&pkt, frame, frame_len) == 1,
              "emit: synthetic TCP frame parses");

        memset(&engine, 0, sizeof(engine));
        for (i = 0; i < 4; i++) {
            engine.tx_bufs[i] = malloc(RV_MAX_FRAME);
            if (engine.tx_bufs[i] == NULL) {
                bufs_ok = 0;
            }
        }
        check(bufs_ok, "emit: tx buffers allocated");

        if (bufs_ok && frame_len > 0) {
            memset(&p, 0, sizeof(p));
            p.segments = 2;
            p.seqovl = 40;
            p.seqovl_pattern_fake = 1;
            p.fake_payload = ovl_pat;
            p.fake_payload_len = sizeof(ovl_pat);

            if (build_tcp_plan(&p, 1, 100, &plan) == 0) {
                engine.tx_count = 0;
                check(emit_tcp_plan(&engine, &plan, 0, plan.count, frame,
                                    frame_len, &pkt) == 0,
                      "emit: seqovl plan emitted");
                check(engine.tx_count == 2, "emit: two segments built");
                if (engine.tx_count == 2) {
                    const uint8_t *f0 = engine.tx_frames[0].data;
                    const uint8_t *f1 = engine.tx_frames[1].data;

                    check(engine.tx_frames[0].len == 20 + 20 + 40 + 1,
                          "emit: first segment payload = ovl + split byte");
                    check(be32(f0 + 24) == 1000u - 40u,
                          "emit: first segment seq shifted back by ovl");
                    for (i = 0; i < 40; i++) {
                        if (f0[40 + i] != ovl_pat[i % sizeof(ovl_pat)]) {
                            payload_ok = 0;
                        }
                    }
                    check(payload_ok, "emit: seqovl pattern prefix bytes");
                    check(f0[40 + 40] == 0,
                          "emit: original first payload byte follows prefix");
                    check(be32(f1 + 24) == 1001u,
                          "emit: second segment seq unchanged");
                }
            }

            /* The same emit must stay plain when seqovl is not configured. */
            memset(&p, 0, sizeof(p));
            p.segments = 2;
            if (build_tcp_plan(&p, 1, 100, &plan) == 0) {
                engine.tx_count = 0;
                check(emit_tcp_plan(&engine, &plan, 0, plan.count, frame,
                                    frame_len, &pkt) == 0 &&
                          engine.tx_count == 2 &&
                          engine.tx_frames[0].len == 20 + 20 + 1 &&
                          be32(engine.tx_frames[0].data + 24) == 1000u,
                      "emit: no seqovl keeps the plain first segment");
            }
        }
        for (i = 0; i < 4; i++) {
            free(engine.tx_bufs[i]);
        }
    }


    /* ---- seqovl on partial emits (send_fakedsplit BETWEEN/INTERLEAVE) ---- */
    {
        uint8_t frame[256];
        uint8_t ovl_pat[4] = { 0xaa, 0xbb, 0xcc, 0xdd };
        rv_packet pkt;
        rv_engine engine;
        size_t frame_len;
        size_t i;
        int bufs_ok = 1;

        frame_len = build_test_frame(frame, sizeof(frame));
        memset(&engine, 0, sizeof(engine));
        for (i = 0; i < 4; i++) {
            engine.tx_bufs[i] = malloc(RV_MAX_FRAME);
            if (engine.tx_bufs[i] == NULL) {
                bufs_ok = 0;
            }
        }
        check(bufs_ok && frame_len > 0 &&
                  rv_packet_parse(&pkt, frame, frame_len) == 1,
              "partial emit: setup (frame parses, tx buffers)");

        if (bufs_ok && frame_len > 0) {
            rv_tcp_plan pp;

            /* 3 segments at payload 100 / split_pos 30: [0,30) [30,65)
             * [65,100); ovl = 40. */
            memset(&p, 0, sizeof(p));
            p.segments = 3;
            p.seqovl = 40;
            p.seqovl_pattern_fake = 1;
            p.fake_payload = ovl_pat;
            p.fake_payload_len = sizeof(ovl_pat);
            check(build_tcp_plan(&p, 30, 100, &pp) == 0 && pp.count == 3,
                  "partial emit: three-segment plan with seqovl");

            /* INTERLEAVE: emit(0,1), emit(1,2), emit(2,3).  Only the first
             * emitted segment may carry the prefix / seq shift. */
            engine.tx_count = 0;
            check(emit_tcp_plan(&engine, &pp, 0, 1, frame, frame_len,
                                &pkt) == 0 &&
                      emit_tcp_plan(&engine, &pp, 1, 2, frame, frame_len,
                                    &pkt) == 0 &&
                      emit_tcp_plan(&engine, &pp, 2, 3, frame, frame_len,
                                    &pkt) == 0,
                  "interleave: emitted in three pieces");
            check(engine.tx_count == 3, "interleave: three segments queued");
            check_tx_segment(&engine, 0, 20 + 20 + 40 + 30, 1000u - 40u, 1,
                             ovl_pat, sizeof(ovl_pat), 0);
            check_tx_segment(&engine, 1, 20 + 20 + 35, 1030u, 0, ovl_pat,
                             sizeof(ovl_pat), 30);
            check_tx_segment(&engine, 2, 20 + 20 + 35, 1065u, 0, ovl_pat,
                             sizeof(ovl_pat), 65);

            /* BETWEEN: emit(0,1) then emit(1,count) (fakes in between do not
             * touch the plan). */
            engine.tx_count = 0;
            check(emit_tcp_plan(&engine, &pp, 0, 1, frame, frame_len,
                                &pkt) == 0 &&
                      emit_tcp_plan(&engine, &pp, 1, pp.count, frame,
                                    frame_len, &pkt) == 0,
                  "between: emitted in two pieces");
            check(engine.tx_count == 3, "between: three segments queued");
            check_tx_segment(&engine, 0, 20 + 20 + 40 + 30, 1000u - 40u, 1,
                             ovl_pat, sizeof(ovl_pat), 0);
            check_tx_segment(&engine, 1, 20 + 20 + 35, 1030u, 0, ovl_pat,
                             sizeof(ovl_pat), 30);
            check_tx_segment(&engine, 2, 20 + 20 + 35, 1065u, 0, ovl_pat,
                             sizeof(ovl_pat), 65);

            /* Full emit from 0 keeps the single prefix (contract baseline). */
            engine.tx_count = 0;
            check(emit_tcp_plan(&engine, &pp, 0, pp.count, frame, frame_len,
                                &pkt) == 0,
                  "full: emitted from zero");
            check_tx_segment(&engine, 0, 20 + 20 + 40 + 30, 1000u - 40u, 1,
                             ovl_pat, sizeof(ovl_pat), 0);
            check_tx_segment(&engine, 1, 20 + 20 + 35, 1030u, 0, ovl_pat,
                             sizeof(ovl_pat), 30);
            check_tx_segment(&engine, 2, 20 + 20 + 35, 1065u, 0, ovl_pat,
                             sizeof(ovl_pat), 65);

            /* Reverse order: the first emitted (tail) segment gets the one
             * prefix; the later ones must stay plain. */
            memset(&p, 0, sizeof(p));
            p.segments = 3;
            p.split_reverse = 1;
            p.seqovl = 40;
            p.seqovl_pattern_fake = 1;
            p.fake_payload = ovl_pat;
            p.fake_payload_len = sizeof(ovl_pat);
            if (build_tcp_plan(&p, 30, 100, &pp) == 0) {
                engine.tx_count = 0;
                check(emit_tcp_plan(&engine, &pp, 0, pp.count, frame,
                                    frame_len, &pkt) == 0,
                      "reverse: emitted from zero");
                check(engine.tx_count == 3,
                      "reverse: three segments queued");
                check_tx_segment(&engine, 0, 20 + 20 + 40 + 35, 1065u - 40u,
                                 1, ovl_pat, sizeof(ovl_pat), 65);
                check_tx_segment(&engine, 1, 20 + 20 + 35, 1030u, 0, ovl_pat,
                                 sizeof(ovl_pat), 30);
                check_tx_segment(&engine, 2, 20 + 20 + 30, 1000u, 0, ovl_pat,
                                 sizeof(ovl_pat), 0);
            }

            /* Ordinary split without seqovl stays plain on both segments. */
            memset(&p, 0, sizeof(p));
            p.segments = 2;
            if (build_tcp_plan(&p, 30, 100, &pp) == 0) {
                engine.tx_count = 0;
                check(emit_tcp_plan(&engine, &pp, 0, pp.count, frame,
                                    frame_len, &pkt) == 0,
                      "plain: emitted from zero");
                check_tx_segment(&engine, 0, 20 + 20 + 30, 1000u, 0, ovl_pat,
                                 sizeof(ovl_pat), 0);
                check_tx_segment(&engine, 1, 20 + 20 + 70, 1030u, 0, ovl_pat,
                                 sizeof(ovl_pat), 30);
            }
        }
        for (i = 0; i < 4; i++) {
            free(engine.tx_bufs[i]);
        }
    }

    /* ---- zapret ip_id=zero on real multisplit segments ---- */
    {
        uint8_t frame[256];
        rv_packet pkt;
        rv_engine engine;
        size_t frame_len;
        size_t i;
        int bufs_ok = 1;

        frame_len = build_test_frame(frame, sizeof(frame));
        memset(&engine, 0, sizeof(engine));
        for (i = 0; i < 4; i++) {
            engine.tx_bufs[i] = malloc(RV_MAX_FRAME);
            if (engine.tx_bufs[i] == NULL) {
                bufs_ok = 0;
            }
        }
        check(bufs_ok && frame_len > 0 &&
                  rv_packet_parse(&pkt, frame, frame_len) == 1,
              "ip_id_zero: setup (frame parses, tx buffers)");

        if (bufs_ok && frame_len > 0) {
            memset(&p, 0, sizeof(p));
            p.segments = 2;
            p.ip_id_zero = 1;
            if (build_tcp_plan(&p, 1, 100, &plan) == 0) {
                engine.tx_count = 0;
                check(emit_tcp_plan(&engine, &plan, 0, plan.count, frame,
                                    frame_len, &pkt) == 0 &&
                          engine.tx_count == 2,
                      "ip_id_zero: two segments emitted");
                check(engine.tx_count == 2 &&
                          be16(engine.tx_frames[0].data + 4) == 0 &&
                          be16(engine.tx_frames[1].data + 4) == 0,
                      "ip_id_zero: both IPv4 IDs are 0");
            }

            /* Without the flag the builder keeps the original IPv4 ID. */
            memset(&p, 0, sizeof(p));
            p.segments = 2;
            if (build_tcp_plan(&p, 1, 100, &plan) == 0) {
                engine.tx_count = 0;
                check(emit_tcp_plan(&engine, &plan, 0, plan.count, frame,
                                    frame_len, &pkt) == 0 &&
                          engine.tx_count == 2 &&
                          be16(engine.tx_frames[0].data + 4) == 0x1234,
                      "ip_id_zero=0: original IPv4 ID preserved");
            }
        }
        for (i = 0; i < 4; i++) {
            free(engine.tx_bufs[i]);
        }
    }

    /* ---- zapret-exact preset: two QUIC blob groups, no quic_block ---- */
    {
        static const uint8_t dcid[8] = { 0x83, 0x94, 0xc8, 0xf0,
                                         0x3e, 0x51, 0x57, 0x08 };
        uint8_t blob2[1500];
        uint8_t blob3[1500];
        size_t blob2_len;
        size_t blob3_len;
        rv_config cfg;

        rv_config_defaults(&cfg);
        rv_log_init(RV_LOG_ERROR, 0, "split_plan_test");
        check(rv_config_load(&cfg, "etc/presets/zapret-exact.conf", 1) == 0 &&
                  rv_config_validate(&cfg) == 0,
              "quic fake: zapret-exact preset loads/validates");
        blob2_len = read_test_file("etc/blobs/quic_google2.bin", blob2,
                                   sizeof(blob2));
        blob3_len = read_test_file("etc/blobs/quic_google3.bin", blob3,
                                   sizeof(blob3));
        check(blob2_len == 1250 && blob3_len == 1200,
              "quic fake: real blob files are 1250/1200 bytes");
        {
            char err[256] = {0};
            rv_engine *engine = rv_engine_create_offline(
                &cfg, "etc/presets", err, sizeof(err));

            check(engine != NULL, "quic fake: offline engine compiles");
            if (engine != NULL) {
                rv_compiled_profile *profile =
                    find_profile_by_name(engine, "quic_fake");

                check(profile != NULL, "quic fake: [profile.quic_fake]");
                check(find_profile_by_name(engine, "q_block") == NULL,
                      "quic fake: quic_block profile removed from preset");
                check(profile != NULL &&
                          profile->strategy == RV_STRATEGY_FAKE &&
                          profile->fake_quic_initial == 0 &&
                          profile->fake_count == 4 &&
                          profile->udp_fake2_count == 1,
                      "quic fake: strategy=fake, groups 4+1, no "
                      "fake_quic_initial");
                check(profile != NULL &&
                          profile->udp_fake_payload != NULL &&
                          profile->udp_fake_payload_len == 1250 &&
                          profile->udp_fake2_payload != NULL &&
                          profile->udp_fake2_payload_len == 1200,
                      "quic fake: both named UDP blobs loaded at full size");
                check(profile != NULL &&
                          strstr(profile->udp_fake_blob,
                                 "quic_google2.bin") != NULL &&
                          strstr(profile->udp_fake2_blob,
                                 "quic_google3.bin") != NULL,
                      "quic fake: named UDP blobs resolved to files");
                if (profile != NULL && blob2_len == 1250 &&
                    blob3_len == 1200) {
                    uint8_t initial[1300];
                    uint8_t frame[1600];
                    size_t initial_len = 0;
                    size_t frame_len;
                    rv_quic_info qi;
                    rv_packet pkt;
                    rv_flow_key key;
                    rv_tracker_view view;
                    int rc;

                    check(rv_quic_initial_encode_crypto(
                              dcid, sizeof(dcid), RV_QUIC_VERSION_1,
                              (const uint8_t *)"hello", 5, initial,
                              sizeof(initial), &initial_len) == 0 &&
                              rv_quic_parse(initial, initial_len, &qi) == 1 &&
                              qi.is_initial,
                          "quic fake: synthetic Initial builds/parses");
                    frame_len = build_test_udp_frame(frame, sizeof(frame),
                                                     initial, initial_len);
                    check(frame_len > 0 &&
                              rv_packet_parse(&pkt, frame, frame_len) == 1,
                          "quic fake: synthetic UDP frame parses");
                    memset(&view, 0, sizeof(view));
                    view.profile_index = -1;
                    fill_flow_key(&key, &pkt);
                    engine->tx_count = 0;
                    rc = apply_udp_strategy(engine, profile, &key, &view,
                                            frame, frame_len, &pkt);
                    check(rc > 0, "quic fake: UDP strategy applied");
                    check(engine->tx_count == 6,
                          "quic fake: 4+1 fakes + original queued");
                    if (engine->tx_count == 6) {
                        int exact_ok = 1;
                        int parse_ok = 1;
                        int original_ok;
                        size_t i;

                        for (i = 0; i < 6; i++) {
                            const uint8_t *f = engine->tx_frames[i].data;
                            size_t flen = engine->tx_frames[i].len;
                            const uint8_t *payload = f + 28;
                            size_t plen = flen > 28 ? flen - 28 : 0;
                            const uint8_t *want = NULL;
                            size_t want_len = 0;
                            rv_quic_info di;

                            if (i < 4) {
                                want = blob2;
                                want_len = blob2_len;
                            } else if (i == 4) {
                                want = blob3;
                                want_len = blob3_len;
                            }
                            if (want != NULL &&
                                (plen != want_len ||
                                 memcmp(payload, want, want_len) != 0)) {
                                exact_ok = 0;
                            }
                            if (plen < 1 ||
                                rv_quic_parse(payload, plen, &di) != 1 ||
                                di.is_version_negotiation) {
                                parse_ok = 0;
                            }
                            /* Group 1 is a v1 Initial; quic_google3 uses the
                             * zapret placeholder version 0x1a2a3a4a, which is
                             * a long header but not a parseable Initial. */
                            if (i < 4) {
                                if (!di.is_initial ||
                                    di.version != RV_QUIC_VERSION_1) {
                                    parse_ok = 0;
                                }
                            } else if (i == 4) {
                                if (!di.is_long ||
                                    di.version != 0x1a2a3a4au) {
                                    parse_ok = 0;
                                }
                            }
                        }
                        original_ok =
                            engine->tx_frames[5].len >= 28 + initial_len &&
                            memcmp(engine->tx_frames[5].data + 28, initial,
                                   initial_len) == 0;
                        {
                            /* The 1250-byte quic_google2 must survive whole:
                             * a 1200-byte clamp would be a silent truncation. */
                            const uint8_t *f0 = engine->tx_frames[0].data;

                            check(engine->tx_frames[0].len == 28 + 1250 &&
                                      memcmp(f0 + 28, blob2, 1250) == 0,
                                  "quic fake: 1250-byte blob is not truncated "
                                  "and byte-identical");
                        }
                        check(exact_ok,
                              "quic fake: group1 x4 = quic_google2 (1250), "
                              "group2 x1 = quic_google3 (1200) byte-identical");
                        check(parse_ok,
                              "quic fake: fakes are valid QUIC long headers");
                        check(original_ok,
                              "quic fake: original Initial re-emitted last");
                    }
                    /* Full engine path aggregates 4+1 fakes + original. */
                    engine->tx_count = 0;
                    (void)rv_engine_on_packet(engine, &pkt, frame, frame_len);
                    {
                        rv_engine_stats st;

                        rv_engine_get_stats(engine, &st);
                        check(st.injected_frames == 6,
                              "quic fake: 6 frames injected via "
                              "rv_engine_on_packet (4+1+original)");
                    }
                }
                /* Named fake_blob resolution: alt11_split uses the exact
                 * zapret seqovl pattern (tls_google3, 600 B) and alt11_tls
                 * uses the captured Google ClientHello (tls_google, 681 B). */
                {
                    rv_compiled_profile *split_blob =
                        find_profile_by_name(engine, "alt11_split");
                    rv_compiled_profile *tls_blob =
                        find_profile_by_name(engine, "alt11_tls");

                    check(split_blob != NULL,
                          "blob: [profile.alt11_split] present");
                    check(split_blob != NULL &&
                              split_blob->fake_payload_from_file == 1,
                          "blob: alt11_split fake_blob loaded from file");
                    check(split_blob != NULL &&
                              split_blob->fake_payload_len == 600,
                          "blob: exact seqovl pattern is 600 bytes "
                          "(tls_google3)");
                    check(split_blob != NULL &&
                              split_blob->seqovl_pattern_fake == 1,
                          "blob: seqovl_pattern=fake enabled");
                    check(tls_blob != NULL &&
                              tls_blob->fake_payload_from_file == 1 &&
                              tls_blob->fake_payload_len == 681,
                          "blob: alt11_tls ClientHello is 681 bytes "
                          "(tls_google)");
                }
                rv_engine_destroy(engine);
            }
        }
        rv_config_free(&cfg);
        rv_log_shutdown();
    }

    /* ---- ALT11: split position markers + explicit plan ---- */
    {
        uint8_t hello[1024];
        rv_tls_info tls;
        size_t hello_len;
        size_t positions[RV_MAX_SEGMENTS];
        int n;

        hello_len = build_tls_client_hello("www.youtube.com", hello,
                                           sizeof(hello));
        check(hello_len > 0 &&
                  rv_tls_parse_client_hello(hello, hello_len, &tls) == 1 &&
                  tls.has_sni && strcmp(tls.sni, "www.youtube.com") == 0,
              "positions: synthetic ClientHello parses");

        memset(&p, 0, sizeof(p));
        rv_strlcpy(p.split_positions, sizeof(p.split_positions),
                   "sld,sld+3,endhost-1");
        n = resolve_split_positions(&p, &tls, hello_len, positions,
                                    RV_MAX_SEGMENTS - 1);
        check(sni_sld_offset("www.youtube.com") == 4 &&
                  sni_sld_offset("youtube.com") == 0,
              "positions: sld offset helper (www.youtube.com -> 4)");
        check(n == 3, "positions: three markers resolve");
        check(n == 3 &&
                  positions[0] == tls.sni_offset + 4 &&
                  positions[1] == positions[0] + 3 &&
                  positions[2] == tls.sni_offset + tls.sni_len - 1,
              "positions: sld/sld+3/endhost-1 offsets");
        check(n == 3 && positions[0] < positions[1] &&
                  positions[1] < positions[2],
              "positions: sorted ascending");

        rv_strlcpy(p.split_positions, sizeof(p.split_positions),
                   "sld,sld,midsld");
        n = resolve_split_positions(&p, &tls, hello_len, positions,
                                    RV_MAX_SEGMENTS - 1);
        check(n == 2, "positions: duplicates deduped");
        rv_strlcpy(p.split_positions, sizeof(p.split_positions),
                   "50,10,10");
        n = resolve_split_positions(&p, &tls, hello_len, positions,
                                    RV_MAX_SEGMENTS - 1);
        check(n == 2 && positions[0] == 10 && positions[1] == 50,
              "positions: numeric markers sorted/deduped");

        /* 4 segments at explicit positions, normal and reverse order. */
        {
            static const size_t pos[3] = { 100, 200, 300 };
            rv_tcp_plan pp;

            memset(&p, 0, sizeof(p));
            p.psh_mode = 1;
            p.ack_mode = 2;
            p.ack_delta = 7;
            p.badseq_delta = 50;
            p.ip_id_zero = 1;
            p.seqovl = 40;
            check(build_tcp_plan_positions(&p, pos, 3, 1000, &pp) == 0 &&
                      pp.count == 4,
                  "positions plan: four segments built");
            check(pp.count == 4 && pp.start[0] == 0 && pp.end[0] == 100 &&
                      pp.start[1] == 100 && pp.end[1] == 200 &&
                      pp.start[2] == 200 && pp.end[2] == 300 &&
                      pp.start[3] == 300 && pp.end[3] == 1000,
                  "positions plan: boundaries 0,100,200,300,1000");
            check(pp.count == 4 && pp.ovl_len == 40 && pp.ip_id_zero == 1 &&
                      pp.psh_mode == 1 && pp.ack_mode == 2 && pp.ack_delta == 7 &&
                      pp.badseq_delta == 50,
                  "positions plan: seqovl/ip_id/psh/ack carried");

            p.split_reverse = 1;
            check(build_tcp_plan_positions(&p, pos, 3, 1000, &pp) == 0 &&
                      pp.count == 4 && pp.logical[0] == 3 &&
                      pp.logical[1] == 2 && pp.logical[2] == 1 &&
                      pp.logical[3] == 0 && pp.start[0] == 300 &&
                      pp.end[0] == 1000,
                  "positions plan: reverse emission order");
        }
    }

    /* ---- ALT11: real pipeline from zapret-exact.conf ---- */
    {
        rv_config cfg;
        char err[256] = {0};
        rv_engine *engine;
        rv_compiled_profile *pipeline;
        uint8_t hello[1024];
        uint8_t frame[2048];
        rv_tls_info tls;
        rv_packet pkt;
        rv_flow_key key;
        rv_tracker_view view;
        size_t hello_len;
        size_t frame_len;
        size_t total = 0;
        size_t i;
        int l7;

        rv_config_defaults(&cfg);
        rv_log_init(RV_LOG_ERROR, 0, "split_plan_test");
        check(rv_config_load(&cfg, "etc/presets/zapret-exact.conf", 1) == 0 &&
                  rv_config_validate(&cfg) == 0,
              "alt11: zapret-exact preset loads/validates");
        engine = rv_engine_create_offline(&cfg, "etc/presets", err,
                                          sizeof(err));
        check(engine != NULL, "alt11: offline engine compiles");
        if (engine != NULL) {
            rv_compiled_profile *zero4 =
                find_profile_by_name(engine, "alt11_zero4");
            rv_compiled_profile *tlsfake =
                find_profile_by_name(engine, "alt11_tls");
            rv_compiled_profile *splitp =
                find_profile_by_name(engine, "alt11_split");

            pipeline = find_profile_by_name(engine, "youtube_alt11");
            check(pipeline != NULL && pipeline->step_count == 3 &&
                      pipeline->is_step == 0,
                  "alt11: pipeline with three steps");
            check(zero4 != NULL && zero4->is_step == 1 &&
                      tlsfake != NULL && tlsfake->is_step == 1 &&
                      splitp != NULL && splitp->is_step == 1,
                  "alt11: step profiles flagged is_step");
            check(splitp != NULL && splitp->split_positions[0] != '\0',
                  "alt11: split_positions parsed from config");
            check(splitp != NULL && splitp->fake_payload_from_file == 1 &&
                      splitp->seqovl_pattern_fake == 1 &&
                      splitp->fake_payload_len == 600,
                  "alt11: split pattern blob loaded (tls_google3, 600 B)");
            check(tlsfake != NULL && tlsfake->fake_payload_from_file == 1 &&
                      tlsfake->fake_payload_len == 681,
                  "alt11: TLS fake blob loaded (tls_google, 681 B)");

            hello_len = build_tls_client_hello("youtubei.googleapis.com",
                                               hello, sizeof(hello));
            check(hello_len > 0 &&
                      rv_tls_parse_client_hello(hello, hello_len, &tls) == 1,
                  "alt11: routed ClientHello builds/parses");
            frame_len = build_tcp_payload_frame(frame, sizeof(frame), hello,
                                                hello_len);
            check(frame_len > 0 &&
                      rv_packet_parse(&pkt, frame, frame_len) == 1,
                  "alt11: synthetic TCP frame parses");
            l7 = (int)detect_packet_l7(&pkt, frame, NULL, 0);
            check(find_profile(engine, &pkt, NULL, (unsigned)l7,
                               tls.sni) == pipeline,
                  "alt11: route selects the pipeline, not a step");
            check(profile_matches(zero4, &pkt, (unsigned)l7, tls.sni) == 0 &&
                      profile_matches(tlsfake, &pkt, (unsigned)l7,
                                      tls.sni) == 0 &&
                      profile_matches(splitp, &pkt, (unsigned)l7,
                                      tls.sni) == 0,
                  "alt11: step profiles are not selectable");
            {
                /* A non-routed SNI must fall back to base, never to a step. */
                uint8_t other[1024];
                uint8_t oframe[2048];
                rv_tls_info otls;
                rv_packet opkt;
                size_t olen = build_tls_client_hello("other.example", other,
                                                     sizeof(other));
                size_t oflen = build_tcp_payload_frame(oframe, sizeof(oframe),
                                                       other, olen);
                rv_compiled_profile *picked = NULL;

                if (olen > 0 && oflen > 0 &&
                    rv_tls_parse_client_hello(other, olen, &otls) == 1 &&
                    rv_packet_parse(&opkt, oframe, oflen) == 1) {
                    int ol7 = (int)detect_packet_l7(&opkt, oframe, NULL, 0);

                    picked = find_profile(engine, &opkt, NULL,
                                          (unsigned)ol7, otls.sni);
                }
                check(picked != NULL && strcmp(picked->name, "base") == 0,
                      "alt11: unrouted SNI selects base, not a step");
            }

            /* Execute the three steps in order on one flow. */
            memset(&view, 0, sizeof(view));
            view.profile_index = -1;
            fill_flow_key(&key, &pkt);
            engine->tx_count = 0;
            check(apply_tcp_pipeline_step(engine, zero4, &key, &view, frame,
                                          frame_len, &pkt) == 1 &&
                      engine->tx_count == 7,
                  "alt11: step1 emits 7 zero4 fakes");
            check(apply_tcp_pipeline_step(engine, tlsfake, &key, &view, frame,
                                          frame_len, &pkt) == 1 &&
                      engine->tx_count == 13,
                  "alt11: step2 emits 6 TLS fakes");
            check(apply_tcp_pipeline_step(engine, splitp, &key, &view, frame,
                                          frame_len, &pkt) == 1 &&
                      engine->tx_count == 17,
                  "alt11: step3 emits 4 split segments (17 total)");
            total = engine->tx_count;

            /* Step 1: 7 zero4 fakes, seq-10000, ack-66000, ip_id=0. */
            {
                int ok = 1;

                for (i = 0; i < 7 && i < total; i++) {
                    const uint8_t *f = engine->tx_frames[i].data;
                    size_t len = engine->tx_frames[i].len;

                    if (len != 20 + 20 + 4 ||
                        be32(f + 24) != (uint32_t)(1000 - 10000) ||
                        be32(f + 28) != (uint32_t)(2000 - 66000) ||
                        be16(f + 4) != 0 || f[40] != 0 || f[41] != 0 ||
                        f[42] != 0 || f[43] != 0) {
                        ok = 0;
                    }
                }
                check(ok, "alt11: zero4 fakes len/seq/ack/ip_id");
            }
            /* Step 2: 6 generated TLS ClientHello fakes, benign SNI. */
            {
                int ok = total >= 13;

                for (i = 7; i < 13 && i < total; i++) {
                    const uint8_t *f = engine->tx_frames[i].data;
                    size_t len = engine->tx_frames[i].len;
                    rv_tls_info fi;

                    if (len < 40 ||
                        be32(f + 24) != (uint32_t)(1000 - 10000) ||
                        be32(f + 28) != (uint32_t)(2000 - 66000) ||
                        be16(f + 4) != 0 ||
                        rv_tls_parse_client_hello(f + 40, len - 40,
                                                  &fi) != 1 ||
                        !fi.has_sni ||
                        strcmp(fi.sni, "www.google.com") != 0) {
                        ok = 0;
                    }
                }
                check(ok, "alt11: TLS fakes with sni=www.google.com");
            }
            /* Step 3: 4 split segments at sld,sld+3,endhost-1, ip_id=0,
             * first segment carries the seqovl prefix and seq-ovl. */
            if (total == 17) {
                size_t seg_pos[RV_MAX_SEGMENTS];
                rv_tls_info stls;
                int sn = 0;
                int ok = 1;
                size_t seg_lens[4];
                size_t starts[4];

                (void)rv_tls_parse_client_hello(frame + pkt.payload_off,
                                                pkt.payload_len, &stls);
                sn = resolve_split_positions(splitp, &stls, pkt.payload_len,
                                             seg_pos, RV_MAX_SEGMENTS - 1);
                check(sn == 3, "alt11: split positions resolve in pipeline");
                starts[0] = 0;
                starts[1] = sn == 3 ? seg_pos[0] : 0;
                starts[2] = sn == 3 ? seg_pos[1] : 0;
                starts[3] = sn == 3 ? seg_pos[2] : 0;
                seg_lens[0] = (sn == 3 ? seg_pos[0] : 0) + 600;
                seg_lens[1] = sn == 3 ? seg_pos[1] - seg_pos[0] : 0;
                seg_lens[2] = sn == 3 ? seg_pos[2] - seg_pos[1] : 0;
                seg_lens[3] = sn == 3 ? pkt.payload_len - seg_pos[2] : 0;
                for (i = 13; i < 17; i++) {
                    const uint8_t *f = engine->tx_frames[i].data;
                    size_t len = engine->tx_frames[i].len;
                    uint32_t want_seq = 1000u + (uint32_t)starts[i - 13];

                    if (i == 13) {
                        want_seq -= 600u;
                    }
                    if (len != 40 + seg_lens[i - 13] ||
                        be32(f + 24) != want_seq ||
                        be16(f + 4) != 0) {
                        ok = 0;
                    }
                }
                check(ok, "alt11: split segments lengths/seq/ip_id");
                {
                    const uint8_t *f0 = engine->tx_frames[13].data;

                    check(splitp->fake_payload_len == 600 &&
                              engine->tx_frames[13].len >= 40 + 600 &&
                              memcmp(f0 + 40, splitp->fake_payload,
                                     600) == 0,
                          "alt11: split prefix is the first 600 bytes of "
                          "tls_google3");
                }
            }

            /* Full engine path: one aggregated action, flushed once, and the
             * second ClientHello is not re-processed. */
            engine->tx_count = 0;
            check(rv_engine_on_packet(engine, &pkt, frame, frame_len) ==
                      RV_FLOW_DISPOSITION_CAPTURE,
                  "alt11: pipeline returns CAPTURE");
            {
                rv_engine_stats st;

                rv_engine_get_stats(engine, &st);
                check(st.injected_frames == 17,
                      "alt11: 17 frames injected via rv_engine_on_packet");
                (void)rv_engine_on_packet(engine, &pkt, frame, frame_len);
                rv_engine_get_stats(engine, &st);
                check(st.injected_frames == 17,
                      "alt11: handled flag set once (no re-emit)");
            }
            rv_engine_destroy(engine);
        }
        rv_config_free(&cfg);
        rv_log_shutdown();
    }

    printf("%s (%d failure(s))\n", failures == 0 ? "PASS" : "FAIL", failures);
    return failures == 0 ? 0 : 1;
}
