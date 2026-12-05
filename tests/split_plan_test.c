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

    printf("%s (%d failure(s))\n", failures == 0 ? "PASS" : "FAIL", failures);
    return failures == 0 ? 0 : 1;
}
