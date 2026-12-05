/* TCP split actions: multisplit/disorder, split-pos, split-rev,
 * seqovl, seqovl-sni. */

#include "actions_internal.h"



int build_tcp_plan(const rv_compiled_profile *profile, size_t split_pos,
                          size_t payload_len, rv_tcp_plan *plan)
{
    size_t boundaries[RV_MAX_SEGMENTS + 1];
    size_t segments = (size_t)profile->segments;
    size_t i;
    size_t step;

    if (plan == NULL || payload_len < 2 || split_pos == 0 ||
        split_pos >= payload_len) {
        return -1;
    }
    memset(plan, 0, sizeof(*plan));
    plan->psh_mode = profile->psh_mode;
    plan->ack_mode = profile->ack_mode;
    plan->ack_delta = profile->ack_delta;
    plan->badseq_delta = profile->badseq_delta;
    plan->ip_id_zero = profile->ip_id_zero;
    boundaries[0] = 0;

    if (profile->split_extra_one && segments == 2 && split_pos > 1) {
        /*
         * Zapret-style multidisorder: split at byte 1 and at the middle of
         * the SNI, then emit the three parts in reverse order:
         *   3 (tail), 2 (SNI tail), 1 (first byte).
         */
        segments = 3;
        boundaries[1] = 1;
        boundaries[2] = split_pos;
        boundaries[3] = payload_len;
    } else {
        boundaries[1] = split_pos;
        if (segments > 2) {
            for (i = 2; i < segments; i++) {
                size_t offset = ((payload_len - split_pos) * (i - 1)) /
                                (segments - 1);

                boundaries[i] = split_pos + offset;
                if (boundaries[i] <= boundaries[i - 1] ||
                    boundaries[i] >= payload_len) {
                    return -1;
                }
            }
        }
        boundaries[segments] = payload_len;
    }

    for (step = 0; step < segments; step++) {
        size_t start;
        size_t end;

        /*
         * Normal order is 0,1,...; reverse order sends the tail before the
         * head.  A receiver's TCP stack reassembles both; a stateless DPI
         * that only inspects the first segment sees a non-TLS-looking tail
         * first and may skip the flow.
         */
        if (profile->split_order_len > 0) {
            /* Explicit permutation: custom:2,0,1 / rotate / reverse. */
            i = profile->split_order[step % (size_t)profile->split_order_len];
            if (i >= segments) {
                i = segments - 1;
            }
        } else {
            i = profile->split_reverse ? (segments - 1 - step) : step;
        }
        start = boundaries[i];
        end = boundaries[i + 1];
        /* seqovl is applied in emit_tcp_plan (zapret semantics): pattern
         * bytes are prepended to the first segment and its seq is shifted. */
        plan->start[plan->count] = start;
        plan->end[plan->count] = end;
        plan->logical[plan->count] = i;
        plan->count++;
    }
    /*
     * seqovl prefix (zapret semantics): emit_tcp_plan() prepends these bytes
     * to the first segment and shifts its seq back by ovl_len.  This used to
     * sit after `return 0;` (dead code), so seqovl was silently disabled.
     */
    plan->ovl_len = 0;
    plan->ovl_pat = NULL;
    plan->ovl_pat_len = 0;
    if (profile->seqovl > 0) {
        plan->ovl_len = (size_t)profile->seqovl;
        if (profile->seqovl_pattern_fake && profile->fake_payload != NULL &&
            profile->fake_payload_len > 0) {
            plan->ovl_pat = profile->fake_payload;
            plan->ovl_pat_len = profile->fake_payload_len;
        }
    }
    return 0;
}

/*
 * zapret ip_id=zero: clear the IPv4 identification field on every frame a
 * send_tcp_chunks() call just added.  rv_ip_set_id() returns -1 for IPv6,
 * which is expected and ignored (a v6 flow keeps its ID semantics).
 */
static void mark_ip_id_zero(rv_engine *engine, size_t first)
{
    size_t i;

    for (i = first; i < engine->tx_count; i++) {
        (void)rv_ip_set_id(engine->tx_bufs[i], engine->tx_frames[i].len, 0);
    }
}

/* Emit plan segments [from, to); keeps PSH only on the final segment. */
int emit_tcp_plan(rv_engine *engine, const rv_tcp_plan *plan,
                         size_t from, size_t to, const uint8_t *frame,
                         size_t frame_len, const rv_packet *pkt)
{
    size_t k;

    for (k = from; k < to && k < plan->count; k++) {
        uint8_t flags = pkt->tcp_flags;

        int keep_psh;

        if (plan->psh_mode == 2) {
            keep_psh = 0;
        } else if (plan->psh_mode == 1) {
            keep_psh = (k == from); /* first emitted segment */
        } else {
            keep_psh = plan->logical[k] + 1 >= plan->count;
        }
        if (!keep_psh) {
            flags &= (uint8_t)~0x08u; /* clear PSH */
        }
        {
            uint32_t seq = pkt->tcp_seq + (uint32_t)plan->start[k];
            uint32_t ack = pkt->tcp_ack;
            unsigned delta = plan->ack_delta > 0 ? plan->ack_delta : 1u;

            if (plan->ack_mode == 1) {
                ack += delta;
            } else if (plan->ack_mode == 2) {
                ack -= delta;
            } else if (plan->ack_mode == 3 && (k % 2u) != 0) {
                ack += delta;
            }
            /* badseq: park the tail outside the peer's window so a DPI that
             * tracks sequence numbers drops it while the server still gets
             * everything from the remaining segments. */
            if (plan->badseq_delta > 0 && k + 1 == to) {
                seq -= plan->badseq_delta;
            }
            /*
             * The seqovl prefix belongs to the first segment of the whole
             * payload, exactly once.  send_fakedsplit() emits the plan in
             * pieces (BETWEEN and INTERLEAVE call with from > 0), so a bare
             * k == from would prepend the prefix and shift seq for every
             * partial continuation; require the start of the payload.
             */
            if (k == from && from == 0 && plan->ovl_len > 0) {
                uint8_t tmp[2048];
                size_t seg_len = plan->end[k] - plan->start[k];
                size_t ovl = plan->ovl_len;
                size_t i2;

                if (ovl + seg_len <= sizeof(tmp)) {
                    for (i2 = 0; i2 < ovl; i2++) {
                        tmp[i2] = plan->ovl_pat_len > 0
                                      ? plan->ovl_pat[i2 % plan->ovl_pat_len]
                                      : 0;
                    }
                    memcpy(tmp + ovl,
                           frame + pkt->payload_off + plan->start[k], seg_len);
                    {
                        size_t tx_before = engine->tx_count;

                        if (send_tcp_chunks(engine, frame, frame_len, pkt,
                                            seq - (uint32_t)ovl, ack, flags,
                                            tmp, ovl + seg_len, 0) < 0) {
                            return -1;
                        }
                        if (plan->ip_id_zero) {
                            mark_ip_id_zero(engine, tx_before);
                        }
                    }
                    continue;
                }
            }
            {
                size_t tx_before = engine->tx_count;

                if (send_tcp_chunks(engine, frame, frame_len, pkt, seq, ack,
                                    flags,
                                    frame + pkt->payload_off + plan->start[k],
                                    plan->end[k] - plan->start[k], 0) < 0) {
                    return -1;
                }
                if (plan->ip_id_zero) {
                    mark_ip_id_zero(engine, tx_before);
                }
            }
        }
    }
    return 0;
}

/* Split the TCP payload according to the profile plan (normal/reverse order). */
int send_tcp_splits(rv_engine *engine,
                           const rv_compiled_profile *profile,
                           size_t split_pos,
                           const uint8_t *frame, size_t frame_len,
                           const rv_packet *pkt)
{
    rv_tcp_plan plan;

    if (build_tcp_plan(profile, split_pos, pkt->payload_len, &plan) < 0) {
        return -1;
    }
    return emit_tcp_plan(engine, &plan, 0, plan.count, frame, frame_len, pkt);
}

/*
 * Offset of the middle of the second-level domain inside a hostname:
 * "www.youtube.com" -> 4 + 3 (middle of "youtube").
 */
size_t sni_midsld_offset(const char *host)
{
    const char *labels[8];
    size_t count = 0;
    const char *p = host;
    const char *sld;
    size_t sld_len;
    size_t tld_len;

    if (host == NULL || *host == '\0') {
        return 0;
    }
    labels[count++] = p;
    while (*p != '\0' && count < 8) {
        if (*p == '.') {
            labels[count++] = p + 1;
        }
        p++;
    }
    if (count < 2) {
        return strlen(host) / 2;
    }
    sld = labels[count - 2];
    tld_len = strlen(labels[count - 1]);
    sld_len = strlen(sld);
    if (sld_len <= tld_len + 1) {
        return (size_t)(sld - host) + sld_len / 2;
    }
    sld_len -= tld_len + 1; /* strip ".tld" */
    return (size_t)(sld - host) + sld_len / 2;
}

/*
 * --seqovl-fake: emit a fake prefix of N bytes with seq == orig_seq - N so the
 * server discards it (outside the receive window) while the DPI still parses
 * a plausible record head.  --fooling / --ttl apply exactly as for fakes.
 */
int send_seqovl_fake_prefix(rv_engine *engine,
                            const rv_compiled_profile *profile,
                            const uint8_t *frame, size_t frame_len,
                            const rv_packet *pkt)
{
    size_t n = (size_t)profile->seqovl_fake;
    size_t max_payload = tcp_max_payload(engine, pkt);
    uint8_t flags = profile->fake_flags != 0 ? (uint8_t)profile->fake_flags
                                             : pkt->tcp_flags;

    if (n > pkt->payload_len) {
        n = pkt->payload_len;
    }
    if (n > max_payload) {
        n = max_payload;
    }
    if (n == 0) {
        return 0;
    }
    if (tx_add_tcp(engine, frame, frame_len, pkt,
                   pkt->tcp_seq - (uint32_t)n, pkt->tcp_ack, flags,
                   frame + pkt->payload_off, n,
                   effective_fake_ttl(engine, profile)) < 0) {
        return -1;
    }
    if (engine->tx_count > 0) {
        uint8_t *buf = engine->tx_bufs[engine->tx_count - 1];
        size_t len = engine->tx_frames[engine->tx_count - 1].len;

        if (profile->fake_md5sig &&
            rv_tcp_add_md5_option(buf, &len, RV_MAX_FRAME, pkt) == 0) {
            engine->tx_frames[engine->tx_count - 1].len = len;
        }
        if (profile->fake_ts_offset != 0) {
            (void)rv_tcp_shift_timestamp(buf, len, pkt,
                                         (int32_t)profile->fake_ts_offset);
        }
        if (profile->fake_bad_checksum) {
            buf[pkt->l3_hdr_len + 16] = 0;
            buf[pkt->l3_hdr_len + 17] = 0;
        }
    }
    LOG_DEBUG("profile '%s': seqovl-fake prefix %zu bytes (seq-%zu)",
              profile->name, n, n);
    return 0;
}
