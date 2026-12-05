/* TCP split actions: multisplit/disorder, split-pos, split-rev,
 * seqovl, seqovl-sni. */

#include "actions_internal.h"

#include <time.h>



/*
 * Experimental tls_ip_fragment: rebuild the complete TCP segment (with a full,
 * valid TCP checksum) and split its L4 part into IP fragments.  The server
 * reassembles IP -> TCP -> TLS normally while a DPI that reassembles TCP but
 * not IP fragments never sees the ClientHello.  The fragments replace the
 * original; any failure clears the partial TX batch and returns -1 so the
 * caller falls back to the normal, unfragmented original (never a drop).
 */
int send_tcp_ip_fragments(rv_engine *engine,
                          const rv_compiled_profile *profile,
                          const uint8_t *frame, size_t frame_len,
                          const rv_packet *pkt)
{
    uint8_t *full;
    uint8_t *frags;
    size_t full_len = 0;
    size_t frag_count = 0;
    size_t frag_lens[RV_MAX_TX_BATCH];
    size_t cursor = 0;
    size_t l4_len;
    uint32_t id;
    size_t i;

    if (engine == NULL || profile == NULL || frame == NULL || pkt == NULL ||
        profile->frag_size < 24 || profile->frag_size > 1400 ||
        profile->frag_size % 8 != 0) {
        return -1;
    }
    l4_len = pkt->l4_hdr_len + pkt->payload_len;
    if (pkt->payload_len == 0 || l4_len <= (size_t)profile->frag_size) {
        return -1;
    }
    full = malloc(RV_MAX_FRAME);
    frags = malloc(RV_MAX_FRAME);
    if (full == NULL || frags == NULL) {
        free(full);
        free(frags);
        return -1;
    }
    if (rv_build_tcp_l3(frame, frame_len, pkt, pkt->tcp_seq, pkt->tcp_ack,
                        pkt->tcp_flags, frame + pkt->payload_off,
                        pkt->payload_len, 0, full, RV_MAX_FRAME,
                        &full_len) < 0) {
        free(full);
        free(frags);
        return -1;
    }
    /* One random IP ID for the whole datagram (16-bit for IPv4, 32-bit for
     * IPv6); a fresh value per attempt avoids a stable stack-like ID.  Seed
     * once per process so different runs do not use the same ID sequence. */
    {
        static int seeded;

        if (!seeded) {
            srand((unsigned)time(NULL) ^ (unsigned)getpid());
            seeded = 1;
        }
    }
    id = (uint32_t)rand();
    if (pkt->family == AF_INET) {
        id &= 0xffffu;
        if (id == 0) {
            id = 0x4a4au;
        }
    } else if (pkt->family == AF_INET6 && id == 0) {
        id = 0x4a4a4a4au;
    }
    if (rv_build_ip_fragments(full, full_len, pkt, (size_t)profile->frag_size,
                              id, profile->frag_reverse, frags,
                              RV_MAX_FRAME, frag_lens, RV_MAX_TX_BATCH,
                              &frag_count) < 0) {
        free(full);
        free(frags);
        return -1;
    }
    for (i = 0; i < frag_count; i++) {
        if (tx_add_l3(engine, frags + cursor, frag_lens[i]) < 0) {
            engine->tx_count = 0; /* discard the partial fragment batch */
            free(full);
            free(frags);
            return -1;
        }
        cursor += frag_lens[i];
    }
    free(full);
    free(frags);
    engine->stats.fragmented_packets++;
    LOG_DEBUG("profile '%s': split TCP L4 (%zu bytes) into %zu IP fragments "
              "of %d bytes (id=%u%s)", profile->name, l4_len, frag_count,
              profile->frag_size, id,
              profile->frag_reverse ? ", reverse" : "");
    return 0;
}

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

/* ---------------------------------------------------------------------- */
/* ALT11: explicit split positions (sld, sld+3, endhost-1, midsld, N)     */
/* ---------------------------------------------------------------------- */

/* Start of the second-level domain inside a hostname:
 * "www.youtube.com" -> 4 ("youtube"), "youtube.com" -> 0. */
size_t sni_sld_offset(const char *host)
{
    const char *labels[8];
    size_t count = 0;
    const char *p = host;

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
        return 0;
    }
    return (size_t)(labels[count - 2] - host);
}

/*
 * Resolve one marker to an absolute payload offset.  Supported forms:
 *   N           absolute byte offset
 *   sld[+N]     start of the second-level domain
 *   sld-N       N bytes before it
 *   endhost     one past the SNI host_name
 *   endhost-N   N bytes before the end of the SNI host_name
 *   midsld      middle of the second-level domain
 * The result is clamped to [1, payload_len - 1].
 */
static int split_marker_parse(const char *token, const rv_tls_info *tls,
                              size_t payload_len, size_t *out)
{
    char name[32];
    const char *p = token;
    size_t name_len = 0;
    long delta = 0;
    int sign = 0;
    long value;

    if (token == NULL || out == NULL || payload_len < 2) {
        return -1;
    }
    while (*p != '\0' && *p != '+' && *p != '-') {
        if (name_len + 1 >= sizeof(name)) {
            return -1;
        }
        name[name_len++] = *p++;
    }
    name[name_len] = '\0';
    if (*p == '+' || *p == '-') {
        char *end = NULL;

        sign = (*p == '-') ? -1 : 1;
        delta = strtol(p + 1, &end, 10);
        if (end == p + 1 || *end != '\0' || sign == 0) {
            return -1;
        }
    }
    if (strcmp(name, "sld") == 0) {
        if (tls == NULL || !tls->has_sni || tls->sni[0] == '\0') {
            return -1;
        }
        value = (long)tls->sni_offset + (long)sni_sld_offset(tls->sni);
    } else if (strcmp(name, "endhost") == 0) {
        if (tls == NULL || !tls->has_sni || tls->sni_len == 0) {
            return -1;
        }
        value = (long)tls->sni_offset + (long)tls->sni_len;
    } else if (strcmp(name, "midsld") == 0) {
        if (tls == NULL || !tls->has_sni || tls->sni[0] == '\0') {
            return -1;
        }
        value = (long)tls->sni_offset + (long)sni_midsld_offset(tls->sni);
    } else {
        char *end = NULL;

        if (sign != 0) {
            return -1; /* "123+4" is not a marker */
        }
        value = strtol(name, &end, 10);
        if (end == name || *end != '\0') {
            return -1;
        }
    }
    value += sign * delta;
    if (value < 1) {
        value = 1;
    }
    if ((size_t)value > payload_len - 1) {
        value = (long)(payload_len - 1);
    }
    *out = (size_t)value;
    return 0;
}

int resolve_split_positions(const rv_compiled_profile *profile,
                            const rv_tls_info *tls, size_t payload_len,
                            size_t *out, size_t max)
{
    char list[RV_MAX_FILTER_SNI];
    char *save = NULL;
    char *token;
    size_t n = 0;
    size_t i;
    size_t j;

    if (profile == NULL || out == NULL || payload_len < 2 || max == 0) {
        return -1;
    }
    if (profile->split_positions[0] == '\0') {
        return -1;
    }
    if (max > RV_MAX_SEGMENTS - 1) {
        max = RV_MAX_SEGMENTS - 1;
    }
    rv_strlcpy(list, sizeof(list), profile->split_positions);
    for (token = strtok_r(list, ",", &save); token != NULL;
         token = strtok_r(NULL, ",", &save)) {
        size_t pos;

        token = rv_trim(token);
        if (*token == '\0') {
            continue;
        }
        if (split_marker_parse(token, tls, payload_len, &pos) < 0) {
            continue;
        }
        if (n >= max) {
            return -1; /* more markers than segments allow */
        }
        out[n++] = pos;
    }
    if (n == 0) {
        return -1;
    }
    /* Sort ascending and drop duplicates (clamping may collapse markers). */
    for (i = 1; i < n; i++) {
        size_t key = out[i];

        j = i;
        while (j > 0 && out[j - 1] > key) {
            out[j] = out[j - 1];
            j--;
        }
        out[j] = key;
    }
    {
        size_t w = 1;

        for (i = 1; i < n; i++) {
            if (out[i] != out[w - 1]) {
                out[w++] = out[i];
            }
        }
        n = w;
    }
    return (int)n;
}

/* Plan header for build_tcp_plan_positions().  Deliberately separate from
 * build_tcp_plan() so the legacy single-position path stays byte-identical. */
static void plan_positions_init(rv_tcp_plan *plan,
                                const rv_compiled_profile *profile)
{
    memset(plan, 0, sizeof(*plan));
    plan->psh_mode = profile->psh_mode;
    plan->ack_mode = profile->ack_mode;
    plan->ack_delta = profile->ack_delta;
    plan->badseq_delta = profile->badseq_delta;
    plan->ip_id_zero = profile->ip_id_zero;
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
}

int build_tcp_plan_positions(const rv_compiled_profile *profile,
                             const size_t *positions, size_t n,
                             size_t payload_len, rv_tcp_plan *plan)
{
    size_t boundaries[RV_MAX_SEGMENTS + 1];
    size_t segments;
    size_t i;
    size_t step;

    if (profile == NULL || plan == NULL || positions == NULL ||
        payload_len < 2 || n < 1 || n > RV_MAX_SEGMENTS - 1) {
        return -1;
    }
    plan_positions_init(plan, profile);
    boundaries[0] = 0;
    for (i = 0; i < n; i++) {
        if (positions[i] == 0 || positions[i] >= payload_len) {
            return -1;
        }
        if (i > 0 && positions[i] <= positions[i - 1]) {
            return -1;
        }
        boundaries[i + 1] = positions[i];
    }
    segments = n + 1;
    boundaries[segments] = payload_len;
    for (step = 0; step < segments; step++) {
        size_t start;
        size_t end;

        if (profile->split_order_len > 0) {
            i = profile->split_order[step % (size_t)profile->split_order_len];
            if (i >= segments) {
                i = segments - 1;
            }
        } else {
            i = profile->split_reverse ? (segments - 1 - step) : step;
        }
        start = boundaries[i];
        end = boundaries[i + 1];
        plan->start[plan->count] = start;
        plan->end[plan->count] = end;
        plan->logical[plan->count] = i;
        plan->count++;
    }
    return 0;
}

int send_tcp_splits_positions(rv_engine *engine,
                              const rv_compiled_profile *profile,
                              const size_t *positions, size_t n,
                              const uint8_t *frame, size_t frame_len,
                              const rv_packet *pkt)
{
    rv_tcp_plan plan;

    if (build_tcp_plan_positions(profile, positions, n, pkt->payload_len,
                                 &plan) < 0) {
        return -1;
    }
    return emit_tcp_plan(engine, &plan, 0, plan.count, frame, frame_len, pkt);
}

/*
 * Split position for a MULTISPLIT pipeline step without explicit positions.
 * Mirrors the SNI-aware part of apply_tcp_strategy() so pipeline helper
 * profiles (midsld/pos=2/...) keep their historical behaviour.
 */
static size_t pipeline_split_position(const rv_compiled_profile *profile,
                                      const rv_tls_info *tls,
                                      size_t payload_len)
{
    size_t split_pos = (size_t)profile->split_pos;

    if (split_pos == 0) {
        split_pos = 1;
    }
    if (tls != NULL && tls->has_sni && tls->sni_len > 0 &&
        tls->sni_offset < payload_len) {
        size_t candidate = 0;

        switch (profile->split_sni_mode) {
        case 1:
            candidate = tls->sni_offset;
            break;
        case 2:
            candidate = tls->sni_offset + (tls->sni_len + 1) / 2;
            break;
        case 3:
            candidate = tls->sni_offset + tls->sni_len;
            break;
        case 4:
            candidate = tls->sni_offset + sni_midsld_offset(tls->sni);
            break;
        default:
            break;
        }
        if (candidate > 0 && candidate < payload_len) {
            split_pos = candidate;
        }
    }
    if (profile->split_sni_mode == 0 && profile->split_reverse &&
        split_pos < 5 && payload_len > 5) {
        split_pos = 5;
    }
    if (split_pos < 1) {
        split_pos = 1;
    }
    if (split_pos >= payload_len) {
        split_pos = payload_len - 1;
    }
    return split_pos;
}

int apply_tcp_pipeline_step(rv_engine *engine, rv_compiled_profile *profile,
                            const rv_flow_key *key, rv_tracker_view *view,
                            const uint8_t *frame, size_t frame_len,
                            const rv_packet *pkt)
{
    const uint8_t *payload;
    rv_tls_info tls;
    size_t tx_before;

    (void)key;
    if (engine == NULL || profile == NULL || view == NULL || pkt == NULL ||
        frame == NULL) {
        return -1;
    }
    if (pkt->proto != IPPROTO_TCP || pkt->payload_len == 0 ||
        pkt->payload_off > frame_len ||
        pkt->payload_off + pkt->payload_len > frame_len) {
        return 0;
    }
    /* Pipeline steps run exactly once per flow, on the first ClientHello. */
    if (view->handled) {
        return 0;
    }
    payload = frame + pkt->payload_off;
    memset(&tls, 0, sizeof(tls));
    if (rv_tls_parse_client_hello(payload, pkt->payload_len, &tls) != 1 &&
        !rv_l7_tls_clienthello_start(payload, pkt->payload_len)) {
        return 0;
    }
    tx_before = engine->tx_count;
    switch (profile->strategy) {
    case RV_STRATEGY_FAKE:
        if (send_tcp_fakes(engine, profile, frame, frame_len, pkt) < 0) {
            return -1;
        }
        break;
    case RV_STRATEGY_MULTISPLIT:
        if (profile->split_positions[0] != '\0') {
            size_t positions[RV_MAX_SEGMENTS];
            int n = resolve_split_positions(profile, &tls, pkt->payload_len,
                                            positions, RV_MAX_SEGMENTS - 1);

            if (n < 1) {
                LOG_WARN("pipeline step '%s': cannot resolve split_positions "
                         "'%s'", profile->name, profile->split_positions);
                return -1;
            }
            if (send_tcp_splits_positions(engine, profile, positions,
                                          (size_t)n, frame, frame_len,
                                          pkt) < 0) {
                return -1;
            }
        } else {
            size_t split_pos = pipeline_split_position(profile, &tls,
                                                       pkt->payload_len);

            if (send_tcp_splits(engine, profile, split_pos, frame, frame_len,
                                pkt) < 0) {
                return -1;
            }
        }
        break;
    case RV_STRATEGY_NONE:
        return 0;
    default:
        LOG_DEBUG("pipeline step '%s': strategy unsupported in pipelines, "
                  "skipped", profile->name);
        return 0;
    }
    return engine->tx_count > tx_before ? 1 : 0;
}
