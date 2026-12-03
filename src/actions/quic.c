/* QUIC actions: quic_crypto_split, --fake-quic-initial, quic_fragment. */

#include "actions_internal.h"



/*
 * --fake-quic-initial: send a fully formed QUIC Initial carrying a valid TLS
 * ClientHello with a benign SNI before the real Initial, so a QUIC DPI sees a
 * plausible handshake for an allowed host first.
 */
int send_quic_fake_initial(rv_engine *engine,
                                  const rv_compiled_profile *profile,
                                  const uint8_t *frame, size_t frame_len,
                                  const rv_packet *pkt, const rv_quic_info *qi)
{
    uint8_t hello[1024];
    uint8_t out[1300];
    uint8_t random_dcid[RV_QUIC_MAX_CID];
    const uint8_t *dcid;
    size_t dcid_len;
    uint32_t version = RV_QUIC_VERSION_1;
    const char *sni;
    size_t hello_len;
    size_t out_len = 0;
    uint8_t ttl;

    if (profile->fake_sni[0] != '\0') {
        sni = profile->fake_sni;
    } else {
        sni = rotation_sni(0);
    }
    if (profile->quic_fingerprint_rotate) {
        /*
         * Deeper rotation: a DPI that fingerprints the decoy by CID length and
         * QUIC version sees a different shape on every connection.
         */
        size_t want = 8u + (size_t)(rand() % 13); /* 8..20 bytes */

        if (want > RV_QUIC_MAX_CID) {
            want = RV_QUIC_MAX_CID;
        }
        if (fill_random(random_dcid, want) < 0) {
            fill_pattern(random_dcid, want, 5);
        }
        dcid = random_dcid;
        dcid_len = want;
        version = (rand() & 1) ? RV_QUIC_VERSION_2 : RV_QUIC_VERSION_1;
    } else if (!profile->quic_dcid_rotate && qi != NULL && qi->is_initial &&
        qi->dcid_len > 0 && qi->dcid_len <= RV_QUIC_MAX_CID) {
        dcid = qi->dcid;
        dcid_len = qi->dcid_len;
        if (qi->version == RV_QUIC_VERSION_2) {
            version = RV_QUIC_VERSION_2;
        }
    } else {
        if (fill_random(random_dcid, sizeof(random_dcid)) < 0) {
            fill_pattern(random_dcid, sizeof(random_dcid), 5);
        }
        dcid = random_dcid;
        dcid_len = sizeof(random_dcid);
    }
    hello_len = build_tls_client_hello(sni, hello, sizeof(hello));
    if (hello_len == 0) {
        return 0;
    }
    if (rv_quic_initial_encode_crypto(dcid, dcid_len, version, hello,
                                      hello_len, out, sizeof(out),
                                      &out_len) < 0) {
        LOG_DEBUG("profile '%s': cannot build fake QUIC Initial",
                  profile->name);
        return 0;
    }
    ttl = profile->quic_ttl > 0 ? (uint8_t)profile->quic_ttl
                                : effective_fake_ttl(engine, profile);
    /*
     * quic_vn: emit a decoy Version Negotiation packet first (or instead of
     * the Initial).  A DPI that latches onto the version list stops tracking
     * the flow as a normal handshake; the real server simply ignores it.
     */
    if (profile->quic_vn != 0) {
        uint8_t vn[128];
        size_t vn_len = rv_quic_build_version_negotiation(
            random_dcid, sizeof(random_dcid), dcid, dcid_len, vn, sizeof(vn));

        if (vn_len > 0 &&
            tx_add_udp(engine, frame, frame_len, pkt, vn, vn_len, ttl) < 0) {
            return -1;
        }
        LOG_DEBUG("profile '%s': decoy version negotiation sent (len=%zu)",
                  profile->name, vn_len);
        if (profile->quic_vn == 2) {
            return 1;
        }
    }
    /* --fake-quic-repeats: a burst of Initials before the real one. */
    {
        int repeats = profile->fake_quic_repeats > 0
                          ? profile->fake_quic_repeats : 1;
        int i;

        if (profile->udp_pad_max > 0) {
            /* zapret's udplen: make the fake datagram look longer to DPI. */
            out_len = rv_quic_pad_datagram(out, out_len, sizeof(out),
                                           profile->udp_pad_min,
                                           profile->udp_pad_max,
                                           &engine->pad_seed);
        }
        for (i = 0; i < repeats; i++) {
            if (tx_add_udp(engine, frame, frame_len, pkt, out, out_len,
                           ttl) < 0) {
                return -1;
            }
        }
    }
    LOG_DEBUG("profile '%s': fake QUIC Initial injected (sni=%s len=%zu "
              "ttl=%u)", profile->name, sni, out_len, (unsigned)ttl);
    return 1;
}

int send_udp_fragments(rv_engine *engine,
                              const rv_compiled_profile *profile,
                              const uint8_t *frame, size_t frame_len,
                              const rv_packet *pkt)
{
    uint8_t *full;
    uint8_t *frag;
    size_t full_len;
    size_t l4_len;
    size_t first_len;
    size_t second_len;
    size_t frag_len;
    uint32_t id;
    int order[2];
    int i;

    l4_len = pkt->l4_hdr_len + pkt->payload_len;
    if (l4_len < 16 || profile->frag_pos < 8 ||
        profile->frag_pos % 8 != 0 ||
        (size_t)profile->frag_pos >= l4_len) {
        return -1;
    }
    first_len = (size_t)profile->frag_pos;
    second_len = l4_len - first_len;
    full = malloc(RV_MAX_FRAME);
    frag = malloc(RV_MAX_FRAME);
    if (full == NULL || frag == NULL) {
        free(full);
        free(frag);
        return -1;
    }
    if (rv_build_udp_l3(frame, frame_len, pkt,
                        frame + pkt->payload_off, pkt->payload_len, 0,
                        full, RV_MAX_FRAME, &full_len) < 0) {
        free(full);
        free(frag);
        return -1;
    }

    id = pkt->family == AF_INET && pkt->ip_id != 0
             ? pkt->ip_id : 0x1000u;
    order[0] = profile->frag_reverse ? 1 : 0;
    order[1] = profile->frag_reverse ? 0 : 1;
    for (i = 0; i < 2; i++) {
        int second = order[i];
        int more = second == 0;
        size_t frag_off = second ? first_len : 0;
        size_t frag_data = second ? second_len : first_len;

        if (rv_build_ip_fragment_l3(full, full_len, pkt, frag_off, frag_data,
                                    more, id, frag, RV_MAX_FRAME,
                                    &frag_len) < 0) {
            free(full);
            free(frag);
            return -1;
        }
        if (tx_add_l3(engine, frag, frag_len) < 0) {
            free(full);
            free(frag);
            return -1;
        }
    }
    free(full);
    free(frag);
    engine->stats.fragmented_packets++;
    LOG_DEBUG("profile '%s': fragmented UDP payload at L4 offset %d "
              "(len=%zu)", profile->name, profile->frag_pos, l4_len);
    return 0;
}

int send_udp_crypto_split(rv_engine *engine,
                                 const rv_compiled_profile *profile,
                                 const uint8_t *frame, size_t frame_len,
                                 const rv_packet *pkt)
{
    uint8_t q1[1200];
    uint8_t q2[1200];
    size_t q1_len = 0;
    size_t q2_len = 0;
    uint8_t ttl = effective_fake_ttl(engine, profile);

    if (pkt->payload_len == 0 ||
        rv_quic_initial_split(frame + pkt->payload_off, pkt->payload_len,
                              q1, sizeof(q1), &q1_len,
                              q2, sizeof(q2), &q2_len) < 0) {
        return -1;
    }
    if (profile->quic_crypto_reverse) {
        /* Second CRYPTO half first: the DPI sees the continuation before the
         * start of the reassembly buffer. */
        if (tx_add_udp(engine, frame, frame_len, pkt, q2, q2_len, ttl) < 0 ||
            tx_add_udp(engine, frame, frame_len, pkt, q1, q1_len, ttl) < 0) {
            engine->tx_count = 0;
            return -1;
        }
    } else if (tx_add_udp(engine, frame, frame_len, pkt, q1, q1_len, ttl) < 0 ||
               tx_add_udp(engine, frame, frame_len, pkt, q2, q2_len, ttl) < 0) {
        engine->tx_count = 0;
        return -1;
    }
    LOG_DEBUG("profile '%s': QUIC Initial crypto split into %zu + %zu bytes",
              profile->name, q1_len, q2_len);
    return 0;
}
