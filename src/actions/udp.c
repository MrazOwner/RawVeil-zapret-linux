/* UDP actions: fake_session payloads (QUIC/STUN/RTP), --udp-fake-len. */

#include "actions_internal.h"



/*
 * Load one raw UDP fake blob (udp_fake_blob / udp_fake2_blob).  A missing or
 * empty file is not fatal: the corresponding group just falls back to the
 * built-in payloads (group 1) or is skipped (group 2).
 */
static int load_one_udp_blob(rv_compiled_profile *profile, const char *path,
                             const char *what, uint8_t **payload,
                             size_t *payload_len)
{
    FILE *fp;
    uint8_t *data;
    size_t length;

    fp = fopen(path, "rb");
    if (fp == NULL) {
        LOG_WARN("profile '%s': %s '%s' is unavailable, using built-in "
                 "UDP payloads", profile->name, what, path);
        return -1;
    }
    data = malloc(RV_MAX_FAKE_PAYLOAD);
    if (data == NULL) {
        fclose(fp);
        return -1;
    }
    length = fread(data, 1, RV_MAX_FAKE_PAYLOAD, fp);
    fclose(fp);
    if (length == 0) {
        LOG_WARN("profile '%s': %s '%s' is empty, using built-in UDP "
                 "payloads", profile->name, what, path);
        free(data);
        return -1;
    }
    free(*payload);
    *payload = data;
    *payload_len = length;
    LOG_INFO("profile '%s': loaded %zu-byte UDP fake payload from %s",
             profile->name, length, path);
    return 0;
}

void load_udp_fake(rv_engine *engine, rv_compiled_profile *profile)
{
    (void)engine;
    if (profile->udp_fake_blob[0] != '\0' &&
        load_one_udp_blob(profile, profile->udp_fake_blob, "udp_fake_blob",
                          &profile->udp_fake_payload,
                          &profile->udp_fake_payload_len) < 0) {
        profile->udp_fake_blob[0] = '\0';
    }
    if (profile->udp_fake2_blob[0] != '\0' &&
        load_one_udp_blob(profile, profile->udp_fake2_blob, "udp_fake2_blob",
                          &profile->udp_fake2_payload,
                          &profile->udp_fake2_payload_len) < 0) {
        profile->udp_fake2_blob[0] = '\0';
    }
}

/*
 * Send one group of UDP fakes.
 *
 * exact != 0 means the bytes came from a file (a captured/synthetic QUIC
 * Initial): they must be sent verbatim, because flipping the last byte breaks
 * the AEAD tag and the packet stops parsing as a valid Initial.  Built-in
 * payloads are still XOR-mutated per copy and honour --udp-fake-len.
 */
static int send_udp_group(rv_engine *engine, const rv_compiled_profile *profile,
                          const uint8_t *base, size_t base_len, int count,
                          int exact, int group, const uint8_t *frame,
                          size_t frame_len, const rv_packet *pkt)
{
    uint8_t fake_copy[RV_MAX_UDP_FAKE_PAYLOAD];
    int i;

    if (count <= 0 || base == NULL || base_len == 0) {
        return 0;
    }
    if (base_len > RV_MAX_UDP_FAKE_PAYLOAD) {
        base_len = RV_MAX_UDP_FAKE_PAYLOAD;
    }
    for (i = 0; i < count; i++) {
        size_t fake_len = base_len;

        memcpy(fake_copy, base, base_len);
        /*
         * --udp-fake-len=MIN-MAX randomises the datagram size: middleboxes
         * that whitelist exact QUIC Initial sizes reject the flow, while a
         * spread of lengths still parses as QUIC/UDP.  Never applied to a
         * file blob, which must keep its valid size/length fields.
         */
        if (!exact && profile->udp_fake_len_min > 0 &&
            profile->udp_fake_len_max >= profile->udp_fake_len_min) {
            int lo = profile->udp_fake_len_min;
            int hi = profile->udp_fake_len_max;

            fake_len = (size_t)(lo + (int)(rand() % (hi - lo + 1)));
            if (fake_len > RV_MAX_UDP_FAKE_PAYLOAD) {
                fake_len = RV_MAX_UDP_FAKE_PAYLOAD;
            }
            if (fake_len > base_len) {
                memcpy(fake_copy, base, base_len);
                if (fill_random(fake_copy + base_len,
                                fake_len - base_len) < 0) {
                    fill_pattern(fake_copy + base_len, fake_len - base_len,
                                 (size_t)group * 16u + (size_t)i + 7u);
                }
            }
        }
        if (fake_len == 0) {
            continue;
        }
        if (!exact) {
            /* Make built-in fake datagrams distinguishable for middleboxes
             * that dedupe identical UDP payloads; a file blob stays valid. */
            fake_copy[fake_len - 1] ^= (uint8_t)(0x40u + (unsigned)i);
        }
        if (tx_add_udp(engine, frame, frame_len, pkt,
                       fake_copy, fake_len,
                       effective_fake_ttl(engine, profile)) < 0) {
            return -1;
        }
        if (profile->fake_bad_checksum && engine->tx_count > 0) {
            uint8_t *buf = engine->tx_bufs[engine->tx_count - 1];

            /* 0x0000 disables the UDP checksum for IPv4 and is invalid for
             * IPv6; 0xffff is invalid for both. */
            buf[pkt->l3_hdr_len + 6] = 0xff;
            buf[pkt->l3_hdr_len + 7] = 0xff;
        }
    }
    return 0;
}

int send_udp_fakes(rv_engine *engine,
                          const rv_compiled_profile *profile,
                          const uint8_t *frame, size_t frame_len,
                          const rv_packet *pkt)
{
    const uint8_t *base1 = profile->fake_payload;
    size_t base1_len = profile->fake_payload_len;
    int exact1 = 0;

    /* Group 1: a file blob replaces the built-in QUIC/STUN/RTP payload. */
    if (profile->udp_fake_payload != NULL && profile->udp_fake_payload_len > 0) {
        base1 = profile->udp_fake_payload;
        base1_len = profile->udp_fake_payload_len;
        exact1 = 1;
    }
    if (send_udp_group(engine, profile, base1, base1_len,
                       profile->fake_count, exact1, 0, frame, frame_len,
                       pkt) < 0) {
        return -1;
    }
    /* Group 2: optional second blob (e.g. quic_google3 after quic_google2). */
    if (send_udp_group(engine, profile, profile->udp_fake2_payload,
                       profile->udp_fake2_payload_len,
                       profile->udp_fake2_count, 1, 1, frame, frame_len,
                       pkt) < 0) {
        return -1;
    }
    return 0;
}
