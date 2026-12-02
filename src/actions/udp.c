/* UDP actions: fake_session payloads (QUIC/STUN/RTP), --udp-fake-len. */

#include "actions_internal.h"



/*
 * Optional raw UDP fake payload (--udp-fake-blob).  A missing or empty file is
 * not fatal: the profile keeps using its built-in UDP payloads.
 */
void load_udp_fake(rv_engine *engine, rv_compiled_profile *profile)
{
    FILE *fp;
    uint8_t *data;
    size_t length;

    (void)engine;
    fp = fopen(profile->udp_fake_blob, "rb");
    if (fp == NULL) {
        LOG_WARN("profile '%s': udp_fake_blob '%s' is unavailable, using "
                 "built-in UDP payloads", profile->name,
                 profile->udp_fake_blob);
        profile->udp_fake_blob[0] = '\0';
        return;
    }
    data = malloc(RV_MAX_FAKE_PAYLOAD);
    if (data == NULL) {
        fclose(fp);
        profile->udp_fake_blob[0] = '\0';
        return;
    }
    length = fread(data, 1, RV_MAX_FAKE_PAYLOAD, fp);
    fclose(fp);
    if (length == 0) {
        LOG_WARN("profile '%s': udp_fake_blob '%s' is empty, using built-in "
                 "UDP payloads", profile->name, profile->udp_fake_blob);
        free(data);
        profile->udp_fake_blob[0] = '\0';
        return;
    }
    free(profile->udp_fake_payload);
    profile->udp_fake_payload = data;
    profile->udp_fake_payload_len = length;
    LOG_INFO("profile '%s': loaded %zu-byte UDP fake payload from %s",
             profile->name, length, profile->udp_fake_blob);
}

int send_udp_fakes(rv_engine *engine,
                          const rv_compiled_profile *profile,
                          const uint8_t *frame, size_t frame_len,
                          const rv_packet *pkt)
{
    uint8_t fake_copy[RV_MAX_UDP_FAKE_PAYLOAD];
    const uint8_t *base = profile->fake_payload;
    size_t base_len = profile->fake_payload_len;
    int i;

    /* --udp-fake-blob replaces the built-in QUIC/STUN/RTP payload. */
    if (profile->udp_fake_payload != NULL && profile->udp_fake_payload_len > 0) {
        base = profile->udp_fake_payload;
        base_len = profile->udp_fake_payload_len;
    }
    if (base_len > RV_MAX_UDP_FAKE_PAYLOAD) {
        base_len = RV_MAX_UDP_FAKE_PAYLOAD;
    }
    if (base_len == 0) {
        return -1;
    }
    memcpy(fake_copy, base, base_len);
    for (i = 0; i < profile->fake_count; i++) {
        size_t fake_len = base_len;

        /*
         * --udp-fake-len=MIN-MAX randomises the datagram size: middleboxes
         * that whitelist exact QUIC Initial sizes reject the flow, while a
         * spread of lengths still parses as QUIC/UDP.
         */
        if (profile->udp_fake_len_min > 0 &&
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
                                 (size_t)i + 7);
                }
            }
        }
        if (fake_len == 0) {
            continue;
        }
        /* Make fake datagrams distinguishable for middleboxes that dedupe
         * identical UDP payloads. QUIC/STUN parsers tolerate the last byte
         * change; a custom payload remains valid for DPI purposes. */
        fake_copy[fake_len - 1] ^= (uint8_t)(0x40u + (unsigned)i);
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
