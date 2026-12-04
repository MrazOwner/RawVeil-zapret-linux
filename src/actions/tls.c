/* TLS L7 changes: GREASE/--sni-push, --rec-split, --pad, --urg OOB. */

#include "actions_internal.h"



int send_oob_client_hello(rv_engine *engine,
                                 const rv_compiled_profile *profile,
                                 const uint8_t *frame, size_t frame_len,
                                 const rv_packet *pkt, const rv_tls_info *tls)
{
    /* Single-threaded engine: keep this off the packet-path stack. */
    static uint8_t oob[RV_MAX_FAKE_PAYLOAD];
    int oob_len;
    size_t urgent;

    if (!profile->tcp_urg_oob || !tls->has_sni ||
        pkt->payload_len + 1 > sizeof(oob)) {
        return 0;
    }
    oob_len = rv_tls_insert_oob(frame + pkt->payload_off, pkt->payload_len,
                                0x5a, oob, sizeof(oob));
    if (oob_len < 0) {
        return 0;
    }
    urgent = (size_t)(oob_len - (int)(pkt->payload_len - tls->sni_offset) -
                      tls->sni_len / 2);
    if (tx_add_tcp(engine, frame, frame_len, pkt, pkt->tcp_seq,
                   pkt->tcp_ack, pkt->tcp_flags | 0x20,
                   oob, (size_t)oob_len, effective_fake_ttl(engine, profile)) < 0) {
        return -1;
    }
    if (engine->tx_count > 0) {
        uint8_t *buf = engine->tx_bufs[engine->tx_count - 1];
        size_t len = engine->tx_frames[engine->tx_count - 1].len;

        (void)rv_tcp_set_urgent(buf, len, pkt, (uint16_t)urgent);
    }
    LOG_DEBUG("profile '%s': sent TCP URG OOB byte inside SNI",
              profile->name);
    return 1;
}
