/*
 * Fuzz harness for the packet builders and the byte parsers.
 *
 * Every iteration feeds random bytes and random rv_packet metadata into the
 * code that runs on attacker-controlled data in production.  Build with
 * -fsanitize=address,undefined: any overflow, underflow or invalid access is
 * reported with file:line instead of shipping as a corrupt packet.
 *
 *   make fuzz-net                        # 50k iterations under ASan/UBSan
 *   ./build/fuzz_net_test 200000         # custom run
 */
#include "netbuild.h"
#include "packet.h"
#include "quic.h"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Declared here to keep the harness independent of the internal header. */
int rv_tls_replace_sni(const uint8_t *data, size_t len, const char *new_sni,
                       uint8_t *out, size_t outsz);
int rv_tls_replace_sni_inplace(const uint8_t *data, size_t len,
                               const char *new_sni, uint8_t *out,
                               size_t outsz);
int rv_tls_mod_fake(uint8_t *data, size_t len, int rnd, int dupsid);

static uint32_t g_seed = 0x12345678u;

static uint32_t rnd32(void)
{
    g_seed ^= g_seed << 13;
    g_seed ^= g_seed >> 17;
    g_seed ^= g_seed << 5;
    return g_seed;
}

int main(int argc, char **argv)
{
    unsigned iters = argc > 1 ? (unsigned)strtoul(argv[1], NULL, 10) : 50000;
    static uint8_t orig[1600];
    static uint8_t out[2048];
    static uint8_t tmp[1600];
    unsigned i;

    for (i = 0; i < iters; i++) {
        rv_packet p;
        size_t n = rnd32() % sizeof(orig);
        uint8_t *payload;
        size_t k;
        size_t outlen = 0;

        for (k = 0; k < n; k++) {
            orig[k] = (uint8_t)rnd32();
        }
        memset(&p, 0, sizeof(p));
        p.family = (rnd32() & 1u) ? AF_INET6 : AF_INET;
        p.proto = (rnd32() & 2u) ? IPPROTO_UDP : IPPROTO_TCP;
        p.l3_hdr_len = p.family == AF_INET ? 20u : 40u;
        p.l4_hdr_len = p.proto == IPPROTO_UDP ? 8u : 20u;
        p.l4_off = p.l3_hdr_len;
        p.payload_off = p.l4_off + p.l4_hdr_len;
        p.payload_len = n > p.payload_off ? n - p.payload_off : 0;
        payload = p.payload_len > 0 ? orig + p.payload_off : NULL;

        /* Builders: payload length, TTL, seq/ack and flags are all random. */
        if (p.proto == IPPROTO_TCP) {
            (void)rv_build_tcp_l3(orig, n, &p, rnd32(), rnd32(),
                                  (uint8_t)rnd32(), payload, p.payload_len,
                                  0, out, sizeof(out), &outlen);
        } else {
            (void)rv_build_udp_l3(orig, n, &p, payload, p.payload_len, 0,
                                  out, sizeof(out), &outlen);
        }

        /*
         * In-place helpers work on a copy of the random frame: this is what
         * exercises the "length fields point past the captured bytes" case.
         */
        {
            size_t tl;

            memcpy(tmp, orig, n);
            tl = n;
            (void)rv_tcp_add_md5_option(tmp, &tl, sizeof(tmp), &p);
            (void)rv_tcp_set_window(tmp, tl, &p, (uint16_t)rnd32());
            (void)rv_tcp_set_urgent(tmp, tl, &p, (uint16_t)rnd32());
            (void)rv_tcp_shift_timestamp(tmp, tl, &p, (int32_t)rnd32());
            (void)rv_ip_set_id(tmp, tl, (uint16_t)rnd32());
        }

        /* Fragmentation, including arbitrary IPv6 extension chains. */
        {
            size_t flen = 0;

            (void)rv_build_ip_fragment_l3(orig, n, &p,
                                          (size_t)(rnd32() % 64u) & ~(size_t)7,
                                          (size_t)(rnd32() % 512u),
                                          (int)(rnd32() & 1u), rnd32(), out,
                                          sizeof(out), &flen);
        }

        /* TLS rewriting on arbitrary records. */
        (void)rv_tls_replace_sni(orig, n, "www.google.com", out, sizeof(out));
        (void)rv_tls_replace_sni_inplace(orig, n, "www.google.com", out,
                                         sizeof(out));
        memcpy(tmp, orig, n);
        (void)rv_tls_mod_fake(tmp, n, 1, 1);

        /* QUIC Initial decryption: varints, CIDs, header protection. */
        {
            uint8_t plain[512];
            rv_quic_initial q;

            memset(&q, 0, sizeof(q));
            (void)rv_quic_initial_decrypt(orig, n, plain, sizeof(plain), &q);
        }

        /* Long-header parser (classification of arbitrary UDP payloads). */
        {
            rv_quic_info info;

            memset(&info, 0, sizeof(info));
            (void)rv_quic_parse(orig, n, &info);
        }
    }
    printf("fuzz_net: %u iterations clean\n", iters);
    return 0;
}
