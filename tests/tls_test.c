#include "l7.h"
#include "tls_parser.h"

#include <stdio.h>
#include <string.h>
#include <strings.h>

static void put16(uint8_t *p, uint16_t v)
{
    p[0] = (uint8_t)(v >> 8);
    p[1] = (uint8_t)(v & 0xffu);
}

static void put24(uint8_t *p, size_t v)
{
    p[0] = (uint8_t)((v >> 16) & 0xffu);
    p[1] = (uint8_t)((v >> 8) & 0xffu);
    p[2] = (uint8_t)(v & 0xffu);
}

static size_t build_client_hello(uint8_t *buf, size_t bufsz,
                                 const char *hostname, int with_sni)
{
    size_t p = 5;
    size_t hs_start;
    size_t body_start;
    size_t end;

    if (bufsz < 128 + strlen(hostname)) {
        return 0;
    }
    memset(buf, 0, bufsz);
    buf[0] = 0x16;
    buf[1] = 0x03;
    buf[2] = 0x01;

    hs_start = p;
    p += 4;
    body_start = p;
    put16(buf + p, 0x0303);
    p += 2;
    for (int i = 0; i < 32; i++) {
        buf[p++] = (uint8_t)(i + 1);
    }
    buf[p++] = 0; /* session id length */
    put16(buf + p, 2);
    p += 2;
    put16(buf + p, 0x1301);
    p += 2;
    buf[p++] = 1;
    buf[p++] = 0;

    if (with_sni) {
        size_t ext_total;
        size_t ext_data;
        size_t host_len = strlen(hostname);
        size_t ext_len_pos;

        ext_total = p;
        p += 2;
        ext_data = p;
        put16(buf + p, 0x0000); /* server_name */
        p += 2;
        ext_len_pos = p;
        p += 2;
        put16(buf + p, (uint16_t)(1 + 2 + host_len));
        p += 2;
        buf[p++] = 0; /* host_name */
        put16(buf + p, (uint16_t)host_len);
        p += 2;
        memcpy(buf + p, hostname, host_len);
        p += host_len;
        put16(buf + ext_len_pos, (uint16_t)(p - (ext_len_pos + 2)));
        put16(buf + ext_total, (uint16_t)(p - ext_data));
    } else {
        put16(buf + p, 0);
        p += 2;
    }

    end = p;
    buf[hs_start] = 0x01;
    put24(buf + hs_start + 1, end - body_start);
    put16(buf + 3, (uint16_t)(end - 5));
    return end;
}

/* Declared here to keep this test independent of the internal header. */
int rv_tls_is_client_hello(const uint8_t *data, size_t len);
int rv_tls_mod_fake(uint8_t *data, size_t len, int rnd, int dupsid);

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

int main(void)
{
    uint8_t hello[512];
    rv_tls_info info;
    size_t len;

    len = build_client_hello(hello, sizeof(hello), "www.youtube.com", 1);
    check(len > 0, "build ClientHello");
    check(rv_tls_parse_client_hello(hello, len, &info) == 1,
          "parse ClientHello");
    check(info.is_client_hello && info.has_sni, "ClientHello/SNI flags");
    check(strcmp(info.sni, "www.youtube.com") == 0, "SNI value");
    check(info.sni_len == strlen("www.youtube.com") &&
          info.sni_offset + info.sni_len <= len &&
          memcmp(hello + info.sni_offset, "www.youtube.com",
                 info.sni_len) == 0, "SNI offset/length");
    check(rv_l7_tls_clienthello_start(hello, len) == 1,
          "ClientHello start detection");

    {
        /* Opt-in SNI case randomization: same length, only ASCII letters of
         * the host_name change, deterministic per seed, still parses as the
         * same host case-insensitively. */
        uint8_t mangled[512];
        uint8_t again[512];
        uint8_t other_seed[512];
        uint8_t no_sni[512];
        rv_tls_info mi;
        rv_tls_info plain;
        size_t i;
        size_t no_sni_len;
        int changed = 0;
        int outside_ok = 1;
        int letters_ok = 1;

        check(rv_tls_parse_client_hello(hello, len, &plain) == 1 &&
                  plain.has_sni,
              "mangle: source ClientHello has SNI");
        memcpy(mangled, hello, len);
        check(rv_tls_mangle_sni_case(mangled, len, &plain, 1) == 0,
              "mangle: applies with seed 1");
        check(rv_tls_parse_client_hello(mangled, len, &mi) == 1 &&
                  mi.has_sni &&
                  strcasecmp(mi.sni, "www.youtube.com") == 0,
              "mangle: host unchanged case-insensitively");
        check(mi.sni_offset == plain.sni_offset &&
                  mi.sni_len == plain.sni_len,
              "mangle: same SNI offset/length and frame length");
        for (i = 0; i < len; i++) {
            if (i < plain.sni_offset ||
                i >= plain.sni_offset + plain.sni_len) {
                if (mangled[i] != hello[i]) {
                    outside_ok = 0;
                }
                continue;
            }
            if (mangled[i] != hello[i]) {
                uint8_t a = mangled[i];
                uint8_t b = hello[i];

                changed = 1;
                if (!(((a >= 'a' && a <= 'z') || (a >= 'A' && a <= 'Z')) &&
                      ((b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z')) &&
                      (a | 0x20u) == (b | 0x20u))) {
                    letters_ok = 0;
                }
            }
        }
        check(outside_ok, "mangle: bytes outside the SNI unchanged");
        check(changed, "mangle: at least one SNI letter changed");
        check(letters_ok, "mangle: only ASCII letter case changed");
        memcpy(again, hello, len);
        (void)rv_tls_mangle_sni_case(again, len, &plain, 1);
        check(memcmp(again, mangled, len) == 0,
              "mangle: deterministic for the same seed");
        memcpy(other_seed, hello, len);
        (void)rv_tls_mangle_sni_case(other_seed, len, &plain, 2);
        check(memcmp(other_seed, mangled, len) != 0,
              "mangle: different seed gives a different case pattern");
        no_sni_len = build_client_hello(no_sni, sizeof(no_sni),
                                        "www.youtube.com", 0);
        check(no_sni_len > 0 &&
                  rv_tls_parse_client_hello(no_sni, no_sni_len, &plain) == 1 &&
                  !plain.has_sni &&
                  rv_tls_mangle_sni_case(no_sni, no_sni_len, &plain, 1) == -1,
              "mangle: no SNI rejected");
    }

    {
        /* A ServerHello starts exactly like a ClientHello except for the
         * handshake type; random data with a bogus record version must not
         * pass either. */
        uint8_t server_hello[6] = { 0x16, 0x03, 0x03, 0x00, 0x00, 0x02 };
        uint8_t bad_version[6] = { 0x16, 0x03, 0x09, 0x00, 0x00, 0x01 };
        uint8_t client_hello[6] = { 0x16, 0x03, 0x01, 0x00, 0x00, 0x01 };

        check(rv_l7_tls_clienthello_start(server_hello,
                                          sizeof(server_hello)) == 0,
              "ServerHello is not a ClientHello start");
        check(rv_l7_tls_clienthello_start(bad_version,
                                          sizeof(bad_version)) == 0,
              "non-TLS record version rejected");
        check(rv_l7_tls_clienthello_start(client_hello,
                                          sizeof(client_hello)) == 1,
              "partial ClientHello start accepted");
    }

    {
        /* RTCP control packets share the RTP version bits but are not media:
         * their PT 200..207 has low 7 bits 72..79 (RFC 5761 reserved for
         * RTP).  Real RTP payload types 96..127 must stay accepted, with or
         * without the marker bit. */
        uint8_t rtcp_sr[12] = { 0x80, 200, 0, 6, 0, 0, 0, 1, 0, 0, 0, 0 };
        uint8_t rtp_pt96[12] = { 0x80, 96, 0, 1, 0, 0, 0, 1, 0, 0, 0, 0 };
        uint8_t rtp_marker[12] = { 0x80, 0xE0, 0, 1, 0, 0, 0, 1, 0, 0, 0, 0 };

        check(rv_l7_is_rtp(rtcp_sr, sizeof(rtcp_sr)) == 0,
              "RTCP SR is not RTP");
        check(rv_l7_is_rtp(rtp_pt96, sizeof(rtp_pt96)) == 1,
              "RTP PT 96 accepted");
        check(rv_l7_is_rtp(rtp_marker, sizeof(rtp_marker)) == 1,
              "RTP with marker bit accepted");
    }

    {
        uint8_t fake[512];
        int new_len;

        new_len = rv_tls_replace_sni(hello, len, "example.com",
                                     fake, sizeof(fake));
        check(new_len > 0, "rebuild ClientHello with longer SNI");
        check(rv_tls_parse_client_hello(fake, (size_t)new_len, &info) == 1 &&
              info.has_sni && strcmp(info.sni, "example.com") == 0,
              "rebuilt ClientHello parses with new SNI");
        new_len = rv_tls_replace_sni(hello, len, "a.io",
                                     fake, sizeof(fake));
        check(new_len > 0, "rebuild ClientHello with shorter SNI");
        check(rv_tls_parse_client_hello(fake, (size_t)new_len, &info) == 1 &&
              info.has_sni && strcmp(info.sni, "a.io") == 0,
              "shorter SNI round-trip");
    }

    {
        uint8_t rebuilt[4096];
        uint8_t records[4096];
        rv_tls_rebuild_options opts;
        int n;
        size_t exts = 0;
        size_t p;

        memset(&opts, 0, sizeof(opts));
        opts.grease_count = 24;
        n = rv_tls_rebuild_client_hello(hello, len, &opts, rebuilt,
                                        sizeof(rebuilt));
        check(n > (int)len, "GREASE flood rebuilds ClientHello");
        check(rv_tls_parse_client_hello(rebuilt, (size_t)n, &info) == 1 &&
              info.has_sni && strcmp(info.sni, "www.youtube.com") == 0,
              "GREASE flood keeps valid SNI/lengths");
        p = 9 + 2 + 32;
        p += 1 + rebuilt[p];
        p += 2 + (size_t)(((size_t)rebuilt[p] << 8) | rebuilt[p + 1]);
        p += 1 + rebuilt[p];
        {
            size_t ext_start = p + 2;
            size_t ext_end = ext_start +
                (size_t)(((size_t)rebuilt[p] << 8) | rebuilt[p + 1]);

            p = ext_start;
            while (p + 4 <= ext_end) {
                size_t elen = ((size_t)rebuilt[p + 2] << 8) | rebuilt[p + 3];
                exts++;
                p += 4 + elen;
            }
        }
        check(exts >= 25, "GREASE flood inserts extensions before SNI");

        memset(&opts, 0, sizeof(opts));
        opts.padding_max = 200;
        n = rv_tls_rebuild_client_hello(hello, len, &opts, rebuilt,
                                        sizeof(rebuilt));
        check(n > (int)len &&
              rv_tls_parse_client_hello(rebuilt, (size_t)n, &info) == 1,
              "RFC 7685 padding rebuilds valid ClientHello");
        p = 9 + 2 + 32;
        p += 1 + rebuilt[p];
        p += 2 + (size_t)(((size_t)rebuilt[p] << 8) | rebuilt[p + 1]);
        p += 1 + rebuilt[p];
        {
            size_t ext_start = p + 2;
            size_t ext_end = ext_start +
                (size_t)(((size_t)rebuilt[p] << 8) | rebuilt[p + 1]);
            int found = 0;

            p = ext_start;
            while (p + 4 <= ext_end) {
                size_t elen = ((size_t)rebuilt[p + 2] << 8) | rebuilt[p + 3];
                if (rebuilt[p] == 0x00 && rebuilt[p + 1] == 0x15) {
                    found = 1;
                    check(elen >= 16 && elen <= 200,
                          "padding extension size within bounds");
                }
                p += 4 + elen;
            }
            check(found, "RFC 7685 padding extension present");
        }

        memset(&opts, 0, sizeof(opts));
        opts.decoy_sni = "vk.com";
        n = rv_tls_rebuild_client_hello(hello, len, &opts, rebuilt,
                                        sizeof(rebuilt));
        check(n == (int)len &&
              rv_tls_parse_client_hello(rebuilt, (size_t)n, &info) == 1 &&
              info.has_sni &&
              strncmp(info.sni, "vk.com", 6) == 0 &&
              info.sni_len == strlen("www.youtube.com"),
              "seqovl_sni decoy keeps stream length");

        {
            int split_len = rv_tls_record_split(rebuilt, (size_t)n, 3, 0,
                                                records, sizeof(records));

            check(split_len > 0, "TLS record split emits records");
            if (split_len > 0) {
                size_t rp = 0;
                int records_seen = 0;

                while (rp + 5 <= (size_t)split_len) {
                    size_t rlen = ((size_t)records[rp + 3] << 8) |
                                  records[rp + 4];

                    check(records[rp] == 0x16 &&
                          rp + 5 + rlen <= (size_t)split_len,
                          "TLS record split record is valid");
                    rp += 5 + rlen;
                    records_seen++;
                }
                check(records_seen >= 3 && rp == (size_t)split_len,
                      "TLS record split covers complete ClientHello");
            }
        }
        n = rv_tls_insert_oob(hello, len, 0x7f, rebuilt, sizeof(rebuilt));
        check(n == (int)len + 1, "TCP URG OOB inserts one byte");
        check(rv_tls_parse_client_hello(rebuilt, (size_t)n, &info) == 1,
              "OOB payload still has parseable TLS framing");
    }

    len = build_client_hello(hello, sizeof(hello), "", 0);
    check(rv_tls_parse_client_hello(hello, len, &info) == 1,
          "ClientHello without extensions");
    check(!info.has_sni, "no SNI");
    {
        uint8_t fake[512];

        check(rv_tls_replace_sni_inplace(hello, len, "example.com", fake,
                                         sizeof(fake)) < 0,
              "in-place replacement needs an SNI");
    }

    len = build_client_hello(hello, sizeof(hello), "grok.com", 1);
    check(rv_tls_parse_client_hello(hello, len - 1, &info) == 1 &&
          info.is_client_hello && info.has_sni &&
          info.sni_len == strlen("grok.com"),
          "split record still exposes SNI offset/length");

    /*
     * A large ClientHello spans several TCP segments, so the captured record
     * is incomplete.  The length-changing rebuild must refuse it, and the
     * same-length in-place replacement must still hide the real SNI.
     */
    {
        uint8_t padded[4096];
        uint8_t fake[512];
        rv_tls_rebuild_options opts;
        rv_tls_info local;
        int full;
        size_t partial;
        int replaced;

        memset(&opts, 0, sizeof(opts));
        opts.padding_max = 400;
        full = rv_tls_rebuild_client_hello(hello, len, &opts, padded,
                                           sizeof(padded));
        check(full > (int)len + 100, "padding grows the ClientHello");
        partial = (size_t)full / 2; /* cut inside the padding extension */
        check(rv_tls_parse_client_hello(padded, partial, &local) == 1 &&
              local.has_sni &&
              local.sni_offset + local.sni_len <= partial,
              "partial record exposes complete SNI");
        check(rv_tls_replace_sni(padded, partial, "www.wikipedia.org", fake,
                                 sizeof(fake)) < 0,
              "length-changing rebuild refuses a partial record");
        replaced = rv_tls_replace_sni_inplace(padded, partial,
                                             "www.wikipedia.org", fake,
                                             sizeof(fake));
        check(replaced == (int)partial,
              "in-place SNI replacement keeps the record length");
        check(replaced > 0 &&
              memcmp(fake + local.sni_offset, "www.wikipedia.org",
                     local.sni_len) == 0,
              "in-place replacement hides the real SNI");
        check(replaced > 0 &&
              rv_tls_parse_client_hello(fake, (size_t)replaced, &info) == 1 &&
              info.has_sni && strcmp(info.sni, "www.wiki") == 0,
              "in-place result parses with the fake SNI");
    }

    hello[0] = 0x17;
    check(rv_tls_parse_client_hello(hello, len, &info) == 0,
          "application data is not ClientHello");

    hello[0] = 0x16;
    put16(hello + 3, (uint16_t)(len + 100));
    check(rv_tls_parse_client_hello(hello, len, &info) == 1 &&
          info.is_client_hello && info.has_sni,
          "oversized record exposes available SNI");

    check(rv_tls_parse_client_hello(hello, 4, &info) == 0,
          "short buffer rejected");

    if (failures != 0) {
        printf("%d TLS test(s) failed\n", failures);
        return 1;
    }
    {
        /* fake tls_mod: rnd + dupsid, lengths untouched */
        uint8_t ch[96];
        uint8_t before[96];

        memset(ch, 0, sizeof(ch));
        ch[0] = 0x16;
        ch[1] = 0x03;
        ch[2] = 0x01;
        ch[3] = 0x00;
        ch[4] = 88;
        ch[5] = 0x01;
        ch[43] = 8; /* session id length */
        memcpy(before, ch, sizeof(ch));
        check(rv_tls_is_client_hello(ch, sizeof(ch)) == 1,
              "tls_mod: recognises ClientHello");
        check(rv_tls_mod_fake(ch, sizeof(ch), 1, 0) == 0,
              "tls_mod: rnd applied");
        check(memcmp(ch + 11, before + 11, 32) != 0,
              "tls_mod: random field changed");
        check(ch[0] == 0x16 && ch[4] == 88 && ch[43] == 8,
              "tls_mod: lengths untouched by rnd");
        check(rv_tls_mod_fake(ch, sizeof(ch), 0, 1) == 0,
              "tls_mod: dupsid applied");
        check(ch[44] == 0xa0 && ch[51] == 0xa7,
              "tls_mod: session id rewritten in place");
        ch[0] = 0x17;
        check(rv_tls_mod_fake(ch, sizeof(ch), 1, 1) == -1,
              "tls_mod: non-ClientHello rejected");
    }

    printf("all TLS tests passed\n");
    return 0;
}
