/* QUIC version negotiation packet builder. */
#include "quic.h"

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

int main(void)
{
    uint8_t dcid[8] = { 1, 2, 3, 4, 5, 6, 7, 8 };
    uint8_t scid[4] = { 9, 10, 11, 12 };
    uint8_t packet[64];
    rv_quic_info info;
    size_t len;

    memset(&info, 0, sizeof(info));
    len = rv_quic_build_version_negotiation(dcid, sizeof(dcid), scid,
                                            sizeof(scid), packet,
                                            sizeof(packet));
    check(len == 1 + 4 + 1 + 8 + 1 + 4 + 8, "vn: expected packet length");
    check((packet[0] & 0x80) != 0, "vn: long header form bit");
    check(packet[1] == 0 && packet[2] == 0 && packet[3] == 0 &&
              packet[4] == 0,
          "vn: version is zero");
    check(packet[5] == 8 && memcmp(packet + 6, dcid, 8) == 0,
          "vn: DCID echoed");
    check(packet[14] == 4 && memcmp(packet + 15, scid, 4) == 0,
          "vn: SCID echoed");

    check(rv_quic_parse(packet, len, &info) == 1, "vn: parses as QUIC");
    check(info.version == 0, "vn: parsed version is zero");
    check(info.dcid_len == 8 && memcmp(info.dcid, dcid, 8) == 0,
          "vn: parsed DCID matches");
    check(info.scid_len == 4 && memcmp(info.scid, scid, 4) == 0,
          "vn: parsed SCID matches");

    check(rv_quic_build_version_negotiation(dcid, sizeof(dcid), scid,
                                            sizeof(scid), packet, 10) == 0,
          "vn: small buffer is rejected");
    check(rv_quic_build_version_negotiation(NULL, 8, scid, 4, packet,
                                            sizeof(packet)) == 0,
          "vn: missing DCID is rejected");

    /* quic_block: VN with an empty version list must be parseable, shorter
     * than the decoy VN, and carry no version at all. */
    len = rv_quic_build_vn_no_support(scid, sizeof(scid), dcid, sizeof(dcid),
                                      packet, sizeof(packet));
    check(len == 1 + 4 + 1 + 4 + 1 + 8, "vn-none: exact header length");
    check(rv_quic_parse(packet, len, &info) == 1, "vn-none: parses as QUIC");
    check(info.version == 0, "vn-none: version field is zero");
    check(info.is_version_negotiation == 1, "vn-none: recognised as VN");
    check(len + 4 <= 64 && (size_t)len == (size_t)(1 + 4 + 1 + 4 + 1 + 8),
          "vn-none: carries zero supported versions");
    check(rv_quic_build_vn_no_support(scid, 4, dcid, 8, packet, 10) == 0,
          "vn-none: small buffer is rejected");

    {
        uint8_t pad[1500];
        uint32_t seed = 1;
        size_t plen;

        memset(pad, 0xAA, sizeof(pad));
        plen = rv_quic_pad_datagram(pad, 100, sizeof(pad), 1200, 1300, &seed);
        check(plen >= 1200 && plen <= 1300, "udplen: padded into range");
        check(pad[plen - 1] == 0, "udplen: zero padding");
        check(rv_quic_pad_datagram(pad, 1400, sizeof(pad), 1200, 1300,
                                   &seed) == 1400,
              "udplen: large datagram untouched");
        check(rv_quic_pad_datagram(pad, 100, sizeof(pad), 0, 0, &seed) == 100,
              "udplen: off keeps length");
        check(rv_quic_pad_datagram(pad, 100, 150, 1200, 1300, &seed) == 150,
              "udplen: capped by buffer");
    }


    printf("%s (%d failure(s))\n", failures == 0 ? "PASS" : "FAIL", failures);
    return failures == 0 ? 0 : 1;
}
