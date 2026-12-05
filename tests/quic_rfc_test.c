/* RFC 9001 Appendix A.1 / RFC 9369 Appendix A.1 key schedules and
 * client-Initial DCID rules. */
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

static int hex_eq(const uint8_t *got, const char *want, size_t len)
{
    size_t i;
    unsigned value;

    for (i = 0; i < len; i++) {
        if (sscanf(want + 2 * i, "%2x", &value) != 1) {
            return 0;
        }
        if (got[i] != (uint8_t)value) {
            return 0;
        }
    }
    return 1;
}

int main(void)
{
    /* RFC 9001 A.1: DCID 0x8394c8f03e515708, QUIC v1. */
    static const uint8_t dcid[8] = { 0x83, 0x94, 0xc8, 0xf0,
                                     0x3e, 0x51, 0x57, 0x08 };
    uint8_t key[16];
    uint8_t iv[12];
    uint8_t hp[16];
    uint8_t short_dcid[7] = { 1, 2, 3, 4, 5, 6, 7 };
    uint8_t out[1400];
    size_t out_len = 0;
    rv_quic_info info;

    check(rv_quic_test_initial_keys(dcid, sizeof(dcid), 1, key, iv, hp) == 0,
          "rfc: key schedule derives");
    check(hex_eq(key, "1f369613dd76d5467730efcbe3b1a22d", 16),
          "rfc A.1: client key matches");
    check(hex_eq(iv, "fa044b2f42a3fd3b46fb255c", 12),
          "rfc A.1: client iv matches");
    check(hex_eq(hp, "9f50449e04a0e810283a1e9933adedd2", 16),
          "rfc A.1: client hp matches");

    /* RFC 9369 A.1: same DCID, QUIC v2 (different salt and labels). */
    check(rv_quic_test_initial_keys(dcid, sizeof(dcid), RV_QUIC_VERSION_2,
                                    key, iv, hp) == 0,
          "rfc 9369: v2 key schedule derives");
    check(hex_eq(key, "8b1a0bc121284290a29e0971b5cd045d", 16),
          "rfc 9369 A.1: v2 client key matches");
    check(hex_eq(iv, "91f73e2351d8fa91660e909f", 12),
          "rfc 9369 A.1: v2 client iv matches");
    check(hex_eq(hp, "45b95e15235d6f45a6b19cbcb0294ba9", 16),
          "rfc 9369 A.1: v2 client hp matches");

    /* Re-derive v1 after the v2 checks: the v1 path must stay untouched. */
    check(rv_quic_test_initial_keys(dcid, sizeof(dcid), RV_QUIC_VERSION_1,
                                    key, iv, hp) == 0 &&
              hex_eq(key, "1f369613dd76d5467730efcbe3b1a22d", 16) &&
              hex_eq(iv, "fa044b2f42a3fd3b46fb255c", 12) &&
              hex_eq(hp, "9f50449e04a0e810283a1e9933adedd2", 16),
          "rfc A.1: v1 vectors unchanged after v2 derivation");

    /* The client's first Initial must carry a DCID of at least 8 bytes. */
    check(rv_quic_initial_encode_crypto(short_dcid, sizeof(short_dcid), 1,
                                        (const uint8_t *)"hello", 5, out,
                                        sizeof(out), &out_len) < 0,
          "encode: 7-byte DCID rejected");
    check(rv_quic_initial_encode_crypto(dcid, sizeof(dcid), 1,
                                        (const uint8_t *)"hello", 5, out,
                                        sizeof(out), &out_len) == 0,
          "encode: 8-byte DCID accepted");
    check(out_len > 0 && (out[0] & 0xc0) == 0xc0,
          "encode: produces a long-header packet");

    /* Version negotiation must be classified, never decrypted. */
    memset(&info, 0, sizeof(info));
    check(rv_quic_parse(out, out_len, &info) == 1 &&
              info.is_version_negotiation == 0,
          "parse: real Initial is not VN");

    printf("%s (%d failure(s))\n", failures == 0 ? "PASS" : "FAIL", failures);
    return failures == 0 ? 0 : 1;
}
