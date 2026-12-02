#include "quic.h"

#include <stdio.h>
#include <string.h>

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

static int varint(const uint8_t *data, size_t len, size_t *pos, uint64_t *out)
{
    size_t n;
    uint64_t value;

    if (*pos >= len) {
        return -1;
    }
    n = (size_t)1u << (data[*pos] >> 6);
    if (*pos + n > len) {
        return -1;
    }
    value = data[*pos] & 0x3fu;
    for (size_t i = 1; i < n; i++) {
        value = (value << 8) | data[*pos + i];
    }
    *pos += n;
    *out = value;
    return 0;
}

static int crypto_frame(const uint8_t *plain, size_t len, uint64_t *offset,
                        const uint8_t **data, size_t *data_len)
{
    size_t pos = 0;
    uint64_t type;
    uint64_t n;

    while (pos < len && plain[pos] == 0) {
        pos++;
    }
    if (varint(plain, len, &pos, &type) < 0 || type != 6 ||
        varint(plain, len, &pos, offset) < 0 ||
        varint(plain, len, &pos, &n) < 0 || n > len - pos) {
        return -1;
    }
    *data = plain + pos;
    *data_len = (size_t)n;
    return 0;
}

static size_t make_initial(uint8_t *buf, size_t size)
{
    size_t pos;

    if (size < 1200) {
        return 0;
    }
    memset(buf, 0, size);
    buf[0] = 0xc0; /* long header + fixed bit, Initial candidate */
    buf[1] = 0;
    buf[2] = 0;
    buf[3] = 0;
    buf[4] = 1; /* QUIC v1 */
    buf[5] = 8;
    for (size_t i = 0; i < 8; i++) {
        buf[6 + i] = (uint8_t)(i + 1);
    }
    buf[14] = 0; /* SCID len */
    buf[15] = 0; /* token length */
    /* 2-byte varint length: PN(1) + ciphertext = total - 18 */
    buf[16] = (uint8_t)(0x40u | (((size - 18u) >> 8) & 0x3fu));
    buf[17] = (uint8_t)((size - 18u) & 0xffu);
    buf[18] = 0x00; /* PN */
    pos = 19;
    while (pos < size) {
        buf[pos] = (uint8_t)(pos * 17u);
        pos++;
    }
    return size;
}

int main(void)
{
    uint8_t buf[1400];
    uint8_t crypto[400];
    uint8_t packet[1200];
    uint8_t part1[1200];
    uint8_t part2[1200];
    uint8_t plain[1400];
    rv_quic_info info;
    rv_quic_initial initial;
    size_t len;
    size_t len1;
    size_t len2;
    uint64_t off;
    const uint8_t *cdata;
    size_t clen;

    len = make_initial(buf, sizeof(buf));
    check(rv_quic_parse(buf, len, &info) == 1, "parse Initial");
    check(info.is_long && info.is_initial, "Initial flags");
    check(info.version == RV_QUIC_VERSION_1, "Initial version");
    check(info.dcid_len == 8, "Initial DCID length");
    check(info.packet_len == len, "Initial packet length");

    buf[4] = 0;
    check(rv_quic_parse(buf, len, &info) == 1 &&
          info.is_version_negotiation, "version negotiation");

    buf[4] = 1;
    buf[0] = 0x40; /* short header */
    check(rv_quic_parse(buf, 64, &info) == 1 && info.is_short,
          "short header");

    buf[0] = 0x00;
    check(rv_quic_parse(buf, 64, &info) == 0, "not QUIC");

    len = make_initial(buf, sizeof(buf));
    check(rv_quic_parse(buf, 5, &info) == 0, "truncated long header");

    for (size_t i = 0; i < sizeof(crypto); i++) {
        crypto[i] = (uint8_t)(i * 7u + 3u);
    }
    {
        const uint8_t dcid[8] = { 1, 2, 3, 4, 5, 6, 7, 8 };

        check(rv_quic_initial_encode_crypto(dcid, sizeof(dcid),
                                            RV_QUIC_VERSION_1, crypto,
                                            sizeof(crypto), packet,
                                            sizeof(packet), &len) == 0,
              "encode RFC 9001 v1 Initial");
        check(len == 1200, "encoded Initial is 1200 bytes");
        check(rv_quic_initial_decrypt(packet, len, plain, sizeof(plain),
                                      &initial) == 0,
              "decrypt RFC 9001 v1 Initial");
        check(initial.version == RV_QUIC_VERSION_1 &&
              initial.dcid_len == sizeof(dcid),
              "decrypted Initial metadata");
        check(crypto_frame(plain, initial.plaintext_len, &off, &cdata, &clen) == 0 &&
              off == 0 && clen == sizeof(crypto) &&
              memcmp(cdata, crypto, sizeof(crypto)) == 0,
              "CRYPTO payload round-trip");
        check(rv_quic_initial_split(packet, len, part1, sizeof(part1), &len1,
                                    part2, sizeof(part2), &len2) == 0,
              "crypto-split Initial");
        check(len1 == 1200 && len2 == 1200,
              "crypto-split keeps non-fragmented 1200-byte datagrams");
        {
            rv_quic_initial i1;
            rv_quic_initial i2;
            uint8_t p1[1400];
            uint8_t p2[1400];
            uint64_t o1;
            uint64_t o2;
            const uint8_t *d1;
            const uint8_t *d2;
            size_t n1 = 0;
            size_t n2 = 0;

            check(rv_quic_initial_decrypt(part1, len1, p1, sizeof(p1),
                                          &i1) == 0 &&
                  crypto_frame(p1, i1.plaintext_len, &o1, &d1, &n1) == 0 &&
                  o1 == 0 && n1 == sizeof(crypto) / 2,
                  "first split packet carries CRYPTO offset 0");
            check(rv_quic_initial_decrypt(part2, len2, p2, sizeof(p2),
                                          &i2) == 0 &&
                  crypto_frame(p2, i2.plaintext_len, &o2, &d2, &n2) == 0 &&
                  o2 == sizeof(crypto) / 2 &&
                  n2 == sizeof(crypto) - sizeof(crypto) / 2,
                  "second split packet carries CRYPTO continuation");
            check(n1 + n2 == sizeof(crypto) &&
                  memcmp(d1, crypto, n1) == 0 &&
                  memcmp(d2, crypto + n1, n2) == 0,
                  "split CRYPTO reassembles original bytes");
        }
        check(rv_quic_initial_encode_crypto(dcid, sizeof(dcid),
                                            RV_QUIC_VERSION_2, crypto,
                                            sizeof(crypto), packet,
                                            sizeof(packet), &len) == 0 &&
              rv_quic_initial_decrypt(packet, len, plain, sizeof(plain),
                                      &initial) == 0 &&
              initial.version == RV_QUIC_VERSION_2,
              "QUIC v2 Initial round-trip");
    }

    if (failures != 0) {
        printf("%d quic test(s) failed\n", failures);
        return 1;
    }
    printf("all quic tests passed\n");
    return 0;
}
