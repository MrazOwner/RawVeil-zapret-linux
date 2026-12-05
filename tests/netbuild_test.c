#include "netbuild.h"
#include <netinet/in.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <unistd.h>
#include "packet.h"

#include <stdio.h>
#include <string.h>

static void set16(uint8_t *p, uint16_t v)
{
    p[0] = (uint8_t)(v >> 8);
    p[1] = (uint8_t)(v & 0xffu);
}

static uint16_t get16(const uint8_t *p)
{
    return (uint16_t)(((uint16_t)p[0] << 8) | p[1]);
}

static uint32_t get32(const uint8_t *p)
{
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8) | p[3];
}

static void set32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);
    p[3] = (uint8_t)(v & 0xffu);
}

static uint32_t sum16(const uint8_t *p, size_t len, uint32_t sum)
{
    size_t i;

    for (i = 0; i + 1 < len; i += 2) {
        sum += ((uint32_t)p[i] << 8) | p[i + 1];
    }
    if ((len & 1u) != 0) {
        sum += (uint32_t)p[len - 1] << 8;
    }
    return sum;
}

static uint16_t fold(uint32_t sum)
{
    while ((sum >> 16) != 0) {
        sum = (sum & 0xffffu) + (sum >> 16);
    }
    return (uint16_t)(~sum & 0xffffu);
}

static size_t build_ipv4_tcp(uint8_t *frame)
{
    const char *payload = "HELLO-WORLD!";
    size_t payload_len = strlen(payload);
    uint8_t *ip = frame + 14;
    uint8_t *tcp = ip + 20;

    memset(frame, 0, 256);
    set16(frame + 12, 0x0800);
    ip[0] = 0x45;
    set16(ip + 2, (uint16_t)(20 + 32 + payload_len));
    set16(ip + 4, 0x1111);
    ip[8] = 64;
    ip[9] = 6;
    ip[12] = 10;
    ip[15] = 1;
    ip[16] = 1;
    ip[19] = 4;
    set16(tcp, 12345);
    set16(tcp + 2, 443);
    set32(tcp + 4, 1000);
    set32(tcp + 8, 2000);
    tcp[12] = 8 << 4;
    tcp[13] = 0x18;
    set16(tcp + 14, 65535);
    memcpy(tcp + 32, payload, payload_len);
    return 14 + 20 + 32 + payload_len;
}

static size_t build_ipv6_udp(uint8_t *frame)
{
    const char *payload = "TEST";
    size_t payload_len = strlen(payload);
    uint8_t *ip = frame + 14;
    uint8_t *udp = ip + 40;

    memset(frame, 0, 256);
    set16(frame + 12, 0x86dd);
    ip[0] = 0x60;
    set16(ip + 4, (uint16_t)(8 + payload_len));
    ip[6] = 17;
    ip[7] = 64;
    ip[8] = 0x20;
    ip[9] = 0x01;
    ip[24] = 0x20;
    ip[25] = 0x01;
    set16(udp, 5000);
    set16(udp + 2, 50000);
    set16(udp + 4, (uint16_t)(8 + payload_len));
    memcpy(udp + 8, payload, payload_len);
    return 14 + 40 + 8 + payload_len;
}

static size_t add_ipv6_hbh(uint8_t *frame, size_t len)
{
    uint8_t *ip = frame + 14;
    uint16_t plen = get16(ip + 4);

    memmove(ip + 48, ip + 40, (size_t)plen);
    memset(ip + 40, 0, 8);
    ip[6] = 0;       /* Hop-by-Hop */
    ip[40] = 17;     /* next header: UDP */
    ip[41] = 0;      /* 8-byte extension header */
    set16(ip + 4, (uint16_t)(plen + 8));
    return len + 8;
}

static int verify_ipv4_tcp_l3(const uint8_t *l3, size_t len,
                              const uint8_t *payload, size_t payload_len)
{
    size_t ihl = (size_t)(l3[0] & 0x0fu) * 4u;
    size_t tcp_len = get16(l3 + 2) - ihl;
    size_t tcp_hdr = (size_t)(l3[ihl + 12] >> 4) * 4u;
    uint32_t sum = sum16(l3 + 12, 8, 0);

    if (len != ihl + tcp_len || fold(sum16(l3, ihl, 0)) != 0) {
        return 0;
    }
    sum += 6;
    sum += (uint32_t)tcp_len;
    sum = sum16(l3 + ihl, tcp_len, sum);
    return fold(sum) == 0 &&
           tcp_hdr >= 20 && ihl + tcp_hdr + payload_len <= len &&
           memcmp(l3 + ihl + tcp_hdr, payload, payload_len) == 0;
}

static int verify_ipv6_udp_l3(const uint8_t *l3, size_t len, size_t l4_off,
                              const uint8_t *payload, size_t payload_len)
{
    uint16_t plen = get16(l3 + 4);
    size_t udp_len = len - l4_off;
    uint32_t sum = sum16(l3 + 8, 32, 0);

    if (len != 40u + plen || l4_off + 8u + payload_len > len) {
        return 0;
    }
    sum += (uint32_t)udp_len;
    sum += 17;
    sum = sum16(l3 + l4_off, udp_len, sum);
    return fold(sum) == 0 &&
           memcmp(l3 + l4_off + 8u, payload, payload_len) == 0;
}

int main(void)
{
    uint8_t orig[256];
    uint8_t l3[512];
    uint8_t frag[256];
    size_t orig_len;
    size_t l3_len;
    size_t frag_len;
    rv_packet pkt;
    const uint8_t fake[] = "abcdef";
    const uint8_t fake6[] = "FAKE!";
    int failures = 0;

    orig_len = build_ipv4_tcp(orig);
    if (rv_packet_parse(&pkt, orig, orig_len) != 1) {
        printf("FAIL: parse IPv4/TCP\n");
        return 1;
    }
    if (rv_build_tcp_l3(orig, orig_len, &pkt, 2000, 3000, 0x10,
                        fake, sizeof(fake) - 1, 3,
                        l3, sizeof(l3), &l3_len) < 0) {
        printf("FAIL: build IPv4/TCP L3\n");
        failures++;
    } else if (l3_len != 20 + 32 + sizeof(fake) - 1 ||
               get16(l3 + 4) == 0x5256u ||
               get32(l3 + 20 + 4) != 2000 ||
               get32(l3 + 20 + 8) != 3000 ||
               l3[20 + 13] != 0x10 ||
               !verify_ipv4_tcp_l3(l3, l3_len, fake,
                                   sizeof(fake) - 1)) {
        printf("FAIL: IPv4/TCP L3 fields/checksum\n");
        failures++;
    } else if (rv_build_tcp_l3(orig, orig_len, &pkt, 1000, 2000, 0x04,
                               NULL, 0, 0,
                               l3, sizeof(l3), &l3_len) < 0 ||
               l3[20 + 13] != 0x04 ||
               rv_build_tcp_l3(orig, orig_len, &pkt, 999, 2000, 0x11,
                               NULL, 0, 0,
                               l3, sizeof(l3), &l3_len) < 0 ||
               l3[20 + 13] != 0x11 ||
               rv_build_tcp_l3(orig, orig_len, &pkt, 51000, 0, 0x02,
                               NULL, 0, 0,
                               l3, sizeof(l3), &l3_len) < 0 ||
               l3[20 + 13] != 0x02) {
        printf("FAIL: fake RST/FIN/SYN TCP flags\n");
        failures++;
    } else if (rv_build_tcp_l3(orig, orig_len, &pkt, 2000, 3000, 0x10,
                               fake, sizeof(fake) - 1, 3,
                               l3, sizeof(l3), &l3_len) < 0 ||
               rv_tcp_set_window(l3, l3_len, &pkt, 8) < 0 ||
               get16(l3 + 20 + 14) != 8 ||
               !verify_ipv4_tcp_l3(l3, l3_len, fake,
                                   sizeof(fake) - 1)) {
        printf("FAIL: TCP window on L3\n");
        failures++;
    } else if (rv_tcp_set_urgent(l3, l3_len, &pkt, 123) < 0 ||
               (l3[20 + 13] & 0x20u) == 0 ||
               get16(l3 + 20 + 18) != 123 ||
               !verify_ipv4_tcp_l3(l3, l3_len, fake,
                                   sizeof(fake) - 1)) {
        printf("FAIL: TCP URG option on L3\n");
        failures++;
    } else if (rv_tcp_add_md5_option(l3, &l3_len, sizeof(l3), &pkt) < 0 ||
               l3_len != 20 + 52 + sizeof(fake) - 1 ||
               get16(l3 + 2) != l3_len ||
               (l3[20 + 12] >> 4) != 13 ||
               !verify_ipv4_tcp_l3(l3, l3_len, fake,
                                   sizeof(fake) - 1)) {
        printf("FAIL: TCP MD5 option on L3\n");
        failures++;
    }

    orig_len = build_ipv6_udp(orig);
    if (rv_packet_parse(&pkt, orig, orig_len) != 1) {
        printf("FAIL: parse IPv6/UDP\n");
        return 1;
    }
    if (rv_build_udp_l3(orig, orig_len, &pkt, fake6,
                        sizeof(fake6) - 1, 1,
                        l3, sizeof(l3), &l3_len) < 0) {
        printf("FAIL: build IPv6/UDP L3\n");
        failures++;
    } else if (l3_len != 40 + 8 + sizeof(fake6) - 1 ||
               get16(l3 + 4) != 8 + sizeof(fake6) - 1 ||
               (get32(l3) & 0xFFFFFu) == 0x5256u ||
               l3[7] != 1 ||
               !verify_ipv6_udp_l3(l3, l3_len, 40, fake6,
                                   sizeof(fake6) - 1)) {
        printf("FAIL: IPv6/UDP L3 fields/checksum\n");
        failures++;
    }

    orig_len = add_ipv6_hbh(orig, orig_len);
    if (rv_packet_parse(&pkt, orig, orig_len) != 1 ||
        pkt.l3_hdr_len != 48 || pkt.proto != 17 ||
        pkt.l4_off != 14 + 48 || pkt.payload_len != 4 ||
        !pkt.has_ports) {
        printf("FAIL: IPv6 Hop-by-Hop parsing\n");
        failures++;
    } else if (rv_build_udp_l3(orig, orig_len, &pkt, fake6,
                               sizeof(fake6) - 1, 0,
                               l3, sizeof(l3), &l3_len) < 0 ||
               l3_len != 48 + 8 + sizeof(fake6) - 1 ||
               get16(l3 + 4) != l3_len - 40 ||
               !verify_ipv6_udp_l3(l3, l3_len, 48, fake6,
                                   sizeof(fake6) - 1)) {
        printf("FAIL: IPv6 extension-header L3 build\n");
        failures++;
    }

    orig_len = build_ipv6_udp(orig);
    if (rv_packet_parse(&pkt, orig, orig_len) != 1) {
        printf("FAIL: reparse plain IPv6/UDP\n");
        return 1;
    }
    if (rv_build_udp_l3(orig, orig_len, &pkt, fake6,
                        sizeof(fake6) - 1, 0,
                        l3, sizeof(l3), &l3_len) < 0 ||
        rv_build_ip_fragment_l3(l3, l3_len, &pkt, 0, 8, 1,
                                0x1234u, frag, sizeof(frag),
                                &frag_len) < 0) {
        printf("FAIL: build IPv6 L3 fragment\n");
        failures++;
    } else if (frag_len != 40 + 8 + 8 || frag[6] != 44 ||
               get16(frag + 4) != 8 + 8 ||
               frag[40] != 17 ||
               (get16(frag + 40 + 2) & 0x0001u) == 0) {
        printf("FAIL: IPv6 L3 fragment headers\n");
        failures++;
    }

    if (rv_build_tcp_l3(orig, orig_len, &pkt, 1, 1, 0,
                        fake, sizeof(fake) - 1, 0,
                        l3, 10, &l3_len) == 0) {
        printf("FAIL: undersized L3 buffer accepted\n");
        failures++;
    }

    {
        uint8_t ipf[40];
        uint16_t stored;
        uint16_t calc;

        memset(ipf, 0, sizeof(ipf));
        ipf[0] = 0x45; /* IPv4, IHL 5 */
        ipf[4] = 0x12;
        ipf[5] = 0x34;
        if (rv_ip_set_id(ipf, sizeof(ipf), 0) != 0) {
            printf("FAIL: ip_id not applied\n");
            failures++;
        }
        if (ipf[4] != 0 || ipf[5] != 0) {
            printf("FAIL: ip_id is not zero\n");
            failures++;
        }
        stored = (uint16_t)((ipf[10] << 8) | ipf[11]);
        ipf[10] = 0;
        ipf[11] = 0;
        calc = rv_ip_checksum(ipf, 20);
        if (stored != calc) {
            printf("FAIL: ip checksum not recomputed\n");
            failures++;
        }
        if (rv_ip_set_id(ipf, 10, 0) != -1) {
            printf("FAIL: short frame accepted\n");
            failures++;
        }
    }

    {
        /* The IP header may claim more bytes than NFQUEUE delivered. */
        uint8_t f[64];
        rv_packet p;
        size_t flen = sizeof(f);

        memset(f, 0, sizeof(f));
        memset(&p, 0, sizeof(p));
        f[0] = 0x45;            /* IPv4, IHL 5 */
        f[2] = 0xff;            /* total length 65535 */
        f[3] = 0xff;
        f[12] = 0x50;           /* TCP data offset 5 */
        p.family = AF_INET;
        p.proto = IPPROTO_TCP;
        p.l3_hdr_len = 20;
        p.l4_hdr_len = 20;
        p.l4_off = 20;
        p.payload_off = 40;
        p.payload_len = 24;
        if (rv_tcp_add_md5_option(f, &flen, sizeof(f), &p) != -1) {
            printf("FAIL: md5 option accepted a truncated frame\n");
            failures++;
        }
        if (rv_tcp_set_window(f, sizeof(f), &p, 1000) != -1) {
            printf("FAIL: set_window accepted a truncated frame\n");
            failures++;
        }
        if (rv_tcp_set_urgent(f, sizeof(f), &p, 1) != -1) {
            printf("FAIL: set_urgent accepted a truncated frame\n");
            failures++;
        }
    }
    {
        /* AF_INET6 with a 20-byte L3 header would underflow the payload
         * length; the builder must refuse instead. */
        uint8_t orig[64];
        uint8_t out[128];
        rv_packet p;
        size_t outlen = 0;

        memset(orig, 0, sizeof(orig));
        memset(&p, 0, sizeof(p));
        p.family = AF_INET6;
        p.proto = IPPROTO_UDP;
        p.l3_hdr_len = 20;
        p.l4_hdr_len = 8;
        p.l4_off = 20;
        if (rv_build_udp_l3(orig, sizeof(orig), &p, NULL, 0, 0, out,
                            sizeof(out), &outlen) != -1) {
            printf("FAIL: IPv6 short L3 header accepted\n");
            failures++;
        }
    }

    {
        /* IPv6 with a DestOpt extension header: the fragment header goes
         * after the chain, and the payload length counts ext + frag + data. */
        uint8_t full[64];
        uint8_t out[128];
        rv_packet p;
        size_t outlen = 0;

        memset(full, 0, sizeof(full));
        memset(&p, 0, sizeof(p));
        full[0] = 0x60;         /* IPv6 */
        full[6] = 60;           /* next header: destination options */
        full[7] = 64;           /* hop limit */
        full[40] = 17;          /* DestOpt next header: UDP */
        full[41] = 0;           /* DestOpt length: 8 bytes */
        p.family = AF_INET6;
        p.proto = IPPROTO_UDP;
        p.l3_hdr_len = 48;
        p.l4_hdr_len = 8;
        p.l4_off = 48;
        if (rv_build_ip_fragment_l3(full, sizeof(full), &p, 0, 16, 1,
                                    0x11223344u, out, sizeof(out),
                                    &outlen) != 0) {
            printf("FAIL: IPv6 ext-header fragment rejected\n");
            failures++;
        } else {
            if (outlen != 48u + 8u + 16u) {
                printf("FAIL: ext fragment length %zu\n", outlen);
                failures++;
            }
            if (out[6] != 60 || out[40] != 44) {
                printf("FAIL: ext chain not rewired to fragment header\n");
                failures++;
            }
            if (out[48] != 17) {
                printf("FAIL: fragment header lost the upper protocol\n");
                failures++;
            }
            if ((((uint16_t)out[4] << 8) | out[5]) != 32u) {
                printf("FAIL: IPv6 payload length wrong\n");
                failures++;
            }
            if ((((uint16_t)out[50] << 8) | out[51]) != 0x0001u) {
                printf("FAIL: fragment field (MF + offset) wrong\n");
                failures++;
            }
        }
    }

    {
        /*
         * Ethernet + IPv6 with next-header 44 but only 3 captured bytes of the
         * fragment header.  Put the exact-size frame at the end of a PROT_NONE
         * guard page: the parser must reject it before read_be16(buf + p + 2)
         * reads past the frame, so the pre-fix code used to fault here (and an
         * ASan build reports stack-buffer-overflow for a plain stack copy).
         */
        static uint8_t stack_frame[14 + 40 + 3];
        uint8_t *f = stack_frame;
        void *mapping = MAP_FAILED;
        long page = sysconf(_SC_PAGESIZE);
        rv_packet pkt;

        if (page > 0) {
            mapping = mmap(NULL, (size_t)page * 2u, PROT_READ | PROT_WRITE,
                           MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
            if (mapping != MAP_FAILED &&
                mprotect((uint8_t *)mapping + page, (size_t)page,
                         PROT_NONE) == 0) {
                f = (uint8_t *)mapping + (size_t)page - sizeof(stack_frame);
            }
        }
        memset(f, 0, sizeof(stack_frame));
        f[12] = 0x86;           /* ethertype IPv6 */
        f[13] = 0xdd;
        f[14] = 0x60;           /* IPv6 */
        f[18] = 0;              /* payload length: claims a fragment header */
        f[19] = 8;
        f[20] = 44;             /* next header: fragment */
        f[21] = 64;             /* hop limit */
        f[54] = 17;             /* only 3 bytes of fragment header captured */
        f[55] = 0;
        f[56] = 0;
        if (rv_packet_parse(&pkt, f, sizeof(stack_frame)) != -1) {
            printf("FAIL: truncated IPv6 fragment header accepted\n");
            failures++;
        }
        if (mapping != MAP_FAILED) {
            (void)munmap(mapping, (size_t)page * 2u);
        }
    }

    {
        /*
         * Experimental tls_ip_fragment: split a complete TCP L3 frame with a
         * 600-byte payload into 256-byte IP fragments (3 fragments: 256, 256,
         * 108 bytes of L4).  All fragments must share one IP ID, carry the
         * right MF/offset fields, and reassemble to the original L4 bytes with
         * the original (full-segment) TCP checksum.
         */
        uint8_t big_orig[14 + 20 + 20 + 600];
        uint8_t payload[600];
        uint8_t full[1024];
        uint8_t frags[4096];
        uint8_t reassembled[620];
        uint8_t *ip = big_orig + 14;
        uint8_t *tcp = ip + 20;
        size_t lens[8];
        size_t full_len = 0;
        size_t count = 0;
        size_t i;

        for (i = 0; i < sizeof(payload); i++) {
            payload[i] = (uint8_t)(i * 7u + 1u);
        }
        memset(big_orig, 0, sizeof(big_orig));
        set16(big_orig + 12, 0x0800);
        ip[0] = 0x45;
        set16(ip + 2, (uint16_t)(20 + 20 + sizeof(payload)));
        set16(ip + 4, 0x2222);
        ip[8] = 64;
        ip[9] = 6;
        ip[12] = 10;
        ip[15] = 1;
        ip[16] = 1;
        ip[19] = 2;
        set16(tcp, 40000);
        set16(tcp + 2, 443);
        set32(tcp + 4, 1000);
        set32(tcp + 8, 2000);
        tcp[12] = 5 << 4;
        tcp[13] = 0x18;
        memcpy(tcp + 20, payload, sizeof(payload));

        if (rv_packet_parse(&pkt, big_orig, sizeof(big_orig)) != 1) {
            printf("FAIL: parse big TCP frame for IP fragmentation\n");
            failures++;
        } else if (rv_build_tcp_l3(big_orig, sizeof(big_orig), &pkt,
                                   1000, 2000, 0x18,
                                   payload, sizeof(payload), 0,
                                   full, sizeof(full), &full_len) < 0 ||
                   full_len != 20 + 20 + sizeof(payload) ||
                   !verify_ipv4_tcp_l3(full, full_len, payload,
                                       sizeof(payload))) {
            printf("FAIL: build full TCP L3 for IP fragmentation\n");
            failures++;
        } else if (rv_build_ip_fragments(full, full_len, &pkt, 256, 0x1234,
                                         0, frags, sizeof(frags), lens, 8,
                                         &count) < 0 ||
                   count != 3 || lens[0] != 20 + 256 ||
                   lens[1] != 20 + 256 || lens[2] != 20 + 108) {
            printf("FAIL: IP fragmentation count/sizes (600-byte payload)\n");
            failures++;
        } else {
            const size_t off_units[3] = { 0, 32, 64 };
            size_t cursor = 0;

            for (i = 0; i < count; i++) {
                const uint8_t *f = frags + cursor;

                if (get16(f + 4) != 0x1234u ||
                    (get16(f + 6) & 0x1fffu) != off_units[i] ||
                    rv_ip_checksum(f, 20) != 0 ||
                    (i + 1 < count
                         ? (get16(f + 6) & 0x2000u) == 0
                         : (get16(f + 6) & 0x2000u) != 0)) {
                    printf("FAIL: IP fragment %zu id/offset/MF/checksum\n", i);
                    failures++;
                    break;
                }
                memcpy(reassembled + i * 256u, f + 20, lens[i] - 20u);
                cursor += lens[i];
            }
            if (i == count) {
                if (memcmp(reassembled, full + 20, sizeof(reassembled)) != 0 ||
                    !verify_ipv4_tcp_l3(full, full_len, payload,
                                        sizeof(payload))) {
                    printf("FAIL: IP fragments do not reassemble to the TCP "
                           "segment\n");
                    failures++;
                }
            }
            if (rv_build_ip_fragments(full, full_len, &pkt, 256, 0x4321, 1,
                                      frags, sizeof(frags), lens, 8,
                                      &count) < 0 ||
                count != 3 ||
                (get16(frags + 6) & 0x1fffu) != 64 ||
                (get16(frags + 6) & 0x2000u) != 0 ||
                (get16(frags + lens[0] + 6u) & 0x1fffu) != 32 ||
                (get16(frags + lens[0] + 6u) & 0x2000u) == 0) {
                printf("FAIL: reverse IP fragment emission order\n");
                failures++;
            }
        }
    }

    if (failures != 0) {
        printf("%d netbuild test(s) failed\n", failures);
        return 1;
    }
    printf("all netbuild tests passed\n");
    return 0;
}
