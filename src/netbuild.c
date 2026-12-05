#include "netbuild.h"

#include <netinet/in.h>
#include <string.h>

static void write_be16(uint8_t *p, uint16_t value)
{
    p[0] = (uint8_t)(value >> 8);
    p[1] = (uint8_t)(value & 0xffu);
}

static void write_be32(uint8_t *p, uint32_t value)
{
    p[0] = (uint8_t)(value >> 24);
    p[1] = (uint8_t)(value >> 16);
    p[2] = (uint8_t)(value >> 8);
    p[3] = (uint8_t)(value & 0xffu);
}

static uint32_t sum_bytes(const uint8_t *data, size_t len, uint32_t sum)
{
    size_t i;

    for (i = 0; i + 1 < len; i += 2) {
        sum += ((uint32_t)data[i] << 8) | data[i + 1];
    }
    if ((len & 1u) != 0) {
        sum += (uint32_t)data[len - 1] << 8;
    }
    return sum;
}

static uint16_t fold_checksum(uint32_t sum)
{
    while ((sum >> 16) != 0) {
        sum = (sum & 0xffffu) + (sum >> 16);
    }
    return (uint16_t)(~sum & 0xffffu);
}

uint16_t rv_ip_checksum(const uint8_t *data, size_t len)
{
    return fold_checksum(sum_bytes(data, len, 0));
}

int rv_ip_set_id(uint8_t *frame, size_t frame_len, uint16_t id)
{
    size_t hlen;

    if (frame == NULL || frame_len < 20 || (frame[0] >> 4) != 4) {
        return -1;
    }
    hlen = (size_t)(frame[0] & 0x0f) * 4u;
    if (hlen < 20 || frame_len < hlen) {
        return -1;
    }
    write_be16(frame + 4, id);
    write_be16(frame + 10, 0);
    write_be16(frame + 10, rv_ip_checksum(frame, hlen));
    return 0;
}

static uint32_t pseudo_sum(const rv_packet *pkt, size_t l4_len)
{
    uint32_t sum = 0;
    size_t alen = pkt->family == AF_INET ? 4u : 16u;

    sum = sum_bytes(pkt->src, alen, sum);
    sum = sum_bytes(pkt->dst, alen, sum);
    if (pkt->family == AF_INET) {
        sum += pkt->proto;
        sum += (uint32_t)(l4_len & 0xffffu);
    } else {
        sum += (uint32_t)((l4_len >> 16) & 0xffffu);
        sum += (uint32_t)(l4_len & 0xffffu);
        sum += (uint32_t)(unsigned)pkt->proto;
    }
    return sum;
}



static int check_inputs_l3(const uint8_t *orig, size_t orig_len,
                           const rv_packet *pkt, size_t payload_len,
                           uint8_t *out, size_t outsz, size_t *outlen)
{
    size_t l3_len;

    if (orig == NULL || pkt == NULL || out == NULL || outlen == NULL) {
        return -1;
    }
    if (pkt->l2_len + pkt->l3_hdr_len + pkt->l4_hdr_len > orig_len ||
        pkt->l4_off + pkt->l4_hdr_len > orig_len) {
        return -1;
    }
    if (pkt->l3_hdr_len < 20 ||
        pkt->l3_hdr_len + pkt->l4_hdr_len + payload_len > 65535u) {
        return -1;
    }
    l3_len = pkt->l3_hdr_len + pkt->l4_hdr_len + payload_len;
    if (l3_len > outsz) {
        return -1;
    }
    *outlen = l3_len;
    return 0;
}

int rv_build_tcp_l3(const uint8_t *orig, size_t orig_len,
                    const rv_packet *pkt,
                    uint32_t seq, uint32_t ack, uint8_t flags,
                    const uint8_t *payload, size_t payload_len,
                    uint8_t ttl_override,
                    uint8_t *out, size_t outsz, size_t *outlen)
{
    size_t l4_off;
    size_t l4_len;
    size_t l3_len;
    uint32_t sum;
    uint16_t csum;

    if (check_inputs_l3(orig, orig_len, pkt, payload_len,
                        out, outsz, outlen) < 0 ||
        pkt->proto != IPPROTO_TCP ||
        (payload_len > 0 && payload == NULL)) {
        return -1;
    }
    l4_off = pkt->l3_hdr_len;
    l4_len = pkt->l4_hdr_len + payload_len;
    l3_len = pkt->l3_hdr_len + l4_len;
    if (pkt->family == AF_INET6 && l3_len < 40u) {
        return -1;
    }
    memcpy(out, orig + pkt->l2_len, pkt->l3_hdr_len + pkt->l4_hdr_len);
    if (payload_len > 0) {
        memcpy(out + l4_off + pkt->l4_hdr_len, payload, payload_len);
    }

    if (pkt->family == AF_INET) {
        write_be16(out + 2, (uint16_t)l3_len);
        if (ttl_override != 0) {
            out[8] = ttl_override;
        }
        out[10] = 0;
        out[11] = 0;
        write_be16(out + 10, rv_ip_checksum(out, pkt->l3_hdr_len));
    } else {
        /* Includes extension headers, L4 header and payload. */
        write_be16(out + 4, (uint16_t)(l3_len - 40u));
        if (ttl_override != 0) {
            out[7] = ttl_override;
        }
    }

    write_be32(out + l4_off + 4, seq);
    write_be32(out + l4_off + 8, ack);
    out[l4_off + 13] = flags;
    out[l4_off + 16] = 0;
    out[l4_off + 17] = 0;
    sum = pseudo_sum(pkt, l4_len);
    sum = sum_bytes(out + l4_off, l4_len, sum);
    csum = fold_checksum(sum);
    write_be16(out + l4_off + 16, csum);
    *outlen = l3_len;
    return 0;
}

int rv_build_udp_l3(const uint8_t *orig, size_t orig_len,
                    const rv_packet *pkt,
                    const uint8_t *payload, size_t payload_len,
                    uint8_t ttl_override,
                    uint8_t *out, size_t outsz, size_t *outlen)
{
    size_t l4_off;
    size_t l4_len;
    size_t l3_len;
    uint32_t sum;
    uint16_t csum;

    if (check_inputs_l3(orig, orig_len, pkt, payload_len,
                        out, outsz, outlen) < 0 ||
        pkt->proto != IPPROTO_UDP ||
        (payload_len > 0 && payload == NULL)) {
        return -1;
    }
    l4_off = pkt->l3_hdr_len;
    l4_len = pkt->l4_hdr_len + payload_len;
    l3_len = pkt->l3_hdr_len + l4_len;
    if (pkt->family == AF_INET6 && l3_len < 40u) {
        return -1;
    }
    memcpy(out, orig + pkt->l2_len, pkt->l3_hdr_len + pkt->l4_hdr_len);
    if (payload_len > 0) {
        memcpy(out + l4_off + pkt->l4_hdr_len, payload, payload_len);
    }

    if (pkt->family == AF_INET) {
        write_be16(out + 2, (uint16_t)l3_len);
        if (ttl_override != 0) {
            out[8] = ttl_override;
        }
        out[10] = 0;
        out[11] = 0;
        write_be16(out + 10, rv_ip_checksum(out, pkt->l3_hdr_len));
    } else {
        write_be16(out + 4, (uint16_t)(l3_len - 40u));
        if (ttl_override != 0) {
            out[7] = ttl_override;
        }
    }

    write_be16(out + l4_off + 4, (uint16_t)l4_len);
    out[l4_off + 6] = 0;
    out[l4_off + 7] = 0;
    sum = pseudo_sum(pkt, l4_len);
    sum = sum_bytes(out + l4_off, l4_len, sum);
    csum = fold_checksum(sum);
    if (csum == 0) {
        csum = 0xffffu;
    }
    write_be16(out + l4_off + 6, csum);
    *outlen = l3_len;
    return 0;
}


int rv_tcp_add_md5_option(uint8_t *frame, size_t *frame_len,
                          size_t frame_size, const rv_packet *pkt)
{
    static const uint8_t digest[16] = {
        0x52, 0x56, 0x4d, 0x44, 0x35, 0x2d, 0x66, 0x61,
        0x6b, 0x65, 0x2d, 0x73, 0x69, 0x67, 0x00, 0x01
    };
    size_t l4_off;
    size_t old_hdr;
    size_t new_hdr;
    size_t payload_len;
    size_t new_len;
    size_t l4_len;
    uint32_t sum;
    uint16_t csum;
    uint8_t *ip;

    if (frame == NULL || frame_len == NULL || pkt == NULL ||
        pkt->proto != IPPROTO_TCP) {
        return -1;
    }
    old_hdr = pkt->l4_hdr_len;
    if (old_hdr < 20 || (old_hdr & 3u) != 0 || *frame_len < old_hdr) {
        return -1;
    }
    new_hdr = old_hdr + 20;
    l4_off = pkt->l3_hdr_len;
    if (l4_off + old_hdr > *frame_len ||
        *frame_len + 20 > frame_size ||
        new_hdr > 60) {
        return -1;
    }
    if (pkt->family == AF_INET) {
        uint8_t *ip = frame;
        uint16_t total = (uint16_t)(((uint16_t)ip[2] << 8) | ip[3]);

        if (total < pkt->l3_hdr_len + old_hdr) {
            return -1;
        }
        payload_len = (size_t)total - pkt->l3_hdr_len - old_hdr;
    } else {
        uint8_t *ip = frame;
        uint16_t plen = (uint16_t)(((uint16_t)ip[4] << 8) | ip[5]);

        if ((size_t)plen + 40u < pkt->l3_hdr_len + old_hdr) {
            return -1;
        }
        payload_len = (size_t)plen + 40u - pkt->l3_hdr_len - old_hdr;
    }
    /*
     * The length fields describe the packet on the wire, not the bytes we
     * hold: NFQUEUE delivers a snaplen-truncated copy (and GSO frames claim
     * up to 64 KiB).  Using the declared length here would move/copy data
     * past the end of the buffer.
     */
    if (l4_off + old_hdr > *frame_len ||
        payload_len > *frame_len - l4_off - old_hdr) {
        return -1;
    }
    memmove(frame + l4_off + new_hdr,
            frame + l4_off + old_hdr, payload_len);
    memset(frame + l4_off + old_hdr, 0, 20);
    frame[l4_off + old_hdr] = 19;      /* TCP MD5 signature */
    frame[l4_off + old_hdr + 1] = 18;  /* kind + length + 16-byte digest */
    memcpy(frame + l4_off + old_hdr + 2, digest, sizeof(digest));
    frame[l4_off + 12] = (uint8_t)(((new_hdr / 4u) << 4) |
                                   (frame[l4_off + 12] & 0x0fu));
    new_len = *frame_len + 20;
    *frame_len = new_len;

    ip = frame;
    if (pkt->family == AF_INET) {
        uint16_t total = (uint16_t)(((uint16_t)ip[2] << 8) | ip[3]);

        write_be16(ip + 2, (uint16_t)(total + 20));
        ip[10] = 0;
        ip[11] = 0;
        write_be16(ip + 10, rv_ip_checksum(ip, pkt->l3_hdr_len));
    } else {
        uint16_t plen = (uint16_t)(((uint16_t)ip[4] << 8) | ip[5]);

        write_be16(ip + 4, (uint16_t)(plen + 20));
    }

    l4_len = new_hdr + payload_len;
    frame[l4_off + 16] = 0;
    frame[l4_off + 17] = 0;
    sum = pseudo_sum(pkt, l4_len);
    sum = sum_bytes(frame + l4_off, l4_len, sum);
    csum = fold_checksum(sum);
    write_be16(frame + l4_off + 16, csum);
    return 0;
}

int rv_tcp_set_window(uint8_t *frame, size_t frame_len,
                      const rv_packet *pkt, uint16_t window)
{
    size_t l4_off;
    size_t l4_len;
    uint32_t sum;
    uint16_t csum;

    if (frame == NULL || pkt == NULL || pkt->proto != IPPROTO_TCP) {
        return -1;
    }
    l4_off = pkt->l3_hdr_len;
    if (l4_off + pkt->l4_hdr_len > frame_len) {
        return -1;
    }
    if (pkt->family == AF_INET) {
        const uint8_t *ip = frame;
        uint16_t total = (uint16_t)(((uint16_t)ip[2] << 8) | ip[3]);

        if (total < pkt->l3_hdr_len) {
            return -1;
        }
        l4_len = (size_t)total - pkt->l3_hdr_len;
    } else {
        const uint8_t *ip = frame;
        uint16_t plen = (uint16_t)(((uint16_t)ip[4] << 8) | ip[5]);

        if ((size_t)plen + 40u < pkt->l3_hdr_len) {
            return -1;
        }
        l4_len = (size_t)plen + 40u - pkt->l3_hdr_len;
    }
    /* Never checksum beyond the captured bytes. */
    if (l4_len > frame_len - l4_off) {
        return -1;
    }
    write_be16(frame + l4_off + 14, window);
    frame[l4_off + 16] = 0;
    frame[l4_off + 17] = 0;
    sum = pseudo_sum(pkt, l4_len);
    sum = sum_bytes(frame + l4_off, l4_len, sum);
    csum = fold_checksum(sum);
    write_be16(frame + l4_off + 16, csum);
    return 0;
}

int rv_tcp_set_urgent(uint8_t *frame, size_t frame_len,
                      const rv_packet *pkt, uint16_t urgent)
{
    size_t l4_off;
    size_t l4_len;
    uint32_t sum;
    uint16_t csum;

    if (frame == NULL || pkt == NULL || pkt->proto != IPPROTO_TCP) {
        return -1;
    }
    l4_off = pkt->l3_hdr_len;
    if (l4_off + pkt->l4_hdr_len + 2 > frame_len) {
        return -1;
    }
    if (pkt->family == AF_INET) {
        uint16_t total = (uint16_t)(((uint16_t)frame[2] << 8) | frame[3]);

        if (total < pkt->l3_hdr_len) {
            return -1;
        }
        l4_len = (size_t)total - pkt->l3_hdr_len;
    } else {
        uint16_t plen = (uint16_t)(((uint16_t)frame[4] << 8) | frame[5]);

        if ((size_t)plen + 40u < pkt->l3_hdr_len) {
            return -1;
        }
        l4_len = (size_t)plen + 40u - pkt->l3_hdr_len;
    }
    /* Never checksum beyond the captured bytes. */
    if (l4_len > frame_len - l4_off) {
        return -1;
    }
    frame[l4_off + 13] |= 0x20u; /* URG */
    write_be16(frame + l4_off + 18, urgent);
    frame[l4_off + 16] = 0;
    frame[l4_off + 17] = 0;
    sum = pseudo_sum(pkt, l4_len);
    sum = sum_bytes(frame + l4_off, l4_len, sum);
    csum = fold_checksum(sum);
    write_be16(frame + l4_off + 16, csum);
    return 0;
}

int rv_tcp_shift_timestamp(uint8_t *frame, size_t frame_len,
                           const rv_packet *pkt, int32_t delta_ms)
{
    size_t l4_off;
    size_t hdr_len;
    size_t l4_len;
    size_t pos;
    size_t end;
    uint32_t sum;
    uint16_t csum;

    if (frame == NULL || pkt == NULL || pkt->proto != IPPROTO_TCP) {
        return -1;
    }
    l4_off = pkt->l3_hdr_len;
    if (l4_off + 20 > frame_len) {
        return -1;
    }
    hdr_len = (size_t)(frame[l4_off + 12] >> 4) * 4u;
    if (hdr_len < 20 || l4_off + hdr_len > frame_len) {
        return -1;
    }
    pos = l4_off + 20;
    end = l4_off + hdr_len;
    while (pos < end) {
        uint8_t kind = frame[pos];
        uint8_t olen;

        if (kind == 0) {          /* EOL */
            break;
        }
        if (kind == 1) {          /* NOP */
            pos++;
            continue;
        }
        if (pos + 1 >= end) {
            return -1;
        }
        olen = frame[pos + 1];
        if (olen < 2 || pos + olen > end) {
            return -1;
        }
        if (kind == 8 && olen == 10) {  /* TSopt: kind=8 len=10 tsval tsecr */
            uint32_t tsval = ((uint32_t)frame[pos + 2] << 24) |
                             ((uint32_t)frame[pos + 3] << 16) |
                             ((uint32_t)frame[pos + 4] << 8) |
                             (uint32_t)frame[pos + 5];
            int64_t shifted = (int64_t)tsval + (int64_t)delta_ms;
            uint32_t value;

            if (shifted < 0) {
                shifted = 0;
            }
            value = (uint32_t)(shifted & 0xffffffffu);
            write_be32(frame + pos + 2, value);
            if (pkt->family == AF_INET) {
                uint16_t total = (uint16_t)(((uint16_t)frame[2] << 8) |
                                            frame[3]);

                if (total < pkt->l3_hdr_len) {
                    return -1;
                }
                l4_len = (size_t)total - pkt->l3_hdr_len;
            } else {
                uint16_t plen = (uint16_t)(((uint16_t)frame[4] << 8) |
                                           frame[5]);

                if ((size_t)plen + 40u < pkt->l3_hdr_len) {
                    return -1;
                }
                l4_len = (size_t)plen + 40u - pkt->l3_hdr_len;
            }
            if (l4_len > frame_len - l4_off) {
                return -1;
            }
            frame[l4_off + 16] = 0;
            frame[l4_off + 17] = 0;
            sum = pseudo_sum(pkt, l4_len);
            sum = sum_bytes(frame + l4_off, l4_len, sum);
            csum = fold_checksum(sum);
            write_be16(frame + l4_off + 16, csum);
            return 0;
        }
        pos += olen;
    }
    return -1; /* no timestamp option */
}


/*
 * Find the last IPv6 extension header: its "next header" byte is where the
 * fragment header has to be spliced in, and its value is the upper-layer
 * protocol that the fragment header must point to.
 * Returns 0 on success, -1 when the chain is malformed or already fragmented.
 */
static int ipv6_ext_tail(const uint8_t *l3, size_t l3_hdr_len,
                         size_t *nh_off, uint8_t *upper_proto)
{
    size_t pos = 40;
    uint8_t nh = l3[6];

    while (pos < l3_hdr_len) {
        size_t hlen;

        if (nh == 0 || nh == 43 || nh == 60) {
            hlen = ((size_t)l3[pos + 1] + 1u) * 8u;
        } else if (nh == 51) {
            hlen = ((size_t)l3[pos + 1] + 2u) * 4u;
        } else {
            return -1; /* fragment header or unknown: refuse */
        }
        if (hlen == 0 || pos + hlen > l3_hdr_len) {
            return -1;
        }
        if (pos + hlen == l3_hdr_len) {
            *nh_off = pos;
            *upper_proto = l3[pos];
            return 0;
        }
        nh = l3[pos];
        pos += hlen;
    }
    return -1;
}

static void set_fragment_bits(uint8_t *p, int more, size_t offset)
{
    uint16_t value = (uint16_t)((offset / 8u) & 0x1fffu);

    if (more) {
        value |= 0x2000u;
    }
    write_be16(p, value);
}

int rv_build_ip_fragment_l3(const uint8_t *full_l3, size_t full_len,
                            const rv_packet *pkt,
                            size_t frag_l4_offset, size_t frag_l4_len,
                            int more_fragments, uint32_t fragment_id,
                            uint8_t *out, size_t outsz, size_t *outlen)
{
    size_t l4_off;
    size_t copy_off;
    size_t out_len;

    if (full_l3 == NULL || pkt == NULL || out == NULL || outlen == NULL ||
        pkt->l3_hdr_len == 0 || frag_l4_len == 0 ||
        frag_l4_offset % 8u != 0) {
        return -1;
    }
    l4_off = pkt->l3_hdr_len;
    if (l4_off > full_len ||
        frag_l4_offset > full_len - l4_off ||
        frag_l4_len > full_len - l4_off - frag_l4_offset) {
        return -1;
    }
    copy_off = l4_off + frag_l4_offset;

    if (pkt->family == AF_INET) {
        if (pkt->l3_hdr_len < 20 ||
            pkt->l3_hdr_len + frag_l4_len > 65535u) {
            return -1;
        }
        out_len = pkt->l3_hdr_len + frag_l4_len;
        if (out_len > outsz) {
            return -1;
        }
        memcpy(out, full_l3, pkt->l3_hdr_len);
        memcpy(out + pkt->l3_hdr_len, full_l3 + copy_off, frag_l4_len);
        write_be16(out + 2, (uint16_t)out_len);
        write_be16(out + 4, (uint16_t)fragment_id);
        set_fragment_bits(out + 6, more_fragments, frag_l4_offset);
        out[10] = 0;
        out[11] = 0;
        write_be16(out + 10, rv_ip_checksum(out, pkt->l3_hdr_len));
    } else if (pkt->family == AF_INET6) {
        uint8_t *fh;
        uint16_t frag_field;
        size_t ext_len = pkt->l3_hdr_len - 40u;
        size_t nh_off = 6u;
        uint8_t upper_proto = full_l3[6];

        if (pkt->l3_hdr_len < 40 || pkt->l3_hdr_len > full_len) {
            return -1;
        }
        if (ext_len > 0 &&
            ipv6_ext_tail(full_l3, pkt->l3_hdr_len, &nh_off,
                          &upper_proto) < 0) {
            return -1;
        }
        out_len = pkt->l3_hdr_len + 8u + frag_l4_len;
        if (out_len > outsz ||
            ext_len + 8u + frag_l4_len > 65535u) {
            return -1;
        }
        memcpy(out, full_l3, pkt->l3_hdr_len);
        fh = out + pkt->l3_hdr_len;
        fh[0] = upper_proto;
        fh[1] = 0;
        frag_field = (uint16_t)((frag_l4_offset / 8u) & 0x1fffu);
        if (more_fragments) {
            frag_field |= 0x0001u;
        }
        write_be16(fh + 2, frag_field);
        write_be32(fh + 4, fragment_id);
        out[nh_off] = 44; /* fragment header follows the extension chain */
        write_be16(out + 4, (uint16_t)(ext_len + 8u + frag_l4_len));
        memcpy(out + pkt->l3_hdr_len + 8u, full_l3 + copy_off, frag_l4_len);
    } else {
        return -1;
    }
    *outlen = out_len;
    return 0;
}

int rv_build_ip_fragments(const uint8_t *full_l3, size_t full_len,
                          const rv_packet *pkt, size_t frag_size,
                          uint32_t fragment_id, int reverse,
                          uint8_t *out, size_t outsz,
                          size_t *frag_lens, size_t max_frags,
                          size_t *frag_count)
{
    size_t l4_len;
    size_t count;
    size_t cursor = 0;
    size_t i;

    if (full_l3 == NULL || pkt == NULL || out == NULL || frag_lens == NULL ||
        frag_count == NULL || max_frags == 0 || pkt->l3_hdr_len == 0 ||
        pkt->l3_hdr_len >= full_len || frag_size < 24 || frag_size > 1400 ||
        frag_size % 8u != 0) {
        return -1;
    }
    l4_len = full_len - pkt->l3_hdr_len;
    if (l4_len <= frag_size) {
        return -1;
    }
    count = (l4_len + frag_size - 1u) / frag_size;
    if (count < 2 || count > max_frags) {
        return -1;
    }
    for (i = 0; i < count; i++) {
        size_t idx = reverse ? count - 1u - i : i;
        size_t offset = idx * frag_size;
        size_t len = frag_size;
        size_t frag_len = 0;

        if (offset + len > l4_len) {
            len = l4_len - offset;
        }
        if (rv_build_ip_fragment_l3(full_l3, full_len, pkt, offset, len,
                                    idx + 1u != count, fragment_id,
                                    out + cursor, outsz - cursor,
                                    &frag_len) < 0) {
            return -1;
        }
        cursor += frag_len;
        frag_lens[i] = frag_len;
    }
    *frag_count = count;
    return 0;
}



