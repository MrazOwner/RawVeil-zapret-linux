#include <stdio.h>
#include "tls_parser.h"

#include <stdint.h>
#include <stdlib.h>
#include <string.h>

static uint16_t read_be16(const uint8_t *p)
{
    return (uint16_t)(((uint16_t)p[0] << 8) | p[1]);
}

static int parse_sni_extension(const uint8_t *data, size_t len,
                               size_t abs_off, rv_tls_info *info)
{
    size_t list_len;
    size_t pos;
    size_t end;

    if (len < 2) {
        return -1;
    }
    list_len = read_be16(data);
    if (list_len + 2 > len) {
        /* A truncated extension can still contain the SNI length fields. */
        if (len >= 5 && data[2] == 0) {
            size_t name_len = read_be16(data + 3);
            if (name_len > 0 && name_len < RV_TLS_SNI_MAX) {
                info->has_sni = 1;
                info->sni_offset = abs_off + 5;
                info->sni_len = name_len;
            }
        }
        return 0;
    }
    pos = 2;
    end = 2 + list_len;

    while (pos + 3 <= end) {
        uint8_t name_type = data[pos];
        size_t name_len = read_be16(data + pos + 1);

        pos += 3;
        if (pos + name_len > end) {
            if (name_type == 0 && name_len > 0 &&
                name_len < RV_TLS_SNI_MAX) {
                info->has_sni = 1;
                info->sni_offset = abs_off + pos;
                info->sni_len = name_len;
            }
            return 0;
        }
        if (name_type == 0 && name_len > 0 && name_len < RV_TLS_SNI_MAX) {
            memcpy(info->sni, data + pos, name_len);
            info->sni[name_len] = '\0';
            info->has_sni = 1;
            info->sni_offset = abs_off + pos;
            info->sni_len = name_len;
            return 0;
        }
        pos += name_len;
    }
    return 0;
}

static void put_be16(uint8_t *p, size_t value)
{
    p[0] = (uint8_t)((value >> 8) & 0xffu);
    p[1] = (uint8_t)(value & 0xffu);
}

static void put_be24(uint8_t *p, size_t value)
{
    p[0] = (uint8_t)((value >> 16) & 0xffu);
    p[1] = (uint8_t)((value >> 8) & 0xffu);
    p[2] = (uint8_t)(value & 0xffu);
}


int rv_tls_is_client_hello(const uint8_t *data, size_t len)
{
    return data != NULL && len >= 6 && data[0] == 0x16 && data[1] == 0x03 &&
           data[5] == 0x01;
}

/*
 * Lightweight "tls_mod": rnd rewrites the 32-byte ClientHello random so every
 * fake looks like a different session, dupsid rewrites the session id.  Both
 * only change content, never lengths, so no length field has to be adjusted.
 */
int rv_tls_mod_fake(uint8_t *data, size_t len, int rnd, int dupsid)
{
    static uint32_t seed = 0x9e3779b9u;
    size_t pos;
    size_t sid_len;

    if (!rv_tls_is_client_hello(data, len)) {
        return -1;
    }
    if (rnd && len >= 43) {
        for (pos = 11; pos < 43; pos++) {
            seed ^= seed << 13;
            seed ^= seed >> 17;
            seed ^= seed << 5;
            data[pos] = (uint8_t)(seed >> 24);
        }
    }
    if (dupsid && len > 43) {
        sid_len = data[43];
        if (sid_len > 0 && 44 + sid_len <= len) {
            for (pos = 0; pos < sid_len; pos++) {
                data[44 + pos] = (uint8_t)(0xa0u + (pos & 0x0fu));
            }
        }
    }
    return 0;
}

int rv_tls_replace_sni(const uint8_t *data, size_t len,
                       const char *new_sni,
                       uint8_t *out, size_t outsz)
{
    size_t record_len;
    size_t end;
    size_t pos;
    size_t session_len;
    size_t cipher_len;
    size_t comp_len;
    size_t ext_len_off;
    size_t ext_end;
    size_t sni_ext_len_off = 0;
    size_t sni_list_len_off = 0;
    size_t sni_name_len_off = 0;
    size_t sni_name_off = 0;
    size_t old_sni_len = 0;
    size_t new_sni_len;
    size_t new_len;
    size_t suffix_off;
    int delta;

    if (data == NULL || new_sni == NULL || out == NULL || len < 9 ||
        data[0] != 0x16 || data[1] != 0x03 || data[5] != 0x01) {
        return -1;
    }
    record_len = read_be16(data + 3);
    if (record_len + 5 > len) {
        return -1;
    }
    end = 5 + record_len;
    pos = 9;

    if (pos + 34 > end) {
        return -1;
    }
    pos += 2 + 32;
    session_len = data[pos++];
    if (pos + session_len + 2 > end) {
        return -1;
    }
    pos += session_len;
    cipher_len = read_be16(data + pos);
    pos += 2;
    if (pos + cipher_len + 1 > end) {
        return -1;
    }
    pos += cipher_len;
    comp_len = data[pos++];
    if (pos + comp_len + 2 > end) {
        return -1;
    }
    pos += comp_len;
    ext_len_off = pos;
    pos += 2;
    ext_end = pos + read_be16(data + ext_len_off);
    if (ext_end > end) {
        return -1;
    }

    while (pos + 4 <= ext_end) {
        uint16_t type = read_be16(data + pos);
        size_t elen = read_be16(data + pos + 2);
        size_t eoff = pos + 4;

        if (eoff + elen > ext_end) {
            return -1;
        }
        if (type == 0x0000 && elen >= 5) {
            size_t list_len = read_be16(data + eoff);
            size_t npos = eoff + 2;
            size_t nend = npos + list_len;

            if (nend > eoff + elen) {
                return -1;
            }
            while (npos + 3 <= nend) {
                uint8_t ntype = data[npos];
                size_t nlen = read_be16(data + npos + 1);

                if (npos + 3 + nlen > nend) {
                    return -1;
                }
                if (ntype == 0) {
                    sni_ext_len_off = pos + 2;
                    sni_list_len_off = eoff;
                    sni_name_len_off = npos + 1;
                    sni_name_off = npos + 3;
                    old_sni_len = nlen;
                    break;
                }
                npos += 3 + nlen;
            }
        }
        pos = eoff + elen;
    }
    if (sni_name_off == 0 || old_sni_len == 0) {
        return -1;
    }

    new_sni_len = strlen(new_sni);
    if (new_sni_len == 0 || new_sni_len > 255) {
        return -1;
    }
    delta = (int)new_sni_len - (int)old_sni_len;
    new_len = (size_t)((int)len + delta);
    if (new_len > outsz) {
        return -1;
    }
    suffix_off = sni_name_off + old_sni_len;
    memcpy(out, data, sni_name_off);
    memcpy(out + sni_name_off, new_sni, new_sni_len);
    memcpy(out + sni_name_off + new_sni_len, data + suffix_off,
           len - suffix_off);

    put_be16(out + 3, record_len + delta);
    put_be24(out + 6, (((size_t)data[6] << 16) |
                       ((size_t)data[7] << 8) | data[8]) + delta);
    put_be16(out + ext_len_off,
             read_be16(data + ext_len_off) + delta);
    put_be16(out + sni_ext_len_off,
             read_be16(data + sni_ext_len_off) + delta);
    put_be16(out + sni_list_len_off,
             read_be16(data + sni_list_len_off) + delta);
    put_be16(out + sni_name_len_off, new_sni_len);
    return (int)new_len;
}

static int tls_client_hello_layout(const uint8_t *data, size_t len,
                                   size_t *ext_len_off, size_t *ext_start,
                                   size_t *ext_end, size_t *sni_off,
                                   size_t *sni_len)
{
    size_t pos;
    size_t end;
    size_t record_len;
    size_t session_len;
    size_t cipher_len;
    size_t comp_len;
    size_t ext_len;

    if (data == NULL || len < 5 || data[0] != 0x16 || data[1] != 0x03 ||
        data[5] != 0x01) {
        return -1;
    }
    record_len = read_be16(data + 3);
    if (record_len + 5 > len) {
        return -1;
    }
    end = 5 + record_len;
    pos = 9;
    if (pos + 34 > end) {
        return -1;
    }
    pos += 2 + 32;
    session_len = data[pos++];
    if (pos + session_len + 2 > end) {
        return -1;
    }
    pos += session_len;
    cipher_len = read_be16(data + pos);
    pos += 2;
    if (pos + cipher_len + 1 > end) {
        return -1;
    }
    pos += cipher_len;
    comp_len = data[pos++];
    if (pos + comp_len + 2 > end) {
        return -1;
    }
    pos += comp_len;
    *ext_len_off = pos;
    *ext_start = pos + 2;
    ext_len = read_be16(data + pos);
    if (*ext_start + ext_len > end) {
        return -1;
    }
    *ext_end = *ext_start + ext_len;
    *sni_off = 0;
    *sni_len = 0;
    pos = *ext_start;
    while (pos + 4 <= *ext_end) {
        uint16_t type = read_be16(data + pos);
        size_t elen = read_be16(data + pos + 2);
        size_t eoff = pos + 4;

        if (eoff + elen > *ext_end) {
            return -1;
        }
        if (type == 0x0000 && elen >= 5) {
            size_t list_len = read_be16(data + eoff);
            size_t npos = eoff + 2;
            size_t nend = npos + list_len;

            if (nend > eoff + elen) {
                return -1;
            }
            while (npos + 3 <= nend) {
                uint8_t ntype = data[npos];
                size_t nlen = read_be16(data + npos + 1);

                if (npos + 3 + nlen > nend) {
                    return -1;
                }
                if (ntype == 0) {
                    *sni_off = npos + 3;
                    *sni_len = nlen;
                    return 0;
                }
                npos += 3 + nlen;
            }
        }
        pos = eoff + elen;
    }
    return 0;
}

int rv_tls_rebuild_client_hello(const uint8_t *data, size_t len,
                                const rv_tls_rebuild_options *opts,
                                uint8_t *out, size_t outsz)
{
    size_t ext_len_off, ext_start, ext_end, sni_off, sni_len;
    size_t old_ext_len, added = 0, outpos;
    int grease = opts != NULL ? opts->grease_count : 0;
    int padding_max = opts != NULL ? opts->padding_max : 0;
    const char *decoy = opts != NULL ? opts->decoy_sni : NULL;
    size_t record_len, handshake_len;
    size_t grease_lens[128];
    size_t padding_len = 0;
    int i;

    if (data == NULL || out == NULL || len < 9 ||
        tls_client_hello_layout(data, len, &ext_len_off, &ext_start,
                                &ext_end, &sni_off, &sni_len) < 0 ||
        grease < 0 || grease > 128 || padding_max < 0 ||
        padding_max > 4096) {
        return -1;
    }
    for (i = 0; i < grease; i++) {
        size_t plen = 4 + (size_t)(rand() % 13);

        grease_lens[i] = 4 + plen;
        added += grease_lens[i];
    }
    if (padding_max > 0) {
        padding_len = 16 + (size_t)(rand() % (padding_max > 16
                                                  ? padding_max - 15 : 1));
        added += 4 + padding_len;
    }
    old_ext_len = read_be16(data + ext_len_off);
    if (len + added > outsz || ext_start + old_ext_len > len) {
        return -1;
    }
    memcpy(out, data, ext_start);
    outpos = ext_start;
    put_be16(out + ext_len_off, old_ext_len + added);

    for (i = 0; i < grease; i++) {
        uint16_t type = (uint16_t)(0x0a0a + (i & 0x0f) * 0x1010);
        size_t plen = grease_lens[i] - 4;

        put_be16(out + outpos, type);
        put_be16(out + outpos + 2, plen);
        outpos += 4;
        for (size_t j = 0; j < plen; j++) {
            out[outpos++] = (uint8_t)(0x30 + (rand() % 0x50));
        }
    }
    memcpy(out + outpos, data + ext_start, ext_end - ext_start);
    if (decoy != NULL && *decoy != '\0' && sni_len > 0 &&
        sni_off >= ext_start && sni_off + sni_len <= ext_end) {
        size_t dlen = strlen(decoy);
        size_t dst = outpos + (sni_off - ext_start);

        for (size_t j = 0; j < sni_len; j++) {
            out[dst + j] = j < dlen ? (uint8_t)decoy[j] : (uint8_t)' ';
        }
    }
    outpos += ext_end - ext_start;
    if (padding_max > 0) {
        put_be16(out + outpos, 0x0015);
        put_be16(out + outpos + 2, padding_len);
        outpos += 4;
        memset(out + outpos, 0, padding_len);
        outpos += padding_len;
    }
    record_len = read_be16(data + 3) + added;
    handshake_len = ((size_t)data[6] << 16) | ((size_t)data[7] << 8) |
                    data[8];
    put_be16(out + 3, record_len);
    put_be24(out + 6, handshake_len + added);
    return (int)outpos;
}

int rv_tls_record_split(const uint8_t *data, size_t len, int record_count,
                        int chunk_size, uint8_t *out, size_t outsz)
{
    rv_tls_info info;
    size_t record_len, handshake_len, end, outpos = 0, sni_rel;
    size_t cuts[32];
    size_t cut_count = 0;
    size_t i;

    if (data == NULL || out == NULL ||
        rv_tls_parse_client_hello(data, len, &info) != 1 ||
        !info.is_client_hello || len < 9) {
        return -1;
    }
    record_len = read_be16(data + 3);
    if (record_len + 5 > len) {
        return -1;
    }
    handshake_len = ((size_t)data[6] << 16) | ((size_t)data[7] << 8) |
                    data[8];
    if (handshake_len < 4 || 5 + handshake_len > len) {
        return -1;
    }
    end = 5 + handshake_len;
    sni_rel = info.has_sni && info.sni_offset >= 5
                ? info.sni_offset - 5 : handshake_len / 2;
    if (sni_rel >= handshake_len) {
        sni_rel = handshake_len / 2;
    }
    cuts[cut_count++] = 0;
    if (chunk_size > 0) {
        for (i = (size_t)chunk_size; i < handshake_len;
             i += (size_t)chunk_size) {
            if (cut_count >= sizeof(cuts) / sizeof(cuts[0])) {
                return -1;
            }
            cuts[cut_count++] = i;
        }
    } else {
        size_t first = handshake_len > 2 ? 2 : 1;
        size_t mid = sni_rel + (info.has_sni ? info.sni_len / 2 : 0);

        if (first < handshake_len) {
            cuts[cut_count++] = first;
        }
        if (mid > cuts[cut_count - 1] && mid < handshake_len) {
            cuts[cut_count++] = mid;
        }
        if (record_count > 3 && handshake_len > mid + 1) {
            size_t want = (size_t)record_count - 3;

            for (i = 1; i <= want; i++) {
                size_t extra = mid + ((handshake_len - mid) * i) / (want + 1);

                if (extra > cuts[cut_count - 1] && extra < handshake_len &&
                    cut_count < sizeof(cuts) / sizeof(cuts[0])) {
                    cuts[cut_count++] = extra;
                }
            }
        }
    }
    cuts[cut_count++] = handshake_len;
    for (i = 0; i + 1 < cut_count; i++) {
        size_t start = cuts[i];
        size_t clen = cuts[i + 1] - start;

        if (clen == 0 || clen > 65535 || outpos + 5 + clen > outsz) {
            return -1;
        }
        out[outpos++] = 0x16;
        out[outpos++] = data[1];
        out[outpos++] = data[2];
        put_be16(out + outpos, clen);
        outpos += 2;
        memcpy(out + outpos, data + 5 + start, clen);
        outpos += clen;
    }
    (void)end;
    return (int)outpos;
}

int rv_tls_insert_oob(const uint8_t *data, size_t len, uint8_t byte,
                      uint8_t *out, size_t outsz)
{
    rv_tls_info info;
    size_t at;

    if (data == NULL || out == NULL || len + 1 > outsz ||
        rv_tls_parse_client_hello(data, len, &info) != 1 ||
        !info.has_sni || info.sni_len == 0) {
        return -1;
    }
    at = info.sni_offset + info.sni_len / 2;
    if (at > len) {
        return -1;
    }
    memcpy(out, data, at);
    out[at] = byte;
    memcpy(out + at + 1, data + at, len - at);
    return (int)(len + 1);
}



int rv_tls_replace_sni_inplace(const uint8_t *data, size_t len,
                               const char *new_sni,
                               uint8_t *out, size_t outsz)
{
    rv_tls_info info;
    size_t new_len;
    size_t i;

    if (data == NULL || new_sni == NULL || out == NULL || len == 0 ||
        outsz < len) {
        return -1;
    }
    /*
     * rv_tls_parse_client_hello() is tolerant to a record that continues in
     * the next TCP segment and still reports the SNI offset/length; that is
     * exactly the case a length-changing rebuild cannot handle.
     */
    if (rv_tls_parse_client_hello(data, len, &info) != 1 || !info.has_sni ||
        info.sni_len == 0 || info.sni_offset + info.sni_len > len) {
        return -1;
    }
    new_len = strlen(new_sni);
    if (new_len == 0) {
        return -1;
    }
    memcpy(out, data, len);
    for (i = 0; i < info.sni_len; i++) {
        out[info.sni_offset + i] = i < new_len ? (uint8_t)new_sni[i]
                                               : (uint8_t)'a';
    }
    return (int)len;
}

int rv_tls_mangle_sni_case(uint8_t *data, size_t len,
                           const rv_tls_info *tls, uint32_t seed)
{
    uint8_t *sni;
    uint32_t state;
    size_t i;
    int changed = 0;

    if (data == NULL || tls == NULL || !tls->has_sni ||
        tls->sni_len == 0 || tls->sni_offset > len ||
        tls->sni_len > len - tls->sni_offset) {
        return -1;
    }
    sni = data + tls->sni_offset;
    /* xorshift32: deterministic per (seed), different flows get different
     * patterns through engine-side hashing of the flow key. */
    state = seed != 0 ? seed : 0x9e3779b9u;
    for (i = 0; i < tls->sni_len; i++) {
        uint8_t c = sni[i];

        if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')) {
            state ^= state << 13;
            state ^= state >> 17;
            state ^= state << 5;
            if ((state & 1u) != 0) {
                sni[i] = (uint8_t)(c ^ 0x20u);
                changed = 1;
            }
        }
    }
    if (!changed) {
        /* At least one change is mandatory for the evasion to have any
         * effect: force the first ASCII letter to the opposite case. */
        for (i = 0; i < tls->sni_len; i++) {
            uint8_t c = sni[i];

            if (c >= 'a' && c <= 'z') {
                sni[i] = (uint8_t)(c - ('a' - 'A'));
                changed = 1;
                break;
            }
            if (c >= 'A' && c <= 'Z') {
                sni[i] = (uint8_t)(c + ('a' - 'A'));
                changed = 1;
                break;
            }
        }
    }
    return changed ? 0 : -1;
}

int rv_tls_parse_client_hello(const uint8_t *data, size_t len,
                              rv_tls_info *info)
{
    size_t record_len;
    size_t handshake_len;
    size_t pos;
    size_t end;
    size_t session_len;
    size_t cipher_len;
    size_t comp_len;
    size_t ext_len;
    size_t ext_end;
    int complete;

    if (info == NULL) {
        return -1;
    }
    memset(info, 0, sizeof(*info));
    if (data == NULL || len < 5) {
        return 0;
    }
    if (data[0] != 0x16 || data[1] != 0x03) {
        return 0;
    }
    record_len = read_be16(data + 3);
    if (record_len == 0) {
        return 0;
    }
    complete = record_len + 5 <= len;
    info->record_len = record_len;

    pos = 5;
    end = complete ? 5 + record_len : len;
    if (pos + 4 > end || data[pos] != 0x01) {
        return 0;
    }
    handshake_len = ((size_t)data[pos + 1] << 16) |
                    ((size_t)data[pos + 2] << 8) |
                    (size_t)data[pos + 3];
    pos += 4;
    if (pos + handshake_len <= end) {
        end = pos + handshake_len;
    }
    info->is_client_hello = 1;

    if (pos + 34 > end) {
        return complete ? -1 : 0;
    }
    pos += 2 + 32; /* legacy_version + random */

    session_len = data[pos];
    pos++;
    if (pos + session_len > end) {
        return complete ? -1 : 0;
    }
    pos += session_len;

    if (pos + 2 > end) {
        return complete ? -1 : 0;
    }
    cipher_len = read_be16(data + pos);
    pos += 2;
    if (pos + cipher_len > end) {
        return complete ? -1 : 0;
    }
    pos += cipher_len;

    if (pos + 1 > end) {
        return complete ? -1 : 0;
    }
    comp_len = data[pos];
    pos++;
    if (pos + comp_len > end) {
        return complete ? -1 : 0;
    }
    pos += comp_len;

    if (pos + 2 > end) {
        return 1; /* no extensions */
    }
    ext_len = read_be16(data + pos);
    pos += 2;
    ext_end = pos + ext_len;
    if (ext_end > end) {
        if (complete) {
            return -1;
        }
        ext_end = end;
    }

    while (pos + 4 <= ext_end) {
        uint16_t ext_type = read_be16(data + pos);
        size_t elen = read_be16(data + pos + 2);

        pos += 4;
        if (pos + elen > ext_end) {
            if (complete) {
                return -1;
            }
            if (ext_type == 0x0000 && pos < ext_end) {
                (void)parse_sni_extension(data + pos, ext_end - pos, pos,
                                          info);
            }
            break;
        }
        if (ext_type == 0x0000) {
            if (parse_sni_extension(data + pos, elen, pos, info) < 0) {
                if (complete) {
                    return -1;
                }
                break;
            }
        }
        pos += elen;
    }
    return 1;
}

/*
 * hostfakesplit helper: return an allow-listed host name whose length is
 * exactly `len` bytes.  A same-length dictionary entry is preferred; otherwise
 * a synthetic "aaaa....ru" of the exact length is produced so the in-place SNI
 * replacement never has to touch any TLS length field.
 */
void rv_tls_fake_sni_for_len(size_t len, char *out, size_t out_size)
{
    static const char *const dict[] = {
        "vk.com", "ya.ru", "ok.ru", "ozon.ru", "gosuslugi.ru",
        "mail.ru", "yandex.ru", "wikipedia.org", "ozon.ru"
    };
    size_t i;

    if (out == NULL || out_size < 5) {
        return;
    }
    for (i = 0; i < sizeof(dict) / sizeof(dict[0]); i++) {
        if (strlen(dict[i]) == len) {
            (void)snprintf(out, out_size, "%s", dict[i]);
            return;
        }
    }
    if (len >= 4 && len + 1 <= out_size) {
        size_t pad = len - 3;
        size_t k;

        for (k = 0; k < pad; k++) {
            out[k] = 'a';
        }
        out[pad] = '.';
        out[pad + 1] = 'r';
        out[pad + 2] = 'u';
        out[pad + 3] = '\0';
        return;
    }
    (void)snprintf(out, out_size, "%s", "ya.ru");
}
