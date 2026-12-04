/* Fake constructor: payload builders, fake/fakedsplit, fooling,
 * --fake-blob, --fake-sni-rotate, --fake-order. */

#include "actions_internal.h"

const uint8_t *rv_fake_blob(const rv_compiled_profile *profile,
                            size_t *len);



uint8_t pattern_byte(size_t i)
{
    return (uint8_t)(((i * 73u) + 41u) ^ ((i >> 3) * 19u));
}

/* ---------------------------------------------------------------------- */
/* Fake payload constructor (hybrid args)                                 */
/* ---------------------------------------------------------------------- */

/*
 * Domains used by --fake-sni-rotate: popular hosts that are never blocked and
 * always look legitimate to the DPI allow-list heuristics.
 */
const char *const rv_fake_sni_rotation[] = {
    "vk.com", "ya.ru", "ok.ru", "ozon.ru", "gosuslugi.ru"
};

#define RV_FAKE_SNI_ROTATION_COUNT \
    (sizeof(rv_fake_sni_rotation) / sizeof(rv_fake_sni_rotation[0]))

size_t build_tls_client_hello(const char *sni, uint8_t *out,
                                     size_t out_size);

const char *rotation_sni(size_t index)
{
    return rv_fake_sni_rotation[index % RV_FAKE_SNI_ROTATION_COUNT];
}

/* --fake-sni-auto state: candidates proven blocked are skipped. */
static unsigned g_fake_sni_bad;
static size_t g_fake_sni_last;

const char *rv_fake_sni_pick(size_t index, int auto_mode)
{
    size_t count = RV_FAKE_SNI_ROTATION_COUNT;
    size_t k;

    if (!auto_mode) {
        g_fake_sni_last = index % count;
        return rv_fake_sni_rotation[g_fake_sni_last];
    }
    for (k = 0; k < count; k++) {
        size_t i = (index + k) % count;

        if ((g_fake_sni_bad & (1u << i)) == 0) {
            g_fake_sni_last = i;
            return rv_fake_sni_rotation[i];
        }
    }
    g_fake_sni_last = index % count;
    return rv_fake_sni_rotation[g_fake_sni_last];
}

void rv_fake_sni_mark(size_t index, int ok)
{
    size_t i = index % RV_FAKE_SNI_ROTATION_COUNT;

    if (ok) {
        g_fake_sni_bad &= ~(1u << i);
    } else {
        g_fake_sni_bad |= 1u << i;
    }
}

void rv_fake_sni_mark_last(int ok)
{
    rv_fake_sni_mark(g_fake_sni_last, ok);
}

void rv_fake_sni_reset(void)
{
    g_fake_sni_bad = 0;
}

size_t rv_fake_sni_bad_mask(void)
{
    return (size_t)g_fake_sni_bad;
}

/* Fill buf with len bytes from the kernel CSPRNG (no libcrypto needed). */
int fill_random(uint8_t *buf, size_t len)
{
    int fd;
    ssize_t got;

    if (buf == NULL || len == 0) {
        return -1;
    }
    fd = open("/dev/urandom", O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        return -1;
    }
    while (len > 0) {
        got = read(fd, buf, len);
        if (got <= 0) {
            if (got < 0 && errno == EINTR) {
                continue;
            }
            close(fd);
            return -1;
        }
        buf += got;
        len -= (size_t)got;
    }
    close(fd);
    return 0;
}

void fill_pattern(uint8_t *buf, size_t len, size_t seed)
{
    size_t i;

    for (i = 0; i < len; i++) {
        buf[i] = pattern_byte(seed + i);
    }
}

void buf_u8(uint8_t *buf, size_t *pos, unsigned value)
{
    buf[(*pos)++] = (uint8_t)value;
}

void buf_u16(uint8_t *buf, size_t *pos, unsigned value)
{
    buf[(*pos)++] = (uint8_t)(value >> 8);
    buf[(*pos)++] = (uint8_t)(value & 0xffu);
}

void buf_bytes(uint8_t *buf, size_t *pos, const void *src, size_t len)
{
    memcpy(buf + *pos, src, len);
    *pos += len;
}

size_t build_http_fake(const char *host, uint8_t *out, size_t out_size)
{
    char text[512];
    int n = snprintf(text, sizeof(text),
                     "GET / HTTP/1.1\r\nHost: %s\r\n"
                     "User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
                     "AppleWebKit/537.36 (KHTML, like Gecko) "
                     "Chrome/120.0.0.0 Safari/537.36\r\n"
                     "Accept: */*\r\n\r\n",
                     host != NULL && *host != '\0' ? host : "example.com");

    if (n <= 0) {
        return 0;
    }
    if ((size_t)n > out_size) {
        n = (int)out_size;
    }
    memcpy(out, text, (size_t)n);
    return (size_t)n;
}

size_t build_random_fake(uint8_t *out, size_t out_size, size_t want)
{
    size_t n = want > 0 ? want : 512;

    if (n > out_size) {
        n = out_size;
    }
    if (fill_random(out, n) < 0) {
        fill_pattern(out, n, 29);
    }
    return n;
}

size_t build_zero_fake(uint8_t *out, size_t out_size, size_t want)
{
    size_t n = want > 0 ? want : 512;

    if (n > out_size) {
        n = out_size;
    }
    memset(out, 0, n);
    return n;
}

/*
 * Produce the fake payload for fake number `index`:
 *   1. a blob loaded from --fake-blob (verbatim),
 *   2. a generated --fake-payload (tls|http|random|zero),
 *   3. the captured ClientHello rebuilt with --fake-sni / rotated SNI,
 *   4. the built-in payload.
 * Returns 0 when the fake must be skipped (never leak the blocked SNI).
 */
size_t build_fake_payload(const rv_compiled_profile *profile, int index,
                                 const uint8_t *real, size_t real_len,
                                 uint8_t *out, size_t out_size)
{
    const char *sni = profile->fake_sni_rotate
                          ? rv_fake_sni_pick((size_t)index,
                                             profile->fake_sni_auto)
                          : profile->fake_sni;
    size_t n = 0;

    /* hostfakesplit: swap the SNI for an allow-listed domain of the very
     * same length, so every TLS length field stays valid. */
    if (profile->hostfake) {
        rv_tls_info info;
        char candidate[128];
        int replaced;

        memset(&info, 0, sizeof(info));
        if (rv_tls_parse_client_hello(real, real_len, &info) != 1 ||
            !info.has_sni || info.sni_len <= 0) {
            return 0;
        }
        rv_tls_fake_sni_for_len((size_t)info.sni_len, candidate,
                                sizeof(candidate));
        replaced = rv_tls_replace_sni_inplace(real, real_len, candidate,
                                              out, out_size);
        if (replaced < 0) {
            LOG_WARN("profile '%s': hostfakesplit cannot keep the SNI "
                     "length (%zu), fake skipped", profile->name,
                     info.sni_len);
            return 0;
        }
        {
            size_t n = (size_t)replaced;

            if (profile->fake_len > 0 && (size_t)profile->fake_len < n) {
                n = (size_t)profile->fake_len;
            }
            if (n > out_size) {
                n = out_size;
            }
            return n;
        }
    }

    if (profile->fake_payload_from_file && profile->fake_payload_len > 0) {
        const uint8_t *sel = rv_fake_blob(profile, &n);

        if (n > out_size) {
            n = out_size;
        }
        memcpy(out, sel, n);
        return n;
    }
    switch (profile->fake_payload_kind) {
    case RV_FAKE_PAYLOAD_HTTP:
        n = build_http_fake(sni, out, out_size);
        break;
    case RV_FAKE_PAYLOAD_RANDOM:
        n = build_random_fake(out, out_size, (size_t)profile->fake_len);
        break;
    case RV_FAKE_PAYLOAD_ZERO:
        n = build_zero_fake(out, out_size, (size_t)profile->fake_len);
        break;
    case RV_FAKE_PAYLOAD_TLS:
        n = build_tls_client_hello(sni != NULL && *sni != '\0' ? sni
                                                               : rotation_sni(0),
                                   out, out_size);
        break;
    case RV_FAKE_PAYLOAD_AUTO:
    default:
        if (sni != NULL && *sni != '\0') {
            int replaced = rv_tls_replace_sni(real, real_len, sni, out,
                                              out_size);

            if (replaced < 0) {
                /*
                 * A large ClientHello (Chrome's post-quantum one is ~1.9 KB)
                 * spans several TCP segments, so the captured record is
                 * incomplete and the length-changing rebuild is impossible.
                 * Fall back to a same-length SNI substitution.
                 */
                replaced = rv_tls_replace_sni_inplace(real, real_len, sni,
                                                      out, out_size);
                if (replaced >= 0) {
                    LOG_DEBUG("profile '%s': fake_sni applied in-place "
                              "(partial ClientHello record, %zu bytes)",
                              profile->name, real_len);
                }
            }
            if (replaced < 0 && profile->fake_sni_rotate) {
                /*
                 * The captured record is incomplete (ClientHello spans
                 * several segments), so only a same-length substitution is
                 * possible.  Try the rotation list for a candidate with the
                 * exact length of the real SNI.
                 */
                rv_tls_info info;
                size_t cand_i;

                memset(&info, 0, sizeof(info));
                if (rv_tls_parse_client_hello(real, real_len, &info) == 1 &&
                    info.has_sni && info.sni_len > 0) {
                    for (cand_i = 0; cand_i < RV_FAKE_SNI_ROTATION_COUNT;
                         cand_i++) {
                        const char *candidate = rotation_sni(cand_i);

                        if (candidate != NULL &&
                            strlen(candidate) == (size_t)info.sni_len) {
                            replaced = rv_tls_replace_sni_inplace(
                                real, real_len, candidate, out, out_size);
                            if (replaced >= 0) {
                                LOG_DEBUG("profile '%s': fake_sni rotation "
                                          "picked equal-length '%s'",
                                          profile->name, candidate);
                                break;
                            }
                        }
                    }
                }
            }
            if (replaced < 0) {
                LOG_WARN("profile '%s': cannot rebuild fake_sni '%s'; "
                         "fake skipped to avoid leaking the real SNI",
                         profile->name, sni);
                return 0;
            }
            n = (size_t)replaced;
        } else if (profile->fake_payload_len > 0) {
            const uint8_t *sel = rv_fake_blob(profile, &n);

            if (n > out_size) {
                n = out_size;
            }
            memcpy(out, sel, n);
        }
        break;
    }
    if (profile->fake_len > 0 && (size_t)profile->fake_len < n) {
        n = (size_t)profile->fake_len;
    }
    return n;
}

/*
 * Build a syntactically valid TLS 1.3 ClientHello record with a fresh random,
 * session id and x25519 key share.  Used by --fake-payload=tls so the fake
 * looks like a completely different browser session to the DPI.
 */
size_t build_tls_client_hello(const char *sni, uint8_t *out,
                                     size_t out_size)
{
    uint8_t body[1024];
    uint8_t rnd[64];
    size_t sni_len = sni != NULL ? strlen(sni) : 0;
    size_t n = 0;
    size_t ext_len_pos;
    size_t ext_start;
    size_t m = 0;

    if (out_size < 128) {
        return 0;
    }
    if (sni_len > 255) {
        sni_len = 255;
    }
    if (fill_random(rnd, sizeof(rnd)) < 0) {
        fill_pattern(rnd, sizeof(rnd), 11);
    }

    buf_u16(body, &n, 0x0303);          /* legacy_version: TLS 1.2 */
    buf_bytes(body, &n, rnd, 32);       /* random */
    buf_u8(body, &n, 32);               /* session id length */
    buf_bytes(body, &n, rnd + 32, 32);  /* session id */
    buf_u16(body, &n, 8);               /* cipher suites length */
    buf_u16(body, &n, 0x0a0a);          /* GREASE (Chrome-style) */
    buf_u16(body, &n, 0x1301);          /* TLS_AES_128_GCM_SHA256 */
    buf_u16(body, &n, 0x1302);          /* TLS_AES_256_GCM_SHA384 */
    buf_u16(body, &n, 0x1303);          /* TLS_CHACHA20_POLY1305_SHA256 */
    buf_u8(body, &n, 1);                /* compression methods */
    buf_u8(body, &n, 0);
    ext_len_pos = n;
    buf_u16(body, &n, 0);               /* extensions length placeholder */
    ext_start = n;

    /* GREASE extension first, as real browsers do. */
    buf_u16(body, &n, 0x0a0a);
    buf_u16(body, &n, 1);
    buf_u8(body, &n, 0);

    if (sni_len > 0) {
        buf_u16(body, &n, 0x0000);      /* server_name */
        buf_u16(body, &n, (unsigned)(sni_len + 5));
        buf_u16(body, &n, (unsigned)(sni_len + 3));
        buf_u8(body, &n, 0);            /* host_name */
        buf_u16(body, &n, (unsigned)sni_len);
        buf_bytes(body, &n, sni, sni_len);
    }
    buf_u16(body, &n, 0x002b);          /* supported_versions */
    buf_u16(body, &n, 3);
    buf_u8(body, &n, 2);
    buf_u16(body, &n, 0x0304);          /* TLS 1.3 */
    buf_u16(body, &n, 0x000a);          /* supported_groups */
    buf_u16(body, &n, 4);
    buf_u16(body, &n, 2);
    buf_u16(body, &n, 0x001d);          /* x25519 */
    buf_u16(body, &n, 0x000d);          /* signature_algorithms */
    buf_u16(body, &n, 6);
    buf_u16(body, &n, 4);
    buf_u16(body, &n, 0x0403);          /* ecdsa_secp256r1_sha256 */
    buf_u16(body, &n, 0x0804);          /* rsa_pss_rsae_sha256 */
    buf_u16(body, &n, 0x0033);          /* key_share */
    buf_u16(body, &n, 38);
    buf_u16(body, &n, 36);
    buf_u16(body, &n, 0x001d);
    buf_u16(body, &n, 32);
    buf_bytes(body, &n, rnd + 16, 32);
    buf_u16(body, &n, 0x002d);          /* psk_key_exchange_modes */
    buf_u16(body, &n, 2);
    buf_u8(body, &n, 1);
    buf_u8(body, &n, 1);
    buf_u16(body, &n, 0x0010);         /* ALPN: h2, http/1.1 */
    buf_u16(body, &n, 14);
    buf_u16(body, &n, 12);
    buf_u8(body, &n, 2);
    buf_bytes(body, &n, (const uint8_t *)"h2", 2);
    buf_u8(body, &n, 8);
    buf_bytes(body, &n, (const uint8_t *)"http/1.1", 8);

    if (n > 0xffffu || out_size < n + 9) {
        return 0;
    }
    body[ext_len_pos] = (uint8_t)((n - ext_start) >> 8);
    body[ext_len_pos + 1] = (uint8_t)((n - ext_start) & 0xffu);

    buf_u8(out, &m, 0x16);              /* handshake */
    buf_u16(out, &m, 0x0301);           /* record version */
    buf_u16(out, &m, (unsigned)(n + 4));
    buf_u8(out, &m, 0x01);              /* client_hello */
    buf_u8(out, &m, (unsigned)((n >> 16) & 0xffu));
    buf_u16(out, &m, (unsigned)(n & 0xffffu));
    buf_bytes(out, &m, body, n);
    return m;
}

uint8_t *make_builtin_payload(const rv_compiled_profile *profile,
                                     size_t *out_len)
{
    uint8_t *data;
    size_t len;
    size_t i;

    if ((profile->l7_mask & RV_L7_QUIC) != 0) {
        len = 1200;
        data = malloc(len);
        if (data == NULL) {
            return NULL;
        }
        memset(data, 0, len);
        data[0] = 0xc0; /* long header + fixed bit */
        data[1] = 0x00;
        data[2] = 0x00;
        data[3] = 0x00;
        data[4] = 0x01; /* QUIC v1 */
        data[5] = 8;    /* DCID length */
        for (i = 0; i < 8; i++) {
            data[6 + i] = pattern_byte(i + 1);
        }
        data[14] = 0; /* SCID length */
        data[15] = 0; /* token length varint */
        /* Length varint covers the 1-byte packet number and ciphertext. */
        data[16] = (uint8_t)(0x40u | (((len - 18u) >> 8) & 0x3fu));
        data[17] = (uint8_t)((len - 18u) & 0xffu);
        data[18] = 0; /* packet number */
        for (i = 19; i < len; i++) {
            data[i] = pattern_byte(i);
        }
    } else if ((profile->l7_mask & RV_L7_STUN) != 0) {
        len = 20;
        data = calloc(1, len);
        if (data == NULL) {
            return NULL;
        }
        data[0] = 0x00;
        data[1] = 0x01; /* Binding request */
        data[2] = 0x00;
        data[3] = 0x00;
        data[4] = 0x21;
        data[5] = 0x12;
        data[6] = 0xa4;
        data[7] = 0x42;
        for (i = 8; i < 20; i++) {
            data[i] = pattern_byte(i);
        }
    } else if ((profile->l7_mask & RV_L7_RTP) != 0) {
        len = 44;
        data = calloc(1, len);
        if (data == NULL) {
            return NULL;
        }
        data[0] = 0x80; /* RTP v2 */
        data[1] = 0x60;
        data[2] = 0x00;
        data[3] = 0x01;
        for (i = 4; i < len; i++) {
            data[i] = pattern_byte(i);
        }
    } else {
        len = 64;
        data = malloc(len);
        if (data == NULL) {
            return NULL;
        }
        for (i = 0; i < len; i++) {
            data[i] = pattern_byte(i);
        }
    }
    *out_len = len;
    return data;
}

/*
 * Picks the blob for this flow: round-robin over the configured list so that
 * consecutive connections present different fingerprints.  When no list is
 * configured the single payload is returned unchanged.
 */
const uint8_t *rv_fake_blob(const rv_compiled_profile *profile, size_t *len)
{
    if (profile == NULL) {
        *len = 0;
        return NULL;
    }
    if (profile->fake_blob_count > 1) {
        /*
         * The cursor belongs to the profile, not to the process: several
         * engines/profiles must rotate independently and no global state may
         * leak between them.  The cast is safe because profiles are owned by
         * the single-threaded engine and only the cursor is touched here.
         */
        rv_compiled_profile *mutable_profile = (rv_compiled_profile *)profile;
        unsigned idx = mutable_profile->fake_blob_next;

        mutable_profile->fake_blob_next =
            (idx + 1u) % (unsigned)profile->fake_blob_count;
        *len = profile->fake_blob_lens[idx];
        return profile->fake_blobs[idx];
    }
    *len = profile->fake_payload_len;
    return profile->fake_payload;
}

/* Reads one blob file, resolving relative paths against the config dir. */
static int load_one_blob(rv_engine *engine, rv_compiled_profile *profile,
                         const char *name, uint8_t **out, size_t *out_len)
{
    char path[RV_MAX_PATH];
    FILE *fp;
    uint8_t *data;
    size_t len;
    int n;

    if (name == NULL || *name == '\0') {
        return -1;
    }
    if (name[0] == '/') {
        rv_strlcpy(path, sizeof(path), name);
    } else if (engine->base_dir[0] != '\0') {
        n = snprintf(path, sizeof(path), "%s/%s", engine->base_dir, name);
        if (n < 0 || (size_t)n >= sizeof(path)) {
            return -1;
        }
    } else {
        rv_strlcpy(path, sizeof(path), name);
    }
    fp = fopen(path, "rb");
    if (fp == NULL) {
        LOG_WARN("profile '%s': fake blob '%s' is unavailable",
                 profile->name, name);
        return -1;
    }
    data = malloc(RV_MAX_FAKE_PAYLOAD);
    if (data == NULL) {
        fclose(fp);
        return -1;
    }
    len = fread(data, 1, RV_MAX_FAKE_PAYLOAD, fp);
    fclose(fp);
    /* The payload is kept intact: shortening a TLS record breaks its length
     * fields.  send_one_tcp_fake() skips records that do not fit one MSS. */
    if (len == 0) {
        free(data);
        return -1;
    }
    *out = data;
    *out_len = len;
    return 0;
}


/* Release everything a profile may have loaded as fake payload. */
static void drop_fake_payloads(rv_compiled_profile *profile)
{
    size_t k;

    for (k = 0; k < sizeof(profile->fake_blobs) /
                        sizeof(profile->fake_blobs[0]); k++) {
        if (profile->fake_blobs[k] != NULL &&
            profile->fake_blobs[k] != profile->fake_payload) {
            free(profile->fake_blobs[k]);
        }
        profile->fake_blobs[k] = NULL;
        profile->fake_blob_lens[k] = 0;
    }
    profile->fake_blob_count = 0;
    free(profile->fake_payload);
    profile->fake_payload = NULL;
    profile->fake_payload_len = 0;
    profile->fake_payload_from_file = 0;
}

void load_fake_payload(rv_engine *engine, rv_compiled_profile *profile,
                              const char *configured_path)
{
    char path[RV_MAX_PATH];
    FILE *fp;
    uint8_t *data;
    size_t length;
    int n;

    drop_fake_payloads(profile);
    if (configured_path != NULL && strchr(configured_path, ',') != NULL) {
        char list[RV_MAX_PATH];
        char *save = NULL;
        char *tok;
        int idx = 0;

        rv_strlcpy(list, sizeof(list), configured_path);
        for (tok = strtok_r(list, ",", &save); tok != NULL && idx < 4;
             tok = strtok_r(NULL, ",", &save)) {
            uint8_t *data = NULL;
            size_t len = 0;

            if (load_one_blob(engine, profile, rv_trim(tok), &data, &len) == 0) {
                profile->fake_blobs[idx] = data;
                profile->fake_blob_lens[idx] = len;
                idx++;
            }
        }
        profile->fake_blob_count = idx;
        if (idx > 0) {
            profile->fake_payload = profile->fake_blobs[0];
            profile->fake_payload_len = profile->fake_blob_lens[0];
            profile->fake_payload_from_file = 1;
            LOG_INFO("profile '%s': %d rotating fake blob(s)", profile->name,
                     idx);
            return;
        }
        LOG_WARN("profile '%s': no usable fake blob in '%s', using the "
                 "generated payload", profile->name, configured_path);
    }
    if (configured_path == NULL || *configured_path == '\0') {
        profile->fake_payload = make_builtin_payload(profile, &length);
        profile->fake_payload_len = profile->fake_payload != NULL ? length : 0;
        return;
    }
    if (configured_path[0] == '/') {
        rv_strlcpy(path, sizeof(path), configured_path);
    } else if (engine->base_dir[0] != '\0') {
        n = snprintf(path, sizeof(path), "%s/%s",
                     engine->base_dir, configured_path);
        if (n < 0 || (size_t)n >= sizeof(path)) {
            LOG_WARN("profile '%s': fake_payload path is too long",
                     profile->name);
            path[0] = '\0';
        }
    } else {
        rv_strlcpy(path, sizeof(path), configured_path);
    }

    fp = path[0] != '\0' ? fopen(path, "rb") : NULL;
    if (fp == NULL) {
        if (configured_path[0] != '\0') {
            LOG_WARN("profile '%s': fake_blob/fake_payload '%s' is "
                     "unavailable, using the generated payload",
                     profile->name, configured_path);
        } else {
            LOG_DEBUG("profile '%s': no fake_payload configured, using the "
                      "generated payload", profile->name);
        }
        profile->fake_payload = make_builtin_payload(profile, &length);
        profile->fake_payload_len = profile->fake_payload != NULL ? length : 0;
        return;
    }

    data = malloc(RV_MAX_FAKE_PAYLOAD);
    if (data == NULL) {
        fclose(fp);
        profile->fake_payload = make_builtin_payload(profile, &length);
        profile->fake_payload_len = profile->fake_payload != NULL ? length : 0;
        return;
    }
    length = fread(data, 1, RV_MAX_FAKE_PAYLOAD, fp);
    if (length > RV_MAX_WIRE_FAKE &&
        !rv_tls_is_client_hello(data, length)) {
        LOG_WARN("profile %s: fake payload is %zu bytes; single-packet "
                 "fakes will be truncated", profile->name, length);
    }
    if (ferror(fp)) {
        LOG_WARN("profile '%s': error reading fake_payload '%s'",
                 profile->name, path);
        free(data);
        data = NULL;
    }
    fclose(fp);
    if (data == NULL || length == 0) {
        free(data);
        profile->fake_payload = make_builtin_payload(profile, &length);
        profile->fake_payload_len = profile->fake_payload != NULL ? length : 0;
        return;
    }
    profile->fake_payload = data;
    profile->fake_payload_len = length;
    profile->fake_payload_from_file = 1;
    LOG_INFO("profile '%s': loaded %zu-byte fake payload from %s",
             profile->name, length, path);
}

uint8_t effective_fake_ttl(const rv_engine *engine,
                                  const rv_compiled_profile *profile)
{
    if (profile->fake_ttl_auto ||
        (profile->fake_ttl == 0 && engine->cfg->global.auto_ttl &&
         engine->auto_ttl_hop > 0)) {
        unsigned long ttl = engine->auto_ttl_hop;

        /*
         * --ttl-min/--ttl-max keep the calibrated hop inside a safe range.
         * A home router answers at hop 2, but a CDN cache inside the ISP
         * network (GGC) may sit deeper, so callers can clamp the sweep.
         */
        if (profile->ttl_min > 0 && ttl < (unsigned long)profile->ttl_min) {
            ttl = (unsigned long)profile->ttl_min;
        }
        if (profile->ttl_max > 0 && ttl > (unsigned long)profile->ttl_max) {
            ttl = (unsigned long)profile->ttl_max;
        }
        if (ttl == 0) {
            ttl = 1;
        }
        return (uint8_t)ttl;
    }
    return (uint8_t)profile->fake_ttl;
}

/*
 * Emit a single fake TCP packet with payload from build_fake_payload().
 * Honours --fake-flags, --fake-seq-offset, --fake-ts-offset (PAWS) and the
 * badsum/md5sig fooling options.
 */
int send_one_tcp_fake(rv_engine *engine,
                             const rv_compiled_profile *profile,
                             const uint8_t *frame, size_t frame_len,
                             const rv_packet *pkt, int index)
{
    /*
     * The engine is single-threaded (NFQUEUE callback and service tick run
     * in one thread), so a static scratch buffer is safe and keeps ~4 KiB of
     * stack out of the packet path.
     */
    static uint8_t fake_copy[RV_MAX_FAKE_PAYLOAD];
    size_t max_payload = tcp_max_payload(engine, pkt);
    size_t fake_len = build_fake_payload(profile, index,
                                         frame + pkt->payload_off,
                                         pkt->payload_len, fake_copy,
                                         sizeof(fake_copy));
    uint32_t ack = pkt->tcp_ack + (uint32_t)profile->tcp_ack_offset;
    uint32_t seq = pkt->tcp_seq + (uint32_t)profile->fake_seq_offset;
    uint8_t flags = profile->fake_flags != 0
                        ? (uint8_t)profile->fake_flags : pkt->tcp_flags;

    if (fake_len == 0) {
        return 0; /* fake skipped (e.g. SNI cannot be replaced) */
    }
    if (profile->fake_tls_rnd || profile->fake_tls_dupsid) {
        (void)rv_tls_mod_fake(fake_copy, fake_len, profile->fake_tls_rnd,
                              profile->fake_tls_dupsid);
    }
    /*
     * Never truncate a TLS record: the declared length would no longer match
     * the payload and the DPI sees a malformed handshake.  Skip instead.
     */
    if (fake_len > max_payload) {
        if (rv_tls_is_client_hello(fake_copy, fake_len)) {
            static unsigned warned;

            if ((warned++ % 64u) == 0u) {
                LOG_WARN("profile '%s': fake ClientHello (%zu bytes) does "
                         "not fit the %zu-byte MSS; fake skipped",
                         profile->name, fake_len, max_payload);
            }
            return 0;
        }
        fake_len = max_payload;
    }
    if (profile->fake_md5sig && fake_len + 20 > max_payload) {
        fake_len = max_payload > 20 ? max_payload - 20 : 1;
    }
    if (tx_add_tcp(engine, frame, frame_len, pkt, seq, ack, flags,
                   fake_copy, fake_len,
                   effective_fake_ttl(engine, profile)) < 0) {
        return -1;
    }
    if (engine->tx_count > 0) {
        uint8_t *buf = engine->tx_bufs[engine->tx_count - 1];
        size_t len = engine->tx_frames[engine->tx_count - 1].len;

        if (profile->fake_md5sig &&
            rv_tcp_add_md5_option(buf, &len, RV_MAX_FRAME, pkt) == 0) {
            engine->tx_frames[engine->tx_count - 1].len = len;
        } else if (profile->fake_md5sig) {
            LOG_DEBUG("profile '%s': MD5 option does not fit the TCP "
                      "header; fake sent without it", profile->name);
        }
        /*
         * PAWS: a fake with a stale timestamp is dropped by the server but
         * still parsed by the DPI.  The checksum is recomputed, so badsum is
         * applied afterwards.
         */
        if (profile->fake_ts_offset != 0) {
            (void)rv_tcp_shift_timestamp(buf, len, pkt,
                                         (int32_t)profile->fake_ts_offset);
        }
        if (profile->ip_id_zero) {
            (void)rv_ip_set_id(buf, len, 0);
        }
        if (profile->fake_bad_checksum) {
            /* Keep the IP checksum valid, but break the TCP checksum: the
             * server discards this packet, while DPI commonly still parses
             * the payload. */
            buf[pkt->l3_hdr_len + 16] = 0;
            buf[pkt->l3_hdr_len + 17] = 0;
        }
    }
    return 1;
}


/* Clamp the number of fakes to what still fits into the current TX batch. */
static int fakes_budget(rv_engine *engine, int want, const char *name)
{
    int avail = (int)RV_MAX_TX_BATCH - (int)engine->tx_count;

    if (avail < 0) {
        avail = 0;
    }
    if (want > avail) {
        static unsigned warned;

        if ((warned++ % 64u) == 0u) {
            LOG_WARN("profile '%s': fake_count %d exceeds the TX batch "
                     "(%d slots free); sending %d",
                     name, want, avail, avail);
        }
        return avail;
    }
    return want;
}

int send_tcp_fakes(rv_engine *engine,
                          const rv_compiled_profile *profile,
                          const uint8_t *frame, size_t frame_len,
                          const rv_packet *pkt)
{
    int i;
    int fakes;

    fakes = fakes_budget(engine, profile->fake_count, profile->name);
    for (i = 0; i < fakes; i++) {
        if (send_one_tcp_fake(engine, profile, frame, frame_len, pkt,
                              i) < 0) {
            return -1;
        }
    }
    return 0;
}

/*
 * FAKEDSPLIT emission honouring --fake-order:
 *   before     fakes, seg1, seg2
 *   between    seg1, fakes, seg2
 *   after      seg1, seg2, fakes
 *   interleave fake, seg1, fake, seg2 [, trailing fakes]
 */
int send_fakedsplit(rv_engine *engine,
                           const rv_compiled_profile *profile,
                           size_t split_pos, const uint8_t *frame,
                           size_t frame_len, const rv_packet *pkt)
{
    rv_tcp_plan plan;
    int have_plan = build_tcp_plan(profile, split_pos, pkt->payload_len,
                                   &plan) == 0;
    int fakes = profile->fake_count;
    int i;

    if (!have_plan) {
        /* Nothing to split (single segment): fake-only fallback. */
        return send_tcp_fakes(engine, profile, frame, frame_len, pkt);
    }
    switch (profile->fake_order) {
    case RV_FAKE_ORDER_AFTER:
        if (emit_tcp_plan(engine, &plan, 0, plan.count, frame, frame_len,
                          pkt) < 0) {
            return -1;
        }
        return send_tcp_fakes(engine, profile, frame, frame_len, pkt);
    case RV_FAKE_ORDER_BETWEEN:
        if (plan.count < 2) {
            if (send_tcp_fakes(engine, profile, frame, frame_len, pkt) < 0) {
                return -1;
            }
            return emit_tcp_plan(engine, &plan, 0, plan.count, frame,
                                 frame_len, pkt);
        }
        if (emit_tcp_plan(engine, &plan, 0, 1, frame, frame_len, pkt) < 0) {
            return -1;
        }
        if (send_tcp_fakes(engine, profile, frame, frame_len, pkt) < 0) {
            return -1;
        }
        return emit_tcp_plan(engine, &plan, 1, plan.count, frame, frame_len,
                             pkt);
    case RV_FAKE_ORDER_INTERLEAVE:
        fakes = fakes_budget(engine, fakes, profile->name);
        for (i = 0; i < (int)plan.count; i++) {
            if (i < fakes &&
                send_one_tcp_fake(engine, profile, frame, frame_len, pkt,
                                  i) < 0) {
                return -1;
            }
            if (emit_tcp_plan(engine, &plan, (size_t)i, (size_t)i + 1,
                              frame, frame_len, pkt) < 0) {
                return -1;
            }
        }
        for (; i < fakes; i++) {
            if (send_one_tcp_fake(engine, profile, frame, frame_len, pkt,
                                  i) < 0) {
                return -1;
            }
        }
        return 0;
    case RV_FAKE_ORDER_BEFORE:
    default:
        if (send_tcp_fakes(engine, profile, frame, frame_len, pkt) < 0) {
            return -1;
        }
        return emit_tcp_plan(engine, &plan, 0, plan.count, frame, frame_len,
                             pkt);
    }
}

void mark_last_tcp_bad_checksum(rv_engine *engine,
                                       const rv_packet *pkt)
{
    uint8_t *buf;
    size_t len;

    if (engine->tx_count == 0) {
        return;
    }
    buf = engine->tx_bufs[engine->tx_count - 1];
    len = engine->tx_frames[engine->tx_count - 1].len;
    if (pkt->l3_hdr_len + 18 <= len) {
        buf[pkt->l3_hdr_len + 16] = 0;
        buf[pkt->l3_hdr_len + 17] = 0;
    }
}

int send_tcb_decoys(rv_engine *engine,
                           const rv_compiled_profile *profile,
                           const uint8_t *frame, size_t frame_len,
                           const rv_packet *pkt)
{
    uint8_t ttl = effective_fake_ttl(engine, profile);

    if (profile->fake_rst) {
        if (tx_add_tcp(engine, frame, frame_len, pkt,
                       pkt->tcp_seq, pkt->tcp_ack, 0x04,
                       NULL, 0, ttl) < 0) {
            return -1;
        }
        if (profile->fake_bad_checksum) {
            mark_last_tcp_bad_checksum(engine, pkt);
        }
    }
    if (profile->fake_fin) {
        if (tx_add_tcp(engine, frame, frame_len, pkt,
                       pkt->tcp_seq - 1u, pkt->tcp_ack, 0x11,
                       NULL, 0, ttl) < 0) {
            return -1;
        }
        if (profile->fake_bad_checksum) {
            mark_last_tcp_bad_checksum(engine, pkt);
        }
    }
    if (profile->decoy_syn) {
        if (tx_add_tcp(engine, frame, frame_len, pkt,
                       pkt->tcp_seq + 50000u, 0, 0x02,
                       NULL, 0, ttl) < 0) {
            return -1;
        }
        if (profile->fake_bad_checksum) {
            mark_last_tcp_bad_checksum(engine, pkt);
        }
    }
    return 0;
}

int rv_fake_sni_state_save(const char *path)
{
    FILE *fp;

    if (path == NULL || *path == '\0') {
        return -1;
    }
    fp = fopen(path, "w");
    if (fp == NULL) {
        return -1;
    }
    (void)fprintf(fp, "bad %u\nts %ld\n", g_fake_sni_bad, (long)time(NULL));
    fclose(fp);
    return 0;
}

int rv_fake_sni_state_load(const char *path, long ttl_seconds)
{
    FILE *fp;
    unsigned bad = 0;
    long ts = 0;

    if (path == NULL || *path == '\0') {
        return -1;
    }
    fp = fopen(path, "r");
    if (fp == NULL) {
        return -1;
    }
    if (fscanf(fp, "bad %u\nts %ld", &bad, &ts) != 2) {
        fclose(fp);
        return -1;
    }
    fclose(fp);
    if (ttl_seconds > 0 && time(NULL) - ts > ttl_seconds) {
        g_fake_sni_bad = 0;
        return 0;
    }
    g_fake_sni_bad = bad;
    LOG_INFO("fake-sni-auto: restored %u blocked candidate(s)",
             (unsigned)__builtin_popcount(bad));
    return 0;
}
