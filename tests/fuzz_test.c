/*
 * Deterministic mutation fuzzer for the packet parsers that run on untrusted
 * input: TLS ClientHello detection (L7) and the QUIC Initial parser.
 *
 *   ./build/fuzz_test [iterations]
 *
 * Every mutated buffer is surrounded by guard bytes; a parser that writes past
 * its input (or below it) trips the guard and fails the test instead of
 * corrupting memory silently.
 */
#include "l7.h"
#include "quic.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define GUARD 16
#define GUARD_BYTE 0xA5
#define BUF_SIZE 2048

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

static unsigned rng_state = 0xC0FFEEu;

static unsigned next_random(void)
{
    rng_state = rng_state * 1103515245u + 12345u;
    return (rng_state >> 16) & 0x7fffu;
}

/* Minimal but valid TLS ClientHello with an SNI extension. */
static size_t build_hello(uint8_t *buf, size_t size)
{
    static const char host[] = "fuzz.example.com";
    size_t p = 0;
    size_t hl = sizeof(host) - 1;

    memset(buf, 0, size);
    buf[p++] = 0x16; buf[p++] = 0x03; buf[p++] = 0x01; buf[p++] = 0x00;
    buf[p++] = 0x00; /* record length filled below */
    buf[p++] = 0x01; buf[p++] = 0x00; buf[p++] = 0x00;
    buf[p++] = 0x00; /* handshake length filled below */
    buf[p++] = 0x03; buf[p++] = 0x03;
    for (int i = 0; i < 32; i++) buf[p++] = (uint8_t)i;
    buf[p++] = 0;
    buf[p++] = 0x00; buf[p++] = 0x02; buf[p++] = 0x13; buf[p++] = 0x01;
    buf[p++] = 0x01; buf[p++] = 0x00;
    buf[p++] = 0x00; buf[p++] = 0x00; /* extensions length */
    buf[p++] = 0x00; buf[p++] = 0x00; /* server_name */
    buf[p++] = (uint8_t)(hl + 5);
    buf[p++] = (uint8_t)(hl + 3);
    buf[p++] = 0x00;
    buf[p++] = 0x00; buf[p++] = (uint8_t)hl;
    memcpy(buf + p, host, hl);
    p += hl;
    buf[21] = (uint8_t)(p - 22); /* extensions length */
    buf[7] = (uint8_t)(p - 8);
    buf[8] = 0;
    buf[3] = (uint8_t)(p - 5);
    buf[4] = 0;
    return p;
}

int main(int argc, char **argv)
{
    long iterations = argc > 1 ? strtol(argv[1], NULL, 10) : 2000;
    static uint8_t seed_tls[512];
    static uint8_t seed_quic[1400];
    size_t seed_tls_len;
    size_t seed_quic_len = 0;
    uint8_t dcid[8] = { 1, 2, 3, 4, 5, 6, 7, 8 };
    uint8_t payload[64];
    uint8_t *arena;
    long i;
    int guard_failures = 0;

    if (iterations <= 0) {
        iterations = 2000;
    }
    seed_tls_len = build_hello(seed_tls, sizeof(seed_tls));
    memset(payload, 0x42, sizeof(payload));
    if (rv_quic_initial_encode_crypto(dcid, sizeof(dcid), RV_QUIC_VERSION_1,
                                      payload, sizeof(payload), seed_quic,
                                      sizeof(seed_quic), &seed_quic_len) < 0) {
        seed_quic_len = 0;
    }
    check(seed_tls_len > 0 && seed_quic_len > 0, "fuzz: seeds are valid");
    check(rv_l7_tls_clienthello_start(seed_tls, seed_tls_len) != 0,
          "fuzz: seed ClientHello is detected");

    arena = malloc(BUF_SIZE + 2 * GUARD);
    if (arena == NULL) {
        printf("FAIL: out of memory\n");
        return 1;
    }

    for (i = 0; i < iterations; i++) {
        const uint8_t *seed = (i & 1) ? seed_quic : seed_tls;
        size_t seed_len = (i & 1) ? seed_quic_len : seed_tls_len;
        uint8_t *buf = arena + GUARD;
        size_t len = seed_len;
        unsigned mode = next_random() % 5;
        rv_quic_info info;

        if (len > BUF_SIZE) {
            len = BUF_SIZE;
        }
        memcpy(buf, seed, len);
        switch (mode) {
        case 0: /* flip one byte */
            if (len > 0) {
                buf[next_random() % len] ^= (uint8_t)(1u << (next_random() % 8));
            }
            break;
        case 1: /* truncate */
            len = next_random() % (len + 1);
            break;
        case 2: /* random byte */
            if (len > 0) {
                buf[next_random() % len] = (uint8_t)next_random();
            }
            break;
        case 3: /* extend with garbage */
            if (len < BUF_SIZE) {
                size_t extra = next_random() % 64 + 1;

                if (len + extra > BUF_SIZE) {
                    extra = BUF_SIZE - len;
                }
                for (size_t k = 0; k < extra; k++) {
                    buf[len + k] = (uint8_t)next_random();
                }
                len += extra;
            }
            break;
        default: /* truncate to a length field */
            if (len > 4) {
                len = (size_t)buf[3] + 5;
                if (len > BUF_SIZE) {
                    len = BUF_SIZE;
                }
            }
            break;
        }
        memset(arena, GUARD_BYTE, GUARD);
        memset(arena + GUARD + len, GUARD_BYTE, GUARD);

        memset(&info, 0, sizeof(info));
        (void)rv_l7_tls_clienthello_start(buf, len);
        (void)rv_quic_parse(buf, len, &info);

        for (size_t k = 0; k < GUARD; k++) {
            if (arena[k] != GUARD_BYTE ||
                arena[GUARD + len + k] != GUARD_BYTE) {
                guard_failures++;
                break;
            }
        }
    }

    free(arena);
    printf("iterations: %ld\n", iterations);
    check(guard_failures == 0, "fuzz: parsers never wrote outside the buffer");
    printf("%s (%d failure(s))\n", failures == 0 ? "PASS" : "FAIL", failures);
    return failures == 0 ? 0 : 1;
}
