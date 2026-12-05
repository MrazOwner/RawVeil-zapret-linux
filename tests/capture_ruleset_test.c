/*
 * Regression test for the nftables ruleset rendered by src/capture.c.
 *
 * The prerouting chain must always queue ICMP/ICMPv6 Time Exceeded (Auto-TTL
 * calibration), even when the reply rules are narrowed to the configured
 * tcp/udp ports.  The renderer is compiled into this test through the
 * RV_CAPTURE_RULESET_TEST hook so no privileges or kernel state are needed.
 */
#include "config.h"

#include <stddef.h>
#include <stdio.h>
#include <string.h>

int rv_capture_test_render_ruleset(const rv_config *cfg, int queue_num,
                                   int intercept_dns, int byte_cut,
                                   int clamp_mss, char *buf, size_t bufsz,
                                   char *err, size_t errlen);
size_t rv_capture_test_snaplen(void);
size_t rv_capture_test_buf_size(void);

#define QUEUE_NUM 4242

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

static const char *render(const rv_config *cfg, int byte_cut, char *buf,
                          size_t bufsz)
{
    char err[256];
    const char *prerouting;

    err[0] = '\0';
    if (rv_capture_test_render_ruleset(cfg, QUEUE_NUM, 0, byte_cut, 0, buf,
                                       bufsz, err, sizeof(err)) != 0) {
        printf("FAIL: render (byte_cut=%d): %s\n", byte_cut, err);
        failures++;
        return NULL;
    }
    prerouting = strstr(buf, "chain prerouting {");
    if (prerouting == NULL) {
        printf("FAIL: render (byte_cut=%d): no prerouting chain\n", byte_cut);
        failures++;
        return NULL;
    }
    return prerouting;
}

static void check_icmp_queued(const rv_config *cfg, int byte_cut)
{
    static const char icmp4[] =
        "iifname != \"lo\" icmp type time-exceeded counter queue num 4242 "
        "bypass";
    static const char icmp6[] =
        "iifname != \"lo\" icmpv6 type time-exceeded counter queue num 4242 "
        "bypass";
    char buf[8192];
    const char *prerouting = render(cfg, byte_cut, buf, sizeof(buf));
    const char *icmp4_pos;
    const char *icmp6_pos;
    char label[160];

    if (prerouting == NULL) {
        return;
    }
    icmp4_pos = strstr(buf, icmp4);
    icmp6_pos = strstr(buf, icmp6);
    (void)snprintf(label, sizeof(label),
                   "byte_cut=%d: icmp time-exceeded queued", byte_cut);
    check(icmp4_pos != NULL, label);
    (void)snprintf(label, sizeof(label),
                   "byte_cut=%d: icmpv6 time-exceeded queued", byte_cut);
    check(icmp6_pos != NULL, label);
    (void)snprintf(label, sizeof(label),
                   "byte_cut=%d: icmp rules are in prerouting", byte_cut);
    check(icmp4_pos != NULL && icmp4_pos > prerouting &&
              icmp6_pos != NULL && icmp6_pos > prerouting,
          label);
    (void)snprintf(label, sizeof(label),
                   "byte_cut=%d: no unrelated ICMP types queued", byte_cut);
    check(strstr(buf, "icmp type echo-request") == NULL &&
              strstr(buf, "icmpv6 type destination-unreachable") == NULL,
          label);
}

int main(void)
{
    rv_config cfg;
    char buf[8192];

    /* A normal config: enabled profile with filter_ports, i.e. the branch
     * that used to emit only tcp/udp sport reply rules. */
    rv_config_defaults(&cfg);
    check(rv_config_apply_profile_override(&cfg, "p1.enabled=true") == 0,
          "config: profile enabled");
    check(rv_config_apply_profile_override(&cfg, "p1.filter_proto=tcp") == 0,
          "config: profile filter_proto");
    check(rv_config_apply_profile_override(&cfg, "p1.filter_ports=443") == 0,
          "config: profile filter_ports");
    /* Add a UDP target too: the UDP reply rule must keep its small budget. */
    check(rv_config_apply_profile_override(&cfg, "p1udp.enabled=true") == 0,
          "config: udp profile enabled");
    check(rv_config_apply_profile_override(
              &cfg, "p1udp.filter_proto=udp") == 0,
          "config: udp profile filter_proto");
    check(rv_config_apply_profile_override(
              &cfg, "p1udp.filter_ports=443") == 0,
          "config: udp profile filter_ports");

    check(render(&cfg, 1, buf, sizeof(buf)) != NULL,
          "render: byte-cutoff ruleset");
    check(strstr(buf, "tcp sport { 443 }") != NULL,
          "render: port-filtered reply rule present");
    /* TCP reply window: split-ClientHello ACKs must not consume the slots the
     * ServerHello needs, so TCP gets 16 packets / 8192 bytes. */
    check(strstr(buf, "tcp sport { 443 } ct reply packets < 16") != NULL,
          "render: tcp reply packet window is 16");
    check(strstr(buf, "tcp sport { 443 } ct reply packets < 16 "
                      "ct reply bytes < 8192") != NULL,
          "render: tcp reply byte window is 8192");
    check(strstr(buf, "tcp sport { 443 } ct reply packets < 4") == NULL,
          "render: old tcp reply window 4 is gone");
    /* UDP must keep the tiny window (Discord voice / WebRTC media). */
    check(strstr(buf, "udp sport { 443 } ct reply packets < 4 "
                      "ct reply bytes < 2000") != NULL,
          "render: udp reply window stays 4/2000");
    /* Byte cutoff must cover large Chrome/PQ ClientHellos; the old 2500 was
     * exactly the value that excluded them from NFQUEUE. */
    check(strstr(buf, "ct original bytes < 32768") != NULL,
          "render: original byte cutoff is 32768");
    check(strstr(buf, "ct original bytes < 2500") == NULL,
          "render: old 2500 byte cutoff is gone");
    check(strstr(buf, "ct reply bytes < 2000") != NULL,
          "render: reply byte cutoff stays 2000");
    check(rv_capture_test_snaplen() == 8192,
          "capture: NFQUEUE snaplen is 8192");
    check(rv_capture_test_buf_size() >= rv_capture_test_snaplen() + 1024,
          "capture: NFQUEUE buffer has netlink headroom");
    check(render(&cfg, 0, buf, sizeof(buf)) != NULL &&
              strstr(buf, "ct original bytes") == NULL &&
              strstr(buf, "tcp sport { 443 } ct reply packets < 16")
                  != NULL,
          "render: fallback ruleset drops the byte cutoff but keeps TCP 16");
    check_icmp_queued(&cfg, 1);
    check_icmp_queued(&cfg, 0);
    rv_config_free(&cfg);

    /* The no-port config (catch-all reply rule) must keep the ICMP rules too. */
    rv_config_defaults(&cfg);
    check(rv_config_apply_profile_override(&cfg, "p2.enabled=true") == 0,
          "config: any-proto profile enabled");
    check(render(&cfg, 1, buf, sizeof(buf)) != NULL,
          "render: catch-all ruleset");
    check(strstr(buf, "ct reply packets < 4 ct reply bytes < 2000") != NULL,
          "render: catch-all reply window stays 4/2000");
    check_icmp_queued(&cfg, 1);
    rv_config_free(&cfg);

    printf("%s (%d failure(s))\n", failures == 0 ? "PASS" : "FAIL", failures);
    return failures == 0 ? 0 : 1;
}
