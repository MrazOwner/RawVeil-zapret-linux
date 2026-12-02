/*
 * Hybrid profile format tests: "args = ..." expansion into INI keys, the
 * "||" stage chain, space separated flags (-f 3) and diagnostics for
 * unknown flags.
 */
#include "config.h"

#include <stdio.h>
#include <stdlib.h>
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

static int write_file(const char *path, const char *text)
{
    FILE *fp = fopen(path, "w");

    if (fp == NULL) {
        return -1;
    }
    if (fputs(text, fp) == EOF) {
        fclose(fp);
        return -1;
    }
    fclose(fp);
    return 0;
}

static const char *cfg_str(const rv_config *cfg, const char *profile,
                           const char *key, const char *fallback)
{
    const char *value = rv_config_profile_get(cfg, profile, key);

    return value != NULL ? value : fallback;
}

int main(void)
{
    static const char *good_path = "/tmp/rawveil-config-test.conf";
    static const char *bad_path = "/tmp/rawveil-config-test-bad.conf";
    static const char good_config[] =
        "[global]\n"
        "interface = lo\n"
        "\n"
        "[profile.p1]\n"
        "filter_proto = tcp\n"
        "filter_ports = 443\n"
        "filter_l7 = tls\n"
        "args = --desync fakedsplit -f 3 --ttl=auto --ttl-min=3 "
        "--ttl-max=7 --fake-sni=www.wikipedia.org --fake-payload=tls "
        "--fake-len=512 --fake-seq-offset=-10000 --fake-flags=PA "
        "--fake-order=interleave --fooling=md5sig,ts --split-pos=midsld "
        "--splits=2 --sni-push=2 --rec-split=2 --pad=64 --jitter=120 "
        "--post-hello-split=4 --wssize-min=1200 --wssize-max=3600 || "
        "--desync=multisplit --split-pos=middle --split-rev\n"
        "on_verified = bypass\n"
        "on_rst = next\n"
        "on_timeout = next\n"
        "\n"
        "[profile.p2]\n"
        "filter_proto = udp\n"
        "filter_ports = 443\n"
        "filter_l7 = quic_initial\n"
        "args = --desync=quic_crypto --fake-quic-initial --quic-ttl=5 "
        "--udp-fake-len=100-1400 --udp-fake-blob=/tmp/rawveil-udp.bin\n";
    static const char bad_config[] =
        "[global]\n"
        "interface = lo\n"
        "\n"
        "[profile.bad]\n"
        "args = --desync=multisplit --bogus-flag=1\n";
    rv_config cfg;

    if (write_file(good_path, good_config) < 0 ||
        write_file(bad_path, bad_config) < 0) {
        printf("FAIL: cannot write test configs\n");
        return 1;
    }

    rv_config_defaults(&cfg);
    if (rv_config_load(&cfg, good_path, 1) < 0) {
        printf("FAIL: cannot load hybrid args config\n");
        rv_config_free(&cfg);
        return 1;
    }

    /* --desync (space separated value) + the strategy keys around it. */
    check(strcmp(cfg_str(&cfg, "p1", "strategy", ""), "fakedsplit") == 0,
          "--desync=fakedsplit -> strategy");
    check(strcmp(cfg_str(&cfg, "p1", "fake_count", ""), "3") == 0,
          "-f 3 (space form) -> fake_count");
    check(strcmp(cfg_str(&cfg, "p1", "fake_ttl", ""), "auto") == 0,
          "--ttl=auto -> fake_ttl");
    check(strcmp(cfg_str(&cfg, "p1", "ttl_min", ""), "3") == 0 &&
              strcmp(cfg_str(&cfg, "p1", "ttl_max", ""), "7") == 0,
          "--ttl-min/--ttl-max -> ttl clamps");
    check(strcmp(cfg_str(&cfg, "p1", "fake_sni", ""), "www.wikipedia.org") == 0,
          "--fake-sni -> fake_sni");
    check(strcmp(cfg_str(&cfg, "p1", "fake_payload_type", ""), "tls") == 0,
          "--fake-payload -> fake_payload_type");
    check(strcmp(cfg_str(&cfg, "p1", "fake_len", ""), "512") == 0,
          "--fake-len -> fake_len");
    check(strcmp(cfg_str(&cfg, "p1", "fake_seq_offset", ""), "-10000") == 0,
          "--fake-seq-offset -> fake_seq_offset");
    check(strcmp(cfg_str(&cfg, "p1", "fake_ts_offset", ""), "-100000") == 0,
          "--fooling=ts -> fake_ts_offset (PAWS default)");
    check(strcmp(cfg_str(&cfg, "p1", "fake_md5sig", ""), "true") == 0,
          "--fooling=md5sig -> fake_md5sig");
    check(strcmp(cfg_str(&cfg, "p1", "fake_flags", ""), "PA") == 0,
          "--fake-flags -> fake_flags");
    check(strcmp(cfg_str(&cfg, "p1", "fake_order", ""), "interleave") == 0,
          "--fake-order -> fake_order");
    check(strcmp(cfg_str(&cfg, "p1", "split_sni", ""), "midsld") == 0,
          "--split-pos=midsld -> split_sni");
    check(strcmp(cfg_str(&cfg, "p1", "segments", ""), "2") == 0,
          "--splits -> segments");
    check(strcmp(cfg_str(&cfg, "p1", "grease_flood", ""), "2") == 0,
          "--sni-push -> grease_flood");
    check(strcmp(cfg_str(&cfg, "p1", "tls_record_split", ""), "2") == 0,
          "--rec-split -> tls_record_split");
    check(strcmp(cfg_str(&cfg, "p1", "random_padding", ""), "64") == 0,
          "--pad -> random_padding");
    check(strcmp(cfg_str(&cfg, "p1", "split_jitter_us", ""), "120") == 0,
          "--jitter -> split_jitter_us");
    check(strcmp(cfg_str(&cfg, "p1", "desync_data_packets", ""), "4") == 0,
          "--post-hello-split -> desync_data_packets");
    check(strcmp(cfg_str(&cfg, "p1", "wssize_min", ""), "1200") == 0 &&
              strcmp(cfg_str(&cfg, "p1", "wssize_max", ""), "3600") == 0,
          "--wssize-min/--wssize-max");
    check(rv_config_profile_get(&cfg, "p1", "args") == NULL,
          "args key is consumed by the expansion");

    /* "||" chain becomes p1 (stage 1) -> p1__2 (stage 2). */
    check(strcmp(cfg_str(&cfg, "p1", "next_on_fail", ""), "p1__2") == 0,
          "args chain: stage 1 next_on_fail points at stage 2");
    check(strcmp(cfg_str(&cfg, "p1", "stage", ""), "1") == 0,
          "args chain: stage 1 numbered");
    check(strcmp(cfg_str(&cfg, "p1__2", "strategy", ""), "multisplit") == 0,
          "args chain: generated stage 2 strategy");
    check(strcmp(cfg_str(&cfg, "p1__2", "split_reverse", ""), "true") == 0,
          "args chain: generated stage 2 keeps its own flags");
    check(strcmp(cfg_str(&cfg, "p1__2", "stage", ""), "2") == 0,
          "args chain: stage 2 numbered");
    check(strcmp(cfg_str(&cfg, "p1__2", "on_verified", ""), "bypass") == 0,
          "args chain: policy keys are inherited");
    check(rv_config_profile_get(&cfg, "p1__2", "next_on_fail") == NULL,
          "args chain: last stage has no chained fallback");

    /* QUIC hybrid flags. */
    check(strcmp(cfg_str(&cfg, "p2", "strategy", ""),
                 "quic_crypto_split") == 0,
          "--desync=quic_crypto -> quic_crypto_split");
    check(strcmp(cfg_str(&cfg, "p2", "fake_quic_initial", ""), "true") == 0,
          "--fake-quic-initial -> fake_quic_initial");
    check(strcmp(cfg_str(&cfg, "p2", "quic_ttl", ""), "5") == 0,
          "--quic-ttl -> quic_ttl");
    check(strcmp(cfg_str(&cfg, "p2", "udp_fake_len_min", ""), "100") == 0 &&
              strcmp(cfg_str(&cfg, "p2", "udp_fake_len_max", ""), "1400") == 0,
          "--udp-fake-len=MIN-MAX");
    check(strcmp(cfg_str(&cfg, "p2", "udp_fake_blob", ""),
                 "/tmp/rawveil-udp.bin") == 0,
          "--udp-fake-blob -> udp_fake_blob");
    rv_config_free(&cfg);

    /* Unknown flags must fail the load with a clear error. */
    rv_config_defaults(&cfg);
    check(rv_config_load(&cfg, bad_path, 1) < 0,
          "unknown args flag rejects the config");
    rv_config_free(&cfg);
    remove(bad_path);
    remove(good_path);

    /*
     * Zero-config CLI mode: no configuration file, profiles built from the
     * CLI flags (the string below is exactly what main.c collects from
     * --desync/--fake-count/--ttl-... before calling the parser).
     */
    rv_config_defaults(&cfg);
    check(rv_config_load(&cfg, "/tmp/rawveil-missing-zero-config.conf", 0) == 1,
          "zero-config: missing file keeps built-in defaults");

    check(rv_config_cli_profiles(&cfg, NULL, NULL, 0) == 0 &&
              cfg.profile_count == 0,
          "zero-config: no strategy flags -> no profiles");

    check(rv_config_cli_profiles(&cfg,
                                 "--desync=fakedsplit --fake-count=2 "
                                 "--ttl=auto --ttl-min=3 --ttl-max=7 "
                                 "--fake-sni-rotate --fooling=ts --split-pos=middle "
                                 "--split-rev --splits=2 --seqovl=652 "
                                 "--post-hello-split=8 --wssize-min=1200 "
                                 "--wssize-max=3600",
                                 NULL, 1) == 0,
          "zero-config: cli_tls profile built from CLI flags");
    check(strcmp(cfg_str(&cfg, "cli_tls", "enabled", ""), "true") == 0,
          "zero-config: cli_tls enabled");
    check(strcmp(cfg_str(&cfg, "cli_tls", "filter_proto", ""), "tcp") == 0 &&
              strcmp(cfg_str(&cfg, "cli_tls", "filter_ports", ""), "443") == 0 &&
              strcmp(cfg_str(&cfg, "cli_tls", "filter_l7", ""), "tls") == 0,
          "zero-config: cli_tls filters (tcp/443/tls)");
    check(strcmp(cfg_str(&cfg, "cli_tls", "on_verified", ""), "bypass") == 0 &&
              strcmp(cfg_str(&cfg, "cli_tls", "on_rst", ""), "next") == 0 &&
              strcmp(cfg_str(&cfg, "cli_tls", "on_timeout", ""), "bypass") == 0,
          "zero-config: cli_tls policy (bypass/next/bypass)");
    check(strcmp(cfg_str(&cfg, "cli_tls", "priority", ""), "1000") == 0,
          "zero-config: cli_tls wins over file profiles");
    check(strcmp(cfg_str(&cfg, "cli_tls", "strategy", ""), "fakedsplit") == 0 &&
              strcmp(cfg_str(&cfg, "cli_tls", "fake_count", ""), "2") == 0 &&
              strcmp(cfg_str(&cfg, "cli_tls", "ttl_min", ""), "3") == 0 &&
              strcmp(cfg_str(&cfg, "cli_tls", "ttl_max", ""), "7") == 0 &&
              strcmp(cfg_str(&cfg, "cli_tls", "split_sni", ""), "middle") == 0 &&
              strcmp(cfg_str(&cfg, "cli_tls", "segments", ""), "2") == 0 &&
              strcmp(cfg_str(&cfg, "cli_tls", "seqovl", ""), "652") == 0,
          "zero-config: CLI flags expanded into cli_tls keys");
    check(rv_config_profile_get(&cfg, "cli_tls", "args") == NULL,
          "zero-config: cli_tls args consumed by the parser");

    /* QUIC is blocked by default in CLI mode (browsers fall back to TCP). */
    check(strcmp(cfg_str(&cfg, "cli_quic", "strategy", ""),
                 "quic_block") == 0 &&
              strcmp(cfg_str(&cfg, "cli_quic", "filter_proto", ""), "udp") == 0 &&
              strcmp(cfg_str(&cfg, "cli_quic", "filter_l7", ""), "quic") == 0,
          "zero-config: cli_quic blocks QUIC by default");

    /* --quic-args replaces the default QUIC profile. */
    check(rv_config_cli_profiles(&cfg, NULL,
                                 "--desync=quic_crypto --fake-quic-initial "
                                 "--quic-ttl=4", 1) == 0 &&
              strcmp(cfg_str(&cfg, "cli_quic", "strategy", ""),
                     "quic_crypto_split") == 0 &&
              strcmp(cfg_str(&cfg, "cli_quic", "fake_quic_initial", ""),
                     "true") == 0,
          "zero-config: --quic-args builds a custom cli_quic profile");

    /* --dns-doh / --dns-dot / --dns-off. */
    check(rv_config_apply_dns_mode(&cfg, "doh") == 0 &&
              cfg.doh.enabled == 1 && cfg.doh.intercept_plain == 1 &&
              strcmp(cfg.doh.mode, "doh") == 0 &&
              cfg.doh.bootstrap_ips[0] != '\0',
          "zero-config: --dns-doh enables the DNS proxy with interception");
    check(rv_config_apply_dns_mode(&cfg, "dot") == 0 &&
              cfg.doh.enabled == 1 && strcmp(cfg.doh.mode, "dot") == 0,
          "zero-config: --dns-dot switches the proxy to DoT");
    check(rv_config_apply_dns_mode(&cfg, "off") == 0 &&
              cfg.doh.enabled == 0 && cfg.doh.intercept_plain == 0,
          "zero-config: --dns-off disables the DNS proxy");
    /* Step 3 flags. */
    check(rv_config_cli_profiles(&cfg,
                                 "--desync=hostfakesplit --seqovl-fake "
                                 "--fake-sni-auto --fake-quic-repeats=3 "
                                 "--quic-crypto-split=sni", NULL, 0) == 0,
          "step3: new flags accepted");
    check(strcmp(cfg_str(&cfg, "cli_tls", "strategy", ""),
                 "hostfakesplit") == 0 &&
              strcmp(cfg_str(&cfg, "cli_tls", "seqovl_fake", ""), "568") == 0 &&
              strcmp(cfg_str(&cfg, "cli_tls", "fake_sni_auto", ""),
                     "true") == 0 &&
              strcmp(cfg_str(&cfg, "cli_tls", "fake_quic_repeats", ""),
                     "3") == 0 &&
              strcmp(cfg_str(&cfg, "cli_tls", "quic_crypto_split_sni", ""),
                     "true") == 0,
          "step3: flags mapped to profile keys");

    check(rv_config_apply_dns_mode(&cfg, NULL) == 0,
          "zero-config: no DNS flag is a no-op");
    rv_config_free(&cfg);

    /*
     * Old configs that drop privileges must end up with the capabilities the
     * NFQUEUE backend needs; the obsolete CAP_BPF is not added any more.
     */
    rv_config_defaults(&cfg);
    rv_strlcpy(cfg.security.drop_privileges_to,
               sizeof(cfg.security.drop_privileges_to), "rawveil");
    rv_strlcpy(cfg.security.required_caps,
               sizeof(cfg.security.required_caps), "CAP_NET_RAW");
    check(rv_config_validate(&cfg) == 0,
          "validate: old required_caps does not block start-up");
    check(strstr(cfg.security.required_caps, "CAP_NET_ADMIN") != NULL &&
              strstr(cfg.security.required_caps, "CAP_BPF") == NULL,
          "validate: CAP_NET_ADMIN is added, CAP_BPF is not required");

    /* A complete capability list is left untouched. */
    rv_config_defaults(&cfg);
    rv_strlcpy(cfg.security.drop_privileges_to,
               sizeof(cfg.security.drop_privileges_to), "rawveil");
    rv_strlcpy(cfg.security.required_caps,
               sizeof(cfg.security.required_caps),
               "CAP_NET_RAW,CAP_NET_ADMIN");
    check(rv_config_validate(&cfg) == 0 &&
              strcmp(cfg.security.required_caps,
                     "CAP_NET_RAW,CAP_NET_ADMIN") == 0,
          "validate: complete required_caps is unchanged");
    rv_config_free(&cfg);

    return failures == 0 ? 0 : 1;
}
