/* [route.*] parsing and validation: per-domain policy. */
#include "config.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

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

static int load_text(const char *text, rv_config *cfg, int expect_ok)
{
    char path[] = "/tmp/rv_route_XXXXXX";
    int fd = mkstemp(path);
    int rc;

    if (fd < 0) {
        return -1;
    }
    if (write(fd, text, strlen(text)) < 0) {
        close(fd);
        unlink(path);
        return -1;
    }
    close(fd);

    rv_config_defaults(cfg);
    rc = rv_config_load(cfg, path, 1);
    unlink(path);
    if (expect_ok) {
        return rc;
    }
    return rc;
}

static const char *valid_conf =
    "[global]\n"
    "default_profile = m_split\n"
    "\n"
    "[profile.m_split]\n"
    "enabled = true\n"
    "filter_proto = tcp\n"
    "filter_ports = 443\n"
    "filter_l7 = tls\n"
    "strategy = multisplit\n"
    "\n"
    "[profile.m_alt]\n"
    "enabled = true\n"
    "filter_proto = tcp\n"
    "filter_ports = 443\n"
    "filter_l7 = tls\n"
    "strategy = fakedsplit\n"
    "\n"
    "[route.video]\n"
    "sni = googlevideo.com, ytimg.com\n"
    "profile = m_alt\n"
    "\n"
    "[route.discord]\n"
    "sni = discord.com, discord.gg\n"
    "profile = m_split\n";

int main(void)
{
    rv_config cfg;
    int rc;

    rc = load_text(valid_conf, &cfg, 1);
    check(rc == 0, "valid: config loads");
    check(cfg.route_count == 2, "valid: two routes parsed");
    if (cfg.route_count == 2) {
        check(strcmp(cfg.routes[0].name, "video") == 0, "valid: route name");
        check(strcmp(cfg.routes[0].profile, "m_alt") == 0, "valid: route profile");
        check(strstr(cfg.routes[0].sni, "googlevideo.com") != NULL,
              "valid: route sni list");
    }
    check(strcmp(cfg.global.default_profile, "m_split") == 0,
          "valid: default_profile parsed");
    rv_config_free(&cfg);

    rc = load_text("[global]\ndefault_profile = m_split\n"
                   "[profile.m_split]\nenabled = true\n"
                   "filter_proto = tcp\nfilter_ports = 443\n"
                   "filter_l7 = tls\nstrategy = multisplit\n"
                   "[route.a]\nsni = example.com\nprofile = m_split\n"
                   "[route.b]\nsni = EXAMPLE.com\nprofile = m_split\n",
                   &cfg, 0);
    check(rc < 0, "invalid: the same sni routed twice is rejected");
    rv_config_free(&cfg);

    rc = load_text("[profile.m_split]\nenabled = true\n"
                   "filter_proto = tcp\nfilter_ports = 443\n"
                   "filter_l7 = tls\nstrategy = multisplit\n"
                   "[route.a]\nsni = example.com\nprofile = nope\n",
                   &cfg, 0);
    check(rc < 0, "invalid: unknown target profile is rejected");
    rv_config_free(&cfg);

    rc = load_text("[profile.m_split]\nenabled = true\n"
                   "filter_proto = tcp\nfilter_ports = 443\n"
                   "filter_l7 = tls\nstrategy = multisplit\n"
                   "[route.a]\nprofile = m_split\n",
                   &cfg, 0);
    check(rc < 0, "invalid: route without sni is rejected");
    rv_config_free(&cfg);

    /* --- pipelines --------------------------------------------------- */
    rc = load_text("[profile.a]\nenabled = true\nfilter_proto = tcp\n"
                   "filter_ports = 443\nfilter_l7 = tls\n"
                   "strategy = multisplit\n"
                   "[profile.b]\nenabled = true\nfilter_proto = tcp\n"
                   "filter_ports = 443\nfilter_l7 = tls\n"
                   "strategy = fake\nfake_count = 2\n"
                   "[pipeline.web]\nfilter_proto = tcp\n"
                   "filter_ports = 443\nfilter_l7 = tls\n"
                   "step1 = b\nstep2 = a\n", &cfg, 1);
    check(rc == 0, "pipeline: valid config loads");
    rv_config_free(&cfg);

    rc = load_text("[profile.a]\nenabled = true\nfilter_proto = tcp\n"
                   "filter_ports = 443\nfilter_l7 = tls\n"
                   "strategy = multisplit\n"
                   "[pipeline.web]\nfilter_proto = tcp\n"
                   "filter_ports = 443\nfilter_l7 = tls\n"
                   "step1 = nope\n", &cfg, 0);
    check(rc < 0, "pipeline: unknown step profile is rejected");
    rv_config_free(&cfg);

    rc = load_text("[profile.a]\nenabled = true\nfilter_proto = tcp\n"
                   "filter_ports = 443\nfilter_l7 = tls\n"
                   "strategy = multisplit\n"
                   "[pipeline.inner]\nfilter_proto = tcp\n"
                   "filter_ports = 443\nfilter_l7 = tls\nstep1 = a\n"
                   "[pipeline.outer]\nfilter_proto = tcp\n"
                   "filter_ports = 443\nfilter_l7 = tls\n"
                   "step1 = inner\n", &cfg, 0);
    check(rc < 0, "pipeline: nesting is rejected");
    rv_config_free(&cfg);

    printf("%s (%d failure(s))\n", failures == 0 ? "PASS" : "FAIL", failures);
    return failures == 0 ? 0 : 1;
}
