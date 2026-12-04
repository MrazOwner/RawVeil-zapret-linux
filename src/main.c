#include "capture.h"
#include "common.h"
#include "config.h"
#include "daemon.h"
#include "dns.h"
#include "grab.h"
#include "log.h"
#include "netlink.h"
#include "strategies.h"

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <getopt.h>
#include <inttypes.h>
#include <limits.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <time.h>
#include <unistd.h>

/* Zero-config --desync/--args buffer (one args string for the cli_tls profile). */
#define RV_CLI_ARGS_MAX 2048

typedef struct rv_cli {
    int foreground;
    int show_help;
    int show_version;

    const char *config_path;
    int config_set;
    int no_config; /* --no-config / --zero-config: ignore every .conf file */

    const char *interface;
    const char *send_interface;
    uint32_t tx_mark;
    int tx_mark_set;
    int queue_num;
    int queue_num_set;

    const char *doh_mode;
    const char *doh_endpoint;
    const char *doh_bootstrap;
    const char *dns_listen;
    const char *dns_servers;

    /* Zero-config CLI mode: strategy flags collected into one args string. */
    char cli_args[RV_CLI_ARGS_MAX];
    int cli_args_set;
    const char *quic_args;
    int quic_block;
    int quic_block_set;
    const char *dns_mode; /* doh | dot | off */

    const char *profiles[RV_MAX_PROFILE_OVERRIDES];
    int profile_count;

    const char *log_level;
    int log_level_set;
    rv_log_level log_level_value;
    int threads;
    int threads_set;

    const char *pid_file;
    const char *stats_file;
} rv_cli;

static volatile sig_atomic_t g_stop;
static volatile sig_atomic_t g_reload;
static volatile sig_atomic_t g_stats;

static void notify_daemon_ready(int fd, int ok, const char *message);

enum {
    OPT_DOH_MODE = 1000,
    OPT_DOH_ENDPOINT,
    OPT_DOH_BOOTSTRAP,
    OPT_PROFILE,
    OPT_LOG_LEVEL,
    OPT_THREADS,
    OPT_STATS_FILE,
    OPT_SEND_INTERFACE,
    OPT_DNS_LISTEN,
    OPT_DNS_SERVERS,
    OPT_TX_MARK,
    OPT_NO_CONFIG,
    OPT_QUEUE_NUM,
    /* Zero-config strategy flags (collected into the "args" string). */
    OPT_DESYNC,
    OPT_FAKE_COUNT,
    OPT_TTL,
    OPT_TTL_MIN,
    OPT_TTL_MAX,
    OPT_FAKE_SNI,
    OPT_FAKE_SNI_ROTATE,
    OPT_FAKE_BLOB,
    OPT_FAKE_ORDER,
    OPT_FOOLING,
    OPT_SPLIT_POS,
    OPT_SPLIT_REV,
    OPT_SPLITS,
    OPT_SEQOVL,
    OPT_SEQOVL_SNI,
    OPT_SNI_PUSH,
    OPT_REC_SPLIT,
    OPT_PAD,
    OPT_JITTER,
    OPT_POST_HELLO_SPLIT,
    OPT_WSSIZE,
    OPT_WSSIZE_MIN,
    OPT_WSSIZE_MAX,
    OPT_ARGS,
    OPT_QUIC_BLOCK,
    OPT_QUIC_ARGS,
    OPT_DNS_DOH,
    OPT_DNS_DOT,
    OPT_DNS_OFF,
    OPT_QUIC_TTL,
    OPT_FAKE_QUIC_INITIAL,
    OPT_FAKE_QUIC_REPEATS,
    OPT_FAKE_SNI_AUTO,
    OPT_UDP_FAKE_BLOB,
    OPT_UDP_FAKE_LEN,
    OPT_QUIC_CRYPTO_SPLIT,
    OPT_SEQOVL_FAKE
};

static void usage(FILE *out)
{
    fprintf(out,
        "RawVeil %s - DPI circumvention for Linux (nftables + NFQUEUE capture)\n"
        "\n"
        "Usage:\n"
        "  rawveil <command> [options]\n"
        "\n"
        "Commands:\n"
        "  on | start       start the daemon (installs `table inet rawveil`)\n"
        "  off | stop       stop the daemon and remove the nftables table\n"
        "  cleanup          force-stop a stuck instance and remove the table\n"
        "  status           print daemon status and statistics\n"
        "  reload           reload the configuration (SIGHUP)\n"
        "  restart          stop and start again with the same options\n"
        "  grab-hello DOM   capture a TLS ClientHello blob for --fake-blob\n"
        "  --help | -h      this help\n"
        "  --version | -V   version\n"
        "\n"
        "Configuration (on/restart):\n"
        "  --config PATH          configuration file (default: %s)\n"
        "  --conf PATH|default    alias for --config; `agr`/`stealth` presets\n"
        "                         live in /etc/rawveil/*.conf\n"
        "  --no-config            ignore every .conf file: built-in defaults +\n"
        "                         CLI flags only (alias: --zero-config)\n"
        "  --profile P.K=V        override one profile key for this run\n"
        "  --pid-file PATH        pid file\n"
        "  --stats-file PATH      statistics file (also used by `status`)\n"
        "  --log-level LEVEL      debug, info, warn, error\n"
        "\n"
        "Capture and TX:\n"
        "  --interface IFACE      uplink to detect/report (default: auto)\n"
        "  --send-interface IFACE SO_BINDTODEVICE for L3 TX (default: route)\n"
        "  --tx-mark VALUE        SO_MARK for L3 TX; nftables accepts this mark\n"
        "                         before the queue rules (default 0x5256)\n"
        "  --queue-num N          NFQUEUE number for `table inet rawveil`\n"
        "                         (default from [global] queue_num: 200)\n"
        "\n"
        "Zero-config strategy flags (collected into the `cli_tls` profile):\n"
        "  --desync KIND          multisplit|fakedsplit|hostfakesplit|fake|disorder|\n"
        "                         fake_session|quic_crypto|quic_fragment|\n"
        "                         quic_block|fake_quic_initial\n"
        "  --args \"...\"           full hybrid args string (same syntax as\n"
        "                         [profile.*] args, `||` chains included)\n"
        "  --fake-count N         number of fake packets (1..16)\n"
        "  --ttl auto|N           fake TTL (auto = calibrated hop)\n"
        "  --ttl-min N, --ttl-max N   clamp the auto-TTL window\n"
        "  --fake-sni DOMAIN      benign SNI for fakes\n"
        "  --fake-sni-rotate      rotate SNI over the built-in allow-list\n"
        "  --fake-blob PATH       raw TLS ClientHello (see grab-hello)\n"
        "  --fake-order MODE      before|between|after|interleave\n"
        "  --fooling LIST         badsum,md5sig,ts,seq,rst,fin,decoy_syn,urg\n"
        "  --split-pos P          N|middle|midsld|random\n"
        "  --split-rev            emit split segments in reverse order\n"
        "  --splits N             number of segments (2..8)\n"
        "  --seqovl N             sequence overlap for the second segment\n"
        "  --seqovl-sni DOMAIN    poison the overlap with a decoy SNI\n"
        "  --sni-push N           GREASE extensions before the SNI\n"
        "  --rec-split N          split the ClientHello into N TLS records\n"
        "  --pad N                random TLS padding\n"
        "  --jitter US            inter-segment delay in microseconds\n"
        "  --post-hello-split N   split the first N data packets too\n"
        "  --wssize N             TCP window for split segments\n"
        "  --wssize-min N, --wssize-max N   random window inside the range\n"
        "  --seqovl-fake[=N]      fake prefix with seq-N (default 568)\n"
        "  --fake-sni-auto        skip allow-list SNIs that RST/timeout\n"
        "  --fake-quic-repeats N  burst of fake QUIC Initials (default 6)\n"
        "  --quic-crypto-split M  half|sni: split the QUIC CRYPTO frame\n"
        "\n"
        "QUIC and DNS quick flags:\n"
        "  --quic-block           block QUIC so browsers fall back to TCP\n"
        "                         (implicit once strategy flags are present)\n"
        "  --quic-args \"...\"      custom `cli_quic` profile args\n"
        "  --dns-doh, --dns-dot   enable the built-in DNS proxy\n"
        "                         (enabled + intercept_plain + bootstrap)\n"
        "  --dns-off              disable the built-in DNS proxy\n"
        "  --doh-mode MODE        off|system|dot|doh\n"
        "  --doh-endpoint URL     DoH endpoint\n"
        "  --doh-bootstrap LIST   bootstrap resolver IPs\n"
        "  --dns-listen ADDR      local DNS proxy listen address\n"
        "  --dns-servers LIST     DoT servers (ip#hostname,...)\n"
        "\n"
        "Examples:\n"
        "  # one line, no config file at all\n"
        "  sudo rawveil on --no-config --desync=fakedsplit -f 2 --ttl=3 \\\n"
        "       --fake-sni-rotate --fooling=ts --dns-dot\n"
        "\n"
        "  # preset with nftables/NFQUEUE capture, keep the terminal attached\n"
        "  sudo rawveil on --config etc/presets/youtube.conf --foreground\n"
        "\n"
        "  # capture a ClientHello and reuse it as the fake payload\n"
        "  rawveil grab-hello www.wikipedia.org -o /tmp/hello.bin\n"
        "  sudo rawveil on --no-config --desync=fake --fake-blob=/tmp/hello.bin\n"
        "\n"
        "  # stop and clean up\n"
        "  sudo rawveil off\n"
        "  sudo rawveil cleanup\n"
        "\n"
        "Packets are queued by `table inet rawveil` into NFQUEUE and returned with\n"
        "NF_ACCEPT or NF_DROP; replacement segments are sent as raw L3 with\n"
        "SO_MARK 0x5256. Every queue rule uses `bypass` + NFQA_CFG_F_FAIL_OPEN, so a\n"
        "crashed daemon never takes the network down.\n",
        RV_VERSION, RV_DEFAULT_CONFIG);
}

static int parse_threads(const char *text, int *out)
{
    char *end = NULL;
    long value;

    errno = 0;
    value = strtol(text, &end, 10);
    if (errno != 0 || end == text || *end != '\0' ||
        value < 1 || value > RV_MAX_THREADS) {
        return -1;
    }
    *out = (int)value;
    return 0;
}

/*
 * Zero-config strategy flags.  Each entry maps a CLI option to the equivalent
 * hybrid "args" token, so the whole group is parsed by exactly the same code
 * as the config file (config.c: rv_config_expand_args).
 */
typedef struct rv_cli_strategy_flag {
    int opt;
    const char *flag;
    int has_value;
} rv_cli_strategy_flag;

static const rv_cli_strategy_flag g_cli_strategy_flags[] = {
    { OPT_DESYNC, "--desync", 1 },
    { OPT_FAKE_COUNT, "--fake-count", 1 },
    { OPT_TTL, "--ttl", 1 },
    { OPT_TTL_MIN, "--ttl-min", 1 },
    { OPT_TTL_MAX, "--ttl-max", 1 },
    { OPT_FAKE_SNI, "--fake-sni", 1 },
    { OPT_FAKE_SNI_ROTATE, "--fake-sni-rotate", 0 },
    { OPT_FAKE_BLOB, "--fake-blob", 1 },
    { OPT_FAKE_ORDER, "--fake-order", 1 },
    { OPT_FOOLING, "--fooling", 1 },
    { OPT_SPLIT_POS, "--split-pos", 1 },
    { OPT_SPLIT_REV, "--split-rev", 0 },
    { OPT_SPLITS, "--splits", 1 },
    { OPT_SEQOVL, "--seqovl", 1 },
    { OPT_SEQOVL_SNI, "--seqovl-sni", 1 },
    { OPT_SNI_PUSH, "--sni-push", 1 },
    { OPT_REC_SPLIT, "--rec-split", 1 },
    { OPT_PAD, "--pad", 1 },
    { OPT_JITTER, "--jitter", 1 },
    { OPT_POST_HELLO_SPLIT, "--post-hello-split", 1 },
    { OPT_WSSIZE, "--wssize", 1 },
    { OPT_WSSIZE_MIN, "--wssize-min", 1 },
    { OPT_WSSIZE_MAX, "--wssize-max", 1 },
    { OPT_QUIC_TTL, "--quic-ttl", 1 },
    { OPT_FAKE_QUIC_INITIAL, "--fake-quic-initial", 0 },
    { OPT_FAKE_QUIC_REPEATS, "--fake-quic-repeats", 1 },
    { OPT_FAKE_SNI_AUTO, "--fake-sni-auto", 0 },
    { OPT_UDP_FAKE_BLOB, "--udp-fake-blob", 1 },
    { OPT_UDP_FAKE_LEN, "--udp-fake-len", 1 },
    { OPT_QUIC_CRYPTO_SPLIT, "--quic-crypto-split", 1 },
    { 0, NULL, 0 }
};

/* Append one raw token group (flag[=value]) to the cli_tls args string. */
static int cli_add_args(rv_cli *cli, const char *flag, const char *value)
{
    char chunk[RV_CLI_ARGS_MAX];
    size_t used;
    size_t need;
    int n;

    n = value != NULL ? snprintf(chunk, sizeof(chunk), "%s=%s", flag, value)
                      : snprintf(chunk, sizeof(chunk), "%s", flag);
    if (n < 0 || (size_t)n >= sizeof(chunk)) {
        fprintf(stderr, "rawveil: value for %s is too long\n", flag);
        return -1;
    }
    used = strlen(cli->cli_args);
    need = (size_t)n + (used > 0 ? 1u : 0u);
    if (used + need + 1 > sizeof(cli->cli_args)) {
        fprintf(stderr, "rawveil: too many strategy flags (limit %d bytes)\n",
                RV_CLI_ARGS_MAX);
        return -1;
    }
    if (used > 0) {
        strcat(cli->cli_args, " ");
    }
    strcat(cli->cli_args, chunk);
    cli->cli_args_set = 1;
    return 1;
}

/* Returns 1 when text is a plain decimal number (used by "-f N"). */
static int cli_arg_is_number(const char *text)
{
    const char *c = text;

    if (text == NULL || *text == '\0') {
        return 0;
    }
    for (; *c != '\0'; c++) {
        if (*c < '0' || *c > '9') {
            return 0;
        }
    }
    return 1;
}

/* Returns 1 when the option was a strategy flag, 0 when it was not, -1 error. */
static int cli_add_strategy_flag(rv_cli *cli, int opt, const char *value)
{
    size_t i;

    for (i = 0; g_cli_strategy_flags[i].flag != NULL; i++) {
        if (g_cli_strategy_flags[i].opt != opt) {
            continue;
        }
        if (g_cli_strategy_flags[i].has_value &&
            (value == NULL || *value == '\0')) {
            fprintf(stderr, "rawveil: %s requires a value\n",
                    g_cli_strategy_flags[i].flag);
            return -1;
        }
        return cli_add_args(cli, g_cli_strategy_flags[i].flag,
                            g_cli_strategy_flags[i].has_value ? value : NULL);
    }
    return 0;
}

static int parse_cli(int argc, char **argv, rv_cli *cli)
{
    static const struct option options[] = {
        {"config", required_argument, NULL, 'c'},
        {"conf", required_argument, NULL, 'c'},
        {"interface", required_argument, NULL, 'i'},
        {"send-interface", required_argument, NULL, OPT_SEND_INTERFACE},
        {"tx-mark", required_argument, NULL, OPT_TX_MARK},
        {"foreground", no_argument, NULL, 'f'},
        {"pid-file", required_argument, NULL, 'p'},
        {"help", no_argument, NULL, 'h'},
        {"version", no_argument, NULL, 'V'},
        {"doh-mode", required_argument, NULL, OPT_DOH_MODE},
        {"doh-endpoint", required_argument, NULL, OPT_DOH_ENDPOINT},
        {"doh-bootstrap", required_argument, NULL, OPT_DOH_BOOTSTRAP},
        {"dns-listen", required_argument, NULL, OPT_DNS_LISTEN},
        {"dns-servers", required_argument, NULL, OPT_DNS_SERVERS},
        {"profile", required_argument, NULL, OPT_PROFILE},
        {"log-level", required_argument, NULL, OPT_LOG_LEVEL},
        {"threads", required_argument, NULL, OPT_THREADS},
        {"stats-file", required_argument, NULL, OPT_STATS_FILE},
        {"queue-num", required_argument, NULL, OPT_QUEUE_NUM},
        {"no-config", no_argument, NULL, OPT_NO_CONFIG},
        {"zero-config", no_argument, NULL, OPT_NO_CONFIG},
        {"desync", required_argument, NULL, OPT_DESYNC},
        {"args", required_argument, NULL, OPT_ARGS},
        {"fake-count", required_argument, NULL, OPT_FAKE_COUNT},
        {"ttl", required_argument, NULL, OPT_TTL},
        {"ttl-min", required_argument, NULL, OPT_TTL_MIN},
        {"ttl-max", required_argument, NULL, OPT_TTL_MAX},
        {"fake-sni", required_argument, NULL, OPT_FAKE_SNI},
        {"fake-sni-rotate", no_argument, NULL, OPT_FAKE_SNI_ROTATE},
        {"fake-blob", required_argument, NULL, OPT_FAKE_BLOB},
        {"fake-order", required_argument, NULL, OPT_FAKE_ORDER},
        {"fooling", required_argument, NULL, OPT_FOOLING},
        {"split-pos", required_argument, NULL, OPT_SPLIT_POS},
        {"split-rev", no_argument, NULL, OPT_SPLIT_REV},
        {"splits", required_argument, NULL, OPT_SPLITS},
        {"seqovl", required_argument, NULL, OPT_SEQOVL},
        {"seqovl-sni", required_argument, NULL, OPT_SEQOVL_SNI},
        {"sni-push", required_argument, NULL, OPT_SNI_PUSH},
        {"rec-split", required_argument, NULL, OPT_REC_SPLIT},
        {"pad", required_argument, NULL, OPT_PAD},
        {"jitter", required_argument, NULL, OPT_JITTER},
        {"post-hello-split", required_argument, NULL, OPT_POST_HELLO_SPLIT},
        {"wssize", required_argument, NULL, OPT_WSSIZE},
        {"wssize-min", required_argument, NULL, OPT_WSSIZE_MIN},
        {"wssize-max", required_argument, NULL, OPT_WSSIZE_MAX},
        {"quic-block", no_argument, NULL, OPT_QUIC_BLOCK},
        {"quic-ttl", required_argument, NULL, OPT_QUIC_TTL},
        {"fake-quic-initial", no_argument, NULL, OPT_FAKE_QUIC_INITIAL},
        {"fake-quic-repeats", required_argument, NULL, OPT_FAKE_QUIC_REPEATS},
        {"fake-sni-auto", no_argument, NULL, OPT_FAKE_SNI_AUTO},
        {"udp-fake-blob", required_argument, NULL, OPT_UDP_FAKE_BLOB},
        {"udp-fake-len", required_argument, NULL, OPT_UDP_FAKE_LEN},
        {"quic-crypto-split", required_argument, NULL, OPT_QUIC_CRYPTO_SPLIT},
        {"seqovl-fake", optional_argument, NULL, OPT_SEQOVL_FAKE},
        {"quic-args", required_argument, NULL, OPT_QUIC_ARGS},
        {"dns-doh", no_argument, NULL, OPT_DNS_DOH},
        {"dns-dot", no_argument, NULL, OPT_DNS_DOT},
        {"dns-off", no_argument, NULL, OPT_DNS_OFF},
        {NULL, 0, NULL, 0}
    };
    int c;

    memset(cli, 0, sizeof(*cli));
    /* QUIC is blocked by default in CLI mode so browsers fall back to TCP. */
    cli->quic_block = 1;
    opterr = 0;
    optind = 1;

    while ((c = getopt_long(argc, argv, ":c:i:f::p:hV", options, NULL)) != -1) {
        int strategy = cli_add_strategy_flag(cli, c, optarg);

        if (strategy != 0) {
            if (strategy < 0) {
                return -1;
            }
            continue;
        }
        switch (c) {
        case 'c':
            cli->config_path = optarg;
            cli->config_set = 1;
            break;
        case 'i':
            cli->interface = optarg;
            break;
        case OPT_SEND_INTERFACE:
            cli->send_interface = optarg;
            break;
        case 'f':
            /*
             * `-f` is --foreground, but zapret users expect `-f N` to mean
             * "N fake packets".  Both spellings work: a numeric optarg
             * (-f5) or a numeric next argument (-f 5) selects fake_count,
             * anything else keeps the historical --foreground meaning.
             */
            if (optarg != NULL) {
                if (cli_add_args(cli, "--fake-count", optarg) < 0) {
                    return -1;
                }
            } else if (optind < argc && cli_arg_is_number(argv[optind])) {
                if (cli_add_args(cli, "--fake-count", argv[optind]) < 0) {
                    return -1;
                }
                optind++;
            } else {
                cli->foreground = 1;
            }
            break;
        case 'p':
            cli->pid_file = optarg;
            break;
        case 'h':
            cli->show_help = 1;
            return 0;
        case 'V':
            cli->show_version = 1;
            return 0;
        case OPT_TX_MARK: {
            char *end = NULL;
            unsigned long value;

            errno = 0;
            value = strtoul(optarg, &end, 0);
            if (errno != 0 || end == optarg || *end != '\0' ||
                value == 0 || value > UINT32_MAX) {
                fprintf(stderr, "rawveil: invalid --tx-mark '%s'\n", optarg);
                return -1;
            }
            cli->tx_mark = (uint32_t)value;
            cli->tx_mark_set = 1;
            break;
        }
        case OPT_DOH_MODE:
            cli->doh_mode = optarg;
            break;
        case OPT_DOH_ENDPOINT:
            cli->doh_endpoint = optarg;
            break;
        case OPT_DOH_BOOTSTRAP:
            cli->doh_bootstrap = optarg;
            break;
        case OPT_DNS_LISTEN:
            cli->dns_listen = optarg;
            break;
        case OPT_DNS_SERVERS:
            cli->dns_servers = optarg;
            break;
        case OPT_PROFILE:
            if (cli->profile_count >= RV_MAX_PROFILE_OVERRIDES) {
                fprintf(stderr, "rawveil: too many --profile options\n");
                return -1;
            }
            cli->profiles[cli->profile_count++] = optarg;
            break;
        case OPT_LOG_LEVEL:
            if (rv_log_level_parse(optarg, &cli->log_level_value) < 0) {
                fprintf(stderr, "rawveil: invalid --log-level '%s'\n", optarg);
                return -1;
            }
            cli->log_level = optarg;
            cli->log_level_set = 1;
            break;
        case OPT_THREADS:
            if (parse_threads(optarg, &cli->threads) < 0) {
                fprintf(stderr, "rawveil: invalid --threads '%s' "
                        "(expected 1..%d)\n", optarg, RV_MAX_THREADS);
                return -1;
            }
            cli->threads_set = 1;
            break;
        case OPT_STATS_FILE:
            cli->stats_file = optarg;
            break;
        case OPT_QUEUE_NUM: {
            char *end = NULL;
            long value;

            errno = 0;
            value = strtol(optarg, &end, 10);
            if (errno != 0 || end == optarg || *end != '\0' ||
                value < 1 || value > 65535) {
                fprintf(stderr, "rawveil: invalid --queue-num '%s' "
                        "(expected 1..65535)\n", optarg);
                return -1;
            }
            cli->queue_num = (int)value;
            cli->queue_num_set = 1;
            break;
        }
        case OPT_NO_CONFIG:
            cli->no_config = 1;
            break;
        case OPT_ARGS:
            /* Raw hybrid args string for the cli_tls profile. */
            if (cli_add_args(cli, optarg, NULL) < 0) {
                return -1;
            }
            break;
        case OPT_SEQOVL_FAKE:
            if (optarg != NULL) {
                if (cli_add_args(cli, "--seqovl-fake", optarg) < 0) {
                    return -1;
                }
            } else if (cli_add_args(cli, "--seqovl-fake", NULL) < 0) {
                return -1;
            }
            break;
        case OPT_QUIC_BLOCK:
            cli->quic_block = 1;
            cli->quic_block_set = 1;
            break;
        case OPT_QUIC_ARGS:
            if (optarg == NULL || *optarg == '\0') {
                fprintf(stderr, "rawveil: --quic-args requires a value\n");
                return -1;
            }
            cli->quic_args = optarg;
            break;
        case OPT_DNS_DOH:
            cli->dns_mode = "doh";
            break;
        case OPT_DNS_DOT:
            cli->dns_mode = "dot";
            break;
        case OPT_DNS_OFF:
            cli->dns_mode = "off";
            break;
        case ':':
            fprintf(stderr, "rawveil: option requires an argument: %s\n",
                    argv[optind - 1]);
            return -1;
        case '?':
        default:
            fprintf(stderr, "rawveil: unknown option: %s\n",
                    argv[optind - 1]);
            return -1;
        }
    }

    if (optind < argc) {
        fprintf(stderr, "rawveil: unexpected argument '%s'\n", argv[optind]);
        return -1;
    }
    return 0;
}

static int copy_cli_string(char *dst, size_t dstsz, const char *value,
                           const char *option)
{
    if (strlen(value) >= dstsz) {
        fprintf(stderr, "rawveil: value for %s is too long\n", option);
        return -1;
    }
    rv_strlcpy(dst, dstsz, value);
    return 0;
}

static int apply_cli(rv_config *cfg, const rv_cli *cli)
{
    int i;

    if (cli->interface != NULL &&
        copy_cli_string(cfg->global.interface,
                        sizeof(cfg->global.interface), cli->interface,
                        "--interface") < 0) {
        return -1;
    }
    if (cli->send_interface != NULL &&
        copy_cli_string(cfg->global.send_interface,
                        sizeof(cfg->global.send_interface),
                        cli->send_interface, "--send-interface") < 0) {
        return -1;
    }
    if (cli->tx_mark_set) {
        cfg->global.tx_mark = cli->tx_mark;
    }
    if (cli->doh_mode != NULL &&
        copy_cli_string(cfg->doh.mode,
                        sizeof(cfg->doh.mode), cli->doh_mode,
                        "--doh-mode") < 0) {
        return -1;
    }
    if (cli->doh_mode != NULL) {
        if (strcasecmp(cli->doh_mode, "off") == 0 ||
            strcasecmp(cli->doh_mode, "system") == 0) {
            cfg->doh.enabled = strcasecmp(cli->doh_mode, "system") == 0;
        } else {
            cfg->doh.enabled = 1;
        }
    }
    if (cli->queue_num_set) {
        cfg->global.queue_num = cli->queue_num;
    }
    if (cli->dns_listen != NULL &&
        copy_cli_string(cfg->doh.listen, sizeof(cfg->doh.listen),
                        cli->dns_listen, "--dns-listen") < 0) {
        return -1;
    }
    if (cli->dns_servers != NULL &&
        copy_cli_string(cfg->doh.servers, sizeof(cfg->doh.servers),
                        cli->dns_servers, "--dns-servers") < 0) {
        return -1;
    }
    if (cli->doh_endpoint != NULL &&
        copy_cli_string(cfg->doh.endpoint,
                        sizeof(cfg->doh.endpoint), cli->doh_endpoint,
                        "--doh-endpoint") < 0) {
        return -1;
    }
    if (cli->doh_bootstrap != NULL &&
        copy_cli_string(cfg->doh.bootstrap_ips,
                        sizeof(cfg->doh.bootstrap_ips), cli->doh_bootstrap,
                        "--doh-bootstrap") < 0) {
        return -1;
    }
    if (cli->threads_set) {
        LOG_WARN("--threads is obsolete and ignored");
    }
    if (cli->log_level_set) {
        cfg->global.log_level = cli->log_level_value;
    }
    if (cli->pid_file != NULL &&
        copy_cli_string(cfg->global.pid_file,
                        sizeof(cfg->global.pid_file), cli->pid_file,
                        "--pid-file") < 0) {
        return -1;
    }
    if (cli->stats_file != NULL &&
        copy_cli_string(cfg->global.stats_file,
                        sizeof(cfg->global.stats_file), cli->stats_file,
                        "--stats-file") < 0) {
        return -1;
    }

    /*
     * Zero-config CLI mode.  All --desync, --fake-... and --split-... flags
     * were collected into one hybrid "args" string; build the cli_tls and
     * cli_quic profiles from it (works with or without a config file).
     * --quic-block is implicit once strategy flags are present so browsers
     * fall back to TCP without extra typing.
     */
    if (rv_config_apply_dns_mode(cfg, cli->dns_mode) < 0) {
        return -1;
    }
    if (rv_config_cli_profiles(cfg,
                               cli->cli_args_set ? cli->cli_args : NULL,
                               cli->quic_args,
                               (cli->cli_args_set || cli->quic_block_set) &&
                                   cli->quic_block) < 0) {
        fprintf(stderr, "rawveil: invalid strategy flags\n");
        return -1;
    }

    for (i = 0; i < cli->profile_count; i++) {
        if (rv_config_apply_profile_override(cfg, cli->profiles[i]) < 0) {
            fprintf(stderr, "rawveil: invalid --profile '%s' "
                    "(expected profile.key=value)\n", cli->profiles[i]);
            return -1;
        }
    }
    /* --profile name.args="..." arrives after rv_config_load(), so run the
     * hybrid expansion once more (it is a no-op for already expanded args). */
    if (rv_config_expand_args(cfg, "<cli overrides>") < 0) {
        return -1;
    }
    return 0;
}

static char g_startup_dir[RV_MAX_PATH];

#define RV_RUNTIME_IFACE_FILE "/run/rawveil.interface"
#define RV_RUNTIME_PID_FILE "/run/rawveil.pidfile"

static void save_runtime_interface(const char *ifname)
{
    FILE *fp;

    if (ifname == NULL || *ifname == '\0') {
        return;
    }
    fp = fopen(RV_RUNTIME_IFACE_FILE, "w");
    if (fp == NULL) {
        LOG_WARN("cannot write runtime interface file %s: %s",
                 RV_RUNTIME_IFACE_FILE, strerror(errno));
        return;
    }
    if (fprintf(fp, "%s\n", ifname) < 0) {
        LOG_WARN("cannot write runtime interface file %s", 
                 RV_RUNTIME_IFACE_FILE);
    }
    fclose(fp);
}

static int load_runtime_interface(char *ifname, size_t ifname_len)
{
    FILE *fp;
    char line[RV_IFNAMSIZ];

    if (ifname == NULL || ifname_len == 0) {
        return -1;
    }
    ifname[0] = '\0';
    fp = fopen(RV_RUNTIME_IFACE_FILE, "r");
    if (fp == NULL) {
        return -1;
    }
    if (fgets(line, sizeof(line), fp) == NULL) {
        fclose(fp);
        return -1;
    }
    fclose(fp);
    rv_trim(line);
    if (line[0] == '\0' || strlen(line) >= ifname_len) {
        return -1;
    }
    rv_strlcpy(ifname, ifname_len, line);
    return 0;
}

static void remove_runtime_interface(void)
{
    if (unlink(RV_RUNTIME_IFACE_FILE) < 0 && errno != ENOENT) {
        LOG_DEBUG("cannot remove runtime interface file %s: %s",
                  RV_RUNTIME_IFACE_FILE, strerror(errno));
    }
}

static void save_runtime_pidfile(const char *path)
{
    FILE *fp;

    if (path == NULL || *path == '\0') {
        return;
    }
    fp = fopen(RV_RUNTIME_PID_FILE, "w");
    if (fp == NULL) {
        return;
    }
    (void)fprintf(fp, "%s\n", path);
    fclose(fp);
}

static int load_runtime_pidfile(char *path, size_t path_len)
{
    FILE *fp;
    char line[RV_MAX_PATH];

    if (path == NULL || path_len == 0) {
        return -1;
    }
    path[0] = '\0';
    fp = fopen(RV_RUNTIME_PID_FILE, "r");
    if (fp == NULL) {
        return -1;
    }
    if (fgets(line, sizeof(line), fp) == NULL) {
        fclose(fp);
        return -1;
    }
    fclose(fp);
    rv_trim(line);
    if (line[0] == '\0' || strlen(line) >= path_len) {
        return -1;
    }
    rv_strlcpy(path, path_len, line);
    return 0;
}

static void remove_runtime_pidfile(void)
{
    (void)unlink(RV_RUNTIME_PID_FILE);
}

static const char *effective_pid_file(const char *requested,
                                      char *storage, size_t storage_len)
{
    char runtime[RV_MAX_PATH];

    if (requested != NULL && access(requested, F_OK) == 0) {
        return requested;
    }
    if (requested != NULL &&
        strcmp(requested, RV_DEFAULT_PID_FILE) != 0) {
        return requested;
    }
    if (load_runtime_pidfile(runtime, sizeof(runtime)) == 0) {
        rv_strlcpy(storage, storage_len, runtime);
        return storage;
    }
    return requested;
}

static int valid_interface_name(const char *ifname)
{
    size_t i;

    if (ifname == NULL || *ifname == '\0' || strlen(ifname) >= RV_IFNAMSIZ) {
        return 0;
    }
    for (i = 0; ifname[i] != '\0'; i++) {
        unsigned char c = (unsigned char)ifname[i];

        if (!isalnum(c) && c != '_' && c != '-' && c != '.' && c != ':') {
            return 0;
        }
    }
    return 1;
}

static int resolve_stop_interface(char *ifname, size_t ifname_len,
                                  const char *override)
{
    if (override != NULL && *override != '\0') {
        if (!valid_interface_name(override)) {
            return -1;
        }
        rv_strlcpy(ifname, ifname_len, override);
        return 0;
    }
    return load_runtime_interface(ifname, ifname_len);
}

static int resolve_path(const char *path, char *out, size_t outsz)
{
    int len;

    if (path == NULL || *path == '\0') {
        out[0] = '\0';
        return 0;
    }
    if (path[0] == '/') {
        if (strlen(path) >= outsz) {
            return -1;
        }
        rv_strlcpy(out, outsz, path);
        return 0;
    }
    len = snprintf(out, outsz, "%s/%s", g_startup_dir, path);
    if (len < 0 || (size_t)len >= outsz) {
        return -1;
    }
    return 0;
}

static void config_directory(const char *config_path, char *out, size_t outsz)
{
    const char *slash = strrchr(config_path, '/');

    if (slash == NULL) {
        rv_strlcpy(out, outsz, g_startup_dir);
        return;
    }
    if (slash == config_path) {
        rv_strlcpy(out, outsz, "/");
        return;
    }
    if ((size_t)(slash - config_path) >= outsz) {
        rv_strlcpy(out, outsz, g_startup_dir);
        return;
    }
    memcpy(out, config_path, (size_t)(slash - config_path));
    out[slash - config_path] = '\0';
}

static int resolve_config_paths(rv_config *cfg)
{
    char tmp[RV_MAX_PATH];

    if (resolve_path(cfg->global.pid_file, tmp, sizeof(tmp)) < 0) {
        return -1;
    }
    rv_strlcpy(cfg->global.pid_file, sizeof(cfg->global.pid_file), tmp);
    if (resolve_path(cfg->global.stats_file, tmp, sizeof(tmp)) < 0) {
        return -1;
    }
    rv_strlcpy(cfg->global.stats_file, sizeof(cfg->global.stats_file), tmp);
    return 0;
}

static int load_config_file(rv_config *cfg, const char *path, int required)
{
    int rc;

    rv_config_defaults(cfg);
    rc = rv_config_load(cfg, path, required);
    if (rc == 1) {
        LOG_INFO("config '%s' not found; using built-in defaults", path);
        return 0;
    }
    if (rc < 0) {
        rv_config_free(cfg);
        return -1;
    }
    LOG_INFO("loaded configuration from %s", path);
    return 0;
}

static void log_startup_summary(const rv_config *cfg, int foreground)
{
    LOG_INFO("RawVeil %s starting (%s mode)", RV_VERSION,
             foreground ? "foreground" : "daemon");
    LOG_INFO("capture: interface=%s tx_interface=%s tx_mark=0x%x "
             "auto_ttl=%d log_level=%s",
             cfg->global.interface,
             cfg->global.send_interface[0] != '\0'
                 ? cfg->global.send_interface : "(route)",
             cfg->global.tx_mark, cfg->global.auto_ttl,
             rv_log_level_name(cfg->global.log_level));
    LOG_INFO("dns: enabled=%d mode=%s listen=%s servers=%s strict=%d",
             cfg->doh.enabled, cfg->doh.mode, cfg->doh.listen,
             cfg->doh.servers, cfg->doh.strict);
    LOG_INFO("strategies: L3 raw TX/sendmmsg enabled (mark=0x%x)",
             cfg->global.tx_mark);
}

static void signal_handler(int signo)
{
    if (signo == SIGTERM || signo == SIGINT) {
        g_stop = 1;
    } else if (signo == SIGHUP) {
        g_reload = 1;
    } else if (signo == SIGUSR1) {
        g_stats = 1;
    }
}

/*
 * Shutdown watchdog: if any cleanup step blocks (netlink ack, stuck nft,
 * a thread that never wakes), the process still exits within a few seconds
 * instead of hanging in the background after Ctrl+C.
 */
static void shutdown_watchdog(int signo)
{
    (void)signo;
    _exit(1);
}

static void arm_shutdown_watchdog(void)
{
    struct sigaction sa;

    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = shutdown_watchdog;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = 0;
    if (sigaction(SIGALRM, &sa, NULL) == 0) {
        alarm(5);
    }
}

static void disarm_shutdown_watchdog(void)
{
    alarm(0);
}

static int install_signal_handlers(void)
{
    struct sigaction sa;

    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = signal_handler;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = 0;

    if (sigaction(SIGTERM, &sa, NULL) < 0 ||
        sigaction(SIGINT, &sa, NULL) < 0 ||
        sigaction(SIGHUP, &sa, NULL) < 0 ||
        sigaction(SIGUSR1, &sa, NULL) < 0) {
        return -1;
    }
    if (signal(SIGPIPE, SIG_IGN) == SIG_ERR) {
        return -1;
    }
    return 0;
}

static void write_stats(const rv_config *cfg, const rv_capture *cap,
                        rv_engine *engine,
                        time_t started, const char *reason)
{
    rv_capture_stats st;
    rv_engine_stats est;
    FILE *fp;
    int fd;
    char timestamp[64];
    time_t now = time(NULL);
    struct tm tm_now;
    int failed = 0;

    rv_capture_get_stats(cap, &st);
    rv_engine_get_stats(engine, &est);
    timestamp[0] = '\0';
    if (localtime_r(&now, &tm_now) != NULL) {
        (void)strftime(timestamp, sizeof(timestamp),
                       "%Y-%m-%dT%H:%M:%S", &tm_now);
    }

    fd = open(cfg->global.stats_file,
              O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC | O_NOFOLLOW, 0644);
    if (fd < 0) {
        LOG_WARN("cannot write statistics to '%s': %s",
                 cfg->global.stats_file, strerror(errno));
        return;
    }
    fp = fdopen(fd, "w");
    if (fp == NULL) {
        LOG_WARN("cannot open statistics stream for '%s': %s",
                 cfg->global.stats_file, strerror(errno));
        close(fd);
        return;
    }

    if (fprintf(fp, "rawveil_version=%s\n", RV_VERSION) < 0 ||
        fprintf(fp, "pid=%ld\n", (long)getpid()) < 0 ||
        fprintf(fp, "timestamp=%s\n", timestamp) < 0 ||
        fprintf(fp, "uptime_seconds=%lld\n",
                (long long)(now - started)) < 0 ||
        fprintf(fp, "reason=%s\n", reason) < 0 ||
        fprintf(fp, "interface=%s\n",
                rv_capture_interface(cap)) < 0 ||
        fprintf(fp, "send_interface=%s\n",
                cfg->global.send_interface[0] != '\0'
                    ? cfg->global.send_interface : "(route)") < 0 ||
        fprintf(fp, "tx_mark=0x%x\n", cfg->global.tx_mark) < 0 ||
        fprintf(fp, "queue_num=%d\n", cfg->global.queue_num) < 0 ||
        fprintf(fp, "auto_ttl=%d\n", cfg->global.auto_ttl) < 0 ||
        fprintf(fp, "auto_ttl_hop=%u\n",
                rv_engine_auto_ttl(engine)) < 0 ||
        fprintf(fp, "rx_events=%" PRIu64 "\n", st.rx_events) < 0 ||
        fprintf(fp, "rx_rst=%" PRIu64 "\n", st.rx_rst) < 0 ||
        fprintf(fp, "rx_server_hello=%" PRIu64 "\n",
                st.rx_server_hello) < 0 ||
        fprintf(fp, "rx_icmp_time_exceeded=%" PRIu64 "\n",
                st.rx_icmp_time_exceeded) < 0 ||
        fprintf(fp, "incoming=%" PRIu64 "\n", st.incoming) < 0 ||
        fprintf(fp, "queue_dropped=%" PRIu64 "\n", st.verdict_drop) < 0 ||
        fprintf(fp, "queue_accepted=%" PRIu64 "\n", st.verdict_accept) < 0 ||
        fprintf(fp, "queue_verdict_errors=%" PRIu64 "\n",
                st.verdict_errors) < 0 ||
        fprintf(fp, "queue_batch_errors=%" PRIu64 "\n",
                st.nfq_batch_errors) < 0 ||
        fprintf(fp, "queue_enobufs=%" PRIu64 "\n", st.rx_enobufs) < 0 ||
        fprintf(fp, "queue_no_packet_id=%" PRIu64 "\n",
                st.no_packet_id) < 0 ||
        fprintf(fp, "flow_bypass_updates=%" PRIu64 "\n",
                st.flow_bypass_updates) < 0 ||
        fprintf(fp, "flow_expired=%" PRIu64 "\n", st.flow_expired) < 0 ||
        fprintf(fp, "dns_events=%" PRIu64 "\n", st.dns_events) < 0 ||
        fprintf(fp, "frames_seen=%" PRIu64 "\n", st.frames_seen) < 0 ||
        fprintf(fp, "outgoing=%" PRIu64 "\n", st.outgoing) < 0 ||
        fprintf(fp, "ipv4=%" PRIu64 "\n", st.ipv4) < 0 ||
        fprintf(fp, "ipv6=%" PRIu64 "\n", st.ipv6) < 0 ||
        fprintf(fp, "tcp=%" PRIu64 "\n", st.tcp) < 0 ||
        fprintf(fp, "udp=%" PRIu64 "\n", st.udp) < 0 ||
        fprintf(fp, "other_l4=%" PRIu64 "\n", st.other_l4) < 0 ||
        fprintf(fp, "strategy_matched=%" PRIu64 "\n",
                est.matched_packets) < 0 ||
        fprintf(fp, "strategy_applied=%" PRIu64 "\n",
                est.strategy_packets) < 0 ||
        fprintf(fp, "strategy_injected_frames=%" PRIu64 "\n",
                est.injected_frames) < 0 ||
        fprintf(fp, "strategy_resent_frames=%" PRIu64 "\n",
                est.resent_frames) < 0 ||
        fprintf(fp, "strategy_send_errors=%" PRIu64 "\n",
                est.send_errors) < 0 ||
        fprintf(fp, "strategy_skipped_truncated=%" PRIu64 "\n",
                est.skipped_truncated) < 0 ||
        fprintf(fp, "strategy_passthrough_frames=%" PRIu64 "\n",
                est.passthrough_frames) < 0 ||
        fprintf(fp, "strategy_dropped_packets=%" PRIu64 "\n",
                est.dropped_packets) < 0 ||
        fprintf(fp, "strategy_fragmented_packets=%" PRIu64 "\n",
                est.fragmented_packets) < 0 ||
        fprintf(fp, "policy_stage_advances=%" PRIu64 "\n",
                est.stage_advances) < 0 ||
        fprintf(fp, "policy_stage_timeouts=%" PRIu64 "\n",
                est.stage_timeouts) < 0 ||
        fprintf(fp, "policy_stage_blocks=%" PRIu64 "\n",
                est.stage_blocks) < 0 ||
        fprintf(fp, "policy_flow_bypasses=%" PRIu64 "\n",
                est.flow_bypasses) < 0 ||
        fprintf(fp, "policy_verified_flows=%" PRIu64 "\n",
                est.verified_flows) < 0 ||
        fprintf(fp, "policy_blocked_packets=%" PRIu64 "\n",
                est.blocked_packets) < 0 ||
        fprintf(fp, "policy_resplit_capped=%" PRIu64 "\n",
                est.resplit_capped) < 0 ||
        fprintf(fp, "tracker_entries=%zu\n",
                rv_engine_tracker_count(engine)) < 0 ||
        fprintf(fp, "read_errors=%" PRIu64 "\n", st.read_errors) < 0 ||
        fprintf(fp, "parse_errors=%" PRIu64 "\n", st.parse_errors) < 0 ||
        fprintf(fp, "truncated=%" PRIu64 "\n", st.truncated) < 0) {
        failed = 1;
    }
    if (!failed) {
        rv_profile_stats_row rows[RV_MAX_PROFILES];
        size_t row_count = rv_engine_profile_stats(engine, rows,
                                                   RV_MAX_PROFILES);
        size_t i;

        for (i = 0; i < row_count; i++) {
            if (fprintf(fp,
                        "profile.%s stage=%d attempts=%" PRIu64
                        " success=%" PRIu64 " rst=%" PRIu64
                        " timeout=%" PRIu64 "\n",
                        rows[i].name, rows[i].stage, rows[i].attempts,
                        rows[i].successes, rows[i].rsts,
                        rows[i].timeouts) < 0) {
                failed = 1;
                break;
            }
        }
    }
    if (fclose(fp) != 0) {
        failed = 1;
    }
    if (failed) {
        LOG_WARN("failed to write complete statistics to '%s'",
                 cfg->global.stats_file);
        return;
    }

    LOG_INFO("statistics (%s): outgoing=%" PRIu64 " tcp=%" PRIu64
             " udp=%" PRIu64 " parse_errors=%" PRIu64
             " stage_advances=%" PRIu64 " stage_timeouts=%" PRIu64
             " bypasses=%" PRIu64 " blocked=%" PRIu64,
             reason, st.outgoing, st.tcp, st.udp, st.parse_errors,
             est.stage_advances, est.stage_timeouts, est.flow_bypasses,
             est.blocked_packets);
}

static void reload_config(rv_config *cfg, const rv_cli *cli,
                          rv_engine *engine, const char *path, int required)
{
    rv_config new_cfg;
    char err[256];
    int rc;

    rv_config_defaults(&new_cfg);
    if (cli->no_config) {
        /* --no-config: rebuild from defaults + CLI flags, read nothing. */
        if (apply_cli(&new_cfg, cli) < 0 ||
            resolve_config_paths(&new_cfg) < 0 ||
            rv_config_validate(&new_cfg) < 0) {
            LOG_ERROR("reload failed validation; keeping the current "
                      "configuration");
            rv_config_free(&new_cfg);
            return;
        }
        rv_log_set_level(new_cfg.global.log_level);
        rv_config_free(cfg);
        *cfg = new_cfg;
        if (engine != NULL) {
            err[0] = '\0';
            if (rv_engine_reload(engine, cfg, err, sizeof(err)) < 0) {
                LOG_ERROR("strategy reload failed, keeping old profiles: %s",
                          err);
            }
        }
        LOG_INFO("configuration rebuilt from CLI flags (--no-config)");
        return;
    }
    rc = rv_config_load(&new_cfg, path, required);
    if (rc == 1) {
        LOG_WARN("config '%s' disappeared; keeping the current "
                 "configuration", path);
        rv_config_free(&new_cfg);
        return;
    }
    if (rc < 0) {
        LOG_ERROR("reload failed; keeping the current configuration");
        rv_config_free(&new_cfg);
        return;
    }
    if (apply_cli(&new_cfg, cli) < 0 ||
        resolve_config_paths(&new_cfg) < 0 ||
        rv_config_validate(&new_cfg) < 0) {
        LOG_ERROR("reload failed validation; keeping the current "
                  "configuration");
        rv_config_free(&new_cfg);
        return;
    }

    if (strcmp(new_cfg.global.interface, cfg->global.interface) != 0 ||
        strcmp(new_cfg.global.send_interface,
               cfg->global.send_interface) != 0 ||
        new_cfg.global.tx_mark != cfg->global.tx_mark) {
        LOG_WARN("interface/send_interface/tx_mark change requires a "
                 "restart; keeping '%s' -> '%s', mark=0x%x",
                 cfg->global.interface,
                 cfg->global.send_interface[0] != '\0'
                     ? cfg->global.send_interface : cfg->global.interface,
                 cfg->global.tx_mark);
        LOG_WARN("reload aborted");
        rv_config_free(&new_cfg);
        return;
    }
    if (strcmp(new_cfg.global.pid_file, cfg->global.pid_file) != 0) {
        LOG_WARN("pid_file change requires a restart; keeping '%s'",
                 cfg->global.pid_file);
        rv_strlcpy(new_cfg.global.pid_file,
                   sizeof(new_cfg.global.pid_file), cfg->global.pid_file);
    }
    if (strcmp(new_cfg.global.stats_file, cfg->global.stats_file) != 0) {
        LOG_WARN("stats_file change requires a restart; keeping '%s'",
                 cfg->global.stats_file);
        rv_strlcpy(new_cfg.global.stats_file,
                   sizeof(new_cfg.global.stats_file),
                   cfg->global.stats_file);
    }

    rv_log_set_level(new_cfg.global.log_level);
    rv_config_free(cfg);
    *cfg = new_cfg;
    if (engine != NULL) {
        err[0] = '\0';
        if (rv_engine_reload(engine, cfg, err, sizeof(err)) < 0) {
            LOG_ERROR("strategy reload failed, keeping old profiles: %s",
                      err);
        }
    }
    LOG_INFO("configuration reloaded from %s", path);
}

static void run_loop(rv_config *cfg, const rv_cli *cli, rv_capture *cap,
                     rv_engine *engine,
                     const char *config_path, int config_required,
                     time_t started)
{
    time_t last_expire = time(NULL);
    time_t last_diag = time(NULL);

    while (!g_stop) {
        if (g_reload) {
            g_reload = 0;
            reload_config(cfg, cli, engine, config_path, config_required);
        }
        if (g_stats) {
            g_stats = 0;
            write_stats(cfg, cap, engine, started, "signal");
        }
        if (engine != NULL) {
            time_t now = time(NULL);

            if (now - last_expire >= 30) {
                rv_engine_expire(engine, now);
                last_expire = now;
            }
            /*
             * Periodic self-diagnostic: the numbers that grow over time tell
             * whether the daemon is degrading (flow table saturation, timer
             * scanning, kernel drops) long before it becomes visible to the
             * user.
             */
            if (now - last_diag >= 60) {
                rv_engine_stats es;
                rv_capture_stats cs;

                rv_engine_get_stats(engine, &es);
                rv_capture_get_stats(cap, &cs);
                LOG_INFO("diag: flows=%zu armed=%zu timer_scans=%llu "
                         "tracker_full=%llu stage_timeouts=%llu "
                         "stage_advances=%llu bypasses=%llu verified=%llu "
                         "verdict_errors=%llu enobufs=%llu batch_errors=%llu "
                         "no_id=%llu",
                         rv_engine_tracker_count(engine),
                         rv_engine_armed_count(engine),
                         (unsigned long long)es.timer_scans,
                         (unsigned long long)es.tracker_full,
                         (unsigned long long)es.stage_timeouts,
                         (unsigned long long)es.stage_advances,
                         (unsigned long long)es.flow_bypasses,
                         (unsigned long long)es.verified_flows,
                         (unsigned long long)cs.verdict_errors,
                         (unsigned long long)cs.rx_enobufs,
                         (unsigned long long)cs.nfq_batch_errors,
                         (unsigned long long)cs.no_packet_id);
                last_diag = now;
            }
        }

        if (rv_capture_read(cap, engine, 500) < 0) {
            LOG_ERROR("capture loop stopped after a fatal read error");
            break;
        }
    }

    if (g_stats) {
        g_stats = 0;
        write_stats(cfg, cap, engine, started, "signal");
    }
    write_stats(cfg, cap, engine, started, "shutdown");
}

static int cmd_on(const rv_cli *cli)
{
    rv_config cfg;
    rv_pidfile pidfile;
    rv_capture *cap = NULL;
    rv_engine *engine = NULL;
    rv_dns *dns_proxy = NULL;
    const char *config_path;
    char config_abs[RV_MAX_PATH];
    char config_dir[RV_MAX_PATH];
    char err[256] = {0};
    time_t started;
    int config_required;
    int exit_code = 1;
    int ready_fd = -1;
    int ready_sent = 0;

    if (getcwd(g_startup_dir, sizeof(g_startup_dir)) == NULL) {
        rv_strlcpy(g_startup_dir, sizeof(g_startup_dir), "/");
    }
    config_path = cli->config_path != NULL ? cli->config_path
                                           : RV_DEFAULT_CONFIG;
    if (strcmp(config_path, "default") == 0) {
        config_path = RV_DEFAULT_CONFIG;
    } else if (strcmp(config_path, "agr") == 0) {
        config_path = "/etc/rawveil/agr.conf";
    } else if (strcmp(config_path, "stealth") == 0) {
        config_path = "/etc/rawveil/stealth.conf";
    }
    config_required = cli->config_set && !cli->no_config;
    if (resolve_path(config_path, config_abs, sizeof(config_abs)) < 0) {
        fprintf(stderr, "rawveil: config path is too long\n");
        return 1;
    }
    config_path = config_abs;
    config_directory(config_path, config_dir, sizeof(config_dir));

    rv_log_init(cli->log_level_set ? cli->log_level_value : RV_LOG_INFO,
                0, RV_PROGRAM_NAME);

    if (cli->no_config) {
        /*
         * --no-config / --zero-config: no .conf file is read at all.  The
         * configuration is built from the built-in defaults plus the CLI
         * flags; relative paths (fake_blob, lists) resolve against the
         * current directory.
         */
        rv_config_defaults(&cfg);
        rv_strlcpy(config_dir, sizeof(config_dir), g_startup_dir);
        LOG_INFO("zero-config: --no-config given, ignoring all configuration "
                 "files");
        if (cli->config_set) {
            LOG_WARN("--no-config overrides --config '%s'", cli->config_path);
        }
    } else if (load_config_file(&cfg, config_path, config_required) < 0) {
        return 1;
    }
    if (apply_cli(&cfg, cli) < 0) {
        rv_config_free(&cfg);
        return 1;
    }
    if (resolve_config_paths(&cfg) < 0) {
        fprintf(stderr, "rawveil: pid/stats path is too long\n");
        rv_config_free(&cfg);
        return 1;
    }
    rv_log_set_level(cfg.global.log_level);
    if (rv_config_validate(&cfg) < 0) {
        rv_config_free(&cfg);
        return 1;
    }
    if (cfg.global.interface[0] == '\0' ||
        strcasecmp(cfg.global.interface, "auto") == 0) {
        err[0] = '\0';
        if (rv_default_interface(cfg.global.interface,
                                 sizeof(cfg.global.interface),
                                 err, sizeof(err)) < 0) {
            fprintf(stderr, "rawveil: cannot auto-detect interface: %s\n",
                    err);
            rv_config_free(&cfg);
            return 1;
        }
        LOG_INFO("auto-detected default-route interface: %s",
                 cfg.global.interface);
    }

    if (!cli->foreground) {
        err[0] = '\0';
        if (rv_daemonize(&ready_fd, err, sizeof(err)) < 0) {
            fprintf(stderr, "rawveil: daemonize failed: %s\n", err);
            rv_config_free(&cfg);
            return 1;
        }
        rv_log_init(cfg.global.log_level, 1, RV_PROGRAM_NAME);
    }

    log_startup_summary(&cfg, cli->foreground);

    memset(&pidfile, 0, sizeof(pidfile));
    pidfile.fd = -1;
    if (rv_pidfile_create(&pidfile, cfg.global.pid_file,
                          err, sizeof(err)) < 0) {
        LOG_ERROR("cannot create pid file: %s", err);
        goto cleanup;
    }
    save_runtime_interface(cfg.global.interface);
    save_runtime_pidfile(cfg.global.pid_file);
    err[0] = '\0';
    if (rv_prepare_stats_file(cfg.global.stats_file,
                              cfg.security.drop_privileges_to,
                              err, sizeof(err)) < 0) {
        LOG_WARN("statistics file is unavailable: %s", err);
    }
    err[0] = '\0';
    if (install_signal_handlers() < 0) {
        (void)snprintf(err, sizeof(err), "cannot install signal handlers: %s",
                       strerror(errno));
        LOG_ERROR("%s", err);
        goto cleanup;
    }

    err[0] = '\0';
    /* L3 raw sockets can use the kernel route table when no explicit
     * uplink override is configured. */
    engine = rv_engine_create(&cfg, cfg.global.send_interface,
                              config_dir, err, sizeof(err));
    if (engine == NULL) {
        LOG_ERROR("cannot initialise strategy engine: %s", err);
        goto cleanup;
    }

    err[0] = '\0';
    /* The privileged cleanup helper is forked inside rv_capture_open(); give
     * it the runtime files it should remove once we are gone (we may already
     * have dropped CAP_DAC_OVERRIDE and cannot unlink them ourselves). */
    (void)setenv("RV_CLEANUP_PID_FILE", cfg.global.pid_file, 1);
    (void)setenv("RV_CLEANUP_IFACE_FILE", RV_RUNTIME_IFACE_FILE, 1);

    /* Remove a stale `inet rawveil` table left by an earlier instance before
     * installing the current one (the ruleset changes with the profile ports). */
    rv_capture_nft_cleanup();
    cap = rv_capture_open(&cfg, cfg.global.interface, err, sizeof(err));
    if (cap == NULL) {
        LOG_ERROR("cannot open capture socket: %s", err);
        goto cleanup;
    }
    /* Attach the engine to the RX/egress consumer before probing so early
     * ICMP Time Exceeded events are not lost. */
    (void)rv_capture_read(cap, engine, 0);
    if (rv_engine_start_autottl(engine) < 0) {
        LOG_WARN("Auto-TTL probe series could not send any probes");
    }

    if (rv_dns_enabled(&cfg)) {
        err[0] = '\0';
        dns_proxy = rv_dns_start(&cfg, err, sizeof(err));
        if (dns_proxy == NULL) {
            LOG_ERROR("cannot start DNS proxy: %s", err);
            goto cleanup;
        }
        rv_capture_set_dns(cap, dns_proxy);
    }

    err[0] = '\0';
    if (rv_drop_privileges(cfg.security.drop_privileges_to,
                           cfg.security.required_caps,
                           err, sizeof(err)) < 0) {
        LOG_ERROR("privilege drop failed: %s", err);
        goto cleanup;
    }

    started = time(NULL);
    LOG_INFO("started; SIGTERM=stop, SIGHUP=reload, SIGUSR1=statistics");
    notify_daemon_ready(ready_fd, 1, NULL);
    ready_fd = -1;
    ready_sent = 1;
    if (!g_stop) {
        run_loop(&cfg, cli, cap, engine, config_path,
                 config_required, started);
    }
    exit_code = 0;

cleanup:
    /*
     * Shutdown must always finish: a blocking netlink operation or a stuck
     * external helper (nft) must not keep the process alive after Ctrl+C.
     * The watchdog is disarmed right before the process exits normally.
     */
    arm_shutdown_watchdog();
    if (!ready_sent && ready_fd >= 0) {
        notify_daemon_ready(ready_fd, 0,
                            err[0] != '\0' ? err : "initialisation failed");
        ready_fd = -1;
    }
    LOG_DEBUG("cleanup: stopping DNS proxy");
    rv_dns_stop(dns_proxy);
    LOG_DEBUG("cleanup: destroying strategy engine");
    rv_engine_destroy(engine);
    if (cap != NULL) {
        LOG_DEBUG("cleanup: closing capture queue");
        rv_capture_close(cap);
    }
    remove_runtime_interface();
    remove_runtime_pidfile();
    if (pidfile.active) {
        rv_pidfile_remove(&pidfile);
    }
    LOG_INFO("stopped");
    disarm_shutdown_watchdog();
    rv_log_shutdown();
    rv_config_free(&cfg);
    return exit_code;
}

static int read_verified_pid(const char *pid_file, pid_t *pid,
                             char *err, size_t errlen)
{
    if (rv_pid_read(pid_file, pid, err, errlen) < 0) {
        return -1;
    }
    if (!rv_pid_is_alive(*pid)) {
        (void)snprintf(err, errlen,
                       "daemon is not running (stale pid file %s, pid %ld)",
                       pid_file, (long)*pid);
        return -1;
    }
    if (!rv_pid_matches_name(*pid, RV_PROGRAM_NAME)) {
        (void)snprintf(err, errlen,
                       "pid %ld from %s is not %s; refusing to signal it",
                       (long)*pid, pid_file, RV_PROGRAM_NAME);
        return -1;
    }
    return 0;
}

static void sleep_msec(long ms)
{
    struct timespec ts;

    ts.tv_sec = ms / 1000;
    ts.tv_nsec = (ms % 1000) * 1000000L;
    while (nanosleep(&ts, &ts) < 0 && errno == EINTR) {
        /* continue */
    }
}

static void notify_daemon_ready(int fd, int ok, const char *message)
{
    char buf[512];
    int len;
    ssize_t off = 0;

    if (fd < 0) {
        return;
    }
    if (ok) {
        len = snprintf(buf, sizeof(buf), "OK\n");
    } else {
        len = snprintf(buf, sizeof(buf), "ERR: %s\n",
                       message != NULL ? message : "initialisation failed");
    }
    if (len < 0) {
        close(fd);
        return;
    }
    if ((size_t)len >= sizeof(buf)) {
        len = (int)sizeof(buf) - 1;
    }
    while (off < len) {
        ssize_t n = write(fd, buf + off, (size_t)(len - off));
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            break;
        }
        off += n;
    }
    close(fd);
}

static void remove_stale_pid_file(const char *pid_file)
{
    char err[128];
    pid_t pid;

    if (pid_file == NULL || *pid_file == '\0') {
        return;
    }
    err[0] = '\0';
    if (rv_pid_read(pid_file, &pid, err, sizeof(err)) == 0 &&
        rv_pid_is_alive(pid) && rv_pid_matches_name(pid, RV_PROGRAM_NAME)) {
        return;
    }
    if (unlink(pid_file) == 0) {
        fprintf(stderr, "rawveil: removed stale pid file %s\n", pid_file);
    }
}

static int cmd_off(const char *pid_file, const char *iface_override)
{
    char err[256];
    char ifname[RV_IFNAMSIZ] = {0};
    char pid_path_buf[RV_MAX_PATH];
    const char *pid_path;
    pid_t pid = 0;
    int have_pid = 0;
    int i;

    pid_path = effective_pid_file(pid_file, pid_path_buf, sizeof(pid_path_buf));
    (void)resolve_stop_interface(ifname, sizeof(ifname), iface_override);
    err[0] = '\0';
    if (access(pid_path, F_OK) != 0) {
        /*
         * No pid file at all is the normal state after a clean shutdown or a
         * reboot (/var/run is a tmpfs).  Do not turn it into an error message:
         * `rawveil off` should look quiet and idempotent.
         */
    } else if (read_verified_pid(pid_path, &pid, err, sizeof(err)) < 0) {
        fprintf(stderr, "rawveil: %s\n", err);
    } else {
        have_pid = 1;
        if (kill(pid, SIGTERM) < 0) {
            if (errno != ESRCH) {
                fprintf(stderr, "rawveil: kill(%ld, SIGTERM): %s\n",
                        (long)pid, strerror(errno));
            }
            have_pid = 0;
        }
    }

    if (have_pid) {
        for (i = 0; i < 50; i++) {
            sleep_msec(100);
            if (!rv_pid_is_alive(pid)) {
                break;
            }
        }
        if (rv_pid_is_alive(pid)) {
            fprintf(stderr, "rawveil: pid %ld ignored SIGTERM; forcing stop\n",
                    (long)pid);
            (void)kill(pid, SIGKILL);
            for (i = 0; i < 20; i++) {
                sleep_msec(100);
                if (!rv_pid_is_alive(pid)) {
                    break;
                }
            }
        }
    } else {
        /* No usable pid file: still remove stale nftables state. */
        fprintf(stderr, "rawveil: daemon was not running; cleaning stale "
                "nftables state\n");
    }

    (void)rv_capture_restore_saved_offloads();
    rv_capture_nft_cleanup();
    remove_runtime_interface();
    remove_runtime_pidfile();
    remove_stale_pid_file(pid_path);

    if (have_pid && !rv_pid_is_alive(pid)) {
        printf("rawveil: stopped (pid %ld)\n", (long)pid);
    } else if (have_pid) {
        fprintf(stderr, "rawveil: pid %ld could not be stopped\n",
                (long)pid);
        return 1;
    }
    return 0;
}

/*
 * Force-clean a crashed instance: terminate a live daemon if its pid file is
 * valid, then remove the `inet rawveil` nftables table.  Intended as the one-command recovery
 * path after SIGKILL, a crash, or a stale qdisc.
 */
static int cmd_cleanup(const char *pid_file, const char *iface_override)
{
    char err[256];
    char ifname[RV_IFNAMSIZ] = {0};
    char pid_path_buf[RV_MAX_PATH];
    const char *pid_path;
    pid_t pid;

    pid_path = effective_pid_file(pid_file, pid_path_buf, sizeof(pid_path_buf));
    (void)resolve_stop_interface(ifname, sizeof(ifname), iface_override);
    err[0] = '\0';
    if (rv_pid_read(pid_path, &pid, err, sizeof(err)) == 0 &&
        rv_pid_is_alive(pid) && rv_pid_matches_name(pid, RV_PROGRAM_NAME)) {
        (void)cmd_off(pid_path, iface_override);
    } else {
        (void)rv_capture_restore_saved_offloads();
        rv_capture_nft_cleanup();
        remove_runtime_interface();
        remove_runtime_pidfile();
        remove_stale_pid_file(pid_path);
        printf("rawveil: cleanup complete\n");
    }
    return 0;
}

static void print_stats_file(const char *path)
{
    FILE *fp;
    char line[512];

    fp = fopen(path, "r");
    if (fp == NULL) {
        printf("statistics: not available (%s: %s)\n", path,
               strerror(errno));
        return;
    }
    printf("--- statistics (%s) ---\n", path);
    while (fgets(line, sizeof(line), fp) != NULL) {
        fputs(line, stdout);
    }
    printf("--- end statistics ---\n");
    fclose(fp);
}

static int cmd_status(const char *pid_file, const char *stats_file)
{
    char err[256];
    pid_t pid;

    err[0] = '\0';
    if (read_verified_pid(pid_file, &pid, err, sizeof(err)) < 0) {
        printf("rawveil: not running (%s)\n", err);
        return 3;
    }

    printf("rawveil: running (pid %ld)\n", (long)pid);
    if (kill(pid, SIGUSR1) < 0) {
        printf("rawveil: could not request fresh statistics: %s\n",
               strerror(errno));
    } else {
        /* The capture loop wakes at least every 500 ms (recvmmsg timeout). */
        sleep_msec(700);
    }
    print_stats_file(stats_file);
    return 0;
}

static int cmd_reload(const char *pid_file)
{
    char err[256];
    pid_t pid;

    err[0] = '\0';
    if (read_verified_pid(pid_file, &pid, err, sizeof(err)) < 0) {
        fprintf(stderr, "rawveil: %s\n", err);
        return 1;
    }
    if (kill(pid, SIGHUP) < 0) {
        fprintf(stderr, "rawveil: kill(%ld, SIGHUP): %s\n",
                (long)pid, strerror(errno));
        return 1;
    }
    printf("rawveil: reload requested (pid %ld)\n", (long)pid);
    return 0;
}

static int cmd_restart(const rv_cli *cli, const char *pid_file)
{
    char err[256];
    pid_t pid;

    err[0] = '\0';
    if (rv_pid_read(pid_file, &pid, err, sizeof(err)) == 0 &&
        rv_pid_is_alive(pid)) {
        if (cmd_off(pid_file, cli->interface) != 0) {
            return 1;
        }
    }
    return cmd_on(cli);
}

static int non_on_options_used(const rv_cli *cli)
{
    return cli->config_set || cli->no_config ||
           cli->send_interface != NULL || cli->foreground ||
           cli->tx_mark_set ||
           cli->doh_mode != NULL || cli->doh_endpoint != NULL ||
           cli->doh_bootstrap != NULL || cli->dns_listen != NULL ||
           cli->dns_servers != NULL || cli->profile_count > 0 ||
           cli->log_level_set || cli->threads_set ||
           cli->cli_args_set || cli->quic_args != NULL ||
           cli->quic_block_set || cli->dns_mode != NULL ||
           cli->queue_num_set;
}

int main(int argc, char **argv)
{
    const char *command;
    const char *pid_file;
    const char *stats_file;
    rv_cli cli;

    if (argc < 2) {
        usage(stderr);
        return 1;
    }
    if (strcmp(argv[1], "--help") == 0 || strcmp(argv[1], "-h") == 0) {
        usage(stdout);
        return 0;
    }
    if (strcmp(argv[1], "--version") == 0 || strcmp(argv[1], "-V") == 0) {
        printf("rawveil %s\n", RV_VERSION);
        return 0;
    }
    if (strcmp(argv[1], "grab-hello") == 0) {
        /* Self-contained utility: no root, no daemon, own option parser. */
        return rv_grab_hello_main(argc - 2, argv + 2);
    }

    command = argv[1];
    if (strcmp(command, "on") != 0 && strcmp(command, "start") != 0 &&
        strcmp(command, "off") != 0 &&
        strcmp(command, "stop") != 0 && strcmp(command, "cleanup") != 0 &&
        strcmp(command, "status") != 0 && strcmp(command, "reload") != 0 &&
        strcmp(command, "restart") != 0) {
        fprintf(stderr, "rawveil: unknown command '%s'\n", command);
        usage(stderr);
        return 2;
    }

    if (parse_cli(argc - 1, argv + 1, &cli) < 0) {
        fprintf(stderr, "Try 'rawveil --help' for usage.\n");
        return 2;
    }
    if (cli.show_help) {
        usage(stdout);
        return 0;
    }
    if (cli.show_version) {
        printf("rawveil %s\n", RV_VERSION);
        return 0;
    }

    pid_file = cli.pid_file != NULL ? cli.pid_file : RV_DEFAULT_PID_FILE;
    stats_file = cli.stats_file != NULL ? cli.stats_file
                                        : RV_DEFAULT_STATS_FILE;

    if (strcmp(command, "on") == 0 || strcmp(command, "start") == 0) {
        return cmd_on(&cli);
    }
    if (strcmp(command, "restart") == 0) {
        return cmd_restart(&cli, pid_file);
    }

    if (non_on_options_used(&cli)) {
        fprintf(stderr, "rawveil: only --interface, --pid-file and "
                "--stats-file are valid with '%s'\n", command);
        return 2;
    }
    if (strcmp(command, "off") == 0 || strcmp(command, "stop") == 0) {
        return cmd_off(pid_file, cli.interface);
    }
    if (strcmp(command, "cleanup") == 0) {
        return cmd_cleanup(pid_file, cli.interface);
    }
    if (strcmp(command, "status") == 0) {
        return cmd_status(pid_file, stats_file);
    }
    return cmd_reload(pid_file);
}
