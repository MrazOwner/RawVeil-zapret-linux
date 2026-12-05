/*
 * Packet capture backend: nftables + NFQUEUE (libnetfilter_queue).
 *
 * The nftables table `inet rawveil` queues only the traffic RawVeil cares
 * about:
 *   - plain DNS (when interception is enabled),
 *   - the first N packets of the target conntracks (per proto),
 *   - inbound reply packets for the RX analyser (ServerHello/RST/ICMP).
 *
 * Every packet arrives here as clean L3 (IPv4/IPv6).  Incoming packets are
 * fed to the RX analyser and always accepted; outgoing DNS is handed to the
 * DNS proxy and dropped; outgoing target traffic goes through the strategy
 * engine, and the original packet is dropped only when the engine emitted
 * replacement frames (the sender uses SOCK_RAW + SO_MARK 0x5256, and the
 * `meta mark ... accept` rule keeps those frames out of the queue).
 *
 * Every queue rule carries `bypass`/NFQA_CFG_F_FAIL_OPEN, so a crashed or
 * SIGKILLed daemon cannot take the network down: the kernel keeps forwarding
 * unqueued traffic.
 */
#include "capture.h"

#include "dns.h"
#include "log.h"
#include "l7.h"
#include "packet.h"
#include "strategies.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <net/if.h>
#include <netinet/in.h>
#include <poll.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#ifdef RV_HAVE_NFQUEUE
#include <libnetfilter_queue/libnetfilter_queue.h>
#include <linux/netfilter.h>   /* NF_ACCEPT / NF_DROP */
#endif

#define RV_NFT_TABLE "rawveil"
#define RV_DEFAULT_QUEUE_NUM 200
#define RV_NFQ_RCVBUF (4u * 1024u * 1024u)
#define RV_NFQ_MAXLEN 8192
/*
 * Snaplen sent to userspace.  Verdicts never rewrite the packet they were
 * handed: ACCEPT passes the original skb, and actions that need to send an
 * altered packet build a fresh one.  So truncating our *copy* costs nothing
 * functionally, but the copy must still hold a full Chrome ClientHello:
 * a post-quantum ClientHello can span several KB / arrive as one GSO
 * super-packet.  A 2 KiB snaplen cut it and the engine bypassed the flow as
 * "truncated" (curl's classic ClientHello fit, modern Chrome's did not).
 * 8 KiB keeps the per-packet copy bounded while covering every real hello.
 */
#define RV_NFQ_SNAPLEN 8192
#define RV_NFQ_BUF_SIZE (RV_NFQ_SNAPLEN + 0x1000)
/*
 * How many packets of a connection take the slow path (kernel -> userspace ->
 * verdict).  Outgoing needs SYN + ClientHello + a few data packets for the
 * escalation ladder; incoming only needs enough to learn RST/timeout.  Every
 * extra packet here is a full netlink round trip on *every* connection a
 * browser opens, which is what makes the machine feel slow when RawVeil runs.
 */
#define RV_QUEUE_ORIGINAL_PACKETS 25
/*
 * Reply-direction budgets.  These are deliberately different for TCP and UDP:
 * a multisplit/disorder ClientHello is emitted as 3-4 TCP segments, and the
 * peer ACKs every one of them.  With the old 4-packet reply window those ACKs
 * consumed all slots, so the ServerHello (5th+ reply) never reached the RX
 * analyser: rx_server_hello/policy_verified_flows stayed 0, every flow died
 * via "policy: timeout -> bypass".  TCP therefore needs a wider window.
 * UDP (Discord voice/WebRTC media) keeps the small budget - pulling extra
 * media datagrams through NFQUEUE is what broke voice before.
 */
#define RV_QUEUE_REPLY_PACKETS 4
#define RV_QUEUE_TCP_REPLY_PACKETS 16
/*
 * Byte cutoff: a connection only needs the slow path while its early handshake
 * bytes are on the wire.  The original 2500-byte limit dropped the whole flow
 * before NFQUEUE when the first ClientHello was larger (Chrome's PQ hello is
 * >2.5 KB, curl's is ~300 bytes), so the strategy never saw Chrome at all.
 * 32 KB covers any realistic ClientHello; the packet-count limit above still
 * bounds downloads.
 */
#define RV_QUEUE_ORIGINAL_BYTES 32768
#define RV_QUEUE_REPLY_BYTES 2000
#define RV_QUEUE_TCP_REPLY_BYTES 8192
#define RV_TICK_MS 200
/* External helpers (nft) must never hang start-up or shutdown. */
#define RV_CHILD_TIMEOUT_MS 3000
#define RV_L3_MAX (65535 + 14)

typedef enum rv_verdict {
    RV_VERDICT_ACCEPT = 0,
    RV_VERDICT_DROP = 1
} rv_verdict;

struct rv_capture {
    char ifname[RV_IFNAMSIZ];
    int queue_num;
    unsigned mark;
    int intercept_dns;
    int table_installed;
    struct rv_engine *engine;
    struct rv_dns *dns;
    rv_capture_stats stats;
    /* Synthetic Ethernet + L3 scratch shared by every queued packet. */
    uint8_t frame[RV_L3_MAX];
    size_t batch_count;
    /* Rate-limited diagnostics for oversized TLS ClientHellos. */
    uint64_t truncated_hellos;
#ifdef RV_HAVE_NFQUEUE
    struct nfq_handle *h;
    struct nfq_q_handle *qh;
    uint8_t *buf;
    size_t buf_size;
#endif
};

static uint64_t monotonic_ms(void)
{
    struct timespec ts;

    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        return 0;
    }
    return (uint64_t)ts.tv_sec * 1000u + (uint64_t)ts.tv_nsec / 1000000u;
}

/* ---------------------------------------------------------------------- */
/* nftables table management                                              */
/* ---------------------------------------------------------------------- */

/*
 * Wait for a child with a hard deadline.  A stuck `nft -f -` must not keep the
 * daemon (or its shutdown path) alive forever.
 */
static int wait_child(pid_t pid, int *status, int timeout_ms)
{
    uint64_t deadline = monotonic_ms() + (uint64_t)timeout_ms;

    for (;;) {
        pid_t rc = waitpid(pid, status, WNOHANG);

        if (rc == pid) {
            return 0;
        }
        if (rc < 0 && errno != EINTR) {
            return -1;
        }
        if (monotonic_ms() >= deadline) {
            LOG_WARN("capture: child %ld did not finish in %d ms; killing it",
                     (long)pid, timeout_ms);
            (void)kill(pid, SIGKILL);
            (void)waitpid(pid, status, 0);
            return -1;
        }
        (void)poll(NULL, 0, 20);
    }
}

/* Run an argv-style command; returns 0 on success, -1 otherwise. */
static int run_command(char *const argv[], int quiet)
{
    pid_t pid;
    int status = 0;

    pid = fork();
    if (pid < 0) {
        return -1;
    }
    if (pid == 0) {
        if (quiet) {
            int devnull = open("/dev/null", O_WRONLY);

            if (devnull >= 0) {
                (void)dup2(devnull, STDOUT_FILENO);
                (void)dup2(devnull, STDERR_FILENO);
                close(devnull);
            }
        }
        execvp(argv[0], argv);
        _exit(127);
    }
    return wait_child(pid, &status, RV_CHILD_TIMEOUT_MS) == 0 &&
                   WIFEXITED(status) && WEXITSTATUS(status) == 0
               ? 0
               : -1;
}

/*
 * The daemon drops privileges after start-up, therefore an `nft` child spawned
 * later runs without CAP_NET_ADMIN and cannot remove `table inet rawveil` -
 * the network would stay broken after Ctrl+C (every queued packet waits for a
 * verdict nobody produces).  A small helper forked *before* the drop waits on
 * a pipe and deletes the table as soon as the daemon exits, including SIGKILL
 * (the pipe reaches EOF) or Ctrl+C (signals are ignored in the helper).
 */
#ifdef RV_HAVE_NFQUEUE
static pid_t g_nft_helper = -1;
static int g_nft_helper_fd = -1;

static int nft_helper_start(void)
{
    int fds[2];
    pid_t pid;

    if (pipe(fds) < 0) {
        return -1;
    }
    pid = fork();
    if (pid < 0) {
        close(fds[0]);
        close(fds[1]);
        return -1;
    }
    if (pid == 0) {
        char *argv[] = { "nft", "delete", "table", "inet", RV_NFT_TABLE, NULL };
        char buf[8];
        ssize_t n;

        (void)signal(SIGINT, SIG_IGN);
        (void)signal(SIGTERM, SIG_IGN);
        (void)signal(SIGHUP, SIG_IGN);
        close(fds[1]);
        while ((n = read(fds[0], buf, sizeof(buf))) > 0) {
            /* wait for the daemon to close the pipe */
        }
        close(fds[0]);
        (void)run_command(argv, 1);
        /* The daemon drops privileges, so it cannot unlink root-owned runtime
         * files itself; this helper still runs as root. */
        if (getenv("RV_CLEANUP_PID_FILE") != NULL) {
            (void)unlink(getenv("RV_CLEANUP_PID_FILE"));
        }
        if (getenv("RV_CLEANUP_IFACE_FILE") != NULL) {
            (void)unlink(getenv("RV_CLEANUP_IFACE_FILE"));
        }
        _exit(0);
    }
    close(fds[0]);
    g_nft_helper = pid;
    g_nft_helper_fd = fds[1];
    LOG_DEBUG("capture: nftables cleanup helper armed (pid %ld)", (long)pid);
    return 0;
}

static void nft_helper_stop(void)
{
    int status = 0;

    if (g_nft_helper < 0) {
        return;
    }
    if (g_nft_helper_fd >= 0) {
        close(g_nft_helper_fd);
        g_nft_helper_fd = -1;
    }
    (void)wait_child(g_nft_helper, &status, RV_CHILD_TIMEOUT_MS);
    g_nft_helper = -1;
}

#endif /* RV_HAVE_NFQUEUE: cleanup helper */

int rv_capture_nft_present(void)
{
    char *argv[] = { "nft", "list", "table", "inet", RV_NFT_TABLE, NULL };

    return run_command(argv, 1) == 0;
}

void rv_capture_nft_cleanup(void)
{
    char *argv[] = { "nft", "delete", "table", "inet", RV_NFT_TABLE, NULL };

    if (run_command(argv, 1) != 0) {
        LOG_DEBUG("nftables: table inet %s was absent or nft failed",
                  RV_NFT_TABLE);
    } else {
        LOG_INFO("nftables: removed table inet %s", RV_NFT_TABLE);
    }
}

#ifdef RV_HAVE_NFQUEUE

/* ---------------------------------------------------------------------- */
/* Target port collection (from the profile configuration)                */
/* ---------------------------------------------------------------------- */

typedef struct rv_port_list {
    char text[768];
    size_t len;
    int count;
    struct {
        uint16_t lo;
        uint16_t hi;
    } seen[64];
} rv_port_list;

static int port_range_seen(const rv_port_list *list, uint16_t lo, uint16_t hi)
{
    int i;

    for (i = 0; i < list->count; i++) {
        if (list->seen[i].lo == lo && list->seen[i].hi == hi) {
            return 1;
        }
    }
    return 0;
}

static void port_range_add(rv_port_list *list, uint16_t lo, uint16_t hi)
{
    int n;

    if (list->count >= (int)(sizeof(list->seen) / sizeof(list->seen[0])) ||
        port_range_seen(list, lo, hi)) {
        return;
    }
    n = snprintf(list->text + list->len, sizeof(list->text) - list->len,
                 "%s%u", list->count > 0 ? ", " : "", (unsigned)lo);
    if (n < 0 || (size_t)n >= sizeof(list->text) - list->len) {
        return;
    }
    list->len += (size_t)n;
    if (hi != lo) {
        n = snprintf(list->text + list->len, sizeof(list->text) - list->len,
                     "-%u", (unsigned)hi);
        if (n < 0 || (size_t)n >= sizeof(list->text) - list->len) {
            return;
        }
        list->len += (size_t)n;
    }
    list->seen[list->count].lo = lo;
    list->seen[list->count].hi = hi;
    list->count++;
}

static void parse_ports_into(rv_port_list *list, const char *text)
{
    const char *cur = text;

    while (cur != NULL && *cur != '\0') {
        char *end = NULL;
        unsigned long lo;
        unsigned long hi;

        while (*cur == ' ' || *cur == '\t' || *cur == ',') {
            cur++;
        }
        if (*cur == '\0') {
            break;
        }
        errno = 0;
        lo = strtoul(cur, &end, 10);
        if (errno != 0 || end == cur || lo > 65535u) {
            break;
        }
        cur = end;
        hi = lo;
        if (*cur == '-') {
            cur++;
            errno = 0;
            hi = strtoul(cur, &end, 10);
            if (errno != 0 || end == cur || hi > 65535u || hi < lo) {
                break;
            }
            cur = end;
        }
        port_range_add(list, (uint16_t)lo, (uint16_t)hi);
    }
}

static void collect_target_ports(const rv_config *cfg, rv_port_list *tcp,
                                 rv_port_list *udp)
{
    size_t i;

    for (i = 0; i < cfg->profile_count; i++) {
        const char *name = cfg->profiles[i].name;
        const char *proto;
        const char *ports;

        if (!rv_config_profile_get_bool(cfg, name, "enabled", 0)) {
            continue;
        }
        ports = rv_config_profile_get(cfg, name, "filter_ports");
        if (ports == NULL || *ports == '\0') {
            continue;
        }
        proto = rv_config_profile_get(cfg, name, "filter_proto");
        if (proto == NULL || strcasecmp(proto, "any") == 0) {
            parse_ports_into(tcp, ports);
            parse_ports_into(udp, ports);
        } else if (strcasecmp(proto, "tcp") == 0) {
            parse_ports_into(tcp, ports);
        } else if (strcasecmp(proto, "udp") == 0) {
            parse_ports_into(udp, ports);
        }
    }
}

/* Feed a complete ruleset to `nft -f -` through a pipe. */
static int nft_apply(const char *script, char *err, size_t errlen)
{
    int in_pipe[2];
    pid_t pid;
    size_t off = 0;
    size_t len = strlen(script);
    int status = 0;

    if (pipe(in_pipe) < 0) {
        (void)snprintf(err, errlen, "pipe: %s", strerror(errno));
        return -1;
    }
    pid = fork();
    if (pid < 0) {
        close(in_pipe[0]);
        close(in_pipe[1]);
        (void)snprintf(err, errlen, "fork: %s", strerror(errno));
        return -1;
    }
    if (pid == 0) {
        close(in_pipe[1]);
        if (dup2(in_pipe[0], STDIN_FILENO) < 0) {
            _exit(126);
        }
        close(in_pipe[0]);
        execlp("nft", "nft", "-f", "-", (char *)NULL);
        _exit(127);
    }
    close(in_pipe[0]);
    while (off < len) {
        ssize_t written = write(in_pipe[1], script + off, len - off);

        if (written < 0) {
            if (errno == EINTR) {
                continue;
            }
            break;
        }
        off += (size_t)written;
    }
    close(in_pipe[1]);
    (void)wait_child(pid, &status, RV_CHILD_TIMEOUT_MS);
    if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        (void)snprintf(err, errlen,
                       "nft -f - failed (exit %d); is nftables installed and "
                       "are we root?",
                       WIFEXITED(status) ? WEXITSTATUS(status) : -1);
        return -1;
    }
    return 0;
}

/* ---------------------------------------------------------------------- */
/* nftables ruleset                                                       */
/* ---------------------------------------------------------------------- */

static int rs_append(char *buf, size_t bufsz, size_t *off, const char *fmt, ...)
{
    va_list ap;
    int n;

    if (*off >= bufsz) {
        return -1;
    }
    va_start(ap, fmt);
    n = vsnprintf(buf + *off, bufsz - *off, fmt, ap);
    va_end(ap);
    if (n < 0 || (size_t)n >= bufsz - *off) {
        return -1;
    }
    *off += (size_t)n;
    return 0;
}

static int build_ruleset(const rv_config *cfg, int queue_num, int intercept_dns,
                         int byte_cut, int clamp_mss, char *buf, size_t bufsz,
                         char *err, size_t errlen)
{
    rv_port_list tcp;
    rv_port_list udp;
    size_t off = 0;
    char byte_clause[64];
    char reply_clause[64];
    char tcp_reply_clause[64];

    memset(&tcp, 0, sizeof(tcp));
    memset(&udp, 0, sizeof(udp));
    byte_clause[0] = '\0';
    reply_clause[0] = '\0';
    tcp_reply_clause[0] = '\0';
    if (byte_cut) {
        (void)snprintf(byte_clause, sizeof(byte_clause),
                       "ct original bytes < %d ", RV_QUEUE_ORIGINAL_BYTES);
        (void)snprintf(reply_clause, sizeof(reply_clause),
                       "ct reply bytes < %d ", RV_QUEUE_REPLY_BYTES);
        (void)snprintf(tcp_reply_clause, sizeof(tcp_reply_clause),
                       "ct reply bytes < %d ", RV_QUEUE_TCP_REPLY_BYTES);
    }
    collect_target_ports(cfg, &tcp, &udp);

    if (rs_append(buf, bufsz, &off,
                  "table inet %s {\n"
                  "\tchain output {\n"
                  "\t\ttype filter hook output priority mangle; "
                  "policy accept;\n"
                  "\t\tmeta mark 0x%x accept\n"
                  "\t\toifname \"lo\" accept\n",
                  RV_NFT_TABLE, cfg->global.tx_mark) < 0) {
        goto overflow;
    }
    if (intercept_dns &&
        rs_append(buf, bufsz, &off,
                  "\t\tudp dport 53 counter queue num %d bypass\n"
                  "\t\ttcp dport 53 counter queue num %d bypass\n",
                  queue_num, queue_num) < 0) {
        goto overflow;
    }
    if (clamp_mss && cfg->global.mss > 0 &&
        rs_append(buf, bufsz, &off,
                  "\t\ttcp flags syn tcp option maxseg size set %d\n",
                  cfg->global.mss) < 0) {
        goto overflow;
    }
    if (tcp.count > 0 &&
        rs_append(buf, bufsz, &off,
                  "\t\ttcp dport { %s } ct original packets < %d %s"
                  "counter queue num %d bypass\n",
                  tcp.text, RV_QUEUE_ORIGINAL_PACKETS, byte_clause,
                  queue_num) < 0) {
        goto overflow;
    }
    if (udp.count > 0 &&
        rs_append(buf, bufsz, &off,
                  "\t\tudp dport { %s } ct original packets < %d %s"
                  "counter queue num %d bypass\n",
                  udp.text, RV_QUEUE_ORIGINAL_PACKETS, byte_clause,
                  queue_num) < 0) {
        goto overflow;
    }
    if (rs_append(buf, bufsz, &off,
                  "\t}\n"
                  "\tchain prerouting {\n"
                  "\t\ttype filter hook prerouting priority mangle; "
                  "policy accept;\n") < 0) {
        goto overflow;
    }
    /*
     * Reply direction: only queue the responses to flows we actually handle.
     * A catch-all "first replies of every connection" pulled WebRTC media,
     * game traffic and other high-port UDP through userspace, which broke
     * Discord voice (stuck on "connecting to RTC") and added latency for
     * nothing.  When no port list is configured at all, keep the old catch-all
     * so "proto = any" configs still see their replies.
     *
     * TCP gets a wider window than UDP: every segment of a split ClientHello
     * is ACKed separately, and the ServerHello must still be queued after
     * those ACKs.  UDP keeps the tiny 4/2000 budget for voice/media.
     */
    if (clamp_mss && cfg->global.mss > 0 &&
        rs_append(buf, bufsz, &off,
                  "\t\ttcp flags syn tcp option maxseg size set %d\n",
                  cfg->global.mss) < 0) {
        goto overflow;
    }
    if (tcp.count == 0 && udp.count == 0) {
        if (rs_append(buf, bufsz, &off,
                      "\t\tiifname != \"lo\" ct reply packets < %d %s"
                      "counter queue num %d bypass\n",
                      RV_QUEUE_REPLY_PACKETS, reply_clause, queue_num) < 0) {
            goto overflow;
        }
    } else {
        if (tcp.count > 0 &&
            rs_append(buf, bufsz, &off,
                      "\t\tiifname != \"lo\" tcp sport { %s } ct reply "
                      "packets < %d %scounter queue num %d bypass\n",
                      tcp.text, RV_QUEUE_TCP_REPLY_PACKETS,
                      tcp_reply_clause, queue_num) < 0) {
            goto overflow;
        }
        if (udp.count > 0 &&
            rs_append(buf, bufsz, &off,
                      "\t\tiifname != \"lo\" udp sport { %s } ct reply "
                      "packets < %d %scounter queue num %d bypass\n",
                      udp.text, RV_QUEUE_REPLY_PACKETS, reply_clause,
                      queue_num) < 0) {
            goto overflow;
        }
    }
    /*
     * Auto-TTL calibration consumes ICMP/ICMPv6 Time Exceeded for the reply
     * packets to its own TTL probes.  Those packets carry no ports, so the
     * port-filtered reply rules above never match them (when any profile has
     * filter_ports) and the catch-all would only cover the no-port configs.
     * Queue exactly the Time Exceeded types explicitly, independently of the
     * tcp/udp branch, so the RX analyser always sees them.  Both the
     * byte-cutoff ruleset and the fallback go through this function.
     */
    if (rs_append(buf, bufsz, &off,
                  "\t\tiifname != \"lo\" icmp type time-exceeded "
                  "counter queue num %d bypass\n"
                  "\t\tiifname != \"lo\" icmpv6 type time-exceeded "
                  "counter queue num %d bypass\n",
                  queue_num, queue_num) < 0) {
        goto overflow;
    }
    if (rs_append(buf, bufsz, &off, "\t}\n}\n") < 0) {
        goto overflow;
    }
    return 0;

overflow:
    (void)snprintf(err, errlen, "nftables ruleset is too long");
    return -1;
}

/* ---------------------------------------------------------------------- */
/* Packet path                                                            */
/* ---------------------------------------------------------------------- */

/*
 * Wrap clean L3 (as delivered by NFQUEUE) into the synthetic Ethernet header
 * the rest of the daemon parses.  No packet is ever emitted from this buffer:
 * the sender rebuilds its own L3 frames.
 */
static int wrap_l3(rv_capture *cap, const uint8_t *l3, size_t l3_len,
                   const uint8_t **frame_out, size_t *frame_len_out)
{
    uint16_t ethertype;

    if (l3_len < 1 || l3_len + 14 > sizeof(cap->frame)) {
        return -1;
    }
    memset(cap->frame, 0, 14);
    ethertype = (l3[0] >> 4) == 6 ? 0x86ddu : 0x0800u;
    cap->frame[12] = (uint8_t)(ethertype >> 8);
    cap->frame[13] = (uint8_t)ethertype;
    memcpy(cap->frame + 14, l3, l3_len);
    *frame_out = cap->frame;
    *frame_len_out = l3_len + 14;
    return 0;
}

static void count_packet(rv_capture *cap, const rv_packet *pkt)
{
    if (pkt->family == AF_INET) {
        cap->stats.ipv4++;
    } else {
        cap->stats.ipv6++;
    }
    if (pkt->proto == IPPROTO_TCP) {
        cap->stats.tcp++;
    } else if (pkt->proto == IPPROTO_UDP) {
        cap->stats.udp++;
    } else {
        cap->stats.other_l4++;
    }
}

/* Parse the quoted packet inside an ICMP/ICMPv6 error. */
static void fill_inner_packet(rv_rx_event *event, const uint8_t *inner,
                              size_t inner_len)
{
    size_t ihl;
    size_t l4;

    if (inner_len < 20) {
        return;
    }
    if ((inner[0] >> 4) == 4) {
        ihl = (size_t)(inner[0] & 0x0fu) * 4u;
        if (ihl < 20 || ihl + 4 > inner_len) {
            return;
        }
        event->inner_family = AF_INET;
        event->inner_proto = inner[9];
        event->inner_ttl = inner[8];
        memcpy(event->inner_src, inner + 12, 4);
        memcpy(event->inner_dst, inner + 16, 4);
        l4 = ihl;
    } else if ((inner[0] >> 4) == 6) {
        if (inner_len < 44) {
            return;
        }
        event->inner_family = AF_INET6;
        event->inner_proto = inner[6];
        event->inner_ttl = inner[7];
        memcpy(event->inner_src, inner + 8, 16);
        memcpy(event->inner_dst, inner + 24, 16);
        l4 = 40;
    } else {
        return;
    }
    if (l4 + 4 <= inner_len &&
        (event->inner_proto == IPPROTO_TCP ||
         event->inner_proto == IPPROTO_UDP)) {
        event->inner_sport = (uint16_t)(((uint16_t)inner[l4] << 8) |
                                        inner[l4 + 1]);
        event->inner_dport = (uint16_t)(((uint16_t)inner[l4 + 2] << 8) |
                                        inner[l4 + 3]);
    }
}

/*
 * Feed an inbound packet to the RX analyser (ServerHello, RST, ICMP Time
 * Exceeded for Auto-TTL).  Inbound packets are always accepted afterwards.
 */
static void analyse_inbound(rv_capture *cap, const rv_packet *pkt,
                            const uint8_t *frame, size_t frame_len)
{
    rv_rx_event event;
    const uint8_t *payload;
    size_t payload_len;
    int type = 0;

    cap->stats.incoming++;
    memset(&event, 0, sizeof(event));
    event.ifindex = 0;
    event.family = (uint32_t)pkt->family;
    event.proto = (uint32_t)pkt->proto;
    memcpy(event.src, pkt->src, sizeof(event.src));
    memcpy(event.dst, pkt->dst, sizeof(event.dst));
    event.sport = pkt->sport;
    event.dport = pkt->dport;
    event.ttl = pkt->ttl;
    event.seq = pkt->tcp_seq;
    event.ack = pkt->tcp_ack;
    event.flags = pkt->tcp_flags;

    payload = pkt->payload_off <= frame_len ? frame + pkt->payload_off : NULL;
    payload_len = pkt->payload_off <= frame_len
                      ? frame_len - pkt->payload_off : 0;
    if (payload_len > pkt->payload_len) {
        payload_len = pkt->payload_len;
    }

    if (pkt->proto == IPPROTO_TCP) {
        if ((pkt->tcp_flags & 0x04u) != 0) {
            type = RV_RX_RST;
        } else if (payload != NULL && payload_len >= 6 &&
                   payload[0] == 0x16 && payload[1] == 0x03 &&
                   payload[5] == 0x02) {
            type = RV_RX_SERVER_HELLO;
        }
    } else if (pkt->proto == IPPROTO_ICMP && payload != NULL &&
               payload_len >= 8 && payload[0] == 11) { /* Time Exceeded */
        type = RV_RX_ICMP_TIME_EXCEEDED;
        fill_inner_packet(&event, payload + 8, payload_len - 8);
    } else if (pkt->proto == IPPROTO_ICMPV6 && payload != NULL &&
               payload_len >= 8 && payload[0] == 3) { /* Time Exceeded */
        type = RV_RX_ICMP_TIME_EXCEEDED;
        fill_inner_packet(&event, payload + 8, payload_len - 8);
    }
    if (type == 0) {
        return;
    }
    event.type = (uint32_t)type;
    cap->stats.rx_events++;
    switch (type) {
    case RV_RX_RST:
        cap->stats.rx_rst++;
        break;
    case RV_RX_SERVER_HELLO:
        cap->stats.rx_server_hello++;
        break;
    case RV_RX_ICMP_TIME_EXCEEDED:
        cap->stats.rx_icmp_time_exceeded++;
        break;
    default:
        break;
    }
    if (cap->engine != NULL) {
        (void)rv_engine_on_rx(cap->engine, &event);
    }
}

/*
 * Decide the verdict for one queued packet:
 *   inbound  -> RX analyser, always ACCEPT
 *   outbound -> DNS proxy (DROP) or strategy engine; the original is dropped
 *               only when the engine emitted replacement frames, otherwise
 *               the packet is ACCEPTed untouched (BYPASS semantics).
 */
static rv_verdict capture_process(rv_capture *cap, const uint8_t *l3,
                                  size_t l3_len, int inbound)
{
    const uint8_t *frame;
    size_t frame_len;
    rv_packet pkt;
    int rc;

    cap->stats.frames_seen++;
    if (wrap_l3(cap, l3, l3_len, &frame, &frame_len) < 0) {
        cap->stats.truncated++;
        return RV_VERDICT_ACCEPT;
    }
    rc = rv_packet_parse(&pkt, frame, frame_len);
    if (rc < 0) {
        cap->stats.parse_errors++;
        return RV_VERDICT_ACCEPT;
    }
    if (rc == 0) {
        return RV_VERDICT_ACCEPT;
    }
    count_packet(cap, &pkt);

    if (inbound) {
        analyse_inbound(cap, &pkt, frame, frame_len);
        return RV_VERDICT_ACCEPT;
    }
    cap->stats.outgoing++;

    /*
     * The engine bypasses truncated packets, so a large Chrome ClientHello cut
     * by the snaplen (or a GSO super-packet) silently loses the strategy.
     * Keep a rate-limited debug breadcrumb so `log_level = debug` shows the
     * difference between curl (~300 B hello, never truncated) and Chrome
     * (large/PQ hello).
     */
    if (pkt.truncated && pkt.proto == IPPROTO_TCP && pkt.payload_len > 0 &&
        pkt.payload_off < frame_len) {
        size_t avail = frame_len - pkt.payload_off;

        if (avail > pkt.payload_len) {
            avail = pkt.payload_len;
        }
        if (avail >= 6 &&
            rv_l7_tls_clienthello_start(frame + pkt.payload_off, avail)) {
            cap->truncated_hellos++;
            if ((cap->truncated_hellos % 64u) == 1u) {
                LOG_DEBUG("capture: truncated TLS ClientHello "
                          "(queued=%zu bytes, snaplen=%d, %llu total); "
                          "the engine will bypass this flow as truncated",
                          avail, RV_NFQ_SNAPLEN,
                          (unsigned long long)cap->truncated_hellos);
            }
        }
    }

    if (cap->intercept_dns && pkt.proto == IPPROTO_UDP && pkt.dport == 53) {
        if (cap->dns == NULL) {
            /* Interception is configured but the proxy failed to start:
             * never black-hole DNS, let the kernel handle the query. */
            cap->stats.verdict_accept++;
            return RV_VERDICT_ACCEPT;
        }
        cap->stats.dns_events++;
        if (pkt.payload_len > 0 && pkt.payload_off <= frame_len) {
            size_t dns_len = pkt.payload_len;

            if (pkt.payload_off + dns_len > frame_len) {
                dns_len = frame_len - pkt.payload_off;
            }
            (void)rv_dns_intercept(cap->dns, &pkt, frame + pkt.payload_off,
                                   dns_len);
        }
        return RV_VERDICT_DROP;
    }

    if (cap->engine != NULL) {
        rv_engine_stats before;
        rv_engine_stats after;
        rv_flow_disposition disposition;

        rv_engine_get_stats(cap->engine, &before);
        disposition = rv_engine_on_packet(cap->engine, &pkt, frame, frame_len);
        rv_engine_get_stats(cap->engine, &after);
        if (after.injected_frames > before.injected_frames) {
            /*
             * Replacement segments/fakes were sent, normally the original must
             * be dropped.  Exception: the engine rebuilt the UDP original and
             * found it larger than the MTU (GSO super-packet/coalesced QUIC).
             * It cannot be re-emitted as one IPPROTO_RAW frame (EMSGSIZE), so
             * let the kernel deliver the captured packet and segment it: the
             * fakes are already on the wire, the real datagram follows.
             */
            if (rv_engine_keep_original(cap->engine)) {
                LOG_DEBUG("capture: oversized UDP original left to the "
                          "kernel (fakes injected, verdict accept)");
                cap->stats.verdict_accept++;
                return RV_VERDICT_ACCEPT;
            }
            cap->stats.verdict_drop++;
            return RV_VERDICT_DROP;
        }
        if (disposition == RV_FLOW_DISPOSITION_BLOCK) {
            cap->stats.verdict_drop++;
            return RV_VERDICT_DROP;
        }
        if (disposition == RV_FLOW_DISPOSITION_BYPASS) {
            cap->stats.flow_bypass_updates++;
        }
    }
    cap->stats.verdict_accept++;
    return RV_VERDICT_ACCEPT;
}

#endif /* RV_HAVE_NFQUEUE: ruleset + packet path */

#ifdef RV_HAVE_NFQUEUE


/*
 * Send a verdict without ever aborting the receive batch.  A non-zero return
 * from the NFQUEUE callback makes nfq_handle_packet() stop parsing the buffer
 * that was already read from the socket, so the remaining packets in it would
 * never be verdicted and would hang in the kernel queue.  Errors are counted
 * and logged, the batch keeps going.
 */
static int nfq_reply(struct nfq_q_handle *qh, rv_capture *cap, uint32_t id,
                     int drop)
{
    int rc = nfq_set_verdict(qh, id, drop ? NF_DROP : NF_ACCEPT, 0, NULL);

    if (rc < 0) {
        cap->stats.verdict_errors++;
        if ((cap->stats.verdict_errors % 64u) == 1u) {
            LOG_WARN("capture: nfq_set_verdict(id=%u,%s): %s (%llu total)",
                     id, drop ? "drop" : "accept", strerror(errno),
                     (unsigned long long)cap->stats.verdict_errors);
        }
    }
    return 0;
}

static int rv_nfq_callback(struct nfq_q_handle *qh, struct nfgenmsg *nfmsg,
                        struct nfq_data *nfa, void *data)
{
    rv_capture *cap = data;
    struct nfqnl_msg_packet_hdr *ph;
    unsigned char *l3 = NULL;
    uint32_t id = 0;
    int l3_len;
    rv_verdict verdict;

    (void)nfmsg;
    ph = nfq_get_msg_packet_hdr(nfa);
    if (ph == NULL) {
        /* Without a packet id no verdict can be addressed to this packet.
         * Aborting the batch would strand every other packet in it. */
        cap->stats.no_packet_id++;
        if ((cap->stats.no_packet_id % 64u) == 1u) {
            LOG_WARN("capture: NFQUEUE packet without header id "
                     "(%llu total)",
                     (unsigned long long)cap->stats.no_packet_id);
        }
        return 0;
    }
    id = ntohl(ph->packet_id);
    l3_len = nfq_get_payload(nfa, &l3);
    if (l3_len <= 0 || l3 == NULL) {
        cap->stats.parse_errors++;
        return nfq_reply(qh, cap, id, 0);
    }
    /* nfq_get_indev() is 0 for locally generated (outgoing) packets. */
    verdict = capture_process(cap, l3, (size_t)l3_len,
                              nfq_get_indev(nfa) != 0);
    cap->batch_count++;
    return nfq_reply(qh, cap, id, verdict == RV_VERDICT_DROP);
}

static int open_queue(rv_capture *cap, char *err, size_t errlen)
{
    cap->h = nfq_open();
    if (cap->h == NULL) {
        (void)snprintf(err, errlen, "nfq_open: %s", strerror(errno));
        return -1;
    }
    /*
     * nfq_unbind_pf/nfq_bind_pf are no-ops on kernels >= 3.8 and may report
     * -1 through libnfnetlink; only a failing IPv4 bind is fatal.
     */
    if (nfq_unbind_pf(cap->h, AF_INET) < 0) {
        LOG_DEBUG("capture: nfq_unbind_pf(AF_INET) returned -1 (ignored)");
    }
    if (nfq_bind_pf(cap->h, AF_INET) < 0) {
        (void)snprintf(err, errlen, "nfq_bind_pf(AF_INET): %s",
                       strerror(errno));
        return -1;
    }
    if (nfq_unbind_pf(cap->h, AF_INET6) < 0) {
        LOG_DEBUG("capture: nfq_unbind_pf(AF_INET6) returned -1 (ignored)");
    }
    if (nfq_bind_pf(cap->h, AF_INET6) < 0) {
        LOG_DEBUG("capture: nfq_bind_pf(AF_INET6) failed (IPv6 disabled)");
    }
    cap->qh = nfq_create_queue(cap->h, (uint16_t)cap->queue_num,
                               &rv_nfq_callback, cap);
    if (cap->qh == NULL) {
        (void)snprintf(err, errlen, "nfq_create_queue(%d): %s",
                       cap->queue_num, strerror(errno));
        return -1;
    }
    if (nfq_set_mode(cap->qh, NFQNL_COPY_PACKET, RV_NFQ_SNAPLEN) < 0) {
        (void)snprintf(err, errlen, "nfq_set_mode: %s", strerror(errno));
        return -1;
    }
    if (nfq_set_queue_maxlen(cap->qh, RV_NFQ_MAXLEN) < 0) {
        LOG_WARN("capture: nfq_set_queue_maxlen(%d) failed: %s",
                 RV_NFQ_MAXLEN, strerror(errno));
    }
    (void)nfnl_rcvbufsiz(nfq_nfnlh(cap->h), RV_NFQ_RCVBUF);
    /*
     * FAIL_OPEN: if userspace stops reading (crash, SIGKILL, overload), the
     * kernel keeps accepting instead of dropping - the network survives.
     * GSO: hand over large GSO packets instead of dropping them.
     */
    (void)nfq_set_queue_flags(cap->qh, NFQA_CFG_F_FAIL_OPEN,
                              NFQA_CFG_F_FAIL_OPEN);
    (void)nfq_set_queue_flags(cap->qh, NFQA_CFG_F_GSO, NFQA_CFG_F_GSO);

    cap->buf_size = RV_NFQ_BUF_SIZE;
    cap->buf = malloc(cap->buf_size);
    if (cap->buf == NULL) {
        (void)snprintf(err, errlen, "out of memory for the NFQUEUE buffer");
        return -1;
    }
    LOG_INFO("capture: nftables inet %s -> NFQUEUE %d (mark=0x%x dns=%d "
             "rcvbuf=%u)", RV_NFT_TABLE, cap->queue_num, cap->mark,
             cap->intercept_dns, (unsigned)RV_NFQ_RCVBUF);
    return 0;
}

#endif /* RV_HAVE_NFQUEUE */

/* ---------------------------------------------------------------------- */
/* Lifecycle                                                              */
/* ---------------------------------------------------------------------- */

int rv_capture_backend_available(void)
{
#ifdef RV_HAVE_NFQUEUE
    return 1;
#else
    return 0;
#endif
}

int rv_capture_restore_saved_offloads(void)
{
    /* The NFQUEUE backend never disables TSO/GSO. */
    return 0;
}

rv_capture *rv_capture_open(const rv_config *cfg, const char *ifname,
                            char *err, size_t errlen)
{
    rv_capture *cap;

    if (cfg == NULL) {
        (void)snprintf(err, errlen, "no configuration");
        return NULL;
    }
    cap = calloc(1, sizeof(*cap));
    if (cap == NULL) {
        (void)snprintf(err, errlen, "out of memory");
        return NULL;
    }
    cap->queue_num = cfg->global.queue_num > 0 ? cfg->global.queue_num
                                               : RV_DEFAULT_QUEUE_NUM;
    cap->mark = cfg->global.tx_mark;
    cap->intercept_dns = rv_dns_intercept_enabled(cfg);
    rv_strlcpy(cap->ifname, sizeof(cap->ifname),
               ifname != NULL && *ifname != '\0' ? ifname : "?");

#ifndef RV_HAVE_NFQUEUE
    LOG_WARN("capture: built without libnetfilter_queue; the daemon runs "
             "without packet interception (diagnostic mode)");
    return cap;
#else
    rv_capture_nft_cleanup();
    {
        char script[4096];
        char first_err[192];

        first_err[0] = '\0';
        if (build_ruleset(cfg, cap->queue_num, cap->intercept_dns, 1,
                          cfg->global.mss > 0, script,
                          sizeof(script), err, errlen) < 0) {
            free(cap);
            return NULL;
        }
        LOG_DEBUG("nftables ruleset:\n%s", script);
        if (nft_apply(script, err, errlen) < 0) {
            /*
             * Conntrack byte counters need a recent kernel.  Retry with the
             * packet-count-only ruleset so an old nft/kernel degrades to the
             * previous behaviour instead of refusing to start.
             */
            (void)snprintf(first_err, sizeof(first_err), "%s", err);
            if (build_ruleset(cfg, cap->queue_num, cap->intercept_dns, 0, 0,
                              script, sizeof(script), err, errlen) < 0) {
                free(cap);
                return NULL;
            }
            LOG_DEBUG("nftables ruleset (no byte cutoff):\n%s", script);
            if (nft_apply(script, err, errlen) < 0) {
                free(cap);
                return NULL;
            }
            LOG_WARN("capture: byte cutoff unsupported (%s); falling back to "
                     "packet-count cutoff only", first_err);
        }
    }
    cap->table_installed = 1;
    (void)nft_helper_start();

    if (open_queue(cap, err, errlen) < 0) {
        nft_helper_stop();
        if (cap->qh != NULL) {
            nfq_destroy_queue(cap->qh);
            cap->qh = NULL;
        }
        if (cap->h != NULL) {
            nfq_close(cap->h);
            cap->h = NULL;
        }
        free(cap->buf);
        rv_capture_nft_cleanup();
        free(cap);
        return NULL;
    }
    LOG_INFO("capture: interface=%s (nftables hooks apply to all interfaces)",
             cap->ifname);
    return cap;
#endif
}

void rv_capture_close(rv_capture *cap)
{
    if (cap == NULL) {
        return;
    }
#ifdef RV_HAVE_NFQUEUE
    if (cap->qh != NULL) {
        nfq_destroy_queue(cap->qh);
        cap->qh = NULL;
    }
    if (cap->h != NULL) {
        nfq_close(cap->h);
        cap->h = NULL;
    }
    free(cap->buf);
    cap->buf = NULL;
#endif
    if (cap->table_installed) {
#ifdef RV_HAVE_NFQUEUE
        if (g_nft_helper >= 0) {
            /* The privileged helper deletes the table (and does it even if
             * this process is killed before finishing the shutdown). */
            nft_helper_stop();
        } else {
            rv_capture_nft_cleanup();
        }
#else
        rv_capture_nft_cleanup();
#endif
        cap->table_installed = 0;
        if (rv_capture_nft_present()) {
            LOG_ERROR("nftables table inet %s is still installed; retrying",
                      RV_NFT_TABLE);
            rv_capture_nft_cleanup();
            if (rv_capture_nft_present()) {
                LOG_ERROR("cleanup failed: run `sudo nft delete table inet "
                          "%s` and check `sudo nft list ruleset`",
                          RV_NFT_TABLE);
            }
        }
    }
    free(cap);
}

void rv_capture_set_dns(rv_capture *cap, struct rv_dns *dns)
{
    if (cap != NULL) {
        cap->dns = dns;
    }
}

void rv_capture_get_stats(const rv_capture *cap, rv_capture_stats *out)
{
    if (out == NULL) {
        return;
    }
    if (cap == NULL) {
        memset(out, 0, sizeof(*out));
        return;
    }
    *out = cap->stats;
}

const char *rv_capture_interface(const rv_capture *cap)
{
    return cap != NULL ? cap->ifname : "?";
}

int rv_capture_read(rv_capture *cap, struct rv_engine *engine, int timeout_ms)
{
    uint64_t deadline;

    if (cap == NULL) {
        return -1;
    }
    cap->engine = engine;
    if (timeout_ms < 0) {
        timeout_ms = 0;
    }
    deadline = monotonic_ms() + (uint64_t)timeout_ms;

    for (;;) {
        uint64_t now = monotonic_ms();
        uint32_t policy_wait = 0;
        int wait_ms = RV_TICK_MS;
        int handled = 0;

        /*
         * Stage timers are the only source of policy transitions that do not
         * depend on a packet; shortening the poll timeout keeps the timeout
         * error well below the smallest useful stage timeout.
         */
        if (engine != NULL) {
            policy_wait = rv_engine_service(engine, now);
        }
        if (policy_wait != 0 && policy_wait < (uint32_t)wait_ms) {
            wait_ms = (int)policy_wait;
        }
        if (timeout_ms != 0) {
            if (now >= deadline) {
                break;
            }
            if (deadline - now < (uint64_t)wait_ms) {
                wait_ms = (int)(deadline - now);
            }
            if (wait_ms <= 0) {
                wait_ms = 1;
            }
        }
#ifdef RV_HAVE_NFQUEUE
        if (cap->h == NULL) {
            return -1;
        }
        {
            struct pollfd pfd;
            int rc;

            pfd.fd = nfq_fd(cap->h);
            pfd.events = POLLIN;
            pfd.revents = 0;
            rc = poll(&pfd, 1, wait_ms);
            if (rc < 0) {
                if (errno == EINTR) {
                    return 0;
                }
                cap->stats.read_errors++;
                LOG_ERROR("capture: poll(NFQUEUE): %s", strerror(errno));
                return -1;
            }
            if (rc > 0) {
                ssize_t n = recv(pfd.fd, cap->buf, cap->buf_size, 0);

                if (n < 0) {
                    if (errno == EINTR || errno == EAGAIN) {
                        return 0;
                    }
                    if (errno == ENOBUFS) {
                        /* The kernel dropped queued packets: not an error
                         * of ours, but it must be visible in the stats. */
                        cap->stats.rx_enobufs++;
                        if ((cap->stats.rx_enobufs % 64u) == 1u) {
                            LOG_WARN("capture: recv(NFQUEUE) ENOBUFS: "
                                     "kernel dropped packets (%llu total)",
                                     (unsigned long long)cap->stats.rx_enobufs);
                        }
                        return 0;
                    }
                    cap->stats.read_errors++;
                    LOG_ERROR("capture: recv(NFQUEUE): %s", strerror(errno));
                    return -1;
                }
                cap->batch_count = 0;
                {
                    int hrc = nfq_handle_packet(cap->h, (char *)cap->buf,
                                                (int)n);

                    if (hrc < 0) {
                        cap->stats.nfq_batch_errors++;
                        if ((cap->stats.nfq_batch_errors % 64u) == 1u) {
                            LOG_WARN("capture: nfq_handle_packet: %s "
                                     "(%llu total)", strerror(errno),
                                     (unsigned long long)
                                         cap->stats.nfq_batch_errors);
                        }
                    }
                }
                handled = (int)cap->batch_count;
            }
        }
#else
        (void)poll(NULL, 0, wait_ms);
#endif
        if (handled > 0) {
            return handled;
        }
        if (timeout_ms == 0 || monotonic_ms() >= deadline) {
            break;
        }
    }
    return 0;
}





/*
 * Test-only entry point: render the nftables ruleset into a buffer without
 * touching the kernel.  Compiled only for tests/capture_ruleset_test.c via
 * -DRV_CAPTURE_RULESET_TEST; the production build is unchanged.
 */
#if defined(RV_CAPTURE_RULESET_TEST) && defined(RV_HAVE_NFQUEUE)
int rv_capture_test_render_ruleset(const rv_config *cfg, int queue_num,
                                   int intercept_dns, int byte_cut,
                                   int clamp_mss, char *buf, size_t bufsz,
                                   char *err, size_t errlen)
{
    return build_ruleset(cfg, queue_num, intercept_dns, byte_cut, clamp_mss,
                         buf, bufsz, err, errlen);
}

/* Test-only view of the NFQUEUE sizing constants (see capture.c header). */
size_t rv_capture_test_snaplen(void)
{
    return RV_NFQ_SNAPLEN;
}

size_t rv_capture_test_buf_size(void)
{
    return RV_NFQ_BUF_SIZE;
}
#endif
