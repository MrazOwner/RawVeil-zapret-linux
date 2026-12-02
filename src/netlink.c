#include "netlink.h"

#include "common.h"
#include "log.h"

#include <arpa/inet.h>
#include <errno.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <net/if.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <unistd.h>

/*
 * Probing 0.0.0.0/:: makes the kernel return the *local* route
 * (dst_len=32/128, type=local, dev lo), which is useless for finding the
 * uplink.  Ask for a route to a real external address instead: the answer is
 * exactly the interface that would carry such traffic (policy routing
 * included).
 */
#define RV_ROUTE_PROBE_V4 "1.1.1.1"
#define RV_ROUTE_PROBE_V6 "2001:4860:4860::8888"

static int interface_is_loopback(const char *ifname)
{
    struct ifreq ifr;
    int fd;
    int loopback = 0;

    fd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (fd < 0) {
        return strcmp(ifname, "lo") == 0;
    }
    memset(&ifr, 0, sizeof(ifr));
    rv_strlcpy(ifr.ifr_name, sizeof(ifr.ifr_name), ifname);
    if (ioctl(fd, SIOCGIFFLAGS, &ifr) == 0) {
        loopback = (ifr.ifr_flags & IFF_LOOPBACK) != 0;
    } else {
        loopback = strcmp(ifname, "lo") == 0;
    }
    close(fd);
    return loopback;
}

/*
 * Send one RTM_GETROUTE request.  dst == NULL with dump != 0 enumerates the
 * main table instead of performing a single lookup.
 */
static int nl_route_request(int family, const void *dst, size_t dst_len,
                            int dump, char *buf, size_t bufsz,
                            ssize_t *out_len)
{
    struct {
        struct nlmsghdr nlh;
        struct rtmsg rtm;
        char attrs[RTA_SPACE(16)];
    } req;
    struct sockaddr_nl nladdr;
    struct msghdr msg;
    struct iovec iov;
    int fd;
    int rc = -1;

    if (buf == NULL || out_len == NULL || dst_len > 16) {
        return -1;
    }
    memset(&req, 0, sizeof(req));
    req.nlh.nlmsg_len = NLMSG_LENGTH(sizeof(req.rtm));
    req.nlh.nlmsg_type = RTM_GETROUTE;
    req.nlh.nlmsg_flags = NLM_F_REQUEST | (dump ? NLM_F_DUMP : 0);
    req.nlh.nlmsg_seq = (unsigned)getpid();
    req.rtm.rtm_family = (unsigned char)family;
    req.rtm.rtm_dst_len = (unsigned char)(dump ? 0 : dst_len);
    req.rtm.rtm_table = RT_TABLE_MAIN;
    if (!dump && dst != NULL && dst_len > 0) {
        struct rtattr *rta = (struct rtattr *)((char *)&req +
                                               NLMSG_ALIGN(req.nlh.nlmsg_len));

        rta->rta_type = RTA_DST;
        rta->rta_len = (unsigned short)RTA_LENGTH(dst_len);
        memcpy(RTA_DATA(rta), dst, dst_len);
        req.nlh.nlmsg_len = NLMSG_ALIGN(req.nlh.nlmsg_len) +
                            RTA_ALIGN(rta->rta_len);
    }

    fd = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_ROUTE);
    if (fd < 0) {
        return -1;
    }
    memset(&nladdr, 0, sizeof(nladdr));
    nladdr.nl_family = AF_NETLINK;
    iov.iov_base = &req;
    iov.iov_len = req.nlh.nlmsg_len;
    memset(&msg, 0, sizeof(msg));
    msg.msg_name = &nladdr;
    msg.msg_namelen = sizeof(nladdr);
    msg.msg_iov = &iov;
    msg.msg_iovlen = 1;
    if (sendmsg(fd, &msg, 0) < 0) {
        close(fd);
        return -1;
    }

    *out_len = 0;
    for (;;) {
        ssize_t n;
        ssize_t rem;
        int done = 0;
        int failed = 0;

        n = recv(fd, buf + *out_len, bufsz - (size_t)*out_len, 0);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            break;
        }
        if (n == 0) {
            break;
        }
        rem = n;
        for (struct nlmsghdr *nlh = (struct nlmsghdr *)(buf + *out_len);
             NLMSG_OK(nlh, rem); nlh = NLMSG_NEXT(nlh, rem)) {
            if (nlh->nlmsg_type == NLMSG_DONE) {
                done = 1;
                break;
            }
            if (nlh->nlmsg_type == NLMSG_ERROR) {
                failed = 1;
                break;
            }
        }
        *out_len += n;
        if (failed) {
            break;
        }
        if (done || !dump || (size_t)*out_len >= bufsz) {
            rc = 0;
            break;
        }
    }
    close(fd);
    if (rc == 0 && *out_len == 0) {
        return -1;
    }
    return rc;
}

/*
 * Walk the reply and pick an RTA_OIF.  want_default != 0 accepts only real
 * default routes (dst_len == 0, main table, unicast) and prefers the lowest
 * metric; otherwise the first usable answer wins.
 */
static int nl_pick_oif(int family, const char *buf, ssize_t len,
                       int want_default, unsigned int *oif, long *metric)
{
    ssize_t rem = len;
    int have_best = 0;
    unsigned int best_oif = 0;
    long best_metric = -1;

    if (buf == NULL || len <= 0 || oif == NULL) {
        return -1;
    }
    for (struct nlmsghdr *nlh = (struct nlmsghdr *)buf; NLMSG_OK(nlh, rem);
         nlh = NLMSG_NEXT(nlh, rem)) {
        struct rtmsg *rtm;
        struct rtattr *attr;
        int attrlen;
        unsigned int cand_oif = 0;
        long cand_metric = -1;

        if (nlh->nlmsg_type != RTM_NEWROUTE) {
            continue;
        }
        rtm = (struct rtmsg *)NLMSG_DATA(nlh);
        if (rtm->rtm_family != family) {
            continue;
        }
        if (want_default) {
            if (rtm->rtm_dst_len != 0 || rtm->rtm_table != RT_TABLE_MAIN) {
                continue;
            }
            if (rtm->rtm_type != RTN_UNICAST &&
                rtm->rtm_type != RTN_UNSPEC) {
                continue;
            }
        }
        attrlen = RTM_PAYLOAD(nlh);
        for (attr = RTM_RTA(rtm); RTA_OK(attr, attrlen);
             attr = RTA_NEXT(attr, attrlen)) {
            if (attr->rta_type == RTA_OIF &&
                RTA_PAYLOAD(attr) >= sizeof(unsigned int)) {
                memcpy(&cand_oif, RTA_DATA(attr), sizeof(cand_oif));
            } else if (attr->rta_type == RTA_PRIORITY &&
                       RTA_PAYLOAD(attr) >= sizeof(unsigned int)) {
                unsigned int value;

                memcpy(&value, RTA_DATA(attr), sizeof(value));
                cand_metric = (long)value;
            }
        }
        if (cand_oif == 0) {
            continue;
        }
        {
            char name[RV_IFNAMSIZ];

            if (if_indextoname(cand_oif, name) == NULL ||
                interface_is_loopback(name)) {
                continue;
            }
        }
        if (!want_default) {
            *oif = cand_oif;
            if (metric != NULL) {
                *metric = cand_metric;
            }
            return 0;
        }
        if (!have_best || (cand_metric >= 0 &&
                           (best_metric < 0 || cand_metric < best_metric))) {
            have_best = 1;
            best_oif = cand_oif;
            best_metric = cand_metric;
        }
    }
    if (!have_best) {
        return -1;
    }
    *oif = best_oif;
    if (metric != NULL) {
        *metric = best_metric;
    }
    return 0;
}

/* Last-resort fallbacks for kernels without a usable netlink answer. */
static int proc_default_v4(char *ifname, size_t ifname_len)
{
    FILE *fp;
    char line[512];
    char best[RV_IFNAMSIZ] = "";
    unsigned long best_metric = 0;
    int found = 0;

    fp = fopen("/proc/net/route", "r");
    if (fp == NULL) {
        return -1;
    }
    if (fgets(line, sizeof(line), fp) == NULL) {
        fclose(fp);
        return -1;
    }
    while (fgets(line, sizeof(line), fp) != NULL) {
        char name[RV_IFNAMSIZ];
        unsigned long dest;
        unsigned long gateway;
        unsigned long flags;
        unsigned long metric;
        unsigned long mask;

        if (sscanf(line, "%15s %lx %lx %lx %*u %*u %lu %lx", name, &dest,
                   &gateway, &flags, &metric, &mask) != 6) {
            continue;
        }
        if (dest != 0 || mask != 0 || (flags & 0x1u) == 0) {
            continue;
        }
        if (interface_is_loopback(name)) {
            continue;
        }
        if (!found || metric < best_metric) {
            rv_strlcpy(best, sizeof(best), name);
            best_metric = metric;
            found = 1;
        }
    }
    fclose(fp);
    if (!found || strlen(best) >= ifname_len) {
        return -1;
    }
    rv_strlcpy(ifname, ifname_len, best);
    return 0;
}

static int proc_default_v6(char *ifname, size_t ifname_len)
{
    FILE *fp;
    char line[512];

    fp = fopen("/proc/net/ipv6_route", "r");
    if (fp == NULL) {
        return -1;
    }
    while (fgets(line, sizeof(line), fp) != NULL) {
        char dst[40];
        char dplen[8];
        char src[40];
        char splen[8];
        char nexthop[40];
        char metric[16];
        char name[RV_IFNAMSIZ];

        if (sscanf(line, "%39s %7s %39s %7s %39s %15s %*s %*s %*s %15s", dst,
                   dplen, src, splen, nexthop, metric, name) != 7) {
            continue;
        }
        if (strcmp(dplen, "00") != 0) {
            continue;
        }
        if (strspn(dst, "0") != strlen(dst)) {
            continue; /* only ::/0 */
        }
        if (interface_is_loopback(name)) {
            continue;
        }
        if (strlen(name) >= ifname_len) {
            continue;
        }
        rv_strlcpy(ifname, ifname_len, name);
        fclose(fp);
        return 0;
    }
    fclose(fp);
    return -1;
}

static int query_default(int family, char *ifname, size_t ifname_len,
                         char *err, size_t errlen)
{
    char buf[8192];
    ssize_t len = 0;
    unsigned int oif = 0;
    const char *probe_text = family == AF_INET ? RV_ROUTE_PROBE_V4
                                               : RV_ROUTE_PROBE_V6;
    unsigned char probe[16];
    size_t probe_len = family == AF_INET ? 4u : 16u;

    ifname[0] = '\0';

    /* 1. Route lookup for a real external address. */
    if (inet_pton(family, probe_text, probe) == 1 &&
        nl_route_request(family, probe, probe_len, 0, buf, sizeof(buf),
                         &len) == 0 &&
        nl_pick_oif(family, buf, len, 0, &oif, NULL) == 0) {
        if (if_indextoname(oif, ifname) != NULL) {
            return 0;
        }
        ifname[0] = '\0';
    }
    /* 2. Enumerate the main table and take the best default route. */
    len = 0;
    oif = 0;
    if (nl_route_request(family, NULL, 0, 1, buf, sizeof(buf), &len) == 0 &&
        nl_pick_oif(family, buf, len, 1, &oif, NULL) == 0) {
        if (if_indextoname(oif, ifname) != NULL) {
            return 0;
        }
        ifname[0] = '\0';
    }
    /* 3. /proc fallbacks. */
    if ((family == AF_INET ? proc_default_v4(ifname, ifname_len)
                           : proc_default_v6(ifname, ifname_len)) == 0) {
        return 0;
    }

    (void)snprintf(err, errlen,
                   "no default %s route found; pass --interface <ifname>",
                   family == AF_INET ? "IPv4" : "IPv6");
    return -1;
}

int rv_default_interface(char *ifname, size_t ifname_len,
                         char *err, size_t errlen)
{
    if (ifname == NULL || ifname_len == 0) {
        (void)snprintf(err, errlen, "invalid interface buffer");
        return -1;
    }
    ifname[0] = '\0';
    if (query_default(AF_INET, ifname, ifname_len, err, errlen) == 0) {
        return 0;
    }
    return query_default(AF_INET6, ifname, ifname_len, err, errlen);
}
