#include "sender.h"

#include <arpa/inet.h>
#include <errno.h>
#include <net/if.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <unistd.h>

#include "common.h"
#include "log.h"

#ifndef SO_MARK
#define SO_MARK 36
#endif

#define RV_SENDER_BATCH_MAX 64

struct rv_sender {
    int fd4;
    int fd6;
    unsigned int mtu;
    unsigned int ifindex;
    char ifname[RV_IFNAMSIZ];
};

static unsigned int read_mtu(const char *ifname)
{
    struct ifreq ifr;
    int fd;
    unsigned int mtu = 1500;

    if (ifname == NULL || *ifname == '\0') {
        return mtu;
    }
    fd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (fd < 0) {
        return mtu;
    }
    memset(&ifr, 0, sizeof(ifr));
    rv_strlcpy(ifr.ifr_name, sizeof(ifr.ifr_name), ifname);
    if (ioctl(fd, SIOCGIFMTU, &ifr) == 0 && ifr.ifr_mtu > 0) {
        mtu = (unsigned int)ifr.ifr_mtu;
    }
    close(fd);
    return mtu;
}

static int bind_device(int fd, const char *ifname, char *err, size_t errlen)
{
#ifdef SO_BINDTODEVICE
    if (ifname != NULL && *ifname != '\0' &&
        setsockopt(fd, SOL_SOCKET, SO_BINDTODEVICE, ifname,
                   strlen(ifname) + 1) < 0) {
        (void)snprintf(err, errlen, "SO_BINDTODEVICE(%s): %s",
                       ifname, strerror(errno));
        return -1;
    }
#else
    (void)fd;
    (void)ifname;
    (void)err;
    (void)errlen;
#endif
    return 0;
}

static int open_raw(int family, const char *ifname, uint32_t mark,
                    char *err, size_t errlen)
{
    int fd;
    int one = 1;

    fd = socket(family, SOCK_RAW | SOCK_CLOEXEC, IPPROTO_RAW);
    if (fd < 0) {
        (void)snprintf(err, errlen,
                       "socket(AF_INET%s, IPPROTO_RAW) failed: %s "
                       "(CAP_NET_RAW or root is required)",
                       family == AF_INET6 ? "6" : "", strerror(errno));
        return -1;
    }
    if (family == AF_INET) {
        if (setsockopt(fd, IPPROTO_IP, IP_HDRINCL, &one,
                       sizeof(one)) < 0) {
            (void)snprintf(err, errlen, "IP_HDRINCL: %s", strerror(errno));
            close(fd);
            return -1;
        }
    } else {
#ifdef IPV6_HDRINCL
        /* Linux usually includes the header for IPPROTO_RAW already; the
         * option is best-effort because some kernels return ENOPROTOOPT. */
        if (setsockopt(fd, IPPROTO_IPV6, IPV6_HDRINCL, &one,
                       sizeof(one)) < 0) {
            LOG_DEBUG("sender: IPV6_HDRINCL not accepted: %s",
                      strerror(errno));
        }
#endif
    }
    if (mark != 0) {
#ifdef SO_MARK
        if (setsockopt(fd, SOL_SOCKET, SO_MARK, &mark,
                       sizeof(mark)) < 0) {
            (void)snprintf(err, errlen,
                           "SO_MARK=0x%x: %s (CAP_NET_ADMIN may be required)",
                           mark, strerror(errno));
            close(fd);
            return -1;
        }
#else
        (void)mark;
#endif
    }
    if (bind_device(fd, ifname, err, errlen) < 0) {
        close(fd);
        return -1;
    }
    return fd;
}

rv_sender *rv_sender_create(const char *ifname, uint32_t mark,
                            char *err, size_t errlen)
{
    rv_sender *sender;

    if (err != NULL && errlen > 0) {
        err[0] = '\0';
    }
    if (ifname != NULL && strlen(ifname) >= RV_IFNAMSIZ) {
        (void)snprintf(err, errlen, "invalid interface name");
        return NULL;
    }
    if (ifname != NULL && *ifname != '\0' &&
        if_nametoindex(ifname) == 0) {
        (void)snprintf(err, errlen, "unknown interface '%s': %s",
                       ifname, strerror(errno));
        return NULL;
    }

    sender = calloc(1, sizeof(*sender));
    if (sender == NULL) {
        (void)snprintf(err, errlen, "out of memory");
        return NULL;
    }
    sender->fd4 = -1;
    sender->fd6 = -1;
    sender->mtu = read_mtu(ifname);
    if (ifname != NULL && *ifname != '\0') {
        sender->ifindex = if_nametoindex(ifname);
        rv_strlcpy(sender->ifname, sizeof(sender->ifname), ifname);
    }

    sender->fd4 = open_raw(AF_INET, sender->ifname, mark, err, errlen);
    if (sender->fd4 < 0) {
        rv_sender_destroy(sender);
        return NULL;
    }
    sender->fd6 = open_raw(AF_INET6, sender->ifname, mark, err, errlen);
    if (sender->fd6 < 0) {
        rv_sender_destroy(sender);
        return NULL;
    }
    LOG_INFO("sender: L3 raw sockets ready (ifname='%s', mark=0x%x, mtu=%u)",
             sender->ifname[0] != '\0' ? sender->ifname : "(route)",
             mark, sender->mtu);
    return sender;
}

unsigned int rv_sender_mtu(const rv_sender *sender)
{
    if (sender == NULL || sender->mtu < 576) {
        return 1500;
    }
    return sender->mtu;
}

void rv_sender_destroy(rv_sender *sender)
{
    if (sender == NULL) {
        return;
    }
    if (sender->fd4 >= 0) {
        close(sender->fd4);
    }
    if (sender->fd6 >= 0) {
        close(sender->fd6);
    }
    free(sender);
}

int rv_sender_l3_addr(const uint8_t *data, size_t len,
                      struct sockaddr_storage *addr, socklen_t *addrlen)
{
    if (data == NULL || addr == NULL || addrlen == NULL || len < 20) {
        return -1;
    }
    memset(addr, 0, sizeof(*addr));
    if ((data[0] >> 4) == 4) {
        struct sockaddr_in *sin = (struct sockaddr_in *)addr;

        sin->sin_family = AF_INET;
        sin->sin_port = 0; /* IPPROTO_RAW requires 0, else EINVAL */
        memcpy(&sin->sin_addr, data + 16, 4);
        *addrlen = sizeof(*sin);
        return 0;
    }
    if ((data[0] >> 4) == 6 && len >= 40) {
        struct sockaddr_in6 *sin6 = (struct sockaddr_in6 *)addr;

        sin6->sin6_family = AF_INET6;
        sin6->sin6_port = 0; /* IPPROTO_RAW requires 0, else EINVAL */
        memcpy(&sin6->sin6_addr, data + 24, 16);
        *addrlen = sizeof(*sin6);
        return 0;
    }
    return -1;
}

int rv_sender_send_batch(rv_sender *sender, const rv_tx_frame *frames,
                         size_t count)
{
    struct mmsghdr msgs4[RV_SENDER_BATCH_MAX];
    struct iovec iov4[RV_SENDER_BATCH_MAX];
    struct sockaddr_in addrs4[RV_SENDER_BATCH_MAX];
    struct mmsghdr msgs6[RV_SENDER_BATCH_MAX];
    struct iovec iov6[RV_SENDER_BATCH_MAX];
    struct sockaddr_in6 addrs6[RV_SENDER_BATCH_MAX];
    size_t n4 = 0;
    size_t n6 = 0;
    size_t i;
    int sent4 = 0;
    int sent6 = 0;

    if (sender == NULL || frames == NULL || count == 0) {
        return -1;
    }
    if (count > RV_SENDER_BATCH_MAX) {
        count = RV_SENDER_BATCH_MAX;
    }
    memset(msgs4, 0, sizeof(msgs4));
    memset(iov4, 0, sizeof(iov4));
    memset(addrs4, 0, sizeof(addrs4));
    memset(msgs6, 0, sizeof(msgs6));
    memset(iov6, 0, sizeof(iov6));
    memset(addrs6, 0, sizeof(addrs6));

    for (i = 0; i < count; i++) {
        const uint8_t *data = frames[i].data;
        size_t len = frames[i].len;

        struct sockaddr_storage ss;
        socklen_t sslen;

        if (rv_sender_l3_addr(data, len, &ss, &sslen) < 0) {
            return -1;
        }
        if (ss.ss_family == AF_INET) {
            if (n4 >= RV_SENDER_BATCH_MAX) {
                return -1;
            }
            memcpy(&addrs4[n4], &ss, sslen);
            iov4[n4].iov_base = (void *)data;
            iov4[n4].iov_len = len;
            msgs4[n4].msg_hdr.msg_name = &addrs4[n4];
            msgs4[n4].msg_hdr.msg_namelen = sslen;
            msgs4[n4].msg_hdr.msg_iov = &iov4[n4];
            msgs4[n4].msg_hdr.msg_iovlen = 1;
            n4++;
        } else {
            if (n6 >= RV_SENDER_BATCH_MAX) {
                return -1;
            }
            memcpy(&addrs6[n6], &ss, sslen);
            if (sender->ifindex != 0 && addrs6[n6].sin6_scope_id == 0 &&
                IN6_IS_ADDR_LINKLOCAL(&addrs6[n6].sin6_addr)) {
                addrs6[n6].sin6_scope_id = sender->ifindex;
            }
            iov6[n6].iov_base = (void *)data;
            iov6[n6].iov_len = len;
            msgs6[n6].msg_hdr.msg_name = &addrs6[n6];
            msgs6[n6].msg_hdr.msg_namelen = sslen;
            msgs6[n6].msg_hdr.msg_iov = &iov6[n6];
            msgs6[n6].msg_hdr.msg_iovlen = 1;
            n6++;
        }
    }

    if (n4 > 0) {
        sent4 = sendmmsg(sender->fd4, msgs4, (unsigned int)n4, 0);
        if (sent4 < 0) {
            if (errno == EINTR || errno == EAGAIN ||
                errno == EWOULDBLOCK) {
                return 0;
            }
            return -1;
        }
    }
    if (n6 > 0) {
        sent6 = sendmmsg(sender->fd6, msgs6, (unsigned int)n6, 0);
        if (sent6 < 0) {
            if (errno == EINTR || errno == EAGAIN ||
                errno == EWOULDBLOCK) {
                return sent4;
            }
            return -1;
        }
    }
    return sent4 + sent6;
}
