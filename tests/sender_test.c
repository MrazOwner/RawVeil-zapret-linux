#include "sender.h"

#include <arpa/inet.h>
#include <stdio.h>
#include <string.h>

static int check_v4(void)
{
    uint8_t pkt[20];
    struct sockaddr_storage ss;
    socklen_t len;

    memset(pkt, 0, sizeof(pkt));
    pkt[0] = 0x45;
    pkt[16] = 192;
    pkt[17] = 0;
    pkt[18] = 2;
    pkt[19] = 55;
    if (rv_sender_l3_addr(pkt, sizeof(pkt), &ss, &len) < 0 ||
        ss.ss_family != AF_INET || len != sizeof(struct sockaddr_in)) {
        return -1;
    }
    if (((struct sockaddr_in *)&ss)->sin_port != 0 ||
        ((struct sockaddr_in *)&ss)->sin_addr.s_addr !=
            inet_addr("192.0.2.55")) {
        return -1;
    }
    return 0;
}

static int check_v6(void)
{
    uint8_t pkt[40];
    struct sockaddr_storage ss;
    socklen_t len;

    memset(pkt, 0, sizeof(pkt));
    pkt[0] = 0x60;
    pkt[24] = 0x20;
    pkt[25] = 0x01;
    pkt[26] = 0x0d;
    pkt[27] = 0xb8;
    pkt[39] = 1;
    if (rv_sender_l3_addr(pkt, sizeof(pkt), &ss, &len) < 0 ||
        ss.ss_family != AF_INET6 || len != sizeof(struct sockaddr_in6)) {
        return -1;
    }
    if (((struct sockaddr_in6 *)&ss)->sin6_port != 0 ||
        memcmp(&((struct sockaddr_in6 *)&ss)->sin6_addr, pkt + 24, 16) != 0) {
        return -1;
    }
    return 0;
}

int main(void)
{
    uint8_t bad[20];
    struct sockaddr_storage ss;
    socklen_t sl;

    if (check_v4() < 0) {
        printf("FAIL: IPv4 raw destination/zero port\n");
        return 1;
    }
    if (check_v6() < 0) {
        printf("FAIL: IPv6 raw destination/zero port\n");
        return 1;
    }
    memset(bad, 0, sizeof(bad));
    bad[0] = 0x20;
    if (rv_sender_l3_addr(bad, sizeof(bad), NULL, NULL) == 0 ||
        rv_sender_l3_addr(bad, sizeof(bad), &ss, &sl) == 0) {
        /* NULL arguments and an unknown IP version must both be rejected. */
        printf("FAIL: invalid raw destination accepted\n");
        return 1;
    }
    printf("all sender address tests passed\n");
    return 0;
}
