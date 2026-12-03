/*
 * DoH proxy test.
 *
 * Regression guard for a real bug: doh_exchange() used to create and destroy a
 * libcurl easy handle per query, i.e. a complete TCP+TLS+HTTP/2 handshake for
 * every single DNS lookup.  That made every cache miss cost 2+ round trips and
 * turned the resolver into "slow DNS" whenever RawVeil owned :53.
 *
 * The test runs a tiny in-process HTTP/1.1 DoH server that counts accepted
 * connections and drives the real proxy over its UDP socket.  Three lookups
 * must produce exactly one upstream connection.
 */
#include "config.h"
#include "dns.h"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <poll.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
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

/* ---------------------------------------------------------------- mock DoH */

static int mock_fd = -1;
static int mock_port;
static volatile int mock_stop;
static volatile int mock_conns;
static volatile int mock_requests;

static int mock_open(void)
{
    struct sockaddr_in addr;
    socklen_t len = sizeof(addr);
    int on = 1;
    int fd = socket(AF_INET, SOCK_STREAM, 0);

    if (fd < 0) {
        return -1;
    }
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &on, sizeof(on));
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = 0;
    if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) < 0 ||
        listen(fd, 8) < 0 ||
        getsockname(fd, (struct sockaddr *)&addr, &len) < 0) {
        close(fd);
        return -1;
    }
    mock_port = ntohs(addr.sin_port);
    return fd;
}

/* Read one HTTP request; returns body length or -1. */
static long mock_read_request(int fd, char *buf, size_t cap, size_t *total)
{
    size_t got = 0;
    char *sep;
    long body_len;
    const char *cl;

    for (;;) {
        ssize_t n;

        buf[got] = '\0';
        if (strstr(buf, "\r\n\r\n") != NULL) {
            break;
        }
        if (got + 1 >= cap) {
            return -1;
        }
        n = read(fd, buf + got, cap - 1 - got);
        if (n <= 0) {
            return -1;
        }
        got += (size_t)n;
    }
    buf[got] = '\0';
    sep = strstr(buf, "\r\n\r\n");
    if (sep == NULL) {
        return -1;
    }
    cl = strstr(buf, "Content-Length:");
    if (cl == NULL) {
        return -1;
    }
    body_len = strtol(cl + 15, NULL, 10);
    if (body_len < 0 || (size_t)body_len > cap) {
        return -1;
    }
    {
        size_t have = got - (size_t)(sep + 4 - buf);

        while (have < (size_t)body_len) {
            ssize_t n;

            if (got + 1 >= cap) {
                return -1;
            }
            n = read(fd, buf + got, cap - 1 - got);
            if (n <= 0) {
                return -1;
            }
            got += (size_t)n;
            have += (size_t)n;
        }
    }
    *total = got;
    return body_len;
}

static int mock_write_all(int fd, const char *data, size_t len)
{
    size_t off = 0;

    while (off < len) {
        ssize_t n = write(fd, data + off, len - off);

        if (n <= 0) {
            return -1;
        }
        off += (size_t)n;
    }
    return 0;
}

static void mock_serve(int fd)
{
    char buf[4096];
    char hdr[256];
    char body[2048];

    mock_conns++;
    for (;;) {
        size_t total = 0;
        long len = mock_read_request(fd, buf, sizeof(buf), &total);
        char *sep;
        size_t hdr_len;
        int hl;

        if (len < 12) {
            break;
        }
        sep = strstr(buf, "\r\n\r\n");
        hdr_len = (size_t)(sep + 4 - buf);
        memcpy(body, buf + hdr_len, (size_t)len);
        body[2] = (char)(body[2] | (char)0x80); /* QR=1 */
        hl = snprintf(hdr, sizeof(hdr),
                      "HTTP/1.1 200 OK\r\n"
                      "Content-Type: application/dns-message\r\n"
                      "Content-Length: %ld\r\n"
                      "Connection: keep-alive\r\n\r\n",
                      len);
        if (hl < 0 || mock_write_all(fd, hdr, (size_t)hl) < 0 ||
            mock_write_all(fd, body, (size_t)len) < 0) {
            break;
        }
        mock_requests++;
    }
    close(fd);
}

static void *mock_thread(void *arg)
{
    (void)arg;
    while (!mock_stop) {
        struct pollfd p;
        int fd;

        p.fd = mock_fd;
        p.events = POLLIN;
        p.revents = 0;
        if (poll(&p, 1, 100) <= 0) {
            continue;
        }
        fd = accept(mock_fd, NULL, NULL);
        if (fd < 0) {
            continue;
        }
        mock_serve(fd);
    }
    return NULL;
}

/* ------------------------------------------------------------------ client */

static size_t make_query(uint8_t *buf, uint16_t id)
{
    const char *name = "example.com";
    size_t p = 12;
    const char *dot = name;

    memset(buf, 0, 512);
    buf[0] = (uint8_t)(id >> 8);
    buf[1] = (uint8_t)(id & 0xff);
    buf[2] = 0x01; /* RD */
    buf[5] = 1;    /* QDCOUNT */
    for (;;) {
        const char *next = strchr(dot, '.');
        size_t len = next != NULL ? (size_t)(next - dot) : strlen(dot);

        buf[p++] = (uint8_t)len;
        memcpy(buf + p, dot, len);
        p += len;
        if (next == NULL) {
            break;
        }
        dot = next + 1;
    }
    buf[p++] = 0;
    buf[p++] = 0;
    buf[p++] = 1; /* A */
    buf[p++] = 0;
    buf[p++] = 1; /* IN */
    return p;
}

static int ask(uint16_t port, uint16_t id, uint8_t *reply)
{
    struct sockaddr_in addr;
    uint8_t query[512];
    size_t qlen = make_query(query, id);
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    struct pollfd p;
    ssize_t n;

    if (fd < 0) {
        return -1;
    }
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = htons(port);
    if (sendto(fd, query, qlen, 0, (struct sockaddr *)&addr,
               sizeof(addr)) != (ssize_t)qlen) {
        close(fd);
        return -1;
    }
    p.fd = fd;
    p.events = POLLIN;
    p.revents = 0;
    if (poll(&p, 1, 5000) <= 0) {
        close(fd);
        return -1;
    }
    n = recv(fd, reply, 512, 0);
    close(fd);
    if (n < 12) {
        return -1;
    }
    if ((((uint16_t)reply[0] << 8) | reply[1]) != id) {
        return -1;
    }
    return 0;
}

int main(void)
{
    rv_config cfg;
    rv_dns *dns;
    char err[256];
    pthread_t th;
    uint8_t resp[512];
    int i;

    mock_fd = mock_open();
    check(mock_fd >= 0, "mock DoH server listens");
    if (mock_fd < 0) {
        return 1;
    }
    if (pthread_create(&th, NULL, mock_thread, NULL) != 0) {
        close(mock_fd);
        return 1;
    }

    memset(&cfg, 0, sizeof(cfg));
    cfg.doh.enabled = 1;
    snprintf(cfg.doh.mode, sizeof(cfg.doh.mode), "doh");
    snprintf(cfg.doh.endpoint, sizeof(cfg.doh.endpoint),
             "http://127.0.0.1:%d/dns-query", mock_port);
    snprintf(cfg.doh.listen, sizeof(cfg.doh.listen), "127.0.0.1:15357");
    snprintf(cfg.doh.bootstrap_ips, sizeof(cfg.doh.bootstrap_ips),
             "127.0.0.1");
    cfg.doh.cache_ttl = 0;
    cfg.doh.negative_ttl = 0;
    cfg.doh.strict = 1;
    cfg.doh.block_plain = 1;

    err[0] = '\0';
    dns = rv_dns_start(&cfg, err, sizeof(err));
    check(dns != NULL, "proxy starts in DoH mode");
    if (dns == NULL) {
        printf("      start error: %s\n", err);
        mock_stop = 1;
        pthread_join(th, NULL);
        close(mock_fd);
        return 1;
    }

    for (i = 0; i < 3; i++) {
        char label[64];

        snprintf(label, sizeof(label), "query %d answered via upstream",
                 i + 1);
        check(ask(15357, (uint16_t)(0x2000 + i), resp) == 0, label);
    }
    check(mock_requests == 3, "upstream served every query");
    check(mock_conns == 1, "one upstream connection for three queries");

    rv_dns_stop(dns);
    mock_stop = 1;
    pthread_join(th, NULL);
    close(mock_fd);

    if (failures == 0) {
        printf("doh_proxy_test: all checks passed\n");
        return 0;
    }
    printf("doh_proxy_test: %d failure(s)\n", failures);
    return 1;
}

