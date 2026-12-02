#include "config.h"
#include "dns.h"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

static int failures;
static int stub_fd = -1;

static void check(int condition, const char *name)
{
    if (condition) {
        printf("ok:   %s\n", name);
    } else {
        printf("FAIL: %s\n", name);
        failures++;
    }
}

static size_t make_query(uint8_t *buf)
{
    size_t p = 12;
    const char *labels[] = { "cache", "test" };
    size_t i;

    memset(buf, 0, 512);
    buf[0] = 0xab;
    buf[1] = 0xcd;
    buf[2] = 0x01;
    buf[5] = 1;
    for (i = 0; i < sizeof(labels) / sizeof(labels[0]); i++) {
        size_t n = strlen(labels[i]);

        buf[p++] = (uint8_t)n;
        memcpy(buf + p, labels[i], n);
        p += n;
    }
    buf[p++] = 0;
    buf[p++] = 0;
    buf[p++] = 1;
    buf[p++] = 0;
    buf[p++] = 1;
    return p;
}

static int stub_response(const uint8_t *query, size_t qlen,
                         uint8_t *out, size_t *outlen)
{
    size_t p = 12;

    if (qlen < 12) {
        return -1;
    }
    while (p < qlen && query[p] != 0) {
        p += 1 + query[p];
    }
    p += 5;
    if (p > qlen || p + 16 > 512) {
        return -1;
    }
    memcpy(out, query, p);
    out[2] = (uint8_t)((out[2] & 1u) | 0x80u);
    out[3] = (uint8_t)((out[3] & 0xf0u) | 0x80u);
    out[6] = 0;
    out[7] = 1;
    out[8] = 0;
    out[9] = 0;
    out[10] = 0;
    out[11] = 0;
    out[p++] = 0xc0;
    out[p++] = 0x0c;
    out[p++] = 0;
    out[p++] = 1;
    out[p++] = 0;
    out[p++] = 1;
    out[p++] = 0;
    out[p++] = 0;
    out[p++] = 0;
    out[p++] = 60;
    out[p++] = 0;
    out[p++] = 4;
    out[p++] = 192;
    out[p++] = 0;
    out[p++] = 2;
    out[p++] = 99;
    *outlen = p;
    return 0;
}

static void *stub_thread(void *arg)
{
    int client;
    struct sockaddr_in peer;
    socklen_t peerlen = sizeof(peer);
    char req[8192];
    size_t used = 0;
    size_t content_len = 0;
    uint8_t query[512];
    uint8_t response[512];
    size_t response_len = 0;
    char header[512];
    int n;
    (void)arg;

    client = accept(stub_fd, (struct sockaddr *)&peer, &peerlen);
    if (client < 0) {
        return NULL;
    }
    while (used < sizeof(req) - 1) {
        char *end;
        char *cl;

        n = (int)recv(client, req + used, sizeof(req) - 1 - used, 0);
        if (n <= 0) {
            close(client);
            return NULL;
        }
        used += (size_t)n;
        req[used] = '\0';
        end = strstr(req, "\r\n\r\n");
        if (end == NULL) {
            continue;
        }
        cl = strstr(req, "Content-Length:");
        if (cl == NULL) {
            close(client);
            return NULL;
        }
        content_len = strtoul(cl + 15, NULL, 10);
        if (used >= (size_t)(end + 4 - req) + content_len) {
            break;
        }
    }
    {
        char *body = strstr(req, "\r\n\r\n");
        n = (int)(used - (size_t)(body + 4 - req));
        if (n <= 0 || content_len == 0 || content_len > sizeof(query) ||
            (size_t)n < content_len) {
            close(client);
            return NULL;
        }
        memcpy(query, body + 4, content_len);
    }
    if (stub_response(query, content_len, response, &response_len) < 0) {
        close(client);
        return NULL;
    }
    snprintf(header, sizeof(header),
             "HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\n"
             "Content-Length: %zu\r\nConnection: close\r\n\r\n",
             response_len);
    (void)send(client, header, strlen(header), 0);
    (void)send(client, response, response_len, 0);
    close(client);
    return NULL;
}

static int send_query(int fd, uint16_t port, uint8_t *query, size_t len,
                      uint8_t *response, size_t response_size)
{
    struct sockaddr_in addr;
    ssize_t n;

    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    inet_pton(AF_INET, "127.0.0.1", &addr.sin_addr);
    if (sendto(fd, query, len, 0, (struct sockaddr *)&addr,
               sizeof(addr)) != (ssize_t)len) {
        return -1;
    }
    n = recv(fd, response, response_size, 0);
    return n > 0 ? (int)n : -1;
}

int main(void)
{
    rv_config cfg;
    rv_dns *dns;
    rv_dns_stats stats;
    struct sockaddr_in addr;
    pthread_t thread;
    uint8_t query[512];
    uint8_t response[512];
    size_t query_len;
    int fd;
    int n;
    char err[256];

    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons(18444);
    inet_pton(AF_INET, "127.0.0.1", &addr.sin_addr);
    stub_fd = socket(AF_INET, SOCK_STREAM, 0);
    check(stub_fd >= 0, "create DoH stub socket");
    if (stub_fd < 0) {
        return 1;
    }
    {
        int one = 1;
        setsockopt(stub_fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    }
    check(bind(stub_fd, (struct sockaddr *)&addr, sizeof(addr)) == 0,
          "bind DoH stub");
    check(listen(stub_fd, 1) == 0, "listen DoH stub");
    pthread_create(&thread, NULL, stub_thread, NULL);

    rv_config_defaults(&cfg);
    cfg.doh.enabled = 1;
    rv_strlcpy(cfg.doh.mode, sizeof(cfg.doh.mode), "doh");
    rv_strlcpy(cfg.doh.endpoint, sizeof(cfg.doh.endpoint),
               "http://doh.test:18444/dns-query");
    rv_strlcpy(cfg.doh.bootstrap_ips, sizeof(cfg.doh.bootstrap_ips),
               "127.0.0.1");
    rv_strlcpy(cfg.doh.servers, sizeof(cfg.doh.servers),
               "127.0.0.1#doh.test");
    rv_strlcpy(cfg.doh.listen, sizeof(cfg.doh.listen),
               "127.0.0.1:15354");
    cfg.doh.cache_ttl = 60;
    cfg.doh.strict = 1;

    query_len = make_query(query);
    err[0] = '\0';
    dns = rv_dns_start(&cfg, err, sizeof(err));
    check(dns != NULL, "start DoH cache proxy");
    if (dns == NULL) {
        printf("error: %s\n", err);
        close(stub_fd);
        rv_config_free(&cfg);
        return 1;
    }
    fd = socket(AF_INET, SOCK_DGRAM, 0);
    n = send_query(fd, 15354, query, query_len, response, sizeof(response));
    check(n >= 12 && response[0] == 0xab && response[1] == 0xcd,
          "first DoH query returns matching ID");
    n = send_query(fd, 15354, query, query_len, response, sizeof(response));
    check(n >= 12 && response[0] == 0xab && response[1] == 0xcd,
          "cached query returns matching ID");
    rv_dns_get_stats(dns, &stats);
    check(stats.cache_hits >= 1, "cache hit recorded");
    close(fd);
    rv_dns_stop(dns);

    /*
     * Negative caching: an unreachable DoH endpoint must produce SERVFAIL,
     * and the identical follow-up query must be served from the negative cache
     * (stats.cache_hits) instead of hitting the resolver again.
     */
    {
        rv_dns *neg;
        rv_dns_stats neg_stats;

        rv_strlcpy(cfg.doh.endpoint, sizeof(cfg.doh.endpoint),
                   "http://127.0.0.1:18445/dns-query");
        rv_strlcpy(cfg.doh.listen, sizeof(cfg.doh.listen),
                   "127.0.0.1:15356");
        cfg.doh.cache_ttl = 60;
        cfg.doh.negative_ttl = 60;
        cfg.doh.strict = 1;
        err[0] = '\0';
        neg = rv_dns_start(&cfg, err, sizeof(err));
        check(neg != NULL, "start negative-cache proxy");
        if (neg != NULL) {
            fd = socket(AF_INET, SOCK_DGRAM, 0);
            n = send_query(fd, 15356, query, query_len, response,
                           sizeof(response));
            check(n >= 12 && response[0] == 0xab && response[1] == 0xcd &&
                  (response[2] & 0x80u) != 0 &&
                  (response[3] & 0x0fu) == 2u,
                  "unreachable DoH returns SERVFAIL");
            n = send_query(fd, 15356, query, query_len, response,
                           sizeof(response));
            rv_dns_get_stats(neg, &neg_stats);
            check(n >= 12 && (response[3] & 0x0fu) == 2u &&
                  neg_stats.cache_hits >= 1,
                  "negative answer is cached");
            close(fd);
            rv_dns_stop(neg);
        }
    }
    close(stub_fd);
    pthread_join(thread, NULL);
    rv_config_free(&cfg);
    if (failures != 0) {
        printf("%d DNS cache test(s) failed\n", failures);
        return 1;
    }
    printf("all DNS cache tests passed\n");
    return 0;
}

