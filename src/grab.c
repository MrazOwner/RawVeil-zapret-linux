#include "grab.h"

#include <errno.h>
#include <fcntl.h>
#include <arpa/inet.h>
#include <netdb.h>
#include <netinet/in.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/socket.h>
#include <unistd.h>

#include <openssl/err.h>
#include <openssl/ssl.h>

#define RV_GRAB_MAX_HELLO 8192
#define RV_GRAB_CONNECT_TIMEOUT_MS 1500

static void grab_usage(FILE *out)
{
    fprintf(out,
            "usage: rawveil grab-hello <domain> -o <file.bin>\n"
            "                         [--connect-ip <IP>] [--port <N>]\n"
            "\n"
            "Captures the first TLS ClientHello record that OpenSSL builds for\n"
            "<domain> and writes it to <file.bin>.  The blob can be fed back\n"
            "with --fake-blob=<file.bin>.  No root and no running daemon are\n"
            "required; the ClientHello is generated locally, so the command\n"
            "works even when the domain is blocked.\n"
            "\n"
            "  -o, --output <file>   destination file (required)\n"
            "      --connect-ip <IP> additionally probe an IP:443 TCP connect\n"
            "      --port <N>        port used by the probe (default 443)\n");
}

/* Best-effort reachability probe: never fatal, only informational. */
static void probe_connect(const char *ip, const char *port)
{
    struct addrinfo hints;
    struct addrinfo *res = NULL;
    char text[INET6_ADDRSTRLEN];
    const char *shown = ip;
    int fd;
    int rc;

    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    rc = getaddrinfo(ip, port, &hints, &res);
    if (rc != 0 || res == NULL) {
        fprintf(stderr, "rawveil grab-hello: cannot resolve '%s': %s\n", ip,
                gai_strerror(rc));
        return;
    }
    if (res->ai_family == AF_INET) {
        void *addr = (void *)&((struct sockaddr_in *)res->ai_addr)->sin_addr;

        if (inet_ntop(res->ai_family, addr, text, sizeof(text)) != NULL) {
            shown = text;
        }
    } else if (res->ai_family == AF_INET6) {
        void *addr = (void *)&((struct sockaddr_in6 *)res->ai_addr)->sin6_addr;

        if (inet_ntop(res->ai_family, addr, text, sizeof(text)) != NULL) {
            shown = text;
        }
    }
    fd = socket(res->ai_family, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) {
        freeaddrinfo(res);
        return;
    }
    {
        struct pollfd pfd;
        int err = 0;
        socklen_t elen = sizeof(err);
        int flags = fcntl(fd, F_GETFL, 0);

        if (flags >= 0) {
            (void)fcntl(fd, F_SETFL, flags | O_NONBLOCK);
        }
        rc = connect(fd, res->ai_addr, res->ai_addrlen);
        if (rc < 0 && errno == EINPROGRESS) {
            pfd.fd = fd;
            pfd.events = POLLOUT;
            pfd.revents = 0;
            if (poll(&pfd, 1, RV_GRAB_CONNECT_TIMEOUT_MS) <= 0 ||
                getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &elen) < 0 ||
                err != 0) {
                rc = -1;
            } else {
                rc = 0;
            }
        }
        if (rc == 0) {
            printf("grab-hello: %s:%s reachable\n", shown, port);
        } else {
            fprintf(stderr, "rawveil grab-hello: %s:%s is not reachable "
                    "(continuing, the ClientHello is generated locally)\n",
                    shown, port);
        }
    }
    close(fd);
    freeaddrinfo(res);
}

/*
 * Build the ClientHello with OpenSSL and capture everything the client wrote.
 * Memory BIOs mean we never wait for a server: SSL_connect() returns
 * WANT_READ after the first flight, which is exactly the record we need.
 */
static int capture_client_hello(const char *domain, uint8_t *out,
                                size_t out_size, size_t *out_len)
{
    SSL_CTX *ctx;
    SSL *ssl;
    BIO *rbio;
    BIO *wbio;
    size_t off = 0;

    *out_len = 0;
    ctx = SSL_CTX_new(TLS_client_method());
    if (ctx == NULL) {
        ERR_print_errors_fp(stderr);
        return -1;
    }
    (void)SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION);
    SSL_CTX_set_verify(ctx, SSL_VERIFY_NONE, NULL);
    {
        /* Advertise HTTP/2 + HTTP/1.1 so the record looks like a browser. */
        static const unsigned char alpn[] = "\x02h2\x08http/1.1";

        (void)SSL_CTX_set_alpn_protos(ctx, alpn, sizeof(alpn) - 1);
    }
    ssl = SSL_new(ctx);
    if (ssl == NULL) {
        ERR_print_errors_fp(stderr);
        SSL_CTX_free(ctx);
        return -1;
    }
    if (SSL_set_tlsext_host_name(ssl, domain) != 1) {
        ERR_print_errors_fp(stderr);
        SSL_free(ssl);
        SSL_CTX_free(ctx);
        return -1;
    }
    rbio = BIO_new(BIO_s_mem());
    wbio = BIO_new(BIO_s_mem());
    if (rbio == NULL || wbio == NULL) {
        BIO_free(rbio);
        BIO_free(wbio);
        SSL_free(ssl);
        SSL_CTX_free(ctx);
        return -1;
    }
    SSL_set_bio(ssl, rbio, wbio); /* ssl takes ownership of both BIOs */
    SSL_set_connect_state(ssl);
    ERR_clear_error();
    (void)SSL_connect(ssl); /* WANT_READ is expected: we only want flight 1 */
    while (off < out_size) {
        int n = BIO_read(wbio, out + off, (int)(out_size - off));

        if (n <= 0) {
            break;
        }
        off += (size_t)n;
    }
    SSL_free(ssl);
    SSL_CTX_free(ctx);
    if (off == 0) {
        fprintf(stderr, "rawveil grab-hello: OpenSSL produced no "
                "ClientHello\n");
        return -1;
    }
    *out_len = off;
    return 0;
}

/* Keep only the first TLS record (the ClientHello), drop CCS and friends. */
static size_t trim_first_record(const uint8_t *buf, size_t len)
{
    size_t total;

    if (len < 5 || buf[0] != 0x16) {
        return 0;
    }
    total = 5u + (((size_t)buf[3] << 8) | (size_t)buf[4]);
    return total <= len ? total : len;
}

int rv_grab_hello_main(int argc, char **argv)
{
    static uint8_t hello[RV_GRAB_MAX_HELLO];
    const char *domain = NULL;
    const char *output = NULL;
    const char *connect_ip = NULL;
    const char *port = "443";
    size_t hello_len = 0;
    size_t keep;
    FILE *fp;
    int i;

    for (i = 0; i < argc; i++) {
        if (strcmp(argv[i], "-h") == 0 || strcmp(argv[i], "--help") == 0) {
            grab_usage(stdout);
            return 0;
        }
        if (strcmp(argv[i], "-o") == 0 || strcmp(argv[i], "--output") == 0) {
            if (++i >= argc) {
                fprintf(stderr, "rawveil grab-hello: -o requires a file\n");
                return 2;
            }
            output = argv[i];
            continue;
        }
        if (strcmp(argv[i], "--connect-ip") == 0) {
            if (++i >= argc) {
                fprintf(stderr, "rawveil grab-hello: --connect-ip requires "
                        "an IP address\n");
                return 2;
            }
            connect_ip = argv[i];
            continue;
        }
        if (strcmp(argv[i], "--port") == 0) {
            if (++i >= argc) {
                fprintf(stderr, "rawveil grab-hello: --port requires a "
                        "value\n");
                return 2;
            }
            port = argv[i];
            continue;
        }
        if (argv[i][0] == '-') {
            fprintf(stderr, "rawveil grab-hello: unknown option '%s'\n",
                    argv[i]);
            grab_usage(stderr);
            return 2;
        }
        if (domain != NULL) {
            fprintf(stderr, "rawveil grab-hello: unexpected argument '%s'\n",
                    argv[i]);
            return 2;
        }
        domain = argv[i];
    }

    if (domain == NULL || *domain == '\0') {
        fprintf(stderr, "rawveil grab-hello: a domain is required\n");
        grab_usage(stderr);
        return 2;
    }
    if (output == NULL) {
        fprintf(stderr, "rawveil grab-hello: -o <file.bin> is required\n");
        grab_usage(stderr);
        return 2;
    }
    if (connect_ip != NULL) {
        probe_connect(connect_ip, port);
    }
    if (capture_client_hello(domain, hello, sizeof(hello), &hello_len) < 0) {
        return 1;
    }
    keep = trim_first_record(hello, hello_len);
    if (keep == 0) {
        fprintf(stderr, "rawveil grab-hello: unexpected first record "
                "(type=0x%02x len=%zu)\n", hello[0], hello_len);
        return 1;
    }
    fp = fopen(output, "wb");
    if (fp == NULL) {
        fprintf(stderr, "rawveil grab-hello: cannot open '%s': %s\n", output,
                strerror(errno));
        return 1;
    }
    if (fwrite(hello, 1, keep, fp) != keep) {
        fprintf(stderr, "rawveil grab-hello: write error on '%s'\n", output);
        fclose(fp);
        return 1;
    }
    fclose(fp);
    printf("grab-hello: %s -> %s (%zu bytes, ClientHello record)\n", domain,
           output, keep);
    printf("grab-hello: use it with --fake-blob=%s\n", output);
    return 0;
}
