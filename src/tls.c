#include "mv_internal.h"
#include "tls.h"

#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <poll.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

/* ---------------- TLS ---------------- */
int conn_start_tls(conn_t *c, const char *cert, const char *key) {
    if (!cert || !*cert || !key || !*key) return 0;
    if (access(cert, R_OK) != 0 || access(key, R_OK) != 0) return 0;
    /* No plaintext pipelining is allowed across the TLS upgrade. */
    if (c->rlen != 0) return -1;
    SSL_CTX *ctx = SSL_CTX_new(TLS_server_method());
    if (!ctx) return -1;
    if (SSL_CTX_use_certificate_file(ctx, cert, SSL_FILETYPE_PEM) != 1 ||
        SSL_CTX_use_PrivateKey_file(ctx, key, SSL_FILETYPE_PEM) != 1 ||
        SSL_CTX_check_private_key(ctx) != 1) {
        SSL_CTX_free(ctx);
        return -1;
    }
    SSL *ssl = SSL_new(ctx);
    if (!ssl) {
        SSL_CTX_free(ctx);
        return -1;
    }
    SSL_set_fd(ssl, c->fd);
    if (SSL_accept(ssl) != 1) {
        SSL_free(ssl);
        SSL_CTX_free(ctx);
        return -1;
    }
    c->ssl = ssl;
    c->ssl_ctx = ctx;
    return 1;
}

ssize_t conn_read_some(conn_t *c, void *buf, size_t n) {
    if (c->ssl) {
        int r = SSL_read(c->ssl, buf, (int)(n > 16384 ? 16384 : n));
        if (r > 0) return r;
        int err = SSL_get_error(c->ssl, r);
        if (err == SSL_ERROR_ZERO_RETURN) return 0;
        return -1;
    }
    for (;;) {
        ssize_t r = read(c->fd, buf, n);
        if (r < 0 && errno == EINTR) continue;
        return r;
    }
}

int conn_write_all(conn_t *c, const void *buf, size_t n) {
    const char *p = buf;
    size_t off = 0;
    while (off < n) {
        if (c->ssl) {
            int r = SSL_write(c->ssl, p + off, (int)(n - off > 16384 ? 16384 : n - off));
            if (r <= 0) return -1;
            off += (size_t)r;
        } else {
            ssize_t r = write(c->fd, p + off, n - off);
            if (r < 0) {
                if (errno == EINTR) continue;
                return -1;
            }
            if (r == 0) return -1;
            off += (size_t)r;
        }
    }
    return 0;
}

int conn_printf(conn_t *c, const char *fmt, ...) {
    char tmp[2048];
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(tmp, sizeof(tmp), fmt, ap);
    va_end(ap);
    if (n < 0) return -1;
    if ((size_t)n < sizeof(tmp)) return conn_write_all(c, tmp, (size_t)n);
    char *big = malloc((size_t)n + 1);
    if (!big) return -1;
    va_start(ap, fmt);
    vsnprintf(big, (size_t)n + 1, fmt, ap);
    va_end(ap);
    int rc = conn_write_all(c, big, (size_t)n);
    free(big);
    return rc;
}

int conn_readline(conn_t *c, char *out, size_t cap) {
    size_t o = 0;
    int too_long = 0;
    for (;;) {
        if (c->rlen == 0) {
            ssize_t r = conn_read_some(c, c->rbuf, sizeof(c->rbuf));
            if (r <= 0) return o ? (int)o : -1;
            c->rlen = (size_t)r;
        }
        char ch = c->rbuf[0];
        memmove(c->rbuf, c->rbuf + 1, --c->rlen);
        if (ch == '\n') {
            if (o > 0 && out[o - 1] == '\r') o--;
            out[o] = 0;
            return too_long ? -2 : (int)o;
        }
        if (o + 1 < cap) out[o++] = ch;
        else too_long = 1;
    }
}

int conn_read_exact(conn_t *c, void *buf, size_t n) {
    char *p = buf;
    size_t off = 0;
    while (off < n) {
        if (c->rlen > 0) {
            size_t take = c->rlen < n - off ? c->rlen : n - off;
            memcpy(p + off, c->rbuf, take);
            memmove(c->rbuf, c->rbuf + take, c->rlen - take);
            c->rlen -= take;
            off += take;
            continue;
        }
        ssize_t r = conn_read_some(c, p + off, n - off);
        if (r <= 0) return -1;
        off += (size_t)r;
    }
    return 0;
}

void conn_close(conn_t *c) {
    if (c->ssl) {
        SSL_shutdown(c->ssl);
        SSL_free(c->ssl);
        c->ssl = NULL;
    }
    if (c->ssl_ctx) {
        SSL_CTX_free(c->ssl_ctx);
        c->ssl_ctx = NULL;
    }
    if (c->fd >= 0) close(c->fd);
    c->fd = -1;
}
