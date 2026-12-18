#ifndef MV_INTERNAL_H
#define MV_INTERNAL_H

#include "mailvault.h"

#include <sys/types.h>

/* ---- dynamic string buffer ---- */
typedef struct {
    char *p;
    size_t len, cap;
    int err;
} sbuf_t;

void sb_init(sbuf_t *b);
void sb_free(sbuf_t *b);
void sb_addn(sbuf_t *b, const char *s, size_t n);
void sb_add(sbuf_t *b, const char *s);
void sb_addf(sbuf_t *b, const char *fmt, ...);
void sb_addc(sbuf_t *b, char c);
char *sb_detach(sbuf_t *b, size_t *len);

/* ---- connection (plain fd or TLS) ---- */
typedef struct {
    int fd;
    void *ssl;      /* SSL * when TLS is active */
    void *ssl_ctx;  /* SSL_CTX * to free on close */
    char rbuf[8192];
    size_t rlen;
} conn_t;

/* Returns 1 when TLS was started, 0 if no TLS support/files, -1 on handshake error. */
int conn_start_tls(conn_t *c, const char *cert, const char *key);
ssize_t conn_read_some(conn_t *c, void *buf, size_t n);
int conn_write_all(conn_t *c, const void *buf, size_t n);
int conn_printf(conn_t *c, const char *fmt, ...);
/* Read one line without CRLF into out. Returns length, -1 on EOF/error, -2 if too long. */
int conn_readline(conn_t *c, char *out, size_t cap);
int conn_read_exact(conn_t *c, void *buf, size_t n);
void conn_close(conn_t *c);

/* ---- config ---- */
typedef struct {
    char datadir[512];
    char domain[128];
    char host[128]; /* bind address */
    int smtp_port;
    int imap_port;
    char relay_host[256];
    int relay_port;
    char cert[512];
    char key[512];
    int smtp_auth; /* require AUTH before MAIL FROM */
    int has_tls;
} mv_config_t;

/* ---- smtp.c / imap.c / server.c ---- */
void smtp_session(conn_t *c, const mv_config_t *cfg);
void imap_session(conn_t *c, const mv_config_t *cfg);
int mv_listen(const char *host, int port);

/* ---- helpers shared by smtp and imap ---- */
void mv_flags_to_string(char flags, char *out, size_t cap); /* "(\Seen \Flagged)" */
int mv_parse_flags(const char *s, char *out_flags);          /* parse IMAP flag list */

#endif
