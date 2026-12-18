#include "mv_internal.h"

#include <arpa/inet.h>
#include <dirent.h>
#include <errno.h>
#include <netdb.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

#define MVQ_MAGIC "MVQ1"
#define MVQ_MAX_ATTEMPTS 8

static int make_id(char *out, size_t cap) {
    struct timeval tv;
    gettimeofday(&tv, NULL);
    unsigned long r = (unsigned long)tv.tv_usec ^ ((unsigned long)getpid() << 16);
    snprintf(out, cap, "%ld%06lu%ld", (long)tv.tv_sec, r % 1000000ul, (long)getpid());
    return 0;
}

int mv_queue_enqueue(const char *datadir, const char *from, const char *to, const char *msg,
                     size_t len, char *id_out, size_t id_cap) {
    if (!datadir || !from || !to || !msg) return -1;
    if (strchr(from, '\n') || strchr(to, '\n')) return -1;
    char qdir[1200], id[64];
    snprintf(qdir, sizeof qdir, "%s/queue", datadir);
    if (mv_mkdir_p(qdir) != 0) return -1;
    make_id(id, sizeof id);
    for (int i = 0; i < 20; i++) {
        char path[1400];
        snprintf(path, sizeof path, "%s/%s.eml", qdir, id);
        struct stat st;
        if (stat(path, &st) != 0) break;
        make_id(id, sizeof id);
    }
    sbuf_t sb;
    sb_init(&sb);
    sb_addf(&sb, "%s\nfrom: %s\nto: %s\nattempts: 0\nsize: %zu\n---\n", MVQ_MAGIC, from, to, len);
    sb_addn(&sb, msg, len);
    if (sb.err) {
        sb_free(&sb);
        return -1;
    }
    char path[1400];
    snprintf(path, sizeof path, "%s/%s.eml", qdir, id);
    int rc = mv_write_file_atomic(path, sb.p, sb.len);
    sb_free(&sb);
    if (rc != 0) return -1;
    if (id_out && id_cap) snprintf(id_out, id_cap, "%s", id);
    return 0;
}

int mv_queue_parse(const char *buf, size_t len, mv_qentry_t *e) {
    if (!buf || !e) return -1;
    memset(e, 0, sizeof(*e));
    /* Header lines end with "\n---\n". */
    const char *sep = NULL;
    size_t slen = strlen(MVQ_MAGIC);
    if (len < slen + 1 || memcmp(buf, MVQ_MAGIC, slen) != 0) return -1;
    for (size_t i = 0; i + 5 <= len; i++) {
        if (buf[i] == '\n' && memcmp(buf + i, "\n---\n", 5) == 0) {
            sep = buf + i + 5;
            break;
        }
    }
    if (!sep) return -1;
    size_t hlen = (size_t)(sep - buf);
    size_t pos = slen;
    e->attempts = 0;
    e->size = -1;
    int have_from = 0, have_to = 0;
    while (pos < hlen) {
        size_t ls = pos;
        while (pos < hlen && buf[pos] != '\n') pos++;
        size_t le = pos;
        if (pos < hlen) pos++;
        if (le == ls) continue;
        const char *line = buf + ls;
        size_t ll = le - ls;
        if (ll > 7 && memcmp(line, "from: ", 6) == 0) {
            if (ll - 6 >= sizeof e->from) return -1;
            memcpy(e->from, line + 6, ll - 6);
            e->from[ll - 6] = 0;
            have_from = 1;
        } else if (ll > 5 && memcmp(line, "to: ", 4) == 0) {
            if (ll - 4 >= sizeof e->to) return -1;
            memcpy(e->to, line + 4, ll - 4);
            e->to[ll - 4] = 0;
            have_to = 1;
        } else if (ll > 10 && memcmp(line, "attempts: ", 10) == 0) {
            char tmp[16];
            if (ll - 10 >= sizeof tmp) return -1;
            memcpy(tmp, line + 10, ll - 10);
            tmp[ll - 10] = 0;
            e->attempts = atoi(tmp);
        } else if (ll > 6 && memcmp(line, "size: ", 6) == 0) {
            char tmp[24];
            if (ll - 6 >= sizeof tmp) return -1;
            memcpy(tmp, line + 6, ll - 6);
            tmp[ll - 6] = 0;
            e->size = atol(tmp);
        } else if (ll > 3 && memcmp(line, "id: ", 4) == 0) {
            if (ll - 4 >= sizeof e->id) return -1;
            memcpy(e->id, line + 4, ll - 4);
            e->id[ll - 4] = 0;
        }
    }
    if (!have_from || !have_to) return -1;
    size_t mlen = len - (size_t)(sep - buf);
    if (e->size >= 0 && (size_t)e->size != mlen) return -1;
    if (mlen > MV_MAX_MSG * 4) return -1;
    e->msg = malloc(mlen + 1);
    if (!e->msg) return -1;
    memcpy(e->msg, sep, mlen);
    e->msg[mlen] = 0;
    e->size = (long)mlen;
    return 0;
}

/* ---------------- small SMTP client for relaying ---------------- */
static int sock_connect(const char *host, int port) {
    char portstr[16];
    snprintf(portstr, sizeof portstr, "%d", port);
    struct addrinfo hints, *res = NULL;
    memset(&hints, 0, sizeof hints);
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    if (getaddrinfo(host, portstr, &hints, &res) != 0 || !res) return -1;
    int fd = -1;
    for (struct addrinfo *ai = res; ai; ai = ai->ai_next) {
        fd = socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
        if (fd < 0) continue;
        struct timeval tv = {5, 0};
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
        setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof tv);
        if (connect(fd, ai->ai_addr, ai->ai_addrlen) == 0) break;
        close(fd);
        fd = -1;
    }
    freeaddrinfo(res);
    return fd;
}

static int read_reply_line(int fd, char *buf, size_t cap, size_t *used) {
    *used = 0;
    while (*used + 1 < cap) {
        char ch;
        ssize_t r = read(fd, &ch, 1);
        if (r <= 0) return -1;
        if (ch == '\n') {
            if (*used > 0 && buf[*used - 1] == '\r') (*used)--;
            buf[*used] = 0;
            return 0;
        }
        buf[(*used)++] = ch;
    }
    return -1;
}

static int smtp_client_reply(int fd, int *code) {
    char line[1024];
    for (;;) {
        size_t used = 0;
        if (read_reply_line(fd, line, sizeof line, &used) != 0) return -1;
        if (used < 3) return -1;
        *code = atoi(line);
        if (used < 4 || line[3] != '-') return 0;
    }
}

static int smtp_client_cmd(int fd, const char *cmd, int *code) {
    size_t n = strlen(cmd);
    sbuf_t sb;
    sb_init(&sb);
    sb_addn(&sb, cmd, n);
    sb_add(&sb, "\r\n");
    conn_t w;
    memset(&w, 0, sizeof w);
    w.fd = fd;
    int rc = sb.err ? -1 : conn_write_all(&w, sb.p, sb.len);
    sb_free(&sb);
    if (rc != 0) return -1;
    return smtp_client_reply(fd, code);
}

int mv_smtp_send(const char *host, int port, const char *from, const char *to, const char *msg,
                 size_t len, int *perm_fail) {
    if (perm_fail) *perm_fail = 0;
    if (!host || !*host || port <= 0) return -1;
    int fd = sock_connect(host, port);
    if (fd < 0) return -1;
    int code = 0;
    if (smtp_client_reply(fd, &code) != 0 || code != 220) {
        close(fd);
        return -1;
    }
    if (smtp_client_cmd(fd, "EHLO mailvault", &code) != 0 || code != 250) {
        if (code / 100 != 2 || smtp_client_cmd(fd, "HELO mailvault", &code) != 0 ||
            code / 100 != 2) {
            close(fd);
            return -1;
        }
    }
    char cmd[600];
    snprintf(cmd, sizeof cmd, "MAIL FROM:<%s>", from);
    if (smtp_client_cmd(fd, cmd, &code) != 0 || code / 100 != 2) {
        if (perm_fail && code >= 500 && code < 600) *perm_fail = 1;
        close(fd);
        return -1;
    }
    snprintf(cmd, sizeof cmd, "RCPT TO:<%s>", to);
    if (smtp_client_cmd(fd, cmd, &code) != 0 || code / 100 != 2) {
        if (perm_fail && code >= 500 && code < 600) *perm_fail = 1;
        close(fd);
        return -1;
    }
    if (smtp_client_cmd(fd, "DATA", &code) != 0 || code != 354) {
        close(fd);
        return -1;
    }
    conn_t w;
    memset(&w, 0, sizeof w);
    w.fd = fd;
    /* Dot-stuff and normalise line endings. */
    sbuf_t out;
    sb_init(&out);
    size_t i = 0;
    int at_line_start = 1;
    while (i < len) {
        char ch = msg[i++];
        if (at_line_start && ch == '.') sb_addc(&out, '.');
        at_line_start = 0;
        if (ch == '\r') {
            if (i < len && msg[i] == '\n') i++;
            sb_add(&out, "\r\n");
            at_line_start = 1;
        } else if (ch == '\n') {
            sb_add(&out, "\r\n");
            at_line_start = 1;
        } else {
            sb_addc(&out, ch);
        }
    }
    if (!at_line_start) sb_add(&out, "\r\n");
    sb_add(&out, ".\r\n");
    int wrc = out.err ? -1 : conn_write_all(&w, out.p, out.len);
    sb_free(&out);
    if (wrc != 0 || smtp_client_reply(fd, &code) != 0 || code / 100 != 2) {
        if (perm_fail && code >= 500 && code < 600) *perm_fail = 1;
        close(fd);
        return -1;
    }
    smtp_client_cmd(fd, "QUIT", &code);
    close(fd);
    return 0;
}

static void maybe_move(const char *qdir, const char *path, const char *sub) {
    char dst[1500];
    snprintf(dst, sizeof dst, "%s/%s", qdir, sub);
    mkdir(dst, 0700);
    const char *base = strrchr(path, '/');
    base = base ? base + 1 : path;
    char target[1700];
    snprintf(target, sizeof target, "%s/%s", dst, base);
    rename(path, target);
}

static int rewrite_queue_entry(const char *path, mv_qentry_t *e, int attempts) {
    sbuf_t sb;
    sb_init(&sb);
    sb_addf(&sb, "%s\nfrom: %s\nto: %s\nattempts: %d\nsize: %ld\n---\n", MVQ_MAGIC, e->from, e->to,
            attempts, e->size);
    sb_addn(&sb, e->msg, (size_t)e->size);
    int rc = sb.err ? -1 : mv_write_file_atomic(path, sb.p, sb.len);
    sb_free(&sb);
    return rc;
}

int mv_queue_flush(const char *datadir, const char *relay_host, int relay_port, int force) {
    char qdir[1200];
    snprintf(qdir, sizeof qdir, "%s/queue", datadir);
    DIR *d = opendir(qdir);
    if (!d) return 0;
    int delivered = 0, failed = 0, kept = 0, corrupt = 0;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        size_t nl = strlen(de->d_name);
        if (nl < 5 || strcmp(de->d_name + nl - 4, ".eml") != 0) continue;
        char path[1500];
        snprintf(path, sizeof path, "%s/%s", qdir, de->d_name);
        size_t len = 0;
        char *buf = mv_slurp(path, &len);
        if (!buf) continue;
        mv_qentry_t e;
        if (mv_queue_parse(buf, len, &e) != 0) {
            free(buf);
            maybe_move(qdir, path, "corrupt");
            corrupt++;
            continue;
        }
        free(buf);
        snprintf(e.id, sizeof e.id, "%.*s", (int)(nl - 4), de->d_name);
        snprintf(e.path, sizeof e.path, "%s", path);
        if (e.attempts >= MVQ_MAX_ATTEMPTS) {
            free(e.msg);
            maybe_move(qdir, path, "failed");
            failed++;
            continue;
        }
        /* Retry delay: 2s, 4s, 8s ... unless forced. */
        if (!force && e.attempts > 0) {
            struct stat st;
            if (stat(path, &st) == 0) {
                time_t due = st.st_mtime + (time_t)(2 << (e.attempts - 1 > 4 ? 4 : e.attempts - 1));
                if (time(NULL) < due) {
                    free(e.msg);
                    kept++;
                    continue;
                }
            }
        }
        if (!relay_host || !*relay_host || relay_port <= 0) {
            free(e.msg);
            kept++;
            continue;
        }
        int perm = 0;
        int rc = mv_smtp_send(relay_host, relay_port, e.from, e.to, e.msg, (size_t)e.size, &perm);
        if (rc == 0) {
            unlink(path);
            delivered++;
        } else if (perm) {
            maybe_move(qdir, path, "failed");
            failed++;
        } else {
            if (rewrite_queue_entry(path, &e, e.attempts + 1) != 0) kept++;
            else kept++;
        }
        free(e.msg);
    }
    closedir(d);
    if (corrupt || failed)
        fprintf(stderr, "queue: delivered=%d kept=%d failed=%d corrupt=%d\n", delivered, kept,
                failed, corrupt);
    return 0;
}

int mv_queue_list(const char *datadir, FILE *out) {
    char qdir[1200];
    snprintf(qdir, sizeof qdir, "%s/queue", datadir);
    DIR *d = opendir(qdir);
    if (!d) {
        fprintf(out, "queue empty\n");
        return 0;
    }
    int n = 0;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        size_t nl = strlen(de->d_name);
        if (nl < 5 || strcmp(de->d_name + nl - 4, ".eml") != 0) continue;
        char path[1500];
        snprintf(path, sizeof path, "%s/%s", qdir, de->d_name);
        size_t len = 0;
        char *buf = mv_slurp(path, &len);
        if (!buf) continue;
        mv_qentry_t e;
        if (mv_queue_parse(buf, len, &e) == 0) {
            fprintf(out, "id=%.*s from=%s to=%s attempts=%d size=%ld status=queued\n",
                    (int)(nl - 4), de->d_name, e.from, e.to, e.attempts, e.size);
            free(e.msg);
            n++;
        } else {
            fprintf(out, "id=%.*s status=corrupt\n", (int)(nl - 4), de->d_name);
        }
        free(buf);
    }
    closedir(d);
    if (n == 0) fprintf(out, "queue empty\n");
    return 0;
}
