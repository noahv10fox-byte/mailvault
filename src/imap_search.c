#include "mv_internal.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <time.h>
#include <unistd.h>

#include "imap_internal.h"

/* ---------------- SEARCH ---------------- */
typedef struct {
    tok_t *t;
    int n;
    int pos;
    const char *user;
} search_ctx_t;

static int search_eval(search_ctx_t *sc, int msgnum, const mv_msg_t *m, const char *msg,
                       size_t len, char *flags_out);

static int header_contains(const char *msg, size_t len, const char *field, const char *needle) {
    char val[2048];
    if (mv_header_get(msg, len, field, val, sizeof val) != 0) return 0;
    /* case-insensitive substring */
    size_t nn = strlen(needle);
    if (nn == 0) return 1;
    size_t vn = strlen(val);
    if (nn > vn) return 0;
    for (size_t i = 0; i + nn <= vn; i++) {
        if (strncasecmp(val + i, needle, nn) == 0) return 1;
    }
    return 0;
}

static int body_contains(const char *hay, size_t hl, const char *needle) {
    size_t nn = strlen(needle);
    if (nn == 0) return 1;
    if (nn > hl) return 0;
    for (size_t i = 0; i + nn <= hl; i++) {
        if (strncasecmp(hay + i, needle, nn) == 0) return 1;
    }
    return 0;
}

static void search_skip_space(search_ctx_t *sc) {
    while (sc->pos < sc->n && sc->t[sc->pos].kind == TK_ATOM && sc->t[sc->pos].v[0] == 0)
        sc->pos++;
}

static int search_eval(search_ctx_t *sc, int msgnum, const mv_msg_t *m, const char *msg,
                       size_t len, char *flags_out) {
    if (sc->pos >= sc->n) return 0;
    tok_t *t = &sc->t[sc->pos];
    if (t->kind == TK_LPAREN) {
        sc->pos++;
        int r = 1;
        while (sc->pos < sc->n && sc->t[sc->pos].kind != TK_RPAREN) {
            int c = search_eval(sc, msgnum, m, msg, len, flags_out);
            r = r && c;
        }
        if (sc->pos < sc->n && sc->t[sc->pos].kind == TK_RPAREN) sc->pos++;
        return r;
    }
    if (t->kind != TK_ATOM) {
        sc->pos++;
        return 0;
    }
    char kw[64];
    snprintf(kw, sizeof kw, "%s", t->v);
    for (char *p = kw; *p; p++) *p = (char)toupper((unsigned char)*p);
    sc->pos++;
    if (strcmp(kw, "ALL") == 0) return 1;
    if (strcmp(kw, "SEEN") == 0) return (m->flags & MV_F_SEEN) != 0;
    if (strcmp(kw, "UNSEEN") == 0) return (m->flags & MV_F_SEEN) == 0;
    if (strcmp(kw, "FLAGGED") == 0) return (m->flags & MV_F_FLAGGED) != 0;
    if (strcmp(kw, "UNFLAGGED") == 0) return (m->flags & MV_F_FLAGGED) == 0;
    if (strcmp(kw, "DELETED") == 0) return (m->flags & MV_F_TRASHED) != 0;
    if (strcmp(kw, "UNDELETED") == 0) return (m->flags & MV_F_TRASHED) == 0;
    if (strcmp(kw, "ANSWERED") == 0) return (m->flags & MV_F_REPLIED) != 0;
    if (strcmp(kw, "UNANSWERED") == 0) return (m->flags & MV_F_REPLIED) == 0;
    if (strcmp(kw, "DRAFT") == 0) return (m->flags & MV_F_DRAFT) != 0;
    if (strcmp(kw, "UNDRAFT") == 0) return (m->flags & MV_F_DRAFT) == 0;
    if (strcmp(kw, "NEW") == 0) return m->location == 'n' && !(m->flags & MV_F_SEEN);
    if (strcmp(kw, "RECENT") == 0) return m->location == 'n';
    if (strcmp(kw, "OLD") == 0) return m->location != 'n';
    if (strcmp(kw, "CHARSET") == 0) {
        if (sc->pos < sc->n) sc->pos++; /* skip charset name */
        if (strcasecmp(kw, "CHARSET") == 0) return 1;
    }
    if (strcmp(kw, "NOT") == 0) return !search_eval(sc, msgnum, m, msg, len, flags_out);
    if (strcmp(kw, "OR") == 0) {
        int a = search_eval(sc, msgnum, m, msg, len, flags_out);
        int b = search_eval(sc, msgnum, m, msg, len, flags_out);
        return a || b;
    }
    if (strcmp(kw, "UID") == 0) {
        if (sc->pos >= sc->n) return 0;
        char *set = sc->t[sc->pos++].v;
        /* single uid or range list compare against this message */
        uint32_t uid = m->uid;
        const char *p = set;
        while (*p) {
            char *end = NULL;
            unsigned long a = strtoul(p, &end, 10);
            if (end == p) {
                if (*p == '*') {
                    a = uid;
                    end = (char *)p + 1;
                } else {
                    return 0;
                }
            }
            unsigned long b = a;
            p = end;
            if (*p == ':') {
                p++;
                if (*p == '*') {
                    b = uid;
                    p++;
                } else {
                    b = strtoul(p, &end, 10);
                    if (end == p) return 0;
                    p = end;
                }
            }
            if (a > b) {
                unsigned long tmp = a;
                a = b;
                b = tmp;
            }
            if (uid >= a && uid <= b) return 1;
            if (*p == ',') p++;
            else if (*p) return 0;
        }
        return 0;
    }
    if (strcmp(kw, "FROM") == 0 || strcmp(kw, "TO") == 0 || strcmp(kw, "CC") == 0 ||
        strcmp(kw, "BCC") == 0 || strcmp(kw, "SUBJECT") == 0) {
        if (sc->pos >= sc->n) return 0;
        const char *needle = sc->t[sc->pos++].v;
        return header_contains(msg, len, kw, needle);
    }
    if (strcmp(kw, "HEADER") == 0) {
        if (sc->pos + 1 >= sc->n) return 0;
        const char *field = sc->t[sc->pos++].v;
        const char *needle = sc->t[sc->pos++].v;
        return header_contains(msg, len, field, needle);
    }
    if (strcmp(kw, "TEXT") == 0) {
        if (sc->pos >= sc->n) return 0;
        const char *needle = sc->t[sc->pos++].v;
        return body_contains(msg, len, needle);
    }
    if (strcmp(kw, "BODY") == 0) {
        if (sc->pos >= sc->n) return 0;
        const char *needle = sc->t[sc->pos++].v;
        size_t boff = len;
        mv_split_headers(msg, len, &boff);
        return body_contains(msg + boff, len - boff, needle);
    }
    if (strcmp(kw, "KEYWORD") == 0 || strcmp(kw, "UNKEYWORD") == 0) {
        if (sc->pos < sc->n) sc->pos++;
        return 0;
    }
    return 0;
}


void imap_cmd_search(imap_t *s, const char *tag, tok_t *toks, int ntok, int start, int uid_mode) {
    imap_reload(s);
    sbuf_t out;
    sb_init(&out);
    sb_add(&out, "* SEARCH");
    search_ctx_t sc;
    sc.t = toks;
    sc.n = ntok;
    sc.pos = start;
    sc.user = s->user;
    int matches = 0;
    for (int i = 0; i < s->nmsgs; i++) {
        mv_msg_t *m = &s->msgs[i];
        char path[1500];
        snprintf(path, sizeof path, "%s/%s/%s", s->boxdir, m->location == 'n' ? "new" : "cur",
                 m->filename);
        size_t len = 0;
        char *msg = mv_slurp(path, &len);
        if (!msg) continue;
        sc.pos = start;
        char dummy = 0;
        int r = search_eval(&sc, i + 1, m, msg, len, &dummy);
        free(msg);
        if (r) {
            if (uid_mode) sb_addf(&out, " %u", m->uid);
            else sb_addf(&out, " %d", i + 1);
            matches++;
        }
    }
    sb_add(&out, "\r\n");
    if (!out.err) conn_write_all(s->c, out.p, out.len);
    sb_free(&out);
    conn_printf(s->c, "%s OK %sSEARCH completed (%d matches)\r\n", tag, uid_mode ? "UID " : "",
                matches);
}

