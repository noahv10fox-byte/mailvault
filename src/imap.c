#include "mv_internal.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <time.h>
#include <unistd.h>

#include "imap_internal.h"

/* ---------------- tokenizer ---------------- */
int imap_tokenize(char *line, tok_t *toks, int max) {
    int n = 0;
    char *p = line;
    for (;;) {
        while (*p == ' ' || *p == '\t') p++;
        if (!*p) break;
        if (n >= max) return -1;
        tok_t *t = &toks[n];
        if (*p == '(') {
            t->v[0] = '(';
            t->v[1] = 0;
            t->kind = TK_LPAREN;
            p++;
            n++;
        } else if (*p == ')') {
            t->v[0] = ')';
            t->v[1] = 0;
            t->kind = TK_RPAREN;
            p++;
            n++;
        } else if (*p == '"') {
            p++;
            size_t o = 0;
            int closed = 0;
            while (*p) {
                if (*p == '\\' && p[1]) {
                    p++;
                    if (o + 1 < sizeof t->v) t->v[o++] = *p;
                    p++;
                } else if (*p == '"') {
                    p++;
                    closed = 1;
                    break;
                } else {
                    if (o + 1 < sizeof t->v) t->v[o++] = *p;
                    p++;
                }
            }
            if (!closed) return -1;
            t->v[o] = 0;
            t->kind = TK_STRING;
            n++;
        } else {
            size_t o = 0;
            while (*p && *p != ' ' && *p != '\t' && *p != '(' && *p != ')' && *p != '"') {
                if (o + 1 < sizeof t->v) t->v[o++] = *p;
                p++;
            }
            t->v[o] = 0;
            t->kind = TK_ATOM;
            n++;
        }
    }
    return n;
}

void imap_put_quoted(sbuf_t *sb, const char *s) {
    sb_addc(sb, '"');
    for (const char *p = s; *p; p++) {
        if (*p == '"' || *p == '\\') sb_addc(sb, '\\');
        if (*p == '\r' || *p == '\n') continue;
        sb_addc(sb, *p);
    }
    sb_addc(sb, '"');
}


/* ---------------- session state ---------------- */

static void imap_deselect(imap_t *s) {
    s->selected = 0;
    s->readonly = 0;
    s->box[0] = 0;
    s->boxdir[0] = 0;
    s->nmsgs = 0;
}

int imap_reload(imap_t *s) {
    s->nmsgs = 0;
    if (!s->selected) return -1;
    if (!s->msgs) {
        s->msgs = malloc(sizeof(*s->msgs) * MV_MAX_MSGS);
        if (!s->msgs) return -1;
    }
    mv_msg_list(s->boxdir, s->msgs, MV_MAX_MSGS, &s->nmsgs);
    return 0;
}

static int match_wild(const char *pat, const char *str) {
    if (!*pat) return !*str;
    if (*pat == '*') {
        while (*pat == '*') pat++;
        if (!*pat) return 1;
        for (const char *s = str;; s++) {
            if (match_wild(pat, s)) return 1;
            if (!*s) return 0;
        }
    }
    if (*pat == '%') {
        pat++;
        const char *s = str;
        for (;;) {
            if (match_wild(pat, s)) return 1;
            if (!*s || *s == '/') return 0;
            s++;
        }
    }
    if (!*str) return 0;
    return tolower((unsigned char)*pat) == tolower((unsigned char)*str) &&
           match_wild(pat + 1, str + 1);
}

/* Parse a sequence set against n messages. Returns 0 on success, -1 on syntax error. */
int imap_parse_seqset(const char *set, int nmsgs, uint8_t *sel) {
    if (!set || !*set) return -1;
    int any = 0;
    const char *p = set;
    while (*p) {
        long a, b;
        char *end = NULL;
        if (*p == '*') {
            a = nmsgs;
            p++;
        } else {
            a = strtol(p, &end, 10);
            if (end == p || a < 0) return -1;
            p = end;
        }
        b = a;
        if (*p == ':') {
            p++;
            if (*p == '*') {
                b = nmsgs;
                p++;
            } else {
                b = strtol(p, &end, 10);
                if (end == p || b < 0) return -1;
                p = end;
            }
        }
        if (*p == ',') {
            p++;
            if (!*p) return -1;
        } else if (*p) {
            return -1;
        }
        long lo = a < b ? a : b, hi = a < b ? b : a;
        if (hi > nmsgs) hi = nmsgs;
        for (long i = lo; i <= hi; i++) {
            if (i >= 1 && i <= nmsgs) sel[i - 1] = 1;
        }
        any = 1;
    }
    return any ? 0 : -1;
}


/* Advance past the first n tokens of a raw command line, respecting quotes and parens. */
static char *skip_tokens(char *s, int n) {
    for (int k = 0; k < n; k++) {
        while (*s == ' ' || *s == '\t') s++;
        if (!*s) return s;
        if (*s == '(' || *s == ')') {
            s++;
            continue;
        }
        if (*s == '"') {
            s++;
            while (*s) {
                if (*s == '\\' && s[1]) {
                    s += 2;
                } else if (*s == '"') {
                    s++;
                    break;
                } else {
                    s++;
                }
            }
            continue;
        }
        while (*s && *s != ' ' && *s != '\t' && *s != '(' && *s != ')') s++;
    }
    while (*s == ' ' || *s == '\t') s++;
    return s;
}


/* ---------------- command handlers ---------------- */
static const char *tok_or_empty(tok_t *toks, int n, int i) {
    return (i < n) ? toks[i].v : "";
}

static void cmd_select(imap_t *s, const char *tag, const char *mailbox, int readonly) {
    mv_boxinfo_t bi;
    if (!*mailbox || mv_box_info(s->cfg->datadir, s->user, mailbox, &bi) != 0) {
        conn_printf(s->c, "%s NO Mailbox does not exist\r\n", tag);
        return;
    }
    imap_deselect(s);
    s->selected = 1;
    s->readonly = readonly;
    snprintf(s->box, sizeof s->box, "%s", mailbox);
    snprintf(s->boxdir, sizeof s->boxdir, "%s", bi.dir);
    s->uidvalidity = bi.uidvalidity;
    s->uidnext = bi.uidnext;
    imap_reload(s);
    conn_printf(s->c, "* %d EXISTS\r\n", bi.exists);
    conn_printf(s->c, "* %d RECENT\r\n", bi.recent);
    conn_printf(s->c, "* FLAGS (\\Answered \\Flagged \\Deleted \\Seen \\Draft)\r\n");
    if (readonly)
        conn_printf(s->c, "* OK [PERMANENTFLAGS ()] Read-only mailbox\r\n");
    else
        conn_printf(s->c,
                    "* OK [PERMANENTFLAGS (\\Answered \\Flagged \\Deleted \\Seen \\Draft \\*)] "
                    "Flags permitted\r\n");
    conn_printf(s->c, "* OK [UIDVALIDITY %d] UIDs valid\r\n", s->uidvalidity);
    conn_printf(s->c, "* OK [UIDNEXT %d] Predicted next UID\r\n", s->uidnext);
    conn_printf(s->c, "%s OK [%s] %s completed\r\n", tag, readonly ? "READ-ONLY" : "READ-WRITE",
                readonly ? "EXAMINE" : "SELECT");
}

static void cmd_list(imap_t *s, const char *tag, const char *pattern, const char *verb) {
    char names[MV_MAX_BOXES][128];
    int count = 0;
    mv_box_list(s->cfg->datadir, s->user, names, MV_MAX_BOXES, &count);
    int shown = 0;
    for (int i = 0; i < count; i++) {
        if (!match_wild(pattern, names[i])) continue;
        sbuf_t sb;
        sb_init(&sb);
        sb_addf(&sb, "* %s (\\HasNoChildren) \"/\" ", verb);
        imap_put_quoted(&sb, names[i]);
        sb_add(&sb, "\r\n");
        if (!sb.err) conn_write_all(s->c, sb.p, sb.len);
        sb_free(&sb);
        shown++;
    }
    (void)shown;
    conn_printf(s->c, "%s OK %s completed\r\n", tag, verb);
}

static void cmd_status(imap_t *s, const char *tag, tok_t *toks, int ntok, int start) {
    if (start + 2 >= ntok) {
        conn_printf(s->c, "%s BAD STATUS requires mailbox and item list\r\n", tag);
        return;
    }
    const char *mailbox = toks[start].v;
    mv_boxinfo_t bi;
    if (mv_box_info(s->cfg->datadir, s->user, mailbox, &bi) != 0) {
        conn_printf(s->c, "%s NO Mailbox does not exist\r\n", tag);
        return;
    }
    sbuf_t sb;
    sb_init(&sb);
    sb_add(&sb, "* STATUS ");
    imap_put_quoted(&sb, mailbox);
    sb_add(&sb, " (");
    int any = 0;
    for (int i = start + 2; i < ntok && toks[i].kind != TK_RPAREN; i++) {
        if (toks[i].kind != TK_ATOM) continue;
        char it[32];
        snprintf(it, sizeof it, "%s", toks[i].v);
        for (char *p = it; *p; p++) *p = (char)toupper((unsigned char)*p);
        if (any) sb_addc(&sb, ' ');
        if (strcmp(it, "MESSAGES") == 0) sb_addf(&sb, "MESSAGES %d", bi.exists);
        else if (strcmp(it, "RECENT") == 0) sb_addf(&sb, "RECENT %d", bi.recent);
        else if (strcmp(it, "UNSEEN") == 0) sb_addf(&sb, "UNSEEN %d", bi.unseen);
        else if (strcmp(it, "UIDNEXT") == 0) sb_addf(&sb, "UIDNEXT %d", bi.uidnext);
        else if (strcmp(it, "UIDVALIDITY") == 0) sb_addf(&sb, "UIDVALIDITY %d", bi.uidvalidity);
        else continue;
        any = 1;
    }
    if (!any) sb_addf(&sb, "MESSAGES %d", bi.exists);
    sb_add(&sb, ")\r\n");
    if (!sb.err) conn_write_all(s->c, sb.p, sb.len);
    sb_free(&sb);
    conn_printf(s->c, "%s OK STATUS completed\r\n", tag);
}

static void cmd_store(imap_t *s, const char *tag, const char *seqset, const char *item,
                      const char *flagstr, int uid_mode) {
    imap_reload(s);
    if (s->readonly) {
        conn_printf(s->c, "%s NO Mailbox is read-only\r\n", tag);
        return;
    }
    uint8_t *sel = calloc((size_t)(s->nmsgs > 0 ? s->nmsgs : 1), 1);
    if (!sel) {
        conn_printf(s->c, "%s NO Out of memory\r\n", tag);
        return;
    }
    int ok = 0;
    if (uid_mode) {
        const char *p = seqset;
        while (*p && !ok) {
            char *end = NULL;
            unsigned long a = strtoul(p, &end, 10);
            if (end == p) break;
            p = end;
            unsigned long b = a;
            if (*p == ':') {
                p++;
                b = strtoul(p, &end, 10);
                if (end == p) break;
                p = end;
            }
            if (a > b) {
                unsigned long t = a;
                a = b;
                b = t;
            }
            for (int i = 0; i < s->nmsgs; i++)
                if (s->msgs[i].uid >= a && s->msgs[i].uid <= b) sel[i] = 1;
            if (*p == ',') p++;
            else if (*p) break;
            if (!*p) ok = 1;
        }
    } else {
        ok = imap_parse_seqset(seqset, s->nmsgs, sel) == 0;
    }
    if (!ok) {
        free(sel);
        conn_printf(s->c, "%s BAD Invalid sequence set\r\n", tag);
        return;
    }
    char itemu[32];
    snprintf(itemu, sizeof itemu, "%s", item ? item : "");
    for (char *p = itemu; *p; p++) *p = (char)toupper((unsigned char)*p);
    int mode = 0; /* 0 set, 1 add, 2 remove */
    int silent = 0;
    if (strcmp(itemu, "FLAGS") == 0) mode = 0;
    else if (strcmp(itemu, "+FLAGS") == 0) mode = 1;
    else if (strcmp(itemu, "-FLAGS") == 0) mode = 2;
    else if (strcmp(itemu, "FLAGS.SILENT") == 0) {
        mode = 0;
        silent = 1;
    } else if (strcmp(itemu, "+FLAGS.SILENT") == 0) {
        mode = 1;
        silent = 1;
    } else if (strcmp(itemu, "-FLAGS.SILENT") == 0) {
        mode = 2;
        silent = 1;
    } else {
        free(sel);
        conn_printf(s->c, "%s BAD Invalid STORE item\r\n", tag);
        return;
    }
    char f = 0;
    mv_parse_flags(flagstr, &f);
    for (int i = 0; i < s->nmsgs; i++) {
        if (!sel[i]) continue;
        mv_msg_t *m = &s->msgs[i];
        char nf = mode == 0 ? f : (mode == 1 ? (char)(m->flags | f) : (char)(m->flags & ~f));
        if (nf == m->flags) {
            if (!silent) {
                char fs[128];
                mv_flags_to_string(m->flags, fs, sizeof fs);
                conn_printf(s->c, "* %d FETCH (FLAGS %s UID %u)\r\n", i + 1, fs, m->uid);
            }
            continue;
        }
        if (mv_msg_setflags(s->boxdir, m, nf) != 0) continue;
        if (!silent) {
            char fs[128];
            mv_flags_to_string(m->flags, fs, sizeof fs);
            conn_printf(s->c, "* %d FETCH (FLAGS %s UID %u)\r\n", i + 1, fs, m->uid);
        }
    }
    free(sel);
    conn_printf(s->c, "%s OK %sSTORE completed\r\n", tag, uid_mode ? "UID " : "");
}

static void cmd_copy(imap_t *s, const char *tag, const char *seqset, const char *dest, int uid_mode) {
    imap_reload(s);
    if (s->readonly) {
        conn_printf(s->c, "%s NO Mailbox is read-only\r\n", tag);
        return;
    }
    char destdir[1200];
    mv_boxinfo_t bi;
    if (mv_box_info(s->cfg->datadir, s->user, dest, &bi) != 0) {
        conn_printf(s->c, "%s NO [TRYCREATE] Destination mailbox does not exist\r\n", tag);
        return;
    }
    snprintf(destdir, sizeof destdir, "%s", bi.dir);
    uint8_t *sel = calloc((size_t)(s->nmsgs > 0 ? s->nmsgs : 1), 1);
    if (!sel) {
        conn_printf(s->c, "%s NO Out of memory\r\n", tag);
        return;
    }
    int ok = 0;
    if (uid_mode) {
        const char *p = seqset;
        while (*p && !ok) {
            char *end = NULL;
            unsigned long a = strtoul(p, &end, 10);
            if (end == p) break;
            p = end;
            unsigned long b = a;
            if (*p == ':') {
                p++;
                b = strtoul(p, &end, 10);
                if (end == p) break;
                p = end;
            }
            if (a > b) {
                unsigned long t = a;
                a = b;
                b = t;
            }
            for (int i = 0; i < s->nmsgs; i++)
                if (s->msgs[i].uid >= a && s->msgs[i].uid <= b) sel[i] = 1;
            if (*p == ',') p++;
            else if (*p) break;
            if (!*p) ok = 1;
        }
    } else {
        ok = imap_parse_seqset(seqset, s->nmsgs, sel) == 0;
    }
    if (!ok) {
        free(sel);
        conn_printf(s->c, "%s BAD Invalid sequence set\r\n", tag);
        return;
    }
    int copied = 0;
    for (int i = 0; i < s->nmsgs; i++) {
        if (!sel[i]) continue;
        mv_msg_t *m = &s->msgs[i];
        char path[1500];
        snprintf(path, sizeof path, "%s/%s/%s", s->boxdir, m->location == 'n' ? "new" : "cur",
                 m->filename);
        size_t len = 0;
        char *msg = mv_slurp(path, &len);
        if (!msg) continue;
        if (mv_deliver_box(destdir, msg, len, m->flags, NULL) == 0) copied++;
        free(msg);
    }
    free(sel);
    conn_printf(s->c, "%s OK %sCOPY completed (%d messages)\r\n", tag, uid_mode ? "UID " : "",
                copied);
}

static void cmd_expunge(imap_t *s, const char *tag) {
    if (s->readonly) {
        conn_printf(s->c, "%s NO Mailbox is read-only\r\n", tag);
        return;
    }
    imap_reload(s);
    int removed = 0;
    for (int i = 0; i < s->nmsgs; i++) {
        mv_msg_t *m = &s->msgs[i];
        if (!(m->flags & MV_F_TRASHED)) continue;
        if (mv_msg_remove(s->boxdir, m) == 0) {
            conn_printf(s->c, "* %d EXPUNGE\r\n", i + 1 - removed);
            removed++;
        }
    }
    imap_reload(s);
    conn_printf(s->c, "%s OK EXPUNGE completed\r\n", tag);
}


/* ---------------- APPEND ---------------- */
static void cmd_append(imap_t *s, const char *tag, tok_t *toks, int ntok, char *rawline) {
    if (ntok < 3) {
        conn_printf(s->c, "%s BAD APPEND requires a mailbox\r\n", tag);
        return;
    }
    const char *mailbox = toks[2].v;
    char flags = 0;
    int i = 3;
    if (i < ntok && toks[i].kind == TK_LPAREN) {
        sbuf_t fs;
        sb_init(&fs);
        i++;
        while (i < ntok && toks[i].kind != TK_RPAREN) {
            sb_add(&fs, toks[i].v);
            sb_addc(&fs, ' ');
            i++;
        }
        if (i < ntok) i++;
        mv_parse_flags(fs.p ? fs.p : "", &flags);
        sb_free(&fs);
    }
    /* Skip an optional date-time string. */
    if (i < ntok && toks[i].kind == TK_STRING) i++;
    /* Literal size from the raw line trailing {n} or {n+}. */
    size_t rl = strlen(rawline);
    while (rl > 0 && (rawline[rl - 1] == ' ' || rawline[rl - 1] == '\t')) rl--;
    long litlen = -1;
    int nonsync = 0;
    if (rl >= 3 && rawline[rl - 1] == '}') {
        size_t b = rl - 1;
        while (b > 0 && rawline[b] != '{') b--;
        if (rawline[b] == '{') {
            char num[32];
            size_t nlen = rl - 1 - (b + 1);
            if (nlen > 0 && nlen < sizeof num) {
                memcpy(num, rawline + b + 1, nlen);
                num[nlen] = 0;
                char *end = NULL;
                if (nlen > 0 && num[nlen - 1] == '+') {
                    nonsync = 1;
                    num[nlen - 1] = 0;
                }
                litlen = strtol(num, &end, 10);
                if (end == num || *end || litlen < 0) litlen = -1;
            }
        }
    }
    if (litlen < 0) {
        conn_printf(s->c, "%s BAD APPEND requires a literal message\r\n", tag);
        return;
    }
    mv_boxinfo_t bi;
    if (mv_box_info(s->cfg->datadir, s->user, mailbox, &bi) != 0) {
        conn_printf(s->c, "%s NO [TRYCREATE] Mailbox does not exist\r\n", tag);
        return;
    }
    if (litlen > (long)MV_MAX_MSG) {
        conn_printf(s->c, "%s NO [TOOBIG] Message too large\r\n", tag);
        return;
    }
    if (bi.exists >= MV_MAX_MSGS) {
        conn_printf(s->c, "%s NO Mailbox full\r\n", tag);
        return;
    }
    (void)i;
    if (!nonsync) conn_printf(s->c, "+ Ready for literal data\r\n");
    char *data = malloc((size_t)litlen + 1);
    if (!data) {
        conn_printf(s->c, "%s NO Out of memory\r\n", tag);
        return;
    }
    if (litlen > 0 && conn_read_exact(s->c, data, (size_t)litlen) != 0) {
        free(data);
        imap_deselect(s);
        return;
    }
    data[litlen] = 0;
    /* trailing CRLF line after the literal */
    char trail[MV_MAX_LINE];
    if (conn_readline(s->c, trail, sizeof trail) < 0) {
        free(data);
        imap_deselect(s);
        return;
    }
    uint32_t uid = 0;
    int rc = mv_deliver_box(bi.dir, data, (size_t)litlen, flags, &uid);
    free(data);
    if (rc != 0) {
        conn_printf(s->c, "%s NO APPEND failed\r\n", tag);
        return;
    }
    if (s->selected && strcmp(s->box, mailbox) == 0) imap_reload(s);
    conn_printf(s->c, "%s OK APPEND completed\r\n", tag);
}

/* ---------------- main session loop ---------------- */
void imap_session(conn_t *c, const mv_config_t *cfg) {
    imap_t s;
    memset(&s, 0, sizeof s);
    s.c = c;
    s.cfg = cfg;
    sbuf_t caps;
    sb_init(&caps);
    sb_add(&caps, "IMAP4rev1 AUTH=PLAIN SASL-IR");
    if (cfg->has_tls) sb_add(&caps, " STARTTLS");
    conn_printf(c, "* OK [CAPABILITY %s] mailvault %s ready\r\n", caps.p ? caps.p : "IMAP4rev1",
                MV_VERSION);
    sb_free(&caps);

    char line[MV_MAX_LINE];
    for (;;) {
        int r = conn_readline(c, line, sizeof line);
        if (r == -1) break;
        if (r == -2) {
            conn_printf(c, "* BAD Line too long\r\n");
            continue;
        }
        if (r == 0) continue;
        char raw[MV_MAX_LINE];
        snprintf(raw, sizeof raw, "%s", line);
        if (strlen(line) > sizeof raw - 1) {
            conn_printf(c, "* BAD Line too long\r\n");
            continue;
        }
        tok_t toks[64];
        int ntok = imap_tokenize(line, toks, 64);
        if (ntok < 0 || (ntok < 1)) {
            conn_printf(c, "* BAD Syntax error\r\n");
            continue;
        }
        const char *tag = toks[0].v;
        if (ntok < 2) {
            conn_printf(c, "* BAD Missing command tag\r\n");
            continue;
        }
        const char *cmdraw = toks[1].v;
        char cmd[32];
        snprintf(cmd, sizeof cmd, "%s", cmdraw);
        for (char *p = cmd; *p; p++) *p = (char)toupper((unsigned char)*p);
        int uid_mode = 0;
        int argi = 2;
        if (strcmp(cmd, "UID") == 0) {
            if (ntok < 3) {
                conn_printf(c, "%s BAD UID requires a subcommand\r\n", tag);
                continue;
            }
            uid_mode = 1;
            snprintf(cmd, sizeof cmd, "%s", toks[2].v);
            for (char *p = cmd; *p; p++) *p = (char)toupper((unsigned char)*p);
            argi = 3;
        }

        /* Commands valid in any state. */
        if (strcmp(cmd, "CAPABILITY") == 0) {
            sbuf_t sb;
            sb_init(&sb);
            sb_add(&sb, "* CAPABILITY IMAP4rev1 AUTH=PLAIN SASL-IR");
            if (cfg->has_tls && !s.tls) sb_add(&sb, " STARTTLS");
            sb_add(&sb, "\r\n");
            if (!sb.err) conn_write_all(c, sb.p, sb.len);
            sb_free(&sb);
            conn_printf(c, "%s OK CAPABILITY completed\r\n", tag);
            continue;
        }
        if (strcmp(cmd, "NOOP") == 0) {
            conn_printf(c, "%s OK NOOP completed\r\n", tag);
            continue;
        }
        if (strcmp(cmd, "LOGOUT") == 0) {
            conn_printf(c, "* BYE mailvault logging out\r\n");
            conn_printf(c, "%s OK LOGOUT completed\r\n", tag);
            break;
        }
        if (strcmp(cmd, "STARTTLS") == 0) {
            if (!cfg->has_tls) {
                conn_printf(c, "%s NO TLS not available\r\n", tag);
                continue;
            }
            if (s.tls) {
                conn_printf(c, "%s BAD TLS already active\r\n", tag);
                continue;
            }
            if (s.authed) {
                conn_printf(c, "%s BAD STARTTLS not allowed after authentication\r\n", tag);
                continue;
            }
            conn_printf(c, "%s OK Begin TLS negotiation now\r\n", tag);
            if (conn_start_tls(c, cfg->cert, cfg->key) != 1) break;
            s.tls = 1;
            continue;
        }

        /* Authentication commands. */
        if (strcmp(cmd, "LOGIN") == 0) {
            if (s.authed) {
                conn_printf(c, "%s BAD Already authenticated\r\n", tag);
                continue;
            }
            if (argi + 1 >= ntok) {
                conn_printf(c, "%s BAD LOGIN requires username and password\r\n", tag);
                continue;
            }
            const char *user = toks[argi].v, *pass = toks[argi + 1].v;
            if (mv_users_check(cfg->datadir, user, pass) == 0) {
                s.authed = 1;
                snprintf(s.user, sizeof s.user, "%s", user);
                conn_printf(c, "%s OK [CAPABILITY IMAP4rev1] Logged in\r\n", tag);
            } else {
                conn_printf(c, "%s NO [AUTHENTICATIONFAILED] Authentication failed\r\n", tag);
            }
            continue;
        }
        if (strcmp(cmd, "AUTHENTICATE") == 0) {
            if (s.authed) {
                conn_printf(c, "%s BAD Already authenticated\r\n", tag);
                continue;
            }
            if (argi >= ntok) {
                conn_printf(c, "%s BAD AUTHENTICATE requires a mechanism\r\n", tag);
                continue;
            }
            if (strcasecmp(toks[argi].v, "PLAIN") != 0) {
                conn_printf(c, "%s NO Unsupported authentication mechanism\r\n", tag);
                continue;
            }
            char b64[1024];
            if (argi + 1 < ntok) {
                snprintf(b64, sizeof b64, "%s", toks[argi + 1].v);
            } else {
                conn_printf(c, "+ \r\n");
                int rr = conn_readline(c, b64, sizeof b64);
                if (rr <= 0) break;
            }
            uint8_t rawb[512];
            size_t rl = 0;
            if (mv_b64_decode(b64, rawb, sizeof rawb - 1, &rl) == 0 && memchr(rawb, 0, rl)) {
                rawb[rl] = 0;
                size_t z1 = 0;
                while (z1 < rl && rawb[z1]) z1++;
                size_t us = z1 + 1, ue = us;
                while (ue < rl && rawb[ue]) ue++;
                size_t ps = ue + 1, pe = ps;
                while (pe < rl && rawb[pe]) pe++;
                char user[128] = "", pass[128] = "";
                if (ue > us && ue - us < sizeof user && pe > ps && pe - ps < sizeof pass) {
                    memcpy(user, rawb + us, ue - us);
                    user[ue - us] = 0;
                    memcpy(pass, rawb + ps, pe - ps);
                    pass[pe - ps] = 0;
                    if (mv_users_check(cfg->datadir, user, pass) == 0) {
                        s.authed = 1;
                        snprintf(s.user, sizeof s.user, "%s", user);
                        conn_printf(c, "%s OK Logged in\r\n", tag);
                        continue;
                    }
                }
            }
            conn_printf(c, "%s NO [AUTHENTICATIONFAILED] Authentication failed\r\n", tag);
            continue;
        }
        {
            static const char *known[] = {"LOGIN", "AUTHENTICATE", "SELECT", "EXAMINE",
                                          "CREATE", "DELETE", "RENAME", "LIST", "LSUB",
                                          "STATUS", "APPEND", "UNSELECT", "FETCH", "STORE",
                                          "COPY", "SEARCH", "EXPUNGE", "CLOSE", "CHECK"};
            int ok = 0;
            for (size_t k = 0; k < sizeof(known) / sizeof(known[0]); k++)
                if (strcmp(cmd, known[k]) == 0) ok = 1;
            if (!ok) {
                conn_printf(c, "%s BAD Unknown command\r\n", tag);
                continue;
            }
        }
        if (!s.authed) {
            conn_printf(c, "%s NO Please authenticate first\r\n", tag);
            continue;
        }

        /* Authenticated-state commands. */
        if (strcmp(cmd, "SELECT") == 0 || strcmp(cmd, "EXAMINE") == 0) {
            if (argi >= ntok) {
                conn_printf(c, "%s BAD Mailbox name required\r\n", tag);
                continue;
            }
            cmd_select(&s, tag, toks[argi].v, strcmp(cmd, "EXAMINE") == 0);
            continue;
        }
        if (strcmp(cmd, "CREATE") == 0) {
            if (argi >= ntok) {
                conn_printf(c, "%s BAD Mailbox name required\r\n", tag);
                continue;
            }
            if (mv_box_create(cfg->datadir, s.user, toks[argi].v) == 0)
                conn_printf(c, "%s OK CREATE completed\r\n", tag);
            else
                conn_printf(c, "%s NO Cannot create mailbox\r\n", tag);
            continue;
        }
        if (strcmp(cmd, "DELETE") == 0) {
            if (argi >= ntok) {
                conn_printf(c, "%s BAD Mailbox name required\r\n", tag);
                continue;
            }
            if (s.selected && strcmp(s.box, toks[argi].v) == 0) imap_deselect(&s);
            if (mv_box_delete(cfg->datadir, s.user, toks[argi].v) == 0)
                conn_printf(c, "%s OK DELETE completed\r\n", tag);
            else
                conn_printf(c, "%s NO Cannot delete mailbox\r\n", tag);
            continue;
        }
        if (strcmp(cmd, "RENAME") == 0) {
            if (argi + 1 >= ntok) {
                conn_printf(c, "%s BAD RENAME requires two mailbox names\r\n", tag);
                continue;
            }
            if (mv_box_rename(cfg->datadir, s.user, toks[argi].v, toks[argi + 1].v) == 0)
                conn_printf(c, "%s OK RENAME completed\r\n", tag);
            else
                conn_printf(c, "%s NO Cannot rename mailbox\r\n", tag);
            continue;
        }
        if (strcmp(cmd, "LIST") == 0 || strcmp(cmd, "LSUB") == 0) {
            if (argi + 1 >= ntok) {
                conn_printf(c, "%s BAD LIST requires reference and pattern\r\n", tag);
                continue;
            }
            cmd_list(&s, tag, toks[argi + 1].v, cmd);
            continue;
        }
        if (strcmp(cmd, "STATUS") == 0) {
            cmd_status(&s, tag, toks, ntok, argi);
            continue;
        }
        if (strcmp(cmd, "APPEND") == 0) {
            cmd_append(&s, tag, toks, ntok, raw);
            continue;
        }
        if (strcmp(cmd, "UNSELECT") == 0) {
            imap_deselect(&s);
            conn_printf(c, "%s OK UNSELECT completed\r\n", tag);
            continue;
        }

        /* Selected-state commands. */
        if (strcmp(cmd, "FETCH") == 0 || strcmp(cmd, "STORE") == 0 || strcmp(cmd, "COPY") == 0 ||
            strcmp(cmd, "SEARCH") == 0 || strcmp(cmd, "EXPUNGE") == 0 || strcmp(cmd, "CLOSE") == 0 ||
            strcmp(cmd, "CHECK") == 0) {
            if (!s.selected) {
                conn_printf(c, "%s BAD No mailbox selected\r\n", tag);
                continue;
            }
        }
        if (strcmp(cmd, "CHECK") == 0) {
            conn_printf(c, "%s OK CHECK completed\r\n", tag);
            continue;
        }
        if (strcmp(cmd, "CLOSE") == 0) {
            if (!s.readonly) cmd_expunge(&s, tag);
            imap_deselect(&s);
            conn_printf(c, "%s OK CLOSE completed\r\n", tag);
            continue;
        }
        if (strcmp(cmd, "EXPUNGE") == 0) {
            cmd_expunge(&s, tag);
            continue;
        }
        if (strcmp(cmd, "FETCH") == 0) {
            if (argi >= ntok) {
                conn_printf(c, "%s BAD FETCH requires a sequence set\r\n", tag);
                continue;
            }
            /* The item list may span parentheses/spaces: pass the raw remainder verbatim. */
            char setv[256];
            snprintf(setv, sizeof setv, "%s", toks[argi].v);
            char *rest = skip_tokens(raw, argi + 1);
            imap_cmd_fetch(&s, tag, setv, rest, uid_mode);
            continue;
        }
        if (strcmp(cmd, "STORE") == 0) {
            if (argi + 2 >= ntok) {
                conn_printf(c, "%s BAD STORE requires set, item and flags\r\n", tag);
                continue;
            }
            sbuf_t fs;
            sb_init(&fs);
            for (int i = argi + 2; i < ntok; i++) {
                if (toks[i].kind == TK_LPAREN || toks[i].kind == TK_RPAREN) continue;
                sb_add(&fs, toks[i].v);
                sb_addc(&fs, ' ');
            }
            cmd_store(&s, tag, toks[argi].v, toks[argi + 1].v, fs.p ? fs.p : "", uid_mode);
            sb_free(&fs);
            continue;
        }
        if (strcmp(cmd, "COPY") == 0) {
            if (argi + 1 >= ntok) {
                conn_printf(c, "%s BAD COPY requires set and mailbox\r\n", tag);
                continue;
            }
            cmd_copy(&s, tag, toks[argi].v, toks[argi + 1].v, uid_mode);
            continue;
        }
        if (strcmp(cmd, "SEARCH") == 0) {
            imap_cmd_search(&s, tag, toks, ntok, argi, uid_mode);
            continue;
        }
        conn_printf(c, "%s BAD Unknown command\r\n", tag);
    }
    free(s.msgs);
}

