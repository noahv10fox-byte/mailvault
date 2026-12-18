#include "mv_internal.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <time.h>
#include <unistd.h>

#include "imap_internal.h"

/* ---------------- flag helpers ---------------- */
void mv_flags_to_string(char flags, char *out, size_t cap) {
    sbuf_t sb;
    sb_init(&sb);
    sb_addc(&sb, '(');
    if (flags & MV_F_REPLIED) sb_add(&sb, "\\Answered ");
    if (flags & MV_F_FLAGGED) sb_add(&sb, "\\Flagged ");
    if (flags & MV_F_TRASHED) sb_add(&sb, "\\Deleted ");
    if (flags & MV_F_SEEN) sb_add(&sb, "\\Seen ");
    if (flags & MV_F_DRAFT) sb_add(&sb, "\\Draft ");
    if (sb.len > 1 && sb.p[sb.len - 1] == ' ') sb.p[--sb.len] = 0;
    sb_addc(&sb, ')');
    if (sb.err) {
        snprintf(out, cap, "()");
    } else {
        snprintf(out, cap, "%s", sb.p);
    }
    sb_free(&sb);
}

int mv_parse_flags(const char *s, char *out_flags) {
    char flags = 0;
    const char *p = s;
    while (*p) {
        while (*p == ' ' || *p == '(' || *p == ')' || *p == '\t') p++;
        if (!*p) break;
        const char *st = p;
        while (*p && *p != ' ' && *p != '(' && *p != ')' && *p != '\t') p++;
        size_t n = (size_t)(p - st);
        if (n == 5 && strncasecmp(st, "\\Seen", 5) == 0) flags |= MV_F_SEEN;
        else if (n == 8 && strncasecmp(st, "\\Flagged", 8) == 0) flags |= MV_F_FLAGGED;
        else if (n == 9 && strncasecmp(st, "\\Answered", 9) == 0) flags |= MV_F_REPLIED;
        else if (n == 8 && strncasecmp(st, "\\Deleted", 8) == 0) flags |= MV_F_TRASHED;
        else if (n == 6 && strncasecmp(st, "\\Draft", 6) == 0) flags |= MV_F_DRAFT;
        else if (n == 7 && strncasecmp(st, "\\Recent", 7) == 0) { /* read-only, ignored */
        }
    }
    *out_flags = flags;
    return 0;
}

/* ---------------- header / envelope helpers ---------------- */
static void get_hdr(const char *msg, size_t len, const char *name, char *out, size_t cap) {
    if (mv_header_get(msg, len, name, out, cap) != 0 && cap) out[0] = 0;
}

static void envelope_addr_list(sbuf_t *sb, const char *hdr) {
    if (!hdr || !*hdr) {
        sb_add(sb, "NIL");
        return;
    }
    sb_addc(sb, '(');
    int count = 0;
    const char *p = hdr;
    while (*p) {
        while (*p == ' ' || *p == ',') p++;
        if (!*p) break;
        /* find end of this address (comma outside quotes and angle brackets) */
        const char *e = p;
        int inq = 0, inangle = 0;
        while (*e) {
            if (*e == '"' && (e == p || e[-1] != '\\')) inq = !inq;
            else if (!inq && *e == '<') inangle = 1;
            else if (!inq && *e == '>') inangle = 0;
            else if (!inq && !inangle && *e == ',') break;
            e++;
        }
        const char *trim_e = e;
        while (trim_e > p && (trim_e[-1] == ' ' || trim_e[-1] == '\t')) trim_e--;
        char name[256] = "", addr[256] = "";
        const char *lt = memchr(p, '<', (size_t)(trim_e - p));
        const char *gt = memchr(p, '>', (size_t)(trim_e - p));
        if (lt && gt && gt > lt) {
            size_t nn = (size_t)(lt - p);
            while (nn > 0 && (p[nn - 1] == ' ' || p[nn - 1] == '\t')) nn--;
            while (nn > 0 && (*p == ' ' || *p == '\t')) {
                p++;
                nn--;
            }
            if (nn >= 2 && p[0] == '"' && p[nn - 1] == '"') {
                p++;
                nn -= 2;
            }
            if (nn >= sizeof name) nn = sizeof name - 1;
            memcpy(name, p, nn);
            name[nn] = 0;
            size_t an = (size_t)(gt - lt - 1);
            if (an >= sizeof addr) an = sizeof addr - 1;
            memcpy(addr, lt + 1, an);
            addr[an] = 0;
        } else {
            size_t an = (size_t)(trim_e - p);
            if (an >= sizeof addr) an = sizeof addr - 1;
            memcpy(addr, p, an);
            addr[an] = 0;
        }
        char mb[128] = "", host[128] = "";
        const char *at = strrchr(addr, '@');
        if (at) {
            size_t mn = (size_t)(at - addr);
            if (mn >= sizeof mb) mn = sizeof mb - 1;
            memcpy(mb, addr, mn);
            mb[mn] = 0;
            snprintf(host, sizeof host, "%s", at + 1);
        } else {
            snprintf(mb, sizeof mb, "%s", addr);
        }
        sb_add(sb, count ? " (" : "(");
        if (name[0]) imap_put_quoted(sb, name);
        else sb_add(sb, "NIL");
        sb_add(sb, " NIL ");
        if (mb[0]) imap_put_quoted(sb, mb);
        else sb_add(sb, "NIL");
        sb_addc(sb, ' ');
        if (host[0]) imap_put_quoted(sb, host);
        else sb_add(sb, "NIL");
        sb_addc(sb, ')');
        count++;
        p = *e ? e + 1 : e;
    }
    if (!count) {
        sb_add(sb, "()");
    }
    sb_addc(sb, ')');
}

static void envelope_string(const char *msg, size_t len, sbuf_t *sb) {
    char date[256], subject[1024], from[1024], sender[1024], replyto[1024], to[1024], cc[1024],
        bcc[1024], inreply[256], msgid[256];
    get_hdr(msg, len, "Date", date, sizeof date);
    get_hdr(msg, len, "Subject", subject, sizeof subject);
    get_hdr(msg, len, "From", from, sizeof from);
    get_hdr(msg, len, "Sender", sender, sizeof sender);
    get_hdr(msg, len, "Reply-To", replyto, sizeof replyto);
    get_hdr(msg, len, "To", to, sizeof to);
    get_hdr(msg, len, "Cc", cc, sizeof cc);
    get_hdr(msg, len, "Bcc", bcc, sizeof bcc);
    get_hdr(msg, len, "In-Reply-To", inreply, sizeof inreply);
    get_hdr(msg, len, "Message-ID", msgid, sizeof msgid);
    if (!sender[0]) snprintf(sender, sizeof sender, "%s", from);
    if (!replyto[0]) snprintf(replyto, sizeof replyto, "%s", from);
    sb_addc(sb, '(');
    if (date[0]) imap_put_quoted(sb, date);
    else sb_add(sb, "NIL");
    sb_addc(sb, ' ');
    if (subject[0]) imap_put_quoted(sb, subject);
    else sb_add(sb, "NIL");
    sb_addc(sb, ' ');
    envelope_addr_list(sb, from);
    sb_addc(sb, ' ');
    envelope_addr_list(sb, sender);
    sb_addc(sb, ' ');
    envelope_addr_list(sb, replyto);
    sb_addc(sb, ' ');
    envelope_addr_list(sb, to);
    sb_addc(sb, ' ');
    envelope_addr_list(sb, cc);
    sb_addc(sb, ' ');
    envelope_addr_list(sb, bcc);
    sb_addc(sb, ' ');
    if (inreply[0]) imap_put_quoted(sb, inreply);
    else sb_add(sb, "NIL");
    sb_addc(sb, ' ');
    if (msgid[0]) imap_put_quoted(sb, msgid);
    else sb_add(sb, "NIL");
    sb_addc(sb, ')');
}

static void print_flags(sbuf_t *sb, char flags) {
    char tmp[128];
    mv_flags_to_string(flags, tmp, sizeof tmp);
    sb_add(sb, tmp);
}

/* ---------------- FETCH items ---------------- */
enum {
    FI_UID,
    FI_FLAGS,
    FI_INTERNALDATE,
    FI_SIZE,
    FI_ENVELOPE,
    FI_BODY_STRUCT,
    FI_BODY_SECTION,
    FI_RFC822,
    FI_RFC822_HEADER,
    FI_RFC822_TEXT
};

typedef struct {
    int type;
    int peek;
    char section[512];
} fetch_item_t;

static int parse_section(const char *s, char *norm, size_t cap) {
    /* uppercase and collapse spaces */
    size_t o = 0;
    int sp = 0;
    for (const char *p = s; *p && o + 1 < cap; p++) {
        if (*p == ' ' || *p == '\t') {
            if (!sp && o > 0) norm[o++] = ' ';
            sp = 1;
        } else {
            norm[o++] = (char)toupper((unsigned char)*p);
            sp = 0;
        }
    }
    while (o > 0 && norm[o - 1] == ' ') o--;
    norm[o] = 0;
    if (o == 0) return 0;
    if (strcmp(norm, "HEADER") == 0 || strcmp(norm, "TEXT") == 0) return 0;
    if (strncmp(norm, "HEADER.FIELDS ", 14) == 0 && strchr(norm, '(')) return 0;
    if (strncmp(norm, "HEADER.FIELDS.NOT ", 18) == 0 && strchr(norm, '(')) return 0;
    return -1;
}

static int add_fetch_item(fetch_item_t *items, int n, int max, int type, int peek, const char *sec) {
    if (n >= max) return -1;
    items[n].type = type;
    items[n].peek = peek;
    if (sec) {
        if (parse_section(sec, items[n].section, sizeof items[n].section) != 0) return -1;
    } else {
        items[n].section[0] = 0;
    }
    return n + 1;
}

static int parse_fetch_items(const char *rest, fetch_item_t *items, int max) {
    int n = 0;
    const char *p = rest;
    while (*p) {
        while (*p == ' ' || *p == '\t' || *p == '(' || *p == ')') p++;
        if (!*p) break;
        const char *st = p;
        while (*p && *p != ' ' && *p != '\t' && *p != '(' && *p != ')' && *p != '[') p++;
        char word[64];
        size_t wn = (size_t)(p - st);
        if (wn >= sizeof word) return -1;
        for (size_t i = 0; i < wn; i++) word[i] = (char)toupper((unsigned char)st[i]);
        word[wn] = 0;
        if (strcmp(word, "ALL") == 0) {
            n = add_fetch_item(items, n, max, FI_FLAGS, 0, NULL);
            if (n < 0) return -1;
            n = add_fetch_item(items, n, max, FI_INTERNALDATE, 0, NULL);
            if (n < 0) return -1;
            n = add_fetch_item(items, n, max, FI_SIZE, 0, NULL);
            if (n < 0) return -1;
            n = add_fetch_item(items, n, max, FI_ENVELOPE, 0, NULL);
            if (n < 0) return -1;
        } else if (strcmp(word, "FAST") == 0) {
            n = add_fetch_item(items, n, max, FI_FLAGS, 0, NULL);
            if (n < 0) return -1;
            n = add_fetch_item(items, n, max, FI_INTERNALDATE, 0, NULL);
            if (n < 0) return -1;
            n = add_fetch_item(items, n, max, FI_SIZE, 0, NULL);
            if (n < 0) return -1;
        } else if (strcmp(word, "FULL") == 0) {
            n = add_fetch_item(items, n, max, FI_FLAGS, 0, NULL);
            if (n < 0) return -1;
            n = add_fetch_item(items, n, max, FI_INTERNALDATE, 0, NULL);
            if (n < 0) return -1;
            n = add_fetch_item(items, n, max, FI_SIZE, 0, NULL);
            if (n < 0) return -1;
            n = add_fetch_item(items, n, max, FI_ENVELOPE, 0, NULL);
            if (n < 0) return -1;
            n = add_fetch_item(items, n, max, FI_BODY_STRUCT, 0, NULL);
            if (n < 0) return -1;
        } else if (strcmp(word, "UID") == 0) {
            n = add_fetch_item(items, n, max, FI_UID, 0, NULL);
            if (n < 0) return -1;
        } else if (strcmp(word, "FLAGS") == 0) {
            n = add_fetch_item(items, n, max, FI_FLAGS, 0, NULL);
            if (n < 0) return -1;
        } else if (strcmp(word, "INTERNALDATE") == 0) {
            n = add_fetch_item(items, n, max, FI_INTERNALDATE, 0, NULL);
            if (n < 0) return -1;
        } else if (strcmp(word, "RFC822.SIZE") == 0) {
            n = add_fetch_item(items, n, max, FI_SIZE, 0, NULL);
            if (n < 0) return -1;
        } else if (strcmp(word, "ENVELOPE") == 0) {
            n = add_fetch_item(items, n, max, FI_ENVELOPE, 0, NULL);
            if (n < 0) return -1;
        } else if (strcmp(word, "BODY") == 0 || strcmp(word, "BODYSTRUCTURE") == 0) {
            if (*p == '[') {
                p++;
                const char *bs = p;
                while (*p && *p != ']') p++;
                if (*p != ']') return -1;
                char sec[512];
                size_t sl = (size_t)(p - bs);
                if (sl >= sizeof sec) return -1;
                memcpy(sec, bs, sl);
                sec[sl] = 0;
                p++;
                n = add_fetch_item(items, n, max, FI_BODY_SECTION, 0, sec);
                if (n < 0) return -1;
            } else {
                n = add_fetch_item(items, n, max, FI_BODY_STRUCT, 0, NULL);
                if (n < 0) return -1;
            }
        } else if (strcmp(word, "BODY.PEEK") == 0 || strcmp(word, "BODY.PEEK[]") == 0) {
            char sec[512] = "";
            if (*p == '[') {
                p++;
                const char *bs = p;
                while (*p && *p != ']') p++;
                if (*p != ']') return -1;
                size_t sl = (size_t)(p - bs);
                if (sl >= sizeof sec) return -1;
                memcpy(sec, bs, sl);
                sec[sl] = 0;
                p++;
            }
            n = add_fetch_item(items, n, max, FI_BODY_SECTION, 1, sec);
            if (n < 0) return -1;
        } else if (strcmp(word, "RFC822") == 0) {
            n = add_fetch_item(items, n, max, FI_RFC822, 0, NULL);
            if (n < 0) return -1;
        } else if (strcmp(word, "RFC822.HEADER") == 0) {
            n = add_fetch_item(items, n, max, FI_RFC822_HEADER, 0, NULL);
            if (n < 0) return -1;
        } else if (strcmp(word, "RFC822.TEXT") == 0) {
            n = add_fetch_item(items, n, max, FI_RFC822_TEXT, 0, NULL);
            if (n < 0) return -1;
        } else {
            return -1;
        }
    }
    return n;
}

static void add_header_fields(sbuf_t *sb, const char *msg, size_t len, const char *fields,
                              int invert) {
    size_t hlen = len;
    mv_split_headers(msg, len, &hlen);
    /* field list names */
    char names[32][64];
    int nnames = 0;
    const char *p = strchr(fields, '(');
    if (p) {
        p++;
        while (*p && *p != ')' && nnames < 32) {
            while (*p == ' ' || *p == '\t') p++;
            if (!*p || *p == ')') break;
            const char *st = p;
            while (*p && *p != ' ' && *p != '\t' && *p != ')') p++;
            size_t n = (size_t)(p - st);
            if (n >= sizeof names[0]) n = sizeof names[0] - 1;
            memcpy(names[nnames], st, n);
            names[nnames][n] = 0;
            nnames++;
        }
    }
    size_t i = 0;
    while (i < hlen) {
        size_t ls = i;
        while (i < hlen && msg[i] != '\n') i++;
        size_t le = i;
        if (i < hlen) i++;
        /* continuation lines belong to previous header; find header name end */
        size_t nameend = ls;
        while (nameend < le && msg[nameend] != ':') nameend++;
        if (nameend == le) continue; /* continuation */
        size_t match = 0;
        for (int k = 0; k < nnames; k++) {
            size_t fn = strlen(names[k]);
            if (nameend - ls == fn && strncasecmp(msg + ls, names[k], fn) == 0) {
                match = 1;
                break;
            }
        }
        int include = invert ? !match : match;
        if (include) {
            sb_addn(sb, msg + ls, le - ls);
            if (le > ls && msg[le - 1] == '\r') {
                /* already has CR; append LF only */
                sb_addc(sb, '\n');
            } else {
                sb_add(sb, "\r\n");
            }
            /* copy folded continuation lines */
            while (i < hlen && (msg[i] == ' ' || msg[i] == '\t')) {
                size_t cs = i;
                while (i < hlen && msg[i] != '\n') i++;
                size_t ce = i;
                if (i < hlen) i++;
                sb_addn(sb, msg + cs, ce - cs);
                sb_add(sb, "\r\n");
            }
        } else {
            while (i < hlen && (msg[i] == ' ' || msg[i] == '\t')) {
                while (i < hlen && msg[i] != '\n') i++;
                if (i < hlen) i++;
            }
        }
    }
}

/* Extract a body section. Returns 0 on success, -1 if unsupported. */
static int extract_section(const char *msg, size_t len, const char *section, sbuf_t *out,
                           int *marks_seen) {
    size_t boff = len;
    mv_split_headers(msg, len, &boff);
    *marks_seen = 0;
    if (!section[0]) {
        sb_addn(out, msg, len);
        *marks_seen = 1;
        return 0;
    }
    if (strcmp(section, "HEADER") == 0) {
        sb_addn(out, msg, boff);
        if (boff >= 2 && !(msg[boff - 2] == '\n' && msg[boff - 1] == '\n')) {
            if (boff >= 1 && msg[boff - 1] == '\n') sb_add(out, "\r\n");
            else sb_add(out, "\r\n\r\n");
        }
        return 0;
    }
    if (strcmp(section, "TEXT") == 0) {
        sb_addn(out, msg + boff, len - boff);
        *marks_seen = 1;
        return 0;
    }
    if (strncmp(section, "HEADER.FIELDS ", 14) == 0) {
        add_header_fields(out, msg, len, section + 14, 0);
        sb_add(out, "\r\n");
        return 0;
    }
    if (strncmp(section, "HEADER.FIELDS.NOT ", 18) == 0) {
        add_header_fields(out, msg, len, section + 18, 1);
        sb_add(out, "\r\n");
        return 0;
    }
    return -1;
}

void imap_cmd_fetch(imap_t *s, const char *tag, const char *seqset, const char *items_str,
                    int uid_mode) {
    imap_reload(s);
    uint8_t *sel = calloc((size_t)(s->nmsgs > 0 ? s->nmsgs : 1), 1);
    if (!sel) {
        conn_printf(s->c, "%s NO Out of memory\r\n", tag);
        return;
    }
    if (uid_mode) {
        if (!seqset || !*seqset) {
            free(sel);
            conn_printf(s->c, "%s BAD Missing UID set\r\n", tag);
            return;
        }
        /* Build a synthetic sequence number list from UID set membership. */
        int matched = 0;
        uint8_t *usel = calloc((size_t)(s->nmsgs > 0 ? s->nmsgs : 1), 1);
        if (!usel) {
            free(sel);
            conn_printf(s->c, "%s NO Out of memory\r\n", tag);
            return;
        }
        const char *p = seqset;
        int bad = 0;
        uint32_t maxuid = 0;
        for (int i = 0; i < s->nmsgs; i++)
            if (s->msgs[i].uid > maxuid) maxuid = s->msgs[i].uid;
        while (*p) {
            char *end = NULL;
            unsigned long a, b;
            if (*p == '*') {
                a = maxuid;
                p++;
            } else {
                a = strtoul(p, &end, 10);
                if (end == p || a == 0) {
                    bad = 1;
                    break;
                }
                p = end;
            }
            b = a;
            if (*p == ':') {
                p++;
                if (*p == '*') {
                    b = maxuid;
                    p++;
                } else {
                    b = strtoul(p, &end, 10);
                    if (end == p || b == 0) {
                        bad = 1;
                        break;
                    }
                    p = end;
                }
            }
            if (*p == ',') {
                p++;
                if (!*p) {
                    bad = 1;
                    break;
                }
            } else if (*p) {
                bad = 1;
                break;
            }
            unsigned long lo = a < b ? a : b, hi = a < b ? b : a;
            for (int i = 0; i < s->nmsgs; i++) {
                if (s->msgs[i].uid >= lo && s->msgs[i].uid <= hi) {
                    usel[i] = 1;
                    matched++;
                }
            }
        }
        if (bad) {
            free(sel);
            free(usel);
            conn_printf(s->c, "%s BAD Invalid UID set\r\n", tag);
            return;
        }
        memcpy(sel, usel, (size_t)(s->nmsgs > 0 ? s->nmsgs : 1));
        free(usel);
        (void)matched;
    } else {
        if (imap_parse_seqset(seqset, s->nmsgs, sel) != 0) {
            free(sel);
            conn_printf(s->c, "%s BAD Invalid sequence set\r\n", tag);
            return;
        }
    }
    fetch_item_t items[32];
    int nitems = items_str ? parse_fetch_items(items_str, items, 32) : -1;
    if (nitems <= 0) {
        free(sel);
        conn_printf(s->c, "%s BAD Invalid FETCH item list\r\n", tag);
        return;
    }
    int have_uid = 0;
    for (int i = 0; i < nitems; i++)
        if (items[i].type == FI_UID) have_uid = 1;

    for (int i = 0; i < s->nmsgs; i++) {
        if (!sel[i]) continue;
        mv_msg_t *m = &s->msgs[i];
        char path[1500];
        snprintf(path, sizeof path, "%s/%s/%s", s->boxdir, m->location == 'n' ? "new" : "cur",
                 m->filename);
        size_t len = 0;
        char *msg = mv_slurp(path, &len);
        if (!msg) continue;
        int want_seen = 0;
        if (!s->readonly) {
            for (int k = 0; k < nitems; k++) {
                if (items[k].type == FI_RFC822 || items[k].type == FI_RFC822_TEXT) want_seen = 1;
                if (items[k].type == FI_BODY_SECTION && !items[k].peek) {
                    int mk = 0;
                    sbuf_t probe;
                    sb_init(&probe);
                    if (extract_section(msg, len, items[k].section, &probe, &mk) == 0 && mk)
                        want_seen = 1;
                    sb_free(&probe);
                }
            }
            if (want_seen && !(m->flags & MV_F_SEEN)) {
                if (mv_msg_setflags(s->boxdir, m, (char)(m->flags | MV_F_SEEN)) != 0) {
                    /* keep going with old flags if rename failed */
                }
            }
        }
        sbuf_t out;
        sb_init(&out);
        sb_addf(&out, "* %d FETCH (", i + 1);
        int first = 1;
        for (int k = 0; k < nitems; k++) {
            fetch_item_t *it = &items[k];
            if (!first) sb_addc(&out, ' ');
            first = 0;
            switch (it->type) {
            case FI_UID:
                sb_addf(&out, "UID %u", m->uid);
                break;
            case FI_FLAGS:
                sb_add(&out, "FLAGS ");
                print_flags(&out, m->flags);
                break;
            case FI_INTERNALDATE: {
                char d[64];
                mv_date_internal(m->mtime, d, sizeof d);
                sb_addf(&out, "INTERNALDATE \"%s\"", d);
                break;
            }
            case FI_SIZE:
                sb_addf(&out, "RFC822.SIZE %ld", m->size);
                break;
            case FI_ENVELOPE:
                sb_add(&out, "ENVELOPE ");
                envelope_string(msg, len, &out);
                break;
            case FI_BODY_STRUCT:
                sb_add(&out, "BODY (\"TEXT\" \"PLAIN\" NIL NIL NIL \"7BIT\" ");
                sb_addf(&out, "%ld 0)", m->size);
                break;
            case FI_BODY_SECTION: {
                sbuf_t sec;
                sb_init(&sec);
                int mk = 0;
                if (extract_section(msg, len, it->section, &sec, &mk) != 0) {
                    sb_free(&sec);
                    sb_add(&out, "NIL");
                    break;
                }
                const char *nm = it->peek ? "BODY.PEEK" : "BODY";
                sb_addf(&out, "%s[%s] {%zu}\r\n", nm, it->section, sec.len);
                sb_addn(&out, sec.p ? sec.p : "", sec.len);
                sb_free(&sec);
                break;
            }
            case FI_RFC822:
                sb_addf(&out, "RFC822 {%zu}\r\n", len);
                sb_addn(&out, msg, len);
                break;
            case FI_RFC822_HEADER: {
                size_t boff = len;
                mv_split_headers(msg, len, &boff);
                sb_addf(&out, "RFC822.HEADER {%zu}\r\n", boff);
                sb_addn(&out, msg, boff);
                break;
            }
            case FI_RFC822_TEXT: {
                size_t boff = len;
                mv_split_headers(msg, len, &boff);
                sb_addf(&out, "RFC822.TEXT {%zu}\r\n", len - boff);
                sb_addn(&out, msg + boff, len - boff);
                break;
            }
            }
        }
        if (uid_mode && !have_uid) {
            sb_addf(&out, " UID %u", m->uid);
        }
        sb_add(&out, ")\r\n");
        if (!out.err) conn_write_all(s->c, out.p, out.len);
        sb_free(&out);
        free(msg);
    }
    free(sel);
    conn_printf(s->c, "%s OK %sFETCH completed\r\n", tag, uid_mode ? "UID " : "");
}
