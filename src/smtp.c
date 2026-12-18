#include "mv_internal.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <time.h>
#include <unistd.h>

static int startswith_ci(const char *s, const char *prefix) {
    return strncasecmp(s, prefix, strlen(prefix)) == 0;
}

static void smtp_reset_transaction(char *mail_from, char rcpts[][256], int *nrcpt, char *local,
                                   int *nlocal) {
    mail_from[0] = 0;
    *nrcpt = 0;
    *nlocal = 0;
    (void)local;
    (void)rcpts;
}

/* Verify AUTH PLAIN payload: [authzid] NUL authcid NUL passwd */
static int auth_plain(const mv_config_t *cfg, const char *b64) {
    uint8_t raw[512];
    size_t rl = 0;
    if (mv_b64_decode(b64, raw, sizeof raw - 1, &rl) != 0) return -1;
    raw[rl] = 0;
    size_t i = 0;
    while (i < rl && raw[i] != 0) i++;
    if (i >= rl) return -1;
    size_t us = i + 1;
    size_t ue = us;
    while (ue < rl && raw[ue] != 0) ue++;
    if (ue >= rl || ue == us) return -1;
    size_t ps = ue + 1;
    size_t pe = ps;
    while (pe < rl && raw[pe] != 0) pe++;
    if (pe == ps) return -1;
    char user[128], pass[128];
    if (ue - us >= sizeof user || pe - ps >= sizeof pass) return -1;
    memcpy(user, raw + us, ue - us);
    user[ue - us] = 0;
    memcpy(pass, raw + ps, pe - ps);
    pass[pe - ps] = 0;
    return mv_users_check(cfg->datadir, user, pass);
}

static int reserve_header(const char *display, const char *addr, char *out, size_t cap) {
    const char *at = strchr(addr, '@');
    if (!at) return snprintf(out, cap, "\"%s\" <%s>", display, addr);
    return snprintf(out, cap, "\"%s\" <%.*s@%s>", display, (int)(at - addr), addr, at + 1);
}

void smtp_session(conn_t *c, const mv_config_t *cfg) {
    char line[MV_MAX_LINE];
    char helo[256] = "unknown";
    int greeted = 0, authed = 0, tls = 0, failures = 0;
    char mail_from[256] = "";
    char rcpts[MV_MAX_RCPT][256];
    int nrcpt = 0;
    int nlocal = 0;

    conn_printf(c, "220 %s ESMTP mailvault %s ready\r\n", cfg->domain, MV_VERSION);
    for (;;) {
        int r = conn_readline(c, line, sizeof line);
        if (r == -1) break;
        if (r == -2) {
            conn_printf(c, "500 5.5.2 Line too long\r\n");
            continue;
        }
        if (r == 0) {
            conn_printf(c, "500 5.5.2 Empty command\r\n");
            continue;
        }
        if (startswith_ci(line, "EHLO")) {
            const char *arg = line + 4;
            while (*arg == ' ') arg++;
            if (!*arg) {
                conn_printf(c, "501 5.5.4 EHLO requires a domain\r\n");
                continue;
            }
            snprintf(helo, sizeof helo, "%s", arg);
            greeted = 1;
            sbuf_t sb;
            sb_init(&sb);
            sb_addf(&sb, "250-%s Hello %s\r\n", cfg->domain, helo);
            sb_add(&sb, "250-SIZE 10485760\r\n");
            sb_add(&sb, "250-8BITMIME\r\n");
            sb_add(&sb, "250-AUTH PLAIN LOGIN\r\n");
            if (cfg->has_tls && !tls) sb_add(&sb, "250-STARTTLS\r\n");
            sb_add(&sb, "250 HELP\r\n");
            if (!sb.err) conn_write_all(c, sb.p, sb.len);
            sb_free(&sb);
            continue;
        }
        if (startswith_ci(line, "HELO")) {
            const char *arg = line + 4;
            while (*arg == ' ') arg++;
            if (!*arg) {
                conn_printf(c, "501 5.5.4 HELO requires a domain\r\n");
                continue;
            }
            snprintf(helo, sizeof helo, "%s", arg);
            greeted = 1;
            conn_printf(c, "250 %s\r\n", cfg->domain);
            continue;
        }
        if (startswith_ci(line, "STARTTLS")) {
            if (strchr(line + 8, ' ') && *(line + 9)) {
                conn_printf(c, "501 5.5.4 STARTTLS takes no arguments\r\n");
                continue;
            }
            if (tls) {
                conn_printf(c, "503 5.5.1 TLS already active\r\n");
                continue;
            }
            if (!cfg->has_tls) {
                conn_printf(c, "454 4.7.0 TLS not available\r\n");
                continue;
            }
            conn_printf(c, "220 2.0.0 Ready to start TLS\r\n");
            int tr = conn_start_tls(c, cfg->cert, cfg->key);
            if (tr != 1) break;
            tls = 1;
            greeted = 0;
            authed = 0;
            smtp_reset_transaction(mail_from, rcpts, &nrcpt, NULL, &nlocal);
            continue;
        }
        if (startswith_ci(line, "AUTH")) {
            if (authed) {
                conn_printf(c, "503 5.5.1 Already authenticated\r\n");
                continue;
            }
            if (nrcpt > 0 || mail_from[0]) {
                conn_printf(c, "503 5.5.1 AUTH not allowed during a mail transaction\r\n");
                continue;
            }
            const char *arg = line + 4;
            while (*arg == ' ') arg++;
            if (startswith_ci(arg, "PLAIN")) {
                const char *b64 = arg + 5;
                while (*b64 == ' ') b64++;
                if (!*b64) {
                    conn_printf(c, "334 \r\n");
                    int rr = conn_readline(c, line, sizeof line);
                    if (rr <= 0) break;
                    b64 = line;
                }
                if (auth_plain(cfg, b64) == 0) {
                    authed = 1;
                    conn_printf(c, "235 2.7.0 Authentication successful\r\n");
                } else {
                    failures++;
                    conn_printf(c, "535 5.7.8 Authentication credentials invalid\r\n");
                }
            } else if (startswith_ci(arg, "LOGIN")) {
                char ub64[512], pb64[512];
                const char *u = arg + 5;
                while (*u == ' ') u++;
                if (*u) {
                    snprintf(ub64, sizeof ub64, "%s", u);
                } else {
                    conn_printf(c, "334 VXNlcm5hbWU6\r\n");
                    if (conn_readline(c, ub64, sizeof ub64) <= 0) break;
                }
                conn_printf(c, "334 UGFzc3dvcmQ6\r\n");
                if (conn_readline(c, pb64, sizeof pb64) <= 0) break;
                uint8_t ub[256], pb[256];
                size_t ul = 0, pl = 0;
                char user[128] = "", pass[128] = "";
                if (mv_b64_decode(ub64, ub, sizeof ub - 1, &ul) == 0 &&
                    mv_b64_decode(pb64, pb, sizeof pb - 1, &pl) == 0 && ul < sizeof user &&
                    pl < sizeof pass) {
                    memcpy(user, ub, ul);
                    user[ul] = 0;
                    memcpy(pass, pb, pl);
                    pass[pl] = 0;
                }
                if (user[0] && mv_users_check(cfg->datadir, user, pass) == 0) {
                    authed = 1;
                    conn_printf(c, "235 2.7.0 Authentication successful\r\n");
                } else {
                    failures++;
                    conn_printf(c, "535 5.7.8 Authentication credentials invalid\r\n");
                }
            } else {
                conn_printf(c, "504 5.5.4 Unrecognized authentication type\r\n");
                continue;
            }
            if (failures >= 3) {
                conn_printf(c, "421 4.7.0 Too many authentication failures\r\n");
                break;
            }
            continue;
        }
        if (startswith_ci(line, "MAIL")) {
            if (!greeted) {
                conn_printf(c, "503 5.5.1 Send EHLO first\r\n");
                continue;
            }
            if (cfg->smtp_auth && !authed) {
                conn_printf(c, "530 5.7.0 Authentication required\r\n");
                continue;
            }
            if (mail_from[0] || nrcpt > 0) {
                conn_printf(c, "503 5.5.1 Nested MAIL command\r\n");
                continue;
            }
            const char *p = line + 4;
            while (*p == ' ') p++;
            if (!startswith_ci(p, "FROM:")) {
                conn_printf(c, "501 5.5.4 Syntax: MAIL FROM:<address>\r\n");
                continue;
            }
            p += 5;
            while (*p == ' ') p++;
            if (startswith_ci(p, "<>")) {
                mail_from[0] = 0; /* null reverse path */
                snprintf(mail_from, sizeof mail_from, "%s", "");
            } else if (mv_parse_addr(p, mail_from, sizeof mail_from) != 0) {
                conn_printf(c, "501 5.1.7 Bad sender address syntax\r\n");
                continue;
            }
            /* SIZE parameter */
            const char *sz = strcasestr(p, "SIZE=");
            if (sz) {
                long v = atol(sz + 5);
                if (v > (long)MV_MAX_MSG) {
                    conn_printf(c, "552 5.3.4 Message size exceeds fixed maximum\r\n");
                    mail_from[0] = 0;
                    continue;
                }
            }
            nrcpt = 0;
            nlocal = 0;
            if (!mail_from[0]) snprintf(mail_from, sizeof mail_from, "%s", "<>");
            conn_printf(c, "250 2.1.0 Sender OK\r\n");
            continue;
        }
        if (startswith_ci(line, "RCPT")) {
            if (!mail_from[0]) {
                conn_printf(c, "503 5.5.1 Need MAIL command\r\n");
                continue;
            }
            if (nrcpt >= MV_MAX_RCPT) {
                conn_printf(c, "452 4.5.3 Too many recipients\r\n");
                continue;
            }
            const char *p = line + 4;
            while (*p == ' ') p++;
            if (!startswith_ci(p, "TO:")) {
                conn_printf(c, "501 5.5.4 Syntax: RCPT TO:<address>\r\n");
                continue;
            }
            p += 3;
            while (*p == ' ') p++;
            char addr[256];
            if (mv_parse_addr(p, addr, sizeof addr) != 0) {
                conn_printf(c, "501 5.1.3 Bad recipient address syntax\r\n");
                continue;
            }
            char local[128], dom[128];
            if (mv_addr_split(addr, local, sizeof local, dom, sizeof dom) != 0) {
                conn_printf(c, "501 5.1.3 Bad recipient address syntax\r\n");
                continue;
            }
            int is_local = (!dom[0] || strcasecmp(dom, cfg->domain) == 0 ||
                            strcasecmp(dom, "localhost") == 0);
            if (is_local) {
                if (!mv_user_exists(cfg->datadir, local)) {
                    conn_printf(c, "550 5.1.1 No such user here\r\n");
                    continue;
                }
                nlocal++;
            } else {
                if (!cfg->relay_host[0]) {
                    conn_printf(c, "550 5.7.1 Relay access denied\r\n");
                    continue;
                }
            }
            snprintf(rcpts[nrcpt++], 256, "%s", addr);
            conn_printf(c, "250 2.1.5 Recipient OK\r\n");
            continue;
        }
        if (startswith_ci(line, "DATA")) {
            if (!mail_from[0]) {
                conn_printf(c, "503 5.5.1 Need MAIL command\r\n");
                continue;
            }
            if (nrcpt == 0) {
                conn_printf(c, "503 5.5.1 Need RCPT command\r\n");
                continue;
            }
            conn_printf(c, "354 End data with <CR><LF>.<CR><LF>\r\n");
            sbuf_t body;
            sb_init(&body);
            int too_big = 0;
            for (;;) {
                int rr = conn_readline(c, line, sizeof line);
                if (rr == -1) {
                    sb_free(&body);
                    conn_close(c);
                    return;
                }
                if (rr == -2) {
                    too_big = 1;
                    continue;
                }
                if (rr == 1 && line[0] == '.') break;
                const char *p = line;
                size_t n = (size_t)rr;
                if (n > 0 && p[0] == '.') {
                    p++;
                    n--;
                }
                if ((size_t)body.len + n + 2 > MV_MAX_MSG) too_big = 1;
                if (!too_big) {
                    sb_addn(&body, p, n);
                    sb_add(&body, "\r\n");
                }
            }
            if (too_big || body.err) {
                sb_free(&body);
                conn_printf(c, "552 5.3.4 Message size exceeds fixed maximum\r\n");
                smtp_reset_transaction(mail_from, rcpts, &nrcpt, NULL, &nlocal);
                continue;
            }
            /* Build final message: Received + missing headers + original. */
            char id[64], date[64], fromhdr[400], tohdr[1024], fromraw[300];
            snprintf(id, sizeof id, "%lx%ld", (unsigned long)time(NULL), (long)getpid());
            mv_date_rfc2822(time(NULL), date, sizeof date);
            sbuf_t msg;
            sb_init(&msg);
            sb_addf(&msg, "Received: from %s by %s with %s id %s; %s\r\n", helo, cfg->domain,
                    tls ? "ESMTPS" : "ESMTP", id, date);
            const char *envfrom = strcmp(mail_from, "<>") == 0 ? "" : mail_from;
            if (envfrom[0]) reserve_header("Mailvault", envfrom, fromhdr, sizeof fromhdr);
            else snprintf(fromhdr, sizeof fromhdr, "MAILER-DAEMON@%s", cfg->domain);
            if (!mv_has_header(body.p ? body.p : "", body.len, "From")) {
                snprintf(fromraw, sizeof fromraw, "%s", envfrom[0] ? envfrom : fromhdr);
                sb_addf(&msg, "From: %s\r\n", fromraw);
            }
            if (!mv_has_header(body.p ? body.p : "", body.len, "To")) {
                tohdr[0] = 0;
                for (int i = 0; i < nrcpt; i++) {
                    if (i) strncat(tohdr, ", ", sizeof tohdr - strlen(tohdr) - 1);
                    strncat(tohdr, rcpts[i], sizeof tohdr - strlen(tohdr) - 1);
                }
                sb_addf(&msg, "To: %s\r\n", tohdr);
            }
            if (!mv_has_header(body.p ? body.p : "", body.len, "Date"))
                sb_addf(&msg, "Date: %s\r\n", date);
            if (!mv_has_header(body.p ? body.p : "", body.len, "Message-ID"))
                sb_addf(&msg, "Message-ID: <%s@%s>\r\n", id, cfg->domain);
            sb_addn(&msg, body.p ? body.p : "", body.len);
            sb_free(&body);
            if (msg.err) {
                sb_free(&msg);
                conn_printf(c, "451 4.3.0 Temporary local problem\r\n");
                smtp_reset_transaction(mail_from, rcpts, &nrcpt, NULL, &nlocal);
                continue;
            }
            int temp_fail = 0, queued = 0;
            for (int i = 0; i < nrcpt; i++) {
                char local[128], dom[128];
                if (mv_addr_split(rcpts[i], local, sizeof local, dom, sizeof dom) != 0) continue;
                int is_local = (!dom[0] || strcasecmp(dom, cfg->domain) == 0 ||
                                strcasecmp(dom, "localhost") == 0);
                if (is_local) {
                    int dr = mv_deliver_local(cfg->datadir, cfg->domain, rcpts[i], msg.p, msg.len,
                                              NULL);
                    if (dr == -2) temp_fail = 1;
                } else {
                    if (mv_queue_enqueue(cfg->datadir, envfrom[0] ? envfrom : "MAILER-DAEMON",
                                         rcpts[i], msg.p, msg.len, NULL, 0) == 0)
                        queued++;
                    else
                        temp_fail = 1;
                }
            }
            if (queued > 0) {
                if (cfg->relay_host[0])
                    mv_queue_flush(cfg->datadir, cfg->relay_host, cfg->relay_port, 1);
            }
            sb_free(&msg);
            smtp_reset_transaction(mail_from, rcpts, &nrcpt, NULL, &nlocal);
            if (temp_fail) conn_printf(c, "451 4.3.0 Temporary local problem, try again later\r\n");
            else conn_printf(c, "250 2.0.0 OK id=%s\r\n", id);
            continue;
        }
        if (startswith_ci(line, "RSET")) {
            smtp_reset_transaction(mail_from, rcpts, &nrcpt, NULL, &nlocal);
            conn_printf(c, "250 2.0.0 OK\r\n");
            continue;
        }
        if (startswith_ci(line, "NOOP")) {
            conn_printf(c, "250 2.0.0 OK\r\n");
            continue;
        }
        if (startswith_ci(line, "VRFY")) {
            conn_printf(c, "252 2.5.0 Cannot VRFY user\r\n");
            continue;
        }
        if (startswith_ci(line, "HELP")) {
            conn_printf(c, "214 2.0.0 Commands: EHLO HELO STARTTLS AUTH MAIL RCPT DATA RSET NOOP VRFY QUIT\r\n");
            continue;
        }
        if (startswith_ci(line, "QUIT")) {
            conn_printf(c, "221 2.0.0 Bye\r\n");
            break;
        }
        conn_printf(c, "500 5.5.2 Command unrecognized\r\n");
    }
}
