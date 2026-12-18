#include "mv_internal.h"

#include <ctype.h>
#include <errno.h>
#include <stdarg.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

/* ---------------- dynamic buffers ---------------- */
void sb_init(sbuf_t *b) {
    memset(b, 0, sizeof(*b));
}

void sb_free(sbuf_t *b) {
    free(b->p);
    memset(b, 0, sizeof(*b));
}

static int sb_reserve(sbuf_t *b, size_t extra) {
    if (b->err) return -1;
    if (b->len + extra + 1 <= b->cap) return 0;
    size_t cap = b->cap ? b->cap : 128;
    while (cap < b->len + extra + 1) cap *= 2;
    char *np = realloc(b->p, cap);
    if (!np) {
        b->err = 1;
        return -1;
    }
    b->p = np;
    b->cap = cap;
    return 0;
}

void sb_addn(sbuf_t *b, const char *s, size_t n) {
    if (sb_reserve(b, n) != 0) return;
    memcpy(b->p + b->len, s, n);
    b->len += n;
    b->p[b->len] = 0;
}

void sb_add(sbuf_t *b, const char *s) {
    sb_addn(b, s, strlen(s));
}

void sb_addc(sbuf_t *b, char c) {
    sb_addn(b, &c, 1);
}

void sb_addf(sbuf_t *b, const char *fmt, ...) {
    char tmp[1024];
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(tmp, sizeof(tmp), fmt, ap);
    va_end(ap);
    if (n < 0) return;
    if ((size_t)n < sizeof(tmp)) {
        sb_addn(b, tmp, (size_t)n);
        return;
    }
    if (sb_reserve(b, (size_t)n) != 0) return;
    va_start(ap, fmt);
    vsnprintf(b->p + b->len, (size_t)n + 1, fmt, ap);
    va_end(ap);
    b->len += (size_t)n;
}

char *sb_detach(sbuf_t *b, size_t *len) {
    if (!b->p) sb_reserve(b, 0);
    if (len) *len = b->len;
    char *p = b->p;
    memset(b, 0, sizeof(*b));
    return p;
}

/* ---------------- SHA-256 ---------------- */
static const uint32_t K256[64] = {
    0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u, 0x3956c25bu, 0x59f111f1u, 0x923f82a4u,
    0xab1c5ed5u, 0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u, 0x72be5d74u, 0x80deb1feu,
    0x9bdc06a7u, 0xc19bf174u, 0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu, 0x2de92c6fu,
    0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau, 0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u,
    0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u, 0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu,
    0x53380d13u, 0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u, 0xa2bfe8a1u, 0xa81a664bu,
    0xc24b8b70u, 0xc76c51a3u, 0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u, 0x19a4c116u,
    0x1e376c08u, 0x2748774cu, 0x34b0bcb5u, 0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
    0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u, 0x90befffau, 0xa4506cebu, 0xbef9a3f7u,
    0xc67178f2u};

static uint32_t rotr32(uint32_t x, int n) {
    return (x >> n) | (x << (32 - n));
}

static void sha256_block(uint32_t h[8], const uint8_t *p) {
    uint32_t w[64];
    for (int i = 0; i < 16; i++)
        w[i] = ((uint32_t)p[i * 4] << 24) | ((uint32_t)p[i * 4 + 1] << 16) |
               ((uint32_t)p[i * 4 + 2] << 8) | (uint32_t)p[i * 4 + 3];
    for (int i = 16; i < 64; i++) {
        uint32_t s0 = rotr32(w[i - 15], 7) ^ rotr32(w[i - 15], 18) ^ (w[i - 15] >> 3);
        uint32_t s1 = rotr32(w[i - 2], 17) ^ rotr32(w[i - 2], 19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }
    uint32_t a = h[0], b = h[1], c = h[2], d = h[3], e = h[4], f = h[5], g = h[6], hh = h[7];
    for (int i = 0; i < 64; i++) {
        uint32_t S1 = rotr32(e, 6) ^ rotr32(e, 11) ^ rotr32(e, 25);
        uint32_t ch = (e & f) ^ (~e & g);
        uint32_t t1 = hh + S1 + ch + K256[i] + w[i];
        uint32_t S0 = rotr32(a, 2) ^ rotr32(a, 13) ^ rotr32(a, 22);
        uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
        uint32_t t2 = S0 + maj;
        hh = g;
        g = f;
        f = e;
        e = d + t1;
        d = c;
        c = b;
        b = a;
        a = t1 + t2;
    }
    h[0] += a;
    h[1] += b;
    h[2] += c;
    h[3] += d;
    h[4] += e;
    h[5] += f;
    h[6] += g;
    h[7] += hh;
}

void mv_sha256(const void *data, size_t len, uint8_t out[32]) {
    uint32_t h[8] = {0x6a09e667u, 0xbb67ae85u, 0x3c6ef372u, 0xa54ff53au,
                     0x510e527fu, 0x9b05688cu, 0x1f83d9abu, 0x5be0cd19u};
    const uint8_t *p = data;
    size_t off = 0;
    while (len - off >= 64) {
        sha256_block(h, p + off);
        off += 64;
    }
    uint8_t tail[128];
    size_t rem = len - off;
    memset(tail, 0, sizeof(tail));
    if (rem) memcpy(tail, p + off, rem);
    tail[rem] = 0x80;
    size_t total = rem + 1 + 8 <= 64 ? 64 : 128;
    uint64_t bits = (uint64_t)len * 8;
    for (int i = 0; i < 8; i++) tail[total - 1 - i] = (uint8_t)(bits >> (8 * i));
    sha256_block(h, tail);
    if (total == 128) sha256_block(h, tail + 64);
    for (int i = 0; i < 8; i++) {
        out[i * 4] = (uint8_t)(h[i] >> 24);
        out[i * 4 + 1] = (uint8_t)(h[i] >> 16);
        out[i * 4 + 2] = (uint8_t)(h[i] >> 8);
        out[i * 4 + 3] = (uint8_t)h[i];
    }
}

void mv_hex(const uint8_t *in, size_t len, char *out, size_t cap) {
    static const char *digits = "0123456789abcdef";
    size_t o = 0;
    for (size_t i = 0; i < len && o + 2 < cap; i++) {
        out[o++] = digits[in[i] >> 4];
        out[o++] = digits[in[i] & 15];
    }
    if (cap) out[o < cap ? o : cap - 1] = 0;
}


/* ---------------- small helpers ---------------- */
static int lower(int c) {
    return (c >= 'A' && c <= 'Z') ? c + 32 : c;
}

static int strncasecmp_local(const char *a, const char *b, size_t n) {
    for (size_t i = 0; i < n; i++) {
        int ca = lower((unsigned char)a[i]), cb = lower((unsigned char)b[i]);
        if (ca != cb) return ca - cb;
        if (!ca) return 0;
    }
    return 0;
}

int mv_safe_name(const char *s) {
    if (!s || !*s) return 0;
    size_t n = strlen(s);
    if (n > 100 || s[0] == '.') return 0;
    for (size_t i = 0; i < n; i++) {
        unsigned char c = (unsigned char)s[i];
        if (!(isalnum(c) || c == '.' || c == '_' || c == '-' || c == '+')) return 0;
    }
    if (strstr(s, "..")) return 0;
    return 1;
}

int mv_b64_decode(const char *in, uint8_t *out, size_t cap, size_t *outlen) {
    if (!in || !out) return -1;
    size_t n = strlen(in), o = 0;
    unsigned int acc = 0;
    int bits = 0;
    int pad = 0;
    for (size_t i = 0; i < n; i++) {
        unsigned char c = (unsigned char)in[i];
        if (c == ' ' || c == '\t' || c == '\r' || c == '\n') continue;
        if (c == '=') {
            pad++;
            continue;
        }
        if (pad) return -1; /* data after padding */
        int v;
        if (c >= 'A' && c <= 'Z') v = c - 'A';
        else if (c >= 'a' && c <= 'z') v = c - 'a' + 26;
        else if (c >= '0' && c <= '9') v = c - '0' + 52;
        else if (c == '+') v = 62;
        else if (c == '/') v = 63;
        else return -1;
        acc = (acc << 6) | (unsigned int)v;
        bits += 6;
        if (bits >= 8) {
            bits -= 8;
            if (o >= cap) return -1;
            out[o++] = (uint8_t)((acc >> bits) & 0xff);
        }
    }
    size_t nonpad = 0;
    for (size_t i = 0; i < n; i++) {
        unsigned char c = (unsigned char)in[i];
        if (c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == '=') continue;
        nonpad++;
    }
    if (pad > 2) return -1;
    if (pad == 0 && nonpad % 4 == 1) return -1;
    if (pad > 0 && ((nonpad + (size_t)pad) % 4 != 0 || nonpad % 4 == 1)) return -1;
    if (outlen) *outlen = o;
    return 0;
}

void mv_b64_encode(const uint8_t *in, size_t len, char *out, size_t cap) {
    static const char *tbl = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    size_t o = 0;
    if (!cap) return;
    for (size_t i = 0; i < len; i += 3) {
        uint32_t v = (uint32_t)in[i] << 16;
        if (i + 1 < len) v |= (uint32_t)in[i + 1] << 8;
        if (i + 2 < len) v |= in[i + 2];
        char q[4];
        q[0] = tbl[(v >> 18) & 63];
        q[1] = tbl[(v >> 12) & 63];
        q[2] = i + 1 < len ? tbl[(v >> 6) & 63] : '=';
        q[3] = i + 2 < len ? tbl[v & 63] : '=';
        for (int k = 0; k < 4; k++) {
            if (o + 1 >= cap) {
                out[o < cap ? o : cap - 1] = 0;
                return;
            }
            out[o++] = q[k];
        }
    }
    out[o] = 0;
}

int mv_parse_addr(const char *line, char *addr, size_t cap) {
    if (!line || !addr || cap < 2) return -1;
    while (*line == ' ' || *line == '\t') line++;
    const char *s = NULL, *e = NULL;
    const char *lt = strchr(line, '<');
    if (lt) {
        s = lt + 1;
        e = strchr(s, '>');
        if (!e) return -1;
    } else {
        s = line;
        e = line;
        while (*e && *e != ' ' && *e != '\t' && *e != '\r' && *e != '\n') e++;
    }
    size_t n = (size_t)(e - s);
    if (n == 0 || n >= cap) return -1;
    for (size_t i = 0; i < n; i++) {
        unsigned char c = (unsigned char)s[i];
        if (c <= 32 || c == 127 || c == '<' || c == '>' || c == ',' || c == ';') return -1;
    }
    memcpy(addr, s, n);
    addr[n] = 0;
    return 0;
}

int mv_addr_split(const char *addr, char *local, size_t lcap, char *domain, size_t dcap) {
    if (!addr || !*addr) return -1;
    const char *at = strrchr(addr, '@');
    size_t ln = at ? (size_t)(at - addr) : strlen(addr);
    if (ln == 0 || ln >= lcap) return -1;
    memcpy(local, addr, ln);
    local[ln] = 0;
    if (domain) {
        const char *d = at ? at + 1 : "";
        size_t dn = strlen(d);
        if (dn >= dcap) return -1;
        memcpy(domain, d, dn + 1);
    }
    return 0;
}

/* ---------------- message headers ---------------- */
int mv_split_headers(const char *msg, size_t len, size_t *body_off) {
    if (!msg) return -1;
    for (size_t i = 0; i + 1 < len; i++) {
        if (msg[i] == '\n' && msg[i + 1] == '\n') {
            if (body_off) *body_off = i + 2;
            return 0;
        }
        if (i + 3 < len && msg[i] == '\r' && msg[i + 1] == '\n' && msg[i + 2] == '\r' &&
            msg[i + 3] == '\n') {
            if (body_off) *body_off = i + 4;
            return 0;
        }
        if (i + 2 < len && msg[i] == '\r' && msg[i + 1] == '\n' && msg[i + 2] == '\n') {
            if (body_off) *body_off = i + 3;
            return 0;
        }
        if (i + 2 < len && msg[i] == '\n' && msg[i + 1] == '\r' && msg[i + 2] == '\n') {
            if (body_off) *body_off = i + 3;
            return 0;
        }
    }
    /* Header block only, or no blank line at all. */
    if (body_off) *body_off = len;
    return 0;
}

int mv_header_get(const char *msg, size_t len, const char *name, char *out, size_t cap) {
    size_t hlen = len;
    mv_split_headers(msg, len, &hlen);
    size_t nl = strlen(name);
    size_t i = 0;
    while (i < hlen) {
        size_t ls = i;
        while (i < hlen && msg[i] != '\n') i++;
        size_t le = i;
        if (le > ls && msg[le - 1] == '\r') le--;
        if (i < hlen && msg[i] == '\n') i++;
        if (le - ls > nl && strncasecmp_local(msg + ls, name, nl) == 0 && msg[ls + nl] == ':') {
            size_t o = 0;
            size_t vs = ls + nl + 1;
            while (vs < le && (msg[vs] == ' ' || msg[vs] == '\t')) vs++;
            for (size_t k = vs; k < le && o + 1 < cap; k++) out[o++] = msg[k];
            /* Unfold continuation lines. */
            while (i < hlen && (msg[i] == ' ' || msg[i] == '\t')) {
                size_t cs = i;
                while (i < hlen && msg[i] != '\n') i++;
                size_t ce = i;
                if (ce > cs && msg[ce - 1] == '\r') ce--;
                if (i < hlen && msg[i] == '\n') i++;
                while (cs < ce && (msg[cs] == ' ' || msg[cs] == '\t')) cs++;
                if (o + 1 < cap && o > 0 && cs < ce) out[o++] = ' ';
                for (size_t k = cs; k < ce && o + 1 < cap; k++) {
                    if (msg[k] != '\t') out[o++] = msg[k];
                }
            }
            out[o] = 0;
            return 0;
        }
        /* skip folded continuation lines of other headers */
        while (i < hlen && (msg[i] == ' ' || msg[i] == '\t')) {
            while (i < hlen && msg[i] != '\n') i++;
            if (i < hlen) i++;
        }
    }
    if (cap) out[0] = 0;
    return -1;
}

int mv_has_header(const char *msg, size_t len, const char *name) {
    char tmp[16];
    if (strlen(name) + 1 > sizeof(tmp)) return 0;
    return mv_header_get(msg, len, name, tmp, sizeof(tmp)) == 0;
}

void mv_date_rfc2822(time_t t, char *out, size_t cap) {
    static const char *days[] = {"Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"};
    static const char *mons[] = {"Jan", "Feb", "Mar", "Apr", "May", "Jun",
                                 "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"};
    struct tm tm;
    gmtime_r(&t, &tm);
    snprintf(out, cap, "%s, %02d %s %04d %02d:%02d:%02d +0000", days[tm.tm_wday], tm.tm_mday,
             mons[tm.tm_mon], tm.tm_year + 1900, tm.tm_hour, tm.tm_min, tm.tm_sec);
}

void mv_date_internal(time_t t, char *out, size_t cap) {
    static const char *mons[] = {"Jan", "Feb", "Mar", "Apr", "May", "Jun",
                                 "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"};
    struct tm tm;
    gmtime_r(&t, &tm);
    snprintf(out, cap, "%2d-%s-%04d %02d:%02d:%02d +0000", tm.tm_mday, mons[tm.tm_mon],
             tm.tm_year + 1900, tm.tm_hour, tm.tm_min, tm.tm_sec);
}

/* ---------------- files ---------------- */
char *mv_slurp(const char *path, size_t *len) {
    FILE *f = fopen(path, "rb");
    if (!f) return NULL;
    if (fseek(f, 0, SEEK_END) != 0) {
        fclose(f);
        return NULL;
    }
    long sz = ftell(f);
    if (sz < 0 || sz > (long)(64u * 1024u * 1024u)) {
        fclose(f);
        return NULL;
    }
    fseek(f, 0, SEEK_SET);
    char *buf = malloc((size_t)sz + 1);
    if (!buf) {
        fclose(f);
        return NULL;
    }
    size_t n = fread(buf, 1, (size_t)sz, f);
    fclose(f);
    if (n != (size_t)sz) {
        free(buf);
        return NULL;
    }
    buf[n] = 0;
    if (len) *len = n;
    return buf;
}

int mv_mkdir_p(const char *path) {
    char tmp[1200];
    size_t n = strlen(path);
    if (n == 0 || n >= sizeof(tmp)) return -1;
    memcpy(tmp, path, n + 1);
    while (n > 1 && tmp[n - 1] == '/') tmp[--n] = 0;
    for (char *p = tmp + 1; *p; p++) {
        if (*p == '/') {
            *p = 0;
            if (mkdir(tmp, 0700) != 0 && errno != EEXIST) return -1;
            *p = '/';
        }
    }
    if (mkdir(tmp, 0700) != 0 && errno != EEXIST) return -1;
    return 0;
}

int mv_write_file_atomic(const char *path, const void *data, size_t len) {
    char tmp[1300];
    if (snprintf(tmp, sizeof(tmp), "%s.tmp.%ld", path, (long)getpid()) >= (int)sizeof(tmp))
        return -1;
    FILE *f = fopen(tmp, "wb");
    if (!f) return -1;
    size_t n = len ? fwrite(data, 1, len, f) : 0;
    int ok = (n == len) && fflush(f) == 0;
    fclose(f);
    if (!ok) {
        unlink(tmp);
        return -1;
    }
    if (rename(tmp, path) != 0) {
        unlink(tmp);
        return -1;
    }
    return 0;
}

static void rand_bytes(uint8_t *out, size_t n) {
    FILE *f = fopen("/dev/urandom", "rb");
    if (f) {
        size_t got = fread(out, 1, n, f);
        fclose(f);
        if (got == n) return;
    }
    unsigned s = (unsigned)time(NULL) ^ (unsigned)getpid();
    for (size_t i = 0; i < n; i++) {
        s = s * 1103515245u + 12345u;
        out[i] = (uint8_t)(s >> 16);
    }
}

/* ---------------- users ---------------- */
static int hash_password(const char *salt, const char *pass, char *hex, size_t cap) {
    sbuf_t sb;
    sb_init(&sb);
    sb_add(&sb, salt);
    sb_addc(&sb, ':');
    sb_add(&sb, pass);
    if (sb.err) {
        sb_free(&sb);
        return -1;
    }
    uint8_t d[32];
    mv_sha256(sb.p, sb.len, d);
    sb_free(&sb);
    mv_hex(d, sizeof d, hex, cap);
    return 0;
}

int mv_users_add(const char *datadir, const char *user, const char *pass) {
    if (!mv_safe_name(user) || !pass || strlen(pass) < 1 || strlen(pass) > 128) return -1;
    if (mv_mkdir_p(datadir) != 0) return -1;
    char path[1200];
    snprintf(path, sizeof(path), "%s/users.txt", datadir);
    uint8_t rnd[8];
    rand_bytes(rnd, sizeof rnd);
    char salt[20];
    mv_hex(rnd, sizeof rnd, salt, sizeof salt);
    char hash[65];
    if (hash_password(salt, pass, hash, sizeof hash) != 0) return -1;
    char line[320];
    snprintf(line, sizeof(line), "%s:%s:%s\n", user, salt, hash);

    sbuf_t out;
    sb_init(&out);
    size_t len = 0;
    char *old = mv_slurp(path, &len);
    int replaced = 0;
    if (old) {
        size_t i = 0;
        while (i < len) {
            size_t ls = i;
            while (i < len && old[i] != '\n') i++;
            size_t le = i;
            if (i < len) i++;
            size_t un = strlen(user);
            if (le - ls > un && memcmp(old + ls, user, un) == 0 && old[ls + un] == ':') {
                sb_add(&out, line);
                replaced = 1;
            } else if (le > ls) {
                sb_addn(&out, old + ls, le - ls);
                sb_addc(&out, '\n');
            }
        }
        free(old);
    }
    if (!replaced) sb_add(&out, line);
    int rc = (out.err || mv_write_file_atomic(path, out.p ? out.p : "", out.len) != 0) ? -1 : 0;
    sb_free(&out);
    return rc;
}

static int find_user_line(const char *datadir, const char *user, char *salt, size_t scap, char *hash,
                          size_t hcap) {
    if (!mv_safe_name(user)) return -1;
    char path[1200];
    if (snprintf(path, sizeof(path), "%s/users.txt", datadir) >= (int)sizeof(path)) return -1;
    size_t len = 0;
    char *buf = mv_slurp(path, &len);
    if (!buf) return -1;
    int found = -1;
    size_t i = 0, un = strlen(user);
    while (i < len) {
        size_t ls = i;
        while (i < len && buf[i] != '\n') i++;
        size_t le = i;
        if (i < len) i++;
        if (le - ls <= un || memcmp(buf + ls, user, un) != 0 || buf[ls + un] != ':') continue;
        const char *p = buf + ls + un + 1;
        const char *end = buf + le;
        const char *c1 = memchr(p, ':', (size_t)(end - p));
        if (!c1) continue;
        const char *c2 = memchr(c1 + 1, ':', (size_t)(end - c1 - 1));
        size_t sn = (size_t)(c1 - p);
        size_t hn = c2 ? (size_t)(c2 - c1 - 1) : (size_t)(end - c1 - 1);
        if (sn >= scap || hn >= hcap || sn == 0 || hn == 0) continue;
        memcpy(salt, p, sn);
        salt[sn] = 0;
        memcpy(hash, c1 + 1, hn);
        hash[hn] = 0;
        found = 0;
        break;
    }
    free(buf);
    return found;
}

int mv_user_exists(const char *datadir, const char *user) {
    char salt[64], hash[80];
    return find_user_line(datadir, user, salt, sizeof salt, hash, sizeof hash) == 0;
}

int mv_users_check(const char *datadir, const char *user, const char *pass) {
    char salt[64], hash[80];
    if (!pass) return -1;
    if (find_user_line(datadir, user, salt, sizeof salt, hash, sizeof hash) != 0) return -1;
    char calc[80];
    if (hash_password(salt, pass, calc, sizeof calc) != 0) return -1;
    /* constant-time compare */
    unsigned char diff = 0;
    size_t a = strlen(calc), b = strlen(hash);
    if (a != b) return -1;
    for (size_t i = 0; i < a; i++) diff |= (unsigned char)(calc[i] ^ hash[i]);
    return diff == 0 ? 0 : -1;
}
