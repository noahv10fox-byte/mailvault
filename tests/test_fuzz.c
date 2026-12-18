#include "mailvault.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Deterministic xorshift PRNG so crashes are reproducible from the seed. */
static unsigned long long rng_state = 0x9e3779b97f4a7c15ULL;
static unsigned rnd(void) {
    rng_state ^= rng_state << 13;
    rng_state ^= rng_state >> 7;
    rng_state ^= rng_state << 17;
    return (unsigned)(rng_state >> 32);
}

static const char *alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
                              "<>@.,:;()\\\"[]{} \t\r\n+=-_/*%£";

static size_t gen_text(char *buf, size_t cap) {
    size_t n = rnd() % (cap < 64 ? cap : 64);
    for (size_t i = 0; i < n; i++) buf[i] = alphabet[rnd() % strlen(alphabet)];
    buf[n] = 0;
    return n;
}

int main(int argc, char **argv) {
    int iters = argc > 1 ? atoi(argv[1]) : 400;
    if (iters < 1) iters = 400;
    int accepted_queue = 0, accepted_b64 = 0, accepted_addr = 0, accepted_name = 0;
    for (int it = 0; it < iters; it++) {
        /* Base64 fuzz: must never write out of bounds or crash. */
        char b64[256];
        size_t bl = gen_text(b64, sizeof b64);
        if (rnd() % 3 == 0) {
            /* mostly-valid alphabet with occasional padding */
            for (size_t i = 0; i < bl; i++) {
                static const char *v =
                    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
                b64[i] = (rnd() % 20 == 0) ? '=' : v[rnd() % 64];
            }
        }
        uint8_t out[128];
        size_t olen = 0;
        if (mv_b64_decode(b64, out, sizeof out, &olen) == 0) accepted_b64++;
        if (mv_b64_decode(b64, out, rnd() % 16, &olen) == 0) accepted_b64++;

        /* address / name parsers */
        char addr[64];
        char line[300];
        snprintf(line, sizeof line, "%s", b64);
        if (mv_parse_addr(line, addr, sizeof addr) == 0) accepted_addr++;
        if (mv_safe_name(b64)) accepted_name++;
        /* round trip every accepted name through base64/hex */
        char enc[600], hex[200];
        mv_b64_encode((const uint8_t *)b64, bl, enc, sizeof enc);
        mv_hex((const uint8_t *)b64, bl > 32 ? 32 : bl, hex, sizeof hex);

        /* Header parsing over structured and random messages. */
        char msg[600];
        size_t ml;
        if (it % 2 == 0) {
            ml = gen_text(msg, sizeof msg - 1);
        } else {
            const char *prefix = "From: a@b\r\nSubject: ";
            snprintf(msg, sizeof msg, "%s%s\r\nX-Pad: v\r\n\r\nbody", prefix, b64);
            ml = strlen(msg);
        }
        char hv[128];
        mv_header_get(msg, ml, "Subject", hv, sizeof hv);
        mv_header_get(msg, ml, "From", hv, sizeof hv);
        mv_header_get(msg, ml, "", hv, sizeof hv);
        mv_header_get(msg, ml, "X-Pad", hv, 0);
        size_t boff = 0;
        mv_split_headers(msg, ml, &boff);

        /* Queue parser: raw garbage, plus mutated valid queue entries. */
        mv_qentry_t e;
        if (mv_queue_parse(msg, ml, &e) == 0) {
            free(e.msg);
            accepted_queue++;
        }
        char qbuf[800];
        int qlen = snprintf(qbuf, sizeof qbuf,
                            "MVQ1\nfrom: %s\nto: %s\nattempts: %d\nsize: %zu\n---\n%s", b64,
                            b64, (int)(rnd() % 12), bl, b64);
        if (qlen > 0 && (size_t)qlen < sizeof qbuf) {
            if (mv_queue_parse(qbuf, (size_t)qlen, &e) == 0) {
                /* truncate the message size header to force corruption paths */
                size_t cut = (size_t)qlen > 10 ? (size_t)(rnd() % (unsigned)qlen) : 0;
                mv_qentry_t e2;
                if (mv_queue_parse(qbuf, cut, &e2) == 0) free(e2.msg);
                free(e.msg);
                accepted_queue++;
            }
        }
        /* mutate a valid queue buffer byte by byte */
        qbuf[0] = (char)(rnd() % 256);
        if (mv_queue_parse(qbuf, (size_t)(qlen > 0 ? qlen : 0), &e) == 0) {
            free(e.msg);
            accepted_queue++;
        }
        /* long unterminated input must not read past the end */
        char edge[32] = "MVQ1\nfrom: a";
        if (mv_queue_parse(edge, sizeof edge, &e) == 0) free(e.msg);
    }
    printf("mailvault fuzz passed: %d iterations (b64=%d addr=%d names=%d queue=%d)\n", iters,
           accepted_b64, accepted_addr, accepted_name, accepted_queue);
    return 0;
}
