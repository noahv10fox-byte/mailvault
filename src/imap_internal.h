#ifndef IMAP_INTERNAL_H
#define IMAP_INTERNAL_H

#include "mv_internal.h"

enum { TK_ATOM, TK_STRING, TK_LPAREN, TK_RPAREN };
typedef struct {
    char v[1024];
    int kind;
} tok_t;

typedef struct {
    conn_t *c;
    const mv_config_t *cfg;
    int authed;
    int tls;
    char user[128];
    int selected;
    int readonly;
    char box[128];
    char boxdir[1200];
    mv_msg_t *msgs;
    int nmsgs;
    int uidvalidity;
    int uidnext;
} imap_t;

int imap_tokenize(char *line, tok_t *toks, int max);
void imap_put_quoted(sbuf_t *sb, const char *s);
int imap_reload(imap_t *s);
int imap_parse_seqset(const char *set, int nmsgs, uint8_t *sel);
void imap_cmd_fetch(imap_t *s, const char *tag, const char *seqset, const char *items_str,
                    int uid_mode);
void imap_cmd_search(imap_t *s, const char *tag, tok_t *toks, int ntok, int start, int uid_mode);

#endif
