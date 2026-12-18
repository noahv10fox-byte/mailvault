#ifndef MAILVAULT_H
#define MAILVAULT_H

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <time.h>

#define MV_VERSION "0.2.0"
#define MV_MAX_LINE 8192
#define MV_MAX_MSG (10u * 1024u * 1024u)
#define MV_MAX_USERS 256
#define MV_MAX_RCPT 50
#define MV_MAX_BOXES 256
#define MV_MAX_MSGS 4096
#define MV_F_DRAFT 0x01
#define MV_F_FLAGGED 0x02
#define MV_F_REPLIED 0x04
#define MV_F_SEEN 0x08
#define MV_F_TRASHED 0x10

/* ---- util.c ---- */
void mv_sha256(const void *data, size_t len, uint8_t out[32]);
void mv_hex(const uint8_t *in, size_t len, char *out, size_t cap);
int mv_safe_name(const char *s); /* 1 if usable as a user or mailbox component */
int mv_b64_decode(const char *in, uint8_t *out, size_t cap, size_t *outlen);
void mv_b64_encode(const uint8_t *in, size_t len, char *out, size_t cap);
int mv_parse_addr(const char *line, char *addr, size_t cap); /* extract one address token */
int mv_split_headers(const char *msg, size_t len, size_t *body_off);
int mv_header_get(const char *msg, size_t len, const char *name, char *out, size_t cap);
int mv_has_header(const char *msg, size_t len, const char *name);
int mv_addr_split(const char *addr, char *local, size_t lcap, char *domain, size_t dcap);
void mv_date_rfc2822(time_t t, char *out, size_t cap);
void mv_date_internal(time_t t, char *out, size_t cap);
char *mv_slurp(const char *path, size_t *len);
int mv_write_file_atomic(const char *path, const void *data, size_t len);
int mv_mkdir_p(const char *path);

/* ---- store.c ---- */
int mv_users_add(const char *datadir, const char *user, const char *pass);
int mv_users_check(const char *datadir, const char *user, const char *pass);
int mv_user_exists(const char *datadir, const char *user);

typedef struct {
    uint32_t uid;
    char flags; /* MV_F_* bitmask */
    char location; /* 'n' new, 'c' cur */
    char filename[256];
    long size;
    time_t mtime;
} mv_msg_t;

typedef struct {
    char name[128];
    char dir[1024];
    int uidvalidity;
    int uidnext;
    int exists;
    int recent;
    int unseen;
    int first_unseen;
} mv_boxinfo_t;

int mv_box_dir(const char *datadir, const char *user, const char *box, int create, char *out,
               size_t cap);
int mv_box_info(const char *datadir, const char *user, const char *box, mv_boxinfo_t *bi);
int mv_box_list(const char *datadir, const char *user, char names[][128], int max, int *count);
int mv_box_create(const char *datadir, const char *user, const char *box);
int mv_box_delete(const char *datadir, const char *user, const char *box);
int mv_box_rename(const char *datadir, const char *user, const char *from, const char *to);
int mv_msg_list(const char *boxdir, mv_msg_t *msgs, int max, int *count);
int mv_msg_setflags(const char *boxdir, mv_msg_t *m, char flags);
int mv_msg_remove(const char *boxdir, const mv_msg_t *m);
int mv_deliver_box(const char *boxdir, const char *msg, size_t len, char flags, uint32_t *uid_out);
int mv_deliver_local(const char *datadir, const char *domain, const char *rcpt, const char *msg,
                     size_t len, uint32_t *uid_out);

/* ---- queue.c ---- */
typedef struct {
    char id[64];
    char from[256];
    char to[256];
    int attempts;
    long size;
    char *msg; /* parsed message, caller frees */
    char path[1200];
} mv_qentry_t;

int mv_queue_enqueue(const char *datadir, const char *from, const char *to, const char *msg,
                     size_t len, char *id_out, size_t id_cap);
int mv_queue_parse(const char *buf, size_t len, mv_qentry_t *e);
int mv_queue_flush(const char *datadir, const char *relay_host, int relay_port, int force);
int mv_queue_list(const char *datadir, FILE *out);
int mv_smtp_send(const char *host, int port, const char *from, const char *to, const char *msg,
                 size_t len, int *perm_fail);

#endif
