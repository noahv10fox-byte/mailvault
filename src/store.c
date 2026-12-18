#include "mv_internal.h"

#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <strings.h>
#include <unistd.h>

static int read_uint_file(const char *path, int def) {
    FILE *f = fopen(path, "r");
    if (!f) return def;
    long v = def;
    if (fscanf(f, "%ld", &v) != 1) v = def;
    fclose(f);
    if (v < 1) v = def;
    return (int)v;
}

static void write_uint_file(const char *path, int v) {
    char tmp[64];
    int n = snprintf(tmp, sizeof tmp, "%d\n", v);
    mv_write_file_atomic(path, tmp, (size_t)n);
}

static int has_maildir_dirs(const char *dir) {
    char p[1300];
    struct stat st;
    static const char *subs[] = {"cur", "new", "tmp"};
    for (int i = 0; i < 3; i++) {
        snprintf(p, sizeof p, "%s/%s", dir, subs[i]);
        if (stat(p, &st) != 0 || !S_ISDIR(st.st_mode)) return 0;
    }
    return 1;
}

int mv_box_dir(const char *datadir, const char *user, const char *box, int create, char *out,
               size_t cap) {
    if (!datadir || !user || !box || !out) return -1;
    if (!mv_safe_name(user)) return -1;
    char rel[1200];
    if (strcmp(box, "INBOX") == 0 || strcasecmp(box, "inbox") == 0) {
        if (snprintf(rel, sizeof rel, "%s/%s/Maildir", datadir, user) >= (int)sizeof rel) return -1;
    } else {
        if (!*box) return -1;
        if (snprintf(rel, sizeof rel, "%s/%s/Maildir.", datadir, user) >= (int)sizeof rel) return -1;
        const char *p = box;
        int comps = 0;
        while (*p) {
            const char *slash = strchr(p, '/');
            size_t n = slash ? (size_t)(slash - p) : strlen(p);
            if (n == 0 || n >= 64) return -1;
            char comp[64];
            memcpy(comp, p, n);
            comp[n] = 0;
            if (!mv_safe_name(comp) || strchr(comp, '.')) return -1;
            if (strlen(rel) + n + 1 >= sizeof rel) return -1;
            strcat(rel, comp);
            comps++;
            if (!slash) break;
            strcat(rel, ".");
            p = slash + 1;
        }
        if (comps == 0 || comps > 4) return -1;
    }
    if (strlen(rel) >= cap) return -1;
    strcpy(out, rel);
    if (!create) return 0;
    if (mv_mkdir_p(rel) != 0) return -1;
    static const char *subs[] = {"cur", "new", "tmp"};
    char sub[1400];
    for (int i = 0; i < 3; i++) {
        snprintf(sub, sizeof sub, "%s/%s", rel, subs[i]);
        if (mv_mkdir_p(sub) != 0) return -1;
    }
    char cpath[1400];
    struct stat st;
    snprintf(cpath, sizeof cpath, "%s/uidvalidity", rel);
    if (stat(cpath, &st) != 0) write_uint_file(cpath, (int)(time(NULL) & 0x7fffffff));
    snprintf(cpath, sizeof cpath, "%s/uidnext", rel);
    if (stat(cpath, &st) != 0) write_uint_file(cpath, 1);
    return 0;
}

static int msg_cmp(const void *a, const void *b) {
    const mv_msg_t *x = a, *y = b;
    if (x->uid < y->uid) return -1;
    if (x->uid > y->uid) return 1;
    return strcmp(x->filename, y->filename);
}

/* Parse "<uid>.<rest>...:2,<flags>" from a maildir filename. */
static int parse_msg_name(const char *name, uint32_t *uid, char *flags) {
    if (!isdigit((unsigned char)name[0])) return -1;
    char *end = NULL;
    unsigned long u = strtoul(name, &end, 10);
    if (!end || *end != '.' || u == 0 || u > 0xffffffffUL) return -1;
    *uid = (uint32_t)u;
    *flags = 0;
    const char *suffix = strstr(name, ":2,");
    if (suffix) {
        for (const char *p = suffix + 3; *p; p++) {
            if (*p == 'S') *flags |= MV_F_SEEN;
            else if (*p == 'R') *flags |= MV_F_REPLIED;
            else if (*p == 'F') *flags |= MV_F_FLAGGED;
            else if (*p == 'T') *flags |= MV_F_TRASHED;
            else if (*p == 'D') *flags |= MV_F_DRAFT;
        }
    }
    return 0;
}

static int scan_dir(const char *dir, char loc, mv_msg_t *msgs, int max, int *count) {
    DIR *d = opendir(dir);
    if (!d) return 0;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (de->d_name[0] == '.') continue;
        uint32_t uid;
        char flags;
        if (parse_msg_name(de->d_name, &uid, &flags) != 0) continue;
        if (*count >= max) continue;
        char path[1400];
        snprintf(path, sizeof path, "%s/%s", dir, de->d_name);
        struct stat st;
        if (stat(path, &st) != 0 || !S_ISREG(st.st_mode)) continue;
        mv_msg_t *m = &msgs[(*count)++];
        m->uid = uid;
        m->flags = flags;
        m->location = loc;
        snprintf(m->filename, sizeof m->filename, "%s", de->d_name);
        m->size = (long)st.st_size;
        m->mtime = st.st_mtime;
    }
    closedir(d);
    return 0;
}

int mv_msg_list(const char *boxdir, mv_msg_t *msgs, int max, int *count) {
    *count = 0;
    char sub[1400];
    snprintf(sub, sizeof sub, "%s/cur", boxdir);
    scan_dir(sub, 'c', msgs, max, count);
    snprintf(sub, sizeof sub, "%s/new", boxdir);
    scan_dir(sub, 'n', msgs, max, count);
    if (*count > 1) qsort(msgs, (size_t)*count, sizeof(*msgs), msg_cmp);
    return 0;
}

static void flags_to_maildir(char flags, char out[8]) {
    int o = 0;
    if (flags & MV_F_DRAFT) out[o++] = 'D';
    if (flags & MV_F_FLAGGED) out[o++] = 'F';
    if (flags & MV_F_REPLIED) out[o++] = 'R';
    if (flags & MV_F_SEEN) out[o++] = 'S';
    if (flags & MV_F_TRASHED) out[o++] = 'T';
    out[o] = 0;
}

int mv_msg_setflags(const char *boxdir, mv_msg_t *m, char flags) {
    char letters[8];
    flags_to_maildir(flags, letters);
    uint32_t uid = m->uid;
    char oldpath[1500], newpath[1500], tmpdir[1400];
    snprintf(tmpdir, sizeof tmpdir, "%s/tmp", boxdir);
    snprintf(oldpath, sizeof oldpath, "%s/%s/%s", boxdir, m->location == 'n' ? "new" : "cur",
             m->filename);
    char tmppath[1500];
    struct stat st;
    if (stat(oldpath, &st) != 0) return -1;
    snprintf(tmppath, sizeof tmppath, "%s/%u.%ld.mv:2,%s", tmpdir, uid, (long)st.st_mtime,
             letters);
    if (rename(oldpath, tmppath) != 0) return -1;
    snprintf(newpath, sizeof newpath, "%s/cur/%u.%ld.mv:2,%s", boxdir, uid, (long)st.st_mtime,
             letters);
    if (rename(tmppath, newpath) != 0) {
        rename(tmppath, oldpath);
        return -1;
    }
    m->flags = flags;
    m->location = 'c';
    snprintf(m->filename, sizeof m->filename, "%u.%ld.mv:2,%s", uid, (long)st.st_mtime, letters);
    return 0;
}

int mv_msg_remove(const char *boxdir, const mv_msg_t *m) {
    char path[1500];
    snprintf(path, sizeof path, "%s/%s/%s", boxdir, m->location == 'n' ? "new" : "cur",
             m->filename);
    if (unlink(path) != 0) return -1;
    return 0;
}

int mv_deliver_box(const char *boxdir, const char *msg, size_t len, char flags, uint32_t *uid_out) {
    if (!boxdir || !msg) return -1;
    if (!has_maildir_dirs(boxdir)) return -1;
    mv_msg_t tmp[MV_MAX_MSGS];
    int n = 0;
    mv_msg_list(boxdir, tmp, MV_MAX_MSGS, &n);
    uint32_t maxuid = 0;
    for (int i = 0; i < n; i++)
        if (tmp[i].uid > maxuid) maxuid = tmp[i].uid;
    char cpath[1400];
    snprintf(cpath, sizeof cpath, "%s/uidnext", boxdir);
    int next = read_uint_file(cpath, 1);
    if ((uint32_t)next <= maxuid) next = (int)maxuid + 1;
    if (next < 1) next = 1;
    uint32_t uid = (uint32_t)next;
    char tmpath[1500], dst[1500];
    snprintf(tmpath, sizeof tmpath, "%s/tmp/%u.%lx.%ld.mv", boxdir, uid,
             (unsigned long)time(NULL), (long)getpid());
    if (mv_write_file_atomic(tmpath, msg, len) != 0) return -1;
    /* mv_write_file_atomic renames "<tmpath>.tmp.<pid>" over tmpath, so tmpath now exists. */
    char letters[8];
    flags_to_maildir(flags, letters);
    if (flags == 0) {
        snprintf(dst, sizeof dst, "%s/new/%u.%lx.%ld.mv", boxdir, uid, (unsigned long)time(NULL),
                 (long)getpid());
    } else {
        snprintf(dst, sizeof dst, "%s/cur/%u.%lx.%ld.mv:2,%s", boxdir, uid,
                 (unsigned long)time(NULL), (long)getpid(), letters);
    }
    if (rename(tmpath, dst) != 0) {
        unlink(tmpath);
        return -1;
    }
    write_uint_file(cpath, next + 1);
    if (uid_out) *uid_out = uid;
    return 0;
}

int mv_deliver_local(const char *datadir, const char *domain, const char *rcpt, const char *msg,
                     size_t len, uint32_t *uid_out) {
    char local[128], dom[128];
    if (mv_addr_split(rcpt, local, sizeof local, dom, sizeof dom) != 0) return -1;
    if (dom[0]) {
        if (!domain || (strcasecmp(dom, domain) != 0 && strcasecmp(dom, "localhost") != 0))
            return -1;
    }
    if (!mv_user_exists(datadir, local)) return -1;
    char dir[1200];
    if (mv_box_dir(datadir, local, "INBOX", 1, dir, sizeof dir) != 0) return -2;
    if (mv_deliver_box(dir, msg, len, 0, uid_out) != 0) return -2;
    return 0;
}

int mv_box_info(const char *datadir, const char *user, const char *box, mv_boxinfo_t *bi) {
    memset(bi, 0, sizeof(*bi));
    char dir[1200];
    if (mv_box_dir(datadir, user, box, 0, dir, sizeof dir) != 0) return -1;
    if (!has_maildir_dirs(dir)) return -1;
    snprintf(bi->name, sizeof bi->name, "%s", box);
    snprintf(bi->dir, sizeof bi->dir, "%s", dir);
    char cpath[1400];
    snprintf(cpath, sizeof cpath, "%s/uidvalidity", dir);
    bi->uidvalidity = read_uint_file(cpath, 1);
    mv_msg_t *msgs = malloc(sizeof(*msgs) * MV_MAX_MSGS);
    if (!msgs) return -1;
    int n = 0;
    mv_msg_list(dir, msgs, MV_MAX_MSGS, &n);
    uint32_t maxuid = 0;
    bi->first_unseen = 0;
    for (int i = 0; i < n; i++) {
        bi->exists++;
        if (msgs[i].location == 'n') bi->recent++;
        if (!(msgs[i].flags & MV_F_SEEN)) {
            if (bi->first_unseen == 0) bi->first_unseen = i + 1;
        }
        if (msgs[i].uid > maxuid) maxuid = msgs[i].uid;
    }
    (void)maxuid;
    free(msgs);
    bi->unseen = 0;
    snprintf(cpath, sizeof cpath, "%s/uidnext", dir);
    bi->uidnext = read_uint_file(cpath, 1);
    if (n > 0) {
        msgs = malloc(sizeof(*msgs) * MV_MAX_MSGS);
        if (msgs) {
            int n2 = 0;
            mv_msg_list(dir, msgs, MV_MAX_MSGS, &n2);
            for (int i = 0; i < n2; i++)
                if (!(msgs[i].flags & MV_F_SEEN)) bi->unseen++;
            free(msgs);
        }
    }
    bi->exists = n;
    return 0;
}

int mv_box_list(const char *datadir, const char *user, char names[][128], int max, int *count) {
    *count = 0;
    if (!mv_safe_name(user)) return -1;
    char udir[1200];
    if (snprintf(udir, sizeof udir, "%s/%s", datadir, user) >= (int)sizeof udir) return -1;
    DIR *d = opendir(udir);
    if (!d) return -1;
    if (*count < max) snprintf(names[(*count)++], 128, "INBOX");
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (strncmp(de->d_name, "Maildir.", 8) != 0) continue;
        char dir[1400];
        snprintf(dir, sizeof dir, "%s/%s", udir, de->d_name);
        if (!has_maildir_dirs(dir)) continue;
        if (*count >= max) break;
        const char *suf = de->d_name + 8;
        char name[128];
        size_t o = 0;
        for (const char *p = suf; *p && o + 2 < sizeof name; p++) name[o++] = *p == '.' ? '/' : *p;
        name[o] = 0;
        if (!*name) continue;
        snprintf(names[(*count)++], 128, "%s", name);
    }
    closedir(d);
    return 0;
}

int mv_box_create(const char *datadir, const char *user, const char *box) {
    if (!mv_safe_name(user)) return -1;
    char dir[1200];
    if (strcasecmp(box, "inbox") == 0) return -1;
    if (mv_box_dir(datadir, user, box, 0, dir, sizeof dir) != 0) return -1;
    struct stat st;
    if (stat(dir, &st) == 0) return -1; /* already exists */
    if (mv_box_dir(datadir, user, box, 1, dir, sizeof dir) != 0) return -1;
    return 0;
}

static void remove_maildir(const char *dir) {
    static const char *subs[] = {"cur", "new", "tmp"};
    char p[1500];
    for (int i = 0; i < 3; i++) {
        snprintf(p, sizeof p, "%s/%s", dir, subs[i]);
        DIR *d = opendir(p);
        if (d) {
            struct dirent *de;
            while ((de = readdir(d)) != NULL) {
                if (de->d_name[0] == '.') continue;
                char f[1600];
                snprintf(f, sizeof f, "%s/%s", p, de->d_name);
                unlink(f);
            }
            closedir(d);
        }
        rmdir(p);
    }
    unlink(p);
    snprintf(p, sizeof p, "%s/uidvalidity", dir);
    unlink(p);
    snprintf(p, sizeof p, "%s/uidnext", dir);
    unlink(p);
    rmdir(dir);
}

int mv_box_delete(const char *datadir, const char *user, const char *box) {
    if (strcasecmp(box, "inbox") == 0) return -1;
    char dir[1200], p[1400], prefix[1300];
    if (mv_box_dir(datadir, user, box, 0, dir, sizeof dir) != 0) return -1;
    struct stat st;
    if (stat(dir, &st) != 0) return -1;
    /* Refuse to delete a mailbox that has child mailboxes. */
    snprintf(prefix, sizeof prefix, "%s.", dir);
    char udir[1200];
    snprintf(udir, sizeof udir, "%s/%s", datadir, user);
    DIR *d = opendir(udir);
    if (d) {
        struct dirent *de;
        while ((de = readdir(d)) != NULL) {
            snprintf(p, sizeof p, "%s/%s", udir, de->d_name);
            if (strncmp(p, prefix, strlen(prefix)) == 0) {
                closedir(d);
                return -1;
            }
        }
        closedir(d);
    }
    remove_maildir(dir);
    return 0;
}

static int move_files(const char *from, const char *to) {
    DIR *d = opendir(from);
    if (!d) return -1;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (de->d_name[0] == '.') continue;
        char a[1600], b[1600];
        snprintf(a, sizeof a, "%s/%s", from, de->d_name);
        snprintf(b, sizeof b, "%s/%s", to, de->d_name);
        if (rename(a, b) != 0) {
            closedir(d);
            return -1;
        }
    }
    closedir(d);
    return 0;
}

int mv_box_rename(const char *datadir, const char *user, const char *from, const char *to) {
    if (strcasecmp(from, "inbox") == 0) return -1;
    char a[1200], b[1200];
    if (mv_box_dir(datadir, user, from, 0, a, sizeof a) != 0) return -1;
    if (mv_box_dir(datadir, user, to, 0, b, sizeof b) != 0) return -1;
    struct stat st;
    if (stat(a, &st) != 0 || stat(b, &st) == 0) return -1;
    if (mv_box_dir(datadir, user, to, 1, b, sizeof b) != 0) return -1;
    static const char *subs[] = {"cur", "new", "tmp"};
    char sa[1500], sb[1500];
    for (int i = 0; i < 3; i++) {
        snprintf(sa, sizeof sa, "%s/%s", a, subs[i]);
        snprintf(sb, sizeof sb, "%s/%s", b, subs[i]);
        move_files(sa, sb);
        rmdir(sa);
    }
    char fa[1500], fb[1500];
    snprintf(fa, sizeof fa, "%s/uidvalidity", a);
    snprintf(fb, sizeof fb, "%s/uidvalidity", b);
    rename(fa, fb);
    snprintf(fa, sizeof fa, "%s/uidnext", a);
    snprintf(fb, sizeof fb, "%s/uidnext", b);
    rename(fa, fb);
    rmdir(a);
    return 0;
}
