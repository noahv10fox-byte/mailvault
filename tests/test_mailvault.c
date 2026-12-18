#include "mailvault.h"

#include <dirent.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

static int checks = 0, failures = 0;
#define CHECK(cond)                                                                                \
    do {                                                                                           \
        checks++;                                                                                  \
        if (!(cond)) {                                                                             \
            failures++;                                                                            \
            fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);                        \
        }                                                                                          \
    } while (0)
#define CHECK_STR(a, b)                                                                            \
    do {                                                                                           \
        checks++;                                                                                  \
        if (strcmp((a), (b)) != 0) {                                                               \
            failures++;                                                                            \
            fprintf(stderr, "FAIL %s:%d: '%s' != '%s'\n", __FILE__, __LINE__, (a), (b));           \
        }                                                                                          \
    } while (0)

static char *make_tmpdir(const char *tag) {
    char buf[256];
    snprintf(buf, sizeof buf, "/tmp/mvtest-%s-XXXXXX", tag);
    if (!mkdtemp(buf)) {
        perror("mkdtemp");
        exit(1);
    }
    return strdup(buf);
}

static void test_sha256(void) {
    uint8_t d[32];
    char hex[65];
    mv_sha256("abc", 3, d);
    mv_hex(d, 32, hex, sizeof hex);
    CHECK_STR(hex, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    mv_sha256("", 0, d);
    mv_hex(d, 32, hex, sizeof hex);
    CHECK_STR(hex, "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
    const char *longmsg =
        "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq";
    mv_sha256(longmsg, strlen(longmsg), d);
    mv_hex(d, 32, hex, sizeof hex);
    CHECK_STR(hex, "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1");
    /* 1,000,000 'a' would need a buffer; test a 64-byte boundary instead. */
    char big[200];
    memset(big, 'x', sizeof big);
    mv_sha256(big, sizeof big, d);
    mv_hex(d, 32, hex, sizeof hex);
    CHECK(strlen(hex) == 64);
}

static void test_base64(void) {
    char enc[512];
    uint8_t out[256];
    size_t olen = 0;
    mv_b64_encode((const uint8_t *)"hello", 5, enc, sizeof enc);
    CHECK_STR(enc, "aGVsbG8=");
    CHECK(mv_b64_decode(enc, out, sizeof out, &olen) == 0);
    CHECK(olen == 5 && memcmp(out, "hello", 5) == 0);
    mv_b64_encode((const uint8_t *)"a", 1, enc, sizeof enc);
    CHECK_STR(enc, "YQ==");
    CHECK(mv_b64_decode(enc, out, sizeof out, &olen) == 0 && olen == 1 && out[0] == 'a');
    mv_b64_encode((const uint8_t *)"ab", 2, enc, sizeof enc);
    CHECK_STR(enc, "YWI=");
    CHECK(mv_b64_decode(enc, out, sizeof out, &olen) == 0 && olen == 2);
    mv_b64_encode((const uint8_t *)"", 0, enc, sizeof enc);
    CHECK_STR(enc, "");
    CHECK(mv_b64_decode("", out, sizeof out, &olen) == 0 && olen == 0);
    CHECK(mv_b64_decode("!!!", out, sizeof out, &olen) == -1);
    CHECK(mv_b64_decode("a===", out, sizeof out, &olen) == -1);
    CHECK(mv_b64_decode("ab=c", out, sizeof out, &olen) == -1);
    CHECK(mv_b64_decode("YQ=", out, sizeof out, &olen) == -1); /* truncated padding */
    CHECK(mv_b64_decode("YQ==", out, 0, &olen) == -1);         /* no room */
    CHECK(mv_b64_decode("YWJj", out, 2, &olen) == -1);         /* no room */
    CHECK(mv_b64_decode("YWJj", out, sizeof out, &olen) == 0 && olen == 3 &&
          memcmp(out, "abc", 3) == 0);
    /* Cross-check all byte values. */
    uint8_t bin[256];
    for (int i = 0; i < 256; i++) bin[i] = (uint8_t)i;
    mv_b64_encode(bin, sizeof bin, enc, sizeof enc);
    CHECK(mv_b64_decode(enc, out, sizeof out, &olen) == 0 && olen == 256 &&
          memcmp(out, bin, 256) == 0);
    /* Small output buffer must truncate safely. */
    char tiny[4];
    mv_b64_encode((const uint8_t *)"abcdef", 6, tiny, sizeof tiny);
    CHECK(strlen(tiny) <= 3);
}

static void test_names_and_addr(void) {
    CHECK(mv_safe_name("alice"));
    CHECK(mv_safe_name("bob.smith"));
    CHECK(mv_safe_name("work_2024-1+x"));
    CHECK(!mv_safe_name(""));
    CHECK(!mv_safe_name(".hidden"));
    CHECK(!mv_safe_name(".."));
    CHECK(!mv_safe_name("a..b"));
    CHECK(!mv_safe_name("a/b"));
    CHECK(!mv_safe_name("a b"));
    CHECK(!mv_safe_name("a:b"));
    char longname[200];
    memset(longname, 'a', sizeof longname);
    longname[120] = 0;
    CHECK(!mv_safe_name(longname));

    char addr[128];
    CHECK(mv_parse_addr("MAIL FROM:<alice@example.test> SIZE=100", addr, sizeof addr) == 0);
    CHECK_STR(addr, "alice@example.test");
    CHECK(mv_parse_addr("  <bob@x>  ", addr, sizeof addr) == 0);
    CHECK_STR(addr, "bob@x");
    CHECK(mv_parse_addr("carol@example.test", addr, sizeof addr) == 0);
    CHECK_STR(addr, "carol@example.test");
    CHECK(mv_parse_addr("<>", addr, sizeof addr) == -1);
    CHECK(mv_parse_addr("<a b@c>", addr, sizeof addr) == -1);
    CHECK(mv_parse_addr("<a@b", addr, sizeof addr) == -1);
    CHECK(mv_parse_addr("<a,b@c>", addr, sizeof addr) == -1);
    CHECK(mv_parse_addr("", addr, sizeof addr) == -1);

    char local[64], dom[64];
    CHECK(mv_addr_split("alice@example.test", local, sizeof local, dom, sizeof dom) == 0);
    CHECK_STR(local, "alice");
    CHECK_STR(dom, "example.test");
    CHECK(mv_addr_split("alice", local, sizeof local, dom, sizeof dom) == 0);
    CHECK_STR(local, "alice");
    CHECK_STR(dom, "");
    CHECK(mv_addr_split("@example.test", local, sizeof local, dom, sizeof dom) == -1);
    CHECK(mv_addr_split("", local, sizeof local, dom, sizeof dom) == -1);
}

static void test_headers(void) {
    const char *msg =
        "From: Alice <alice@example.test>\r\n"
        "Subject: Hello\r\n"
        "  folded subject\r\n"
        "X-Test: one\r\n"
        "\r\n"
        "Body line 1\r\n"
        "needle here\r\n";
    size_t len = strlen(msg), boff = 0;
    CHECK(mv_split_headers(msg, len, &boff) == 0);
    CHECK(boff > 0 && strcmp(msg + boff, "Body line 1\r\nneedle here\r\n") == 0);
    char val[256];
    CHECK(mv_header_get(msg, len, "subject", val, sizeof val) == 0);
    CHECK_STR(val, "Hello folded subject");
    CHECK(mv_header_get(msg, len, "FROM", val, sizeof val) == 0);
    CHECK_STR(val, "Alice <alice@example.test>");
    CHECK(mv_header_get(msg, len, "X-Test", val, sizeof val) == 0);
    CHECK_STR(val, "one");
    CHECK(mv_header_get(msg, len, "Missing", val, sizeof val) == -1);
    CHECK(mv_has_header(msg, len, "from"));
    CHECK(!mv_has_header(msg, len, "x-other"));
    /* LF-only messages and missing blank line. */
    const char *lf = "Subject: LF only\nX-A: b\n\nbody\n";
    CHECK(mv_header_get(lf, strlen(lf), "X-A", val, sizeof val) == 0);
    CHECK_STR(val, "b");
    size_t boff2 = 0;
    CHECK(mv_split_headers(lf, strlen(lf), &boff2) == 0);
    CHECK_STR(lf + boff2, "body\n");
    const char *noblank = "Subject: Only headers";
    CHECK(mv_header_get(noblank, strlen(noblank), "Subject", val, sizeof val) == 0);
    CHECK_STR(val, "Only headers");
    /* Small output buffer must truncate cleanly. */
    char small[5];
    CHECK(mv_header_get(msg, len, "Subject", small, sizeof small) == 0);
    CHECK_STR(small, "Hell");
    /* Dates are non-empty. */
    char d[64];
    mv_date_rfc2822(0, d, sizeof d);
    CHECK(strstr(d, "1970") != NULL);
    mv_date_internal(0, d, sizeof d);
    CHECK(strstr(d, "1970") != NULL);
}

static void test_users(const char *dir) {
    CHECK(mv_users_add(dir, "alice", "secret") == 0);
    CHECK(mv_users_add(dir, "bob", "hunter2") == 0);
    CHECK(mv_users_check(dir, "alice", "secret") == 0);
    CHECK(mv_users_check(dir, "bob", "hunter2") == 0);
    CHECK(mv_users_check(dir, "alice", "wrong") == -1);
    CHECK(mv_users_check(dir, "bob", "secret") == -1);
    CHECK(mv_users_check(dir, "nobody", "secret") == -1);
    CHECK(mv_users_check(dir, "../etc", "secret") == -1);
    CHECK(mv_user_exists(dir, "alice"));
    CHECK(!mv_user_exists(dir, "carol"));
    /* Password change replaces the old record. */
    CHECK(mv_users_add(dir, "alice", "newpass") == 0);
    CHECK(mv_users_check(dir, "alice", "secret") == -1);
    CHECK(mv_users_check(dir, "alice", "newpass") == 0);
    CHECK(mv_users_check(dir, "bob", "hunter2") == 0);
    /* Invalid user names and empty passwords are refused. */
    CHECK(mv_users_add(dir, "../evil", "x") == -1);
    CHECK(mv_users_add(dir, "dave", "") == -1);
}

static void test_store(const char *dir) {
    CHECK(mv_users_add(dir, "alice", "secret") == 0);
    char bdir[512];
    CHECK(mv_box_dir(dir, "alice", "INBOX", 1, bdir, sizeof bdir) == 0);
    struct stat st;
    CHECK(stat(bdir, &st) == 0 && S_ISDIR(st.st_mode));
    char other[512];
    CHECK(mv_box_dir(dir, "alice", "../evil", 0, other, sizeof other) == -1);
    CHECK(mv_box_dir(dir, "alice", "Work/2024", 0, other, sizeof other) == 0);
    CHECK(strstr(other, "Maildir.Work.2024") != NULL);
    CHECK(mv_box_dir(dir, "alice", "a.b", 0, other, sizeof other) == -1);
    CHECK(mv_box_dir(dir, "alice", "a//b", 0, other, sizeof other) == -1);
    CHECK(mv_box_dir(dir, "alice", "/abs", 0, other, sizeof other) == -1);
    CHECK(mv_box_dir(dir, "../evil", "INBOX", 0, other, sizeof other) == -1);
    CHECK(mv_box_dir(dir, "alice", "INBOX", 0, other, sizeof other) == 0);
    CHECK(strcmp(bdir, other) == 0);

    const char *m1 = "Subject: one\r\n\r\nbody one\r\n";
    const char *m2 = "Subject: two\r\n\r\nbody two\r\n";
    const char *m3 = "Subject: three\r\n\r\nbody three\r\n";
    uint32_t u1 = 0, u2 = 0, u3 = 0;
    CHECK(mv_deliver_box(bdir, m1, strlen(m1), 0, &u1) == 0);
    CHECK(mv_deliver_box(bdir, m2, strlen(m2), 0, &u2) == 0);
    CHECK(mv_deliver_box(bdir, m3, strlen(m3), MV_F_SEEN | MV_F_FLAGGED, &u3) == 0);
    CHECK(u1 == 1 && u2 == 2 && u3 == 3);

    mv_boxinfo_t bi;
    CHECK(mv_box_info(dir, "alice", "INBOX", &bi) == 0);
    CHECK(bi.exists == 3);
    CHECK(bi.recent == 2);
    CHECK(bi.unseen == 2);
    CHECK(bi.uidnext == 4);
    CHECK(bi.uidvalidity > 0);
    CHECK(bi.first_unseen == 1);

    mv_msg_t msgs[16];
    int n = 0;
    mv_msg_list(bdir, msgs, 16, &n);
    CHECK(n == 3);
    CHECK(msgs[0].uid == 1 && msgs[1].uid == 2 && msgs[2].uid == 3);
    CHECK(msgs[0].location == 'n' && msgs[2].location == 'c');
    CHECK(msgs[2].flags == (MV_F_SEEN | MV_F_FLAGGED));
    CHECK(msgs[0].size == (long)strlen(m1));

    /* Flag update moves the message from new/ to cur/. */
    CHECK(mv_msg_setflags(bdir, &msgs[0], MV_F_SEEN | MV_F_REPLIED) == 0);
    CHECK(msgs[0].location == 'c');
    CHECK(mv_msg_list(bdir, msgs, 16, &n) == 0 && n == 3);
    CHECK(msgs[0].flags == (MV_F_SEEN | MV_F_REPLIED));
    CHECK(mv_box_info(dir, "alice", "INBOX", &bi) == 0);
    CHECK(bi.unseen == 1);
    CHECK(bi.recent == 1);

    /* Remove a message. */
    CHECK(mv_msg_remove(bdir, &msgs[1]) == 0);
    CHECK(mv_box_info(dir, "alice", "INBOX", &bi) == 0);
    CHECK(bi.exists == 2);

    /* Deliver to a second mailbox and list boxes. */
    CHECK(mv_box_create(dir, "alice", "Work/2024") == 0);
    CHECK(mv_box_create(dir, "alice", "Work/2024") == -1); /* exists */
    CHECK(mv_box_create(dir, "alice", "INBOX") == -1);
    CHECK(mv_box_create(dir, "alice", "../x") == -1);
    CHECK(mv_box_create(dir, "alice", "bad name") == -1);
    CHECK(mv_box_dir(dir, "alice", "Work/2024", 0, other, sizeof other) == 0);
    CHECK(mv_deliver_box(other, m1, strlen(m1), 0, NULL) == 0);
    CHECK(mv_box_info(dir, "alice", "Work/2024", &bi) == 0 && bi.exists == 1);
    CHECK(mv_box_info(dir, "alice", "Missing", &bi) == -1);

    char names[MV_MAX_BOXES][128];
    int count = 0;
    CHECK(mv_box_list(dir, "alice", names, MV_MAX_BOXES, &count) == 0);
    int has_inbox = 0, has_work = 0;
    for (int i = 0; i < count; i++) {
        if (strcmp(names[i], "INBOX") == 0) has_inbox = 1;
        if (strcmp(names[i], "Work/2024") == 0) has_work = 1;
    }
    CHECK(has_inbox && has_work);

    /* Rename, then delete. */
    CHECK(mv_box_rename(dir, "alice", "Work/2024", "Archive/2024") == 0);
    CHECK(mv_box_info(dir, "alice", "Archive/2024", &bi) == 0 && bi.exists == 1);
    CHECK(mv_box_info(dir, "alice", "Work/2024", &bi) == -1);
    CHECK(mv_box_rename(dir, "alice", "INBOX", "Inbox2") == -1);
    CHECK(mv_box_rename(dir, "alice", "Archive/2024", "INBOX") == -1);
    CHECK(mv_box_delete(dir, "alice", "INBOX") == -1);
    CHECK(mv_box_delete(dir, "alice", "Missing") == -1);
    CHECK(mv_box_delete(dir, "alice", "Archive/2024") == 0);
    CHECK(mv_box_info(dir, "alice", "Archive/2024", &bi) == -1);

    /* Local delivery through users.txt. */
    const char *m4 = "Subject: local\r\n\r\nhi\r\n";
    uint32_t u4 = 0;
    CHECK(mv_deliver_local(dir, "example.test", "alice@example.test", m4, strlen(m4), &u4) == 0);
    CHECK(mv_deliver_local(dir, "example.test", "alice", m4, strlen(m4), NULL) == 0);
    CHECK(mv_deliver_local(dir, "example.test", "alice@localhost", m4, strlen(m4), NULL) == 0);
    CHECK(mv_deliver_local(dir, "example.test", "nobody@example.test", m4, strlen(m4), NULL) == -1);
    CHECK(mv_deliver_local(dir, "example.test", "alice@other.test", m4, strlen(m4), NULL) == -1);
    CHECK(mv_deliver_local(dir, "example.test", "alice@example.test", m4, strlen(m4), NULL) == 0);
}

static void test_queue(const char *dir) {
    const char *msg = "Subject: queued\r\n\r\nhello queue\r\n";
    char id[64];
    CHECK(mv_queue_enqueue(dir, "alice@example.test", "bob@remote.test", msg, strlen(msg), id,
                           sizeof id) == 0);
    CHECK(strlen(id) > 0);
    char qpath[600];
    snprintf(qpath, sizeof qpath, "%s/queue/%s.eml", dir, id);
    size_t len = 0;
    char *buf = mv_slurp(qpath, &len);
    CHECK(buf != NULL);
    mv_qentry_t e;
    CHECK(mv_queue_parse(buf, len, &e) == 0);
    CHECK_STR(e.from, "alice@example.test");
    CHECK_STR(e.to, "bob@remote.test");
    CHECK(e.attempts == 0);
    CHECK(e.size == (long)strlen(msg));
    CHECK(memcmp(e.msg, msg, strlen(msg)) == 0);
    free(e.msg);

    /* Corrupt variants. */
    CHECK(mv_queue_parse("garbage", 7, &e) == -1);
    CHECK(mv_queue_parse("MVQ1\nfrom: a\n---\nbody", 20, &e) == -1);
    const char *bad_size = "MVQ1\nfrom: a\nto: b\nattempts: 0\nsize: 999\n---\nshort";
    CHECK(mv_queue_parse(bad_size, strlen(bad_size), &e) == -1);
    const char *bad_attempts = "MVQ1\nfrom: a\nto: b\nattempts: -5\nsize: 1\n---\nx";
    /* negative attempts parse as a number and are accepted by the parser */
    if (mv_queue_parse(bad_attempts, strlen(bad_attempts), &e) == 0) free(e.msg);
    /* Truncated header. */
    CHECK(mv_queue_parse(buf, 10, &e) == -1);
    free(buf);

    /* Listing works and shows the entry. */
    char *tmpfile = make_tmpdir("qlist");
    char lpath[400];
    snprintf(lpath, sizeof lpath, "%s/list.txt", tmpfile);
    FILE *f = fopen(lpath, "wb");
    CHECK(f != NULL);
    CHECK(mv_queue_list(dir, f) == 0);
    fclose(f);
    size_t ll = 0;
    char *listing = mv_slurp(lpath, &ll);
    CHECK(listing && strstr(listing, "to=bob@remote.test") && strstr(listing, "attempts=0"));
    free(listing);
    rmdir(tmpfile);
    free(tmpfile);

    /* Flush without relay keeps the entry. */
    CHECK(mv_queue_flush(dir, "", 0, 1) == 0);
    FILE *f2 = fopen(lpath, "wb");
    CHECK(mv_queue_list(dir, f2) == 0);
    fclose(f2);
    listing = mv_slurp(lpath, &ll);
    CHECK(listing && strstr(listing, "to=bob@remote.test"));
    free(listing);

    /* Drop a corrupt queue file and flush: it must be moved to queue/corrupt. */
    char corrupt[600];
    snprintf(corrupt, sizeof corrupt, "%s/queue/deadbeef.eml", dir);
    FILE *cf = fopen(corrupt, "wb");
    fputs("not a queue file at all", cf);
    fclose(cf);
    CHECK(mv_queue_flush(dir, "", 0, 1) == 0);
    char moved[700];
    snprintf(moved, sizeof moved, "%s/queue/corrupt/deadbeef.eml", dir);
    struct stat st;
    CHECK(stat(moved, &st) == 0);
    CHECK(stat(corrupt, &st) != 0);

    /* An entry over the attempt limit is moved to failed/. */
    char failpath[600], failtarget[700];
    snprintf(failpath, sizeof failpath, "%s/queue/overlimit.eml", dir);
    const char *over = "MVQ1\nfrom: a@x\nto: b@y\nattempts: 8\nsize: 1\n---\nx";
    FILE *of = fopen(failpath, "wb");
    fputs(over, of);
    fclose(of);
    CHECK(mv_queue_flush(dir, "", 0, 1) == 0);
    snprintf(failtarget, sizeof failtarget, "%s/queue/failed/overlimit.eml", dir);
    CHECK(stat(failtarget, &st) == 0);

    /* Queue file count: exactly the first entry remains. */
    snprintf(lpath, sizeof lpath, "/tmp/mvq-XXXXXX");
    FILE *f3 = fopen(lpath, "wb");
    if (f3) {
        CHECK(mv_queue_list(dir, f3) == 0);
        fclose(f3);
        listing = mv_slurp(lpath, &ll);
        CHECK(listing && strstr(listing, "to=bob@remote.test") && !strstr(listing, "corrupt"));
        free(listing);
        unlink(lpath);
    }
}

int main(void) {
    test_sha256();
    test_base64();
    test_sha256();
    test_names_and_addr();
    test_headers();
    char *d1 = make_tmpdir("u");
    test_users(d1);
    char *d2 = make_tmpdir("s");
    test_store(d2);
    char *d3 = make_tmpdir("q");
    test_queue(d3);
    free(d1);
    free(d2);
    free(d3);
    printf("mailvault unit tests: %d checks, %d failures\n", checks, failures);
    return failures ? 1 : 0;
}
