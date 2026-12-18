#!/usr/bin/env python3
"""End-to-end checks for mailvault: SMTP, IMAP, STARTTLS, queue and relay."""
import base64
import os
import re
import socket
import ssl
import subprocess
import sys
import threading
import time

BIN, SMTP_PORT, IMAP_PORT, DATA, RELAY_PORT = (
    sys.argv[1],
    int(sys.argv[2]),
    int(sys.argv[3]),
    sys.argv[4],
    int(sys.argv[5]),
)

checks = 0
failures = 0


def check(cond, msg):
    global checks, failures
    checks += 1
    if not cond:
        failures += 1
        print("FAIL:", msg)


def cli(*args):
    p = subprocess.run([BIN, *args], capture_output=True, text=True)
    return p.returncode, p.stdout + p.stderr


class SMTP:
    def __init__(self, tls=False, port=None):
        self.sock = socket.create_connection(("127.0.0.1", port or SMTP_PORT), timeout=5)
        self.f = self.sock.makefile("rb")
        self.tls = tls

    def read_reply(self):
        lines = []
        while True:
            line = self.f.readline()
            if not line:
                raise EOFError("SMTP connection closed")
            lines.append(line)
            if len(line) < 4 or line[3:4] != b"-":
                return int(line[:3]), b"".join(lines)

    def cmd(self, line):
        self.sock.sendall(line.encode() + b"\r\n")
        return self.read_reply()

    def raw(self, data):
        self.sock.sendall(data)

    def starttls(self):
        code, _ = self.cmd("STARTTLS")
        if code != 220:
            return code, b""
        self.f.close()
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        self.sock = ctx.wrap_socket(self.sock, server_hostname="localhost")
        self.f = self.sock.makefile("rb")
        self.tls = True
        return code, b""

    def close(self):
        try:
            self.f.close()
            self.sock.close()
        except OSError:
            pass


class IMAP:
    def __init__(self):
        self.sock = socket.create_connection(("127.0.0.1", IMAP_PORT), timeout=5)
        self.f = self.sock.makefile("rb")
        self.n = 0

    def greeting(self):
        data = b""
        while True:
            line = self.f.readline()
            data += line
            if re.search(rb"\{(\d+)\}\r\n$", line):
                break
            if line.startswith(b"* OK"):
                return data
        return data

    def send(self, line):
        self.sock.sendall(line.encode() + b"\r\n")

    def read_until_tag(self, tag):
        data = b""
        while True:
            line = self.f.readline()
            if not line:
                raise EOFError("IMAP connection closed")
            data += line
            m = re.search(rb"\{(\d+)\}\r\n$", line)
            if m:
                data += self.f.read(int(m.group(1)))
                continue
            if line.startswith(tag.encode() + b" "):
                return data

    def cmd(self, command, tag=None):
        self.n += 1
        if tag is None:
            tag = "A%d" % self.n
        self.send(f"{tag} {command}")
        return tag, self.read_until_tag(tag)

    def login(self, user="alice", pw="secret"):
        return self.cmd(f'LOGIN "{user}" "{pw}"')

    def append(self, mailbox, flags, body, nonsync=False):
        self.n += 1
        tag = "A%d" % self.n
        lit = f"{{{len(body)}{'+' if nonsync else ''}}}"
        self.send(f"{tag} APPEND {mailbox} {flags} {lit}")
        if not nonsync:
            line = self.f.readline()
            if not line.startswith(b"+"):
                return tag, line
        data = body if isinstance(body, bytes) else body.encode()
        self.sock.sendall(data + b"\r\n")
        return tag, self.read_until_tag(tag)

    def starttls(self):
        tag, data = self.cmd("STARTTLS")
        if not data.startswith(tag.encode() + b" OK"):
            return tag, data
        self.f.close()
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        self.sock = ctx.wrap_socket(self.sock, server_hostname="localhost")
        self.f = self.sock.makefile("rb")
        return tag, data

    def close(self):
        try:
            self.f.close()
            self.sock.close()
        except OSError:
            pass


# ---------------- fake relay sink ----------------
relay_received = []
relay_stop = threading.Event()


class Relay(threading.Thread):
    def __init__(self, port):
        super().__init__(daemon=True)
        self.port = port
        self.srv = socket.socket()
        self.srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)

    def run(self):
        try:
            self.srv.bind(("127.0.0.1", self.port))
            self.srv.listen(8)
            self.srv.settimeout(0.2)
        except OSError:
            return
        while not relay_stop.is_set():
            try:
                conn, _ = self.srv.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(target=self.handle, args=(conn,), daemon=True).start()
        try:
            self.srv.close()
        except OSError:
            pass

    def handle(self, conn):
        f = conn.makefile("rb")
        conn.sendall(b"220 relay.test ESMTP sink\r\n")
        data_mode = False
        buf = b""
        try:
            while True:
                line = f.readline()
                if not line:
                    break
                if data_mode:
                    if line == b".\r\n":
                        relay_received.append(buf)
                        buf = b""
                        data_mode = False
                        conn.sendall(b"250 2.0.0 queued\r\n")
                    else:
                        buf += line[1:] if line.startswith(b"..") else line
                    continue
                up = line.upper()
                if up.startswith(b"EHLO") or up.startswith(b"HELO"):
                    conn.sendall(b"250 relay.test\r\n")
                elif up.startswith(b"MAIL") or up.startswith(b"RCPT"):
                    conn.sendall(b"250 OK\r\n")
                elif up.startswith(b"DATA"):
                    data_mode = True
                    conn.sendall(b"354 go ahead\r\n")
                elif up.startswith(b"QUIT"):
                    conn.sendall(b"221 bye\r\n")
                    break
                else:
                    conn.sendall(b"250 OK\r\n")
        except OSError:
            pass
        finally:
            try:
                f.close()
                conn.close()
            except OSError:
                pass


# ---------------- setup users ----------------
check(cli("users", "add", DATA, "alice", "secret")[0] == 0, "users add alice")
check(cli("users", "add", DATA, "bob", "hunter2")[0] == 0, "users add bob")
check(cli("users", "check", DATA, "alice", "secret")[0] == 0, "users check ok")
check(cli("users", "check", DATA, "alice", "nope")[0] == 1, "users check wrong pass")
rc, out = cli("version")
check(rc == 0 and out.startswith("mailvault 0.2.0"), "version command")
rc, out = cli("--help")
check(rc == 0 and "usage:" in out, "help command")
rc, out = cli("bogus")
check(rc == 2, "unknown command exit code")

# ---------------- SMTP ----------------
s = SMTP()
code, _ = s.read_reply()
check(code == 220, "SMTP greeting")
code, out = s.cmd("EHLO client.test")
check(code == 250 and b"SIZE" in out and b"AUTH" in out and b"STARTTLS" in out, "EHLO advertises features")
code, out = s.cmd("MAIL FROM:<alice@example.test>")
check(code == 530, "MAIL before AUTH denied with 530")
code, out = s.cmd("AUTH CRAM-MD5")
check(code == 504, "unsupported AUTH mechanism")
code, out = s.cmd("AUTH PLAIN " + base64.b64encode(b"\0alice\0wrong").decode())
check(code == 535, "AUTH PLAIN wrong password")
code, out = s.cmd("AUTH LOGIN")
check(code == 334, "AUTH LOGIN username challenge")
code, out = s.cmd(base64.b64encode(b"alice").decode())
check(code == 334, "AUTH LOGIN password challenge")
code, out = s.cmd(base64.b64encode(b"wrong").decode())
check(code == 535, "AUTH LOGIN wrong password")
code, out = s.cmd("AUTH PLAIN " + base64.b64encode(b"\0alice\0secret").decode())
check(code == 235, "AUTH PLAIN correct")
code, out = s.cmd("AUTH PLAIN " + base64.b64encode(b"\0alice\0secret").decode())
check(code == 503, "second AUTH rejected")
code, out = s.cmd("DATA")
check(code == 503, "DATA before MAIL rejected")
code, out = s.cmd("RCPT TO:<alice@example.test>")
check(code == 503, "RCPT before MAIL rejected")
code, out = s.cmd("MAIL FROM:<alice@example.test> SIZE=999999999")
check(code == 552, "MAIL SIZE too large rejected")
code, out = s.cmd("MAIL FROM:<alice@example.test> SIZE=4096")
check(code == 250, "MAIL FROM accepted")
code, out = s.cmd("RCPT TO:<alice@example.test>")
check(code == 250, "local recipient accepted")
code, out = s.cmd("RCPT TO:<nobody@example.test>")
check(code == 550, "unknown local user rejected")
code, out = s.cmd("RCPT TO:<bad address@example.test>")
check(code == 501, "bad recipient syntax rejected")
code, out = s.cmd("RCPT TO:<bob@remote.test>")
check(code == 250, "remote recipient accepted with relay configured")
msg_body = (
    "Subject: hello from smtp\r\n"
    "From: Alice <alice@example.test>\r\n"
    "To: alice@example.test\r\n"
    "\r\n"
    "line one\r\n"
    "..dot stuffed line\r\n"
    "needle in the body\r\n"
)
code, out = s.cmd("DATA")
check(code == 354, "DATA accepted")
s.raw(msg_body.encode().replace(b"\r\n..dot", b"\r\n...dot") + b".\r\n")
code, out = s.read_reply()
check(code == 250, "message accepted after DATA")
code, out = s.cmd("RSET")
check(code == 250, "RSET resets transaction")
code, out = s.cmd("MAIL FROM:<>>")
check(code == 250, "null sender accepted")
code, out = s.cmd("RSET")
check(code == 250, "RSET after null sender")
code, out = s.cmd("NOOP")
check(code == 250, "NOOP")
code, out = s.cmd("VRFY alice")
check(code == 252, "VRFY")
code, out = s.cmd("HELP")
check(code == 214, "HELP")
code, out = s.cmd("XYZZY")
check(code == 500, "unknown command")
s.raw(b"\r\n")
code, out = s.read_reply()
check(code == 500, "empty command line")
s.raw(b"A" * 9000 + b"\r\n")
code, out = s.read_reply()
check(code == 500, "oversized line rejected")
code, out = s.cmd("MAIL FROM:<alice@example.test>")
check(code == 250, "MAIL after errors works")
# max recipients
for i in range(50):
    code, out = s.cmd("RCPT TO:<alice@example.test>")
    check(code == 250, "RCPT %d accepted" % i)
code, out = s.cmd("RCPT TO:<alice@example.test>")
check(code == 452, "51st recipient rejected with 452")
code, out = s.cmd("RSET")
check(code == 250, "RSET clears oversized recipient list")
code, out = s.cmd("RCPT TO:<alice@example.test>")
check(code == 503, "RCPT after RSET rejected")
code, out = s.cmd("QUIT")
check(code == 221, "QUIT")
s.close()

# ---------------- SMTP STARTTLS + AUTH LOGIN ----------------
s = SMTP()
s.read_reply()
code, out = s.cmd("EHLO tls.test")
check(code == 250, "EHLO before STARTTLS")
code, out = s.starttls()
check(code == 220 and s.tls, "SMTP STARTTLS handshake")
code, out = s.cmd("EHLO tls.test")
check(code == 250 and b"STARTTLS" not in out, "STARTTLS no longer advertised after TLS")
code, out = s.cmd("MAIL FROM:<alice@example.test>")
check(code == 530, "AUTH still required after STARTTLS")
code, out = s.cmd("AUTH LOGIN")
check(code == 334, "AUTH LOGIN over TLS")
s.cmd(base64.b64encode(b"alice").decode())
code, out = s.cmd(base64.b64encode(b"secret").decode())
check(code == 235, "AUTH LOGIN over TLS succeeds")
code, out = s.cmd("MAIL FROM:<alice@example.test>")
check(code == 250, "MAIL over TLS")
code, out = s.cmd("RCPT TO:<alice@example.test>")
check(code == 250, "RCPT over TLS")
code, out = s.cmd("DATA")
check(code == 354, "DATA over TLS")
s.raw(b"Subject: tls message\r\n\r\nsecure body\r\n.\r\n")
code, out = s.read_reply()
check(code == 250, "message over TLS accepted")
s.cmd("QUIT")
s.close()

# second connection, no TLS, generates a message for bob with auto headers
s = SMTP()
s.read_reply()
s.cmd("EHLO plain.test")
s.cmd("AUTH PLAIN " + base64.b64encode(b"\0bob\0hunter2").decode())
check(s.cmd("MAIL FROM:<alice@example.test>")[0] == 250, "bob session MAIL")
check(s.cmd("RCPT TO:<bob@example.test>")[0] == 250, "bob session RCPT")
check(s.cmd("DATA")[0] == 354, "bob session DATA")
s.raw(b"Subject: for bob\r\n\r\nhello bob, secret needle\r\n.\r\n")
check(s.read_reply()[0] == 250, "bob session DATA accepted")
s.cmd("QUIT")
s.close()

# ---------------- relay + queue ----------------
check(cli("queue", "flush", DATA, "--relay", "127.0.0.1:%d" % RELAY_PORT)[0] == 0, "queue flush with relay down")
rc, out = cli("queue", "list", DATA)
m_att = re.search(r"attempts=(\d+)", out)
check("to=bob@remote.test" in out and m_att and int(m_att.group(1)) >= 1, "remote message stays queued after failed relay")
check(len(relay_received) == 0, "nothing relayed yet")

relay = Relay(RELAY_PORT)
relay.start()
time.sleep(0.3)
# corrupt queue entry should be quarantined
corrupt = os.path.join(DATA, "queue", "corrupt1.eml")
with open(corrupt, "wb") as fh:
    fh.write(b"this is not a queue file")
rc, out = cli("queue", "flush", DATA, "--relay", "127.0.0.1:%d" % RELAY_PORT)
check(rc == 0, "queue flush with relay up")
check(os.path.exists(os.path.join(DATA, "queue", "corrupt", "corrupt1.eml")), "corrupt queue file quarantined")
for _ in range(40):
    if relay_received:
        break
    time.sleep(0.05)
check(len(relay_received) == 1, "queued message delivered to relay")
if relay_received:
    check(b"Subject: hello from smtp" in relay_received[0], "relay received the right message")
    check(b"..dot stuffed line" in relay_received[0] or b".dot stuffed line" in relay_received[0], "relay got dot content")
rc, out = cli("queue", "list", DATA)
check("queue empty" in out or "to=bob@remote.test" not in out, "queue empty after relay delivery")

# remote message with relay down stays queued, then gets relayed
relay_stop.set()
time.sleep(0.5)
s = SMTP()
s.read_reply()
s.cmd("EHLO q.test")
s.cmd("AUTH PLAIN " + base64.b64encode(b"\0alice\0secret").decode())
s.cmd("MAIL FROM:<alice@example.test>")
s.cmd("RCPT TO:<carol@remote.test>")
s.cmd("DATA")
s.raw(b"Subject: queued remote\r\n\r\nfor carol\r\n.\r\n")
code, out = s.read_reply()
check(code == 250, "remote recipient accepted while relay down")
s.cmd("QUIT")
s.close()
rc, out = cli("queue", "list", DATA)
check("to=carol@remote.test" in out, "message queued while relay down")

# ---------------- IMAP ----------------
m = IMAP()
g = m.greeting()
check(b"* OK" in g and b"IMAP4rev1" in g and b"STARTTLS" in g, "IMAP greeting advertises capabilities")
tag, out = m.cmd("CAPABILITY")
check(b"IMAP4rev1" in out and b"AUTH=PLAIN" in out and tag.encode() + b" OK" in out, "CAPABILITY")
tag, out = m.cmd("NOOP")
check(out.startswith(tag.encode() + b" OK"), "NOOP")
tag, out = m.cmd("FROBNICATE")
check(tag.encode() + b" BAD" in out, "unknown command BAD")
m.send("NO_TAG_CAPABILITY\r\n")
check(b"* BAD" in m.read_until_tag("*"), "missing tag rejected")
tag, out = m.cmd("SELECT INBOX")
check(b"NO" in out.split(b"\r\n")[-2] or b"NO" in out, "SELECT before login rejected")
tag, out = m.login("alice", "wrong")
check(b"NO" in out, "LOGIN wrong password")
tag, out = m.login("nosuch", "secret")
check(b"NO" in out, "LOGIN unknown user")
tag, out = m.login("alice", "secret")
check(tag.encode() + b" OK" in out, "LOGIN alice")
tag, out = m.login("alice", "secret")
check(b"BAD" in out, "LOGIN while authenticated is BAD")
tag, out = m.cmd('LIST "" "*"')
check(b'"INBOX"' in out, "LIST shows INBOX")
tag, out = m.cmd('STATUS "INBOX" (MESSAGES UNSEEN UIDNEXT UIDVALIDITY RECENT)')
check(b"* STATUS" in out and b"MESSAGES" in out and b"UIDNEXT" in out and b"UIDVALIDITY" in out, "STATUS INBOX")

tag, out = m.cmd("SELECT INBOX")
n_exists = int(re.search(rb"\* (\d+) EXISTS", out).group(1))
check(n_exists == 2, "INBOX has 2 messages (got %d)" % n_exists)
check(b"* " in out and b" RECENT" in out and b"[UIDVALIDITY" in out and b"[UIDNEXT" in out, "SELECT untagged responses")
check(b"[READ-WRITE]" in out, "SELECT READ-WRITE")
exists = n_exists
tag, out = m.cmd("FETCH 1 (FLAGS RFC822.SIZE INTERNALDATE UID)")
check(b"* 1 FETCH" in out and b"FLAGS" in out and b"RFC822.SIZE" in out and b"INTERNALDATE" in out and b"UID 1" in out, "FETCH basic items")
tag, out = m.cmd("FETCH 1 (ENVELOPE)")
check(b"ENVELOPE (" in out and b"hello from smtp" in out, "FETCH ENVELOPE contains subject")
tag, out = m.cmd("FETCH 1 (BODY.PEEK[HEADER.FIELDS (SUBJECT FROM)])")
check(b"Subject: hello from smtp" in out and b"From: Alice" in out, "FETCH HEADER.FIELDS returns selected headers")
tag, out = m.cmd('SEARCH UNSEEN')
nums = [int(x) for x in re.search(rb"\* SEARCH([^\r\n]*)\r\n", out).group(1).split()]
check(1 in nums, "message 1 still unseen after PEEK fetch")
tag, out = m.cmd("FETCH 1 (BODY[HEADER] BODY[TEXT])")
check(b"BODY[HEADER]" in out and b"Subject: hello from smtp" in out and b"BODY[TEXT]" in out and b"needle in the body" in out, "FETCH BODY[HEADER] and BODY[TEXT] literals")
check(b"..dot stuffed line" in out, "dot-unstuffed body stored correctly")
tag, out = m.cmd("SEARCH SEEN")
check(b" 1" in out or b" 2" in out, "SEARCH SEEN finds fetched message")
tag, out = m.cmd("FETCH 1 (BODY.PEEK[])")
check(b"BODY.PEEK[] {" in out and b"Subject: hello from smtp" in out and b"Received:" in out, "FETCH full body")
tag, out = m.cmd("FETCH 1:* UID")
check(b"* 2 FETCH" in out, "FETCH sequence range")
tag, out = m.cmd('FETCH 1 (BODY.PEEK[HEADER.FIELDS.NOT (SUBJECT)])')
check(b"Subject:" not in out, "HEADER.FIELDS.NOT excludes listed header")
tag, out = m.cmd("FETCH 1 (RFC822.SIZE RFC822.HEADER)")
check(b"RFC822.SIZE" in out and b"RFC822.HEADER {" in out and b"Subject: hello from smtp" in out, "RFC822.HEADER")
tag, out = m.cmd("FETCH 1 (ALL)")
check(b"ENVELOPE" in out and b"INTERNALDATE" in out and b"RFC822.SIZE" in out, "FETCH ALL")
tag, out = m.cmd("FETCH 1 (FAST)")
check(b"FLAGS" in out and b"INTERNALDATE" in out, "FETCH FAST")
tag, out = m.cmd("FETCH 1 (FULL BODY)")
check(b"ENVELOPE" in out and b"BODY (" in out, "FETCH FULL BODY")
tag, out = m.cmd("FETCH 1 BODY.PEEK[TEXT]")
check(b"BODY.PEEK[TEXT] {" in out and b"needle in the body" in out, "unparenthesized FETCH item")
tag, out = m.cmd("FETCH abc FLAGS")
check(b"BAD" in out, "FETCH bad sequence set")
tag, out = m.cmd("FETCH 99 FLAGS")
check(tag.encode() + b" OK" in out and b"* 99" not in out, "FETCH out-of-range sequence returns OK with no data")
tag, out = m.cmd("FETCH 1 (BOGUS)")
check(b"BAD" in out, "FETCH unknown item BAD")
tag, out = m.cmd("FETCH 1 (BODY[BOGUS])")
check(b"BAD" in out, "FETCH unknown section BAD")

# SEARCH variants
tag, out = m.cmd("SEARCH ALL")
check(len(re.search(rb"\* SEARCH([^\r\n]*)\r\n", out).group(1).split()) == exists, "SEARCH ALL matches all")
tag, out = m.cmd('SEARCH FROM "alice@example.test"')
check(len(re.search(rb"\* SEARCH([^\r\n]*)\r\n", out).group(1).split()) == 2, "SEARCH FROM matches both messages")
tag, out = m.cmd('SEARCH SUBJECT "tls message"')
check(b" 2" in out, "SEARCH SUBJECT finds TLS message")
tag, out = m.cmd('SEARCH TEXT "needle"')
check(b" 1" in out, "SEARCH TEXT")
tag, out = m.cmd('SEARCH BODY "needle in the body"')
check(b" 1" in out, "SEARCH BODY")
tag, out = m.cmd('SEARCH BODY "secure body"')
check(b" 2" in out, "SEARCH BODY in second message")
tag, out = m.cmd('SEARCH HEADER Message-ID "@example.test"')
check(len(re.search(rb"\* SEARCH([^\r\n]*)\r\n", out).group(1).split()) == 2, "SEARCH HEADER")
nums_ns = re.search(rb"\* SEARCH([^\r\n]*)\r\n", m.cmd("SEARCH NOT SEEN")[1]).group(1).split()
check(b"1" not in nums_ns and b"2" in nums_ns, "SEARCH NOT SEEN")
tag, out = m.cmd('SEARCH OR SUBJECT "tls message" SUBJECT "nonexistent"')
nums2 = re.search(rb"\* SEARCH([^\r\n]*)\r\n", out).group(1).split()
check(b"2" in nums2 and b"1" not in nums2, "SEARCH OR")
tag, out = m.cmd("SEARCH UID 1:2")
check(len(re.search(rb"\* SEARCH([^\r\n]*)\r\n", out).group(1).split()) == 2, "SEARCH UID range")
tag, out = m.cmd("SEARCH UID 2")
check(b" 2" in out, "SEARCH UID")
tag, out = m.cmd("UID SEARCH ALL")
check(b"* SEARCH" in out, "UID SEARCH ALL")
tag, out = m.cmd("UID FETCH 2 (FLAGS)")
check(b"UID 2" in out and b"FLAGS" in out, "UID FETCH")

# STORE / EXPUNGE
tag, out = m.cmd("STORE 1 +FLAGS (\\Flagged)")
check(b"* 1 FETCH" in out and b"\\Flagged" in out, "STORE +FLAGS emits untagged FETCH")
tag, out = m.cmd("SEARCH FLAGGED")
check(b" 1" in out, "SEARCH FLAGGED")
tag, out = m.cmd("STORE 1 -FLAGS.SILENT (\\Flagged)")
check(b"FETCH" not in out.split(b"\r\n")[0] and tag.encode() + b" OK" in out, "STORE -FLAGS.SILENT")
tag, out = m.cmd("SEARCH FLAGGED")
check(b" 1" not in out, "flag removed")
tag, out = m.cmd("STORE 1 FLAGS (\\Answered \\Seen)")
check(b"\\Answered" in out and b"\\Seen" in out, "STORE FLAGS replaces flags")
tag, out = m.cmd("STORE 1 BOGUS (\\Seen)")
check(b"BAD" in out, "STORE bad item")
tag, out = m.cmd("UID STORE 2 +FLAGS (\\Flagged)")
check(b"UID 2" in out and b"\\Flagged" in out, "UID STORE")
tag, out = m.cmd("UID STORE 2 -FLAGS (\\Flagged)")
check(tag.encode() + b" OK" in out, "UID STORE remove")

# COPY + mailbox management
tag, out = m.cmd('CREATE "Work/2024"')
check(tag.encode() + b" OK" in out, "CREATE Work/2024")
tag, out = m.cmd('CREATE "Work/2024"')
check(tag.encode() + b" NO" in out, "CREATE duplicate refused")
tag, out = m.cmd('CREATE "../evil"')
check(tag.encode() + b" NO" in out, "CREATE path traversal refused")
tag, out = m.cmd('CREATE "bad name"')
check(tag.encode() + b" NO" in out, "CREATE invalid name refused")
tag, out = m.cmd('CREATE "INBOX"')
check(tag.encode() + b" NO" in out, "CREATE INBOX refused")
tag, out = m.cmd('LIST "" "*"')
check(b'"Work/2024"' in out, "LIST all includes Work/2024")
tag, out = m.cmd('LIST "" "Work/%"')
check(b'"Work/2024"' in out and b'"INBOX"' not in out, "LIST with % wildcard")
tag, out = m.cmd('LIST "" "NoSuch*"')
check(tag.encode() + b" OK" in out and b"* LIST" not in out, "LIST no match")
tag, out = m.cmd('LSUB "" "*"')
check(b"* LSUB" in out and b'"INBOX"' in out, "LSUB")

append_body = "Subject: archived\r\nFrom: bob@example.test\r\n\r\narchived needle body\r\n"
tag, out = m.append("Work/2024", "(\\Seen \\Flagged)", append_body)
check(tag.encode() + b" OK" in out, "APPEND to Work/2024")
tag, out = m.append("NoSuchBox", "()", "Subject: x\r\n\r\nx\r\n")
check(b"NO" in out and b"TRYCREATE" in out, "APPEND to missing mailbox refused")
tag, out = m.append("Work/2024", "()", "Subject: big\r\n\r\nx\r\n", nonsync=False)
check(tag.encode() + b" OK" in out, "APPEND second message")
# oversized literal (no data sent; server refuses up front)
m.n += 1
tag = "A%d" % m.n
m.send(f"{tag} APPEND \"Work/2024\" {{99999999}}")
line = m.f.readline()
check(b"NO" in line, "APPEND oversized literal refused")

tag, out = m.cmd('SELECT "Work/2024"')
check(b"2 EXISTS" in out, "SELECT Work/2024 has 2 messages")
tag, out = m.cmd("FETCH 1 (FLAGS BODY.PEEK[])")
check(b"\\Seen" in out and b"\\Flagged" in out and b"archived needle body" in out, "APPENDed flags and body preserved")
tag, out = m.cmd("FETCH 2 (FLAGS)")
check(b"\\Seen" not in out, "second APPEND starts unseen")
tag, out = m.cmd('COPY 1 "INBOX"')
check(tag.encode() + b" OK" in out, "COPY to INBOX")
tag, out = m.cmd("UID COPY 2 INBOX")
check(tag.encode() + b" OK" in out, "UID COPY to INBOX")
tag, out = m.cmd('COPY 1 "Missing"')
check(b"NO" in out and b"TRYCREATE" in out, "COPY to missing mailbox refused")
tag, out = m.cmd("EXPUNGE")
check(tag.encode() + b" OK" in out and b"* 1 EXPUNGE" not in out, "EXPUNGE with nothing deleted")
tag, out = m.cmd("STORE 1 +FLAGS (\\Deleted)")
check(b"\\Deleted" in out, "mark deleted")
tag, out = m.cmd("EXPUNGE")
check(b"* 1 EXPUNGE" in out and b"1 EXISTS" in out or b"* 1 EXPUNGE" in out, "EXPUNGE removes deleted message")
tag, out = m.cmd("FETCH 1:* UID")
check(b"archived" not in out, "fetched headers only")
tag, out = m.cmd("STORE 1 +FLAGS (\\Deleted)")
tag, out = m.cmd("CLOSE")
check(b"* 1 EXPUNGE" in out or (tag.encode() + b" OK" in out and b"EXPUNGE" in out), "CLOSE expunges silently and deselects")
tag, out = m.cmd("FETCH 1 FLAGS")
check(b"BAD" in out, "FETCH after CLOSE rejected")

tag, out = m.cmd('RENAME "Work/2024" "Personal"')
check(tag.encode() + b" OK" in out, "RENAME Work/2024 -> Personal")
tag, out = m.cmd('SELECT "Personal"')
check(b"0 EXISTS" in out, "renamed mailbox exists and is empty")
tag, out = m.cmd('SELECT "Work/2024"')
check(b"NO" in out, "old mailbox gone after rename")
tag, out = m.cmd('DELETE "Personal"')
check(tag.encode() + b" OK" in out, "DELETE Personal")
tag, out = m.cmd('DELETE "INBOX"')
check(tag.encode() + b" NO" in out, "DELETE INBOX refused")
tag, out = m.cmd('DELETE "NoSuch"')
check(tag.encode() + b" NO" in out, "DELETE missing refused")
tag, out = m.cmd('RENAME "INBOX" "Other"')
check(tag.encode() + b" NO" in out, "RENAME INBOX refused")
tag, out = m.cmd('SELECT "Missing"')
check(tag.encode() + b" NO" in out, "SELECT missing refused")

# EXAMINE read-only
tag, out = m.cmd("EXAMINE INBOX")
check(b"[READ-ONLY]" in out, "EXAMINE is read-only")
tag, out = m.cmd("STORE 1 +FLAGS (\\Flagged)")
check(b"NO" in out, "STORE in EXAMINE rejected")
tag, out = m.cmd("EXPUNGE")
check(b"NO" in out, "EXPUNGE in EXAMINE rejected")
tag, out = m.cmd("SELECT INBOX")
n_after = int(re.search(rb"\* (\d+) EXISTS", out).group(1))
check(n_after == exists + 2, "INBOX received 2 copied messages (got %d)" % n_after)
tag, out = m.cmd("FETCH %d (BODY.PEEK[HEADER.FIELDS (SUBJECT)])" % (n_after - 1))
check(b"archived" in out, "first copied message present in INBOX")
tag, out = m.cmd("FETCH %d (BODY.PEEK[HEADER.FIELDS (SUBJECT)])" % n_after)
check(b"Subject: big" in out, "second copied message present in INBOX")
tag, out = m.cmd("STORE 1 +FLAGS (\\Deleted)")
tag, out = m.cmd("EXPUNGE")
check(b"EXPUNGE" in out, "EXPUNGE in INBOX")
tag, out = m.cmd("SEARCH UID 2:3")
check(b"SEARCH" in out, "SEARCH UID range")
tag, out = m.cmd("LOGOUT")
check(b"* BYE" in out and tag.encode() + b" OK" in out, "LOGOUT")
m.close()

# ---------------- IMAP AUTHENTICATE / LITERAL+ / syntax errors ----------------
m2 = IMAP()
m2.greeting()
tag, out = m2.starttls()
check(tag.encode() + b" OK" in out, "IMAP STARTTLS OK")
tag, out = m2.cmd("CAPABILITY")
check(b"STARTTLS" not in out, "STARTTLS not advertised inside TLS")
tag, out = m2.cmd("STARTTLS")
check(b"BAD" in out, "STARTTLS twice is BAD")
m2.close()

m3 = IMAP()
m3.greeting()
b64 = base64.b64encode(b"\0alice\0secret").decode()
tag, out = m3.cmd("AUTHENTICATE PLAIN " + b64)
check(tag.encode() + b" OK" in out, "AUTHENTICATE PLAIN with initial response")
tag, out = m3.cmd('SELECT "INBOX"')
check(b"EXISTS" in out, "SELECT after AUTHENTICATE")
tag, out = m3.append("INBOX", "()", "Subject: literal plus\r\n\r\nplus body\r\n", nonsync=True)
check(tag.encode() + b" OK" in out, "APPEND with non-synchronizing literal {n+}")
tag, out = m3.cmd("SEARCH SUBJECT \"literal plus\"")
check(b"SEARCH" in out and b"SEARCH\r\n" not in out.split(b"\r\n")[0] + b"\r\n", "APPENDed literal+ message searchable")
tag, out = m3.cmd("STORE 1 +FLAGS (\\Deleted)")
tag, out = m3.cmd("EXPUNGE")
check(tag.encode() + b" OK" in out, "cleanup in literal+ mailbox")
m3.send('A99 LOGIN "alice secret\r\n')
check(b"* BAD" in m3.read_until_tag("*"), "unterminated quote rejected")
m3.close()

m4 = IMAP()
m4.greeting()
m4.n += 1
tag = "A%d" % m4.n
m4.send(f"{tag} AUTHENTICATE PLAIN")
line = m4.f.readline()
check(line.startswith(b"+"), "AUTHENTICATE PLAIN continuation prompt")
m4.send(b64)
out = m4.read_until_tag(tag)
check(tag.encode() + b" OK" in out, "AUTHENTICATE PLAIN continuation success")
m4.close()

m5 = IMAP()
m5.greeting()
m5.send("A1 AUTHENTICATE CRAM-MD5\r\n")
out = m5.read_until_tag("A1")
check(b"NO" in out, "unsupported AUTHENTICATE mechanism")
m5.close()

# unknown UID command and commands in wrong state
m6 = IMAP()
m6.greeting()
tag, out = m6.cmd("UID FROB 1")
check(b"BAD" in out, "UID unknown subcommand BAD")
m6.login()
tag, out = m6.cmd("FETCH 1 FLAGS")
check(b"BAD" in out, "FETCH without SELECT BAD")
tag, out = m6.cmd("UID SEARCH ALL")
check(b"BAD" in out, "UID SEARCH without SELECT BAD")
tag, out = m6.cmd('STATUS "Missing" (MESSAGES)')
check(b"NO" in out, "STATUS missing mailbox NO")
tag, out = m6.cmd('LIST ""')
check(b"BAD" in out, "LIST missing pattern BAD")
tag, out = m6.cmd("UID")
check(b"BAD" in out, "UID without subcommand BAD")
m6.close()

# ---------------- summary ----------------
print("integration checks: %d, failures: %d" % (checks, failures))
sys.exit(1 if failures else 0)
