#!/usr/bin/env python3
"""Real benchmark for mailvault: SMTP delivery, IMAP APPEND, IMAP FETCH and SEARCH."""
import base64
import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import time

BIN = sys.argv[1] if len(sys.argv) > 1 else "./mailvault"


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


TMP = tempfile.mkdtemp(prefix="mailvault-bench-")
SMTP_PORT, IMAP_PORT = free_port(), free_port()
DATA = os.path.join(TMP, "data")
subprocess.run([BIN, "users", "add", DATA, "bench", "benchpass"], check=True, capture_output=True)
srv = subprocess.Popen(
    [BIN, "serve", "--host", "127.0.0.1", "--smtp", str(SMTP_PORT), "--imap", str(IMAP_PORT),
     "--data", DATA, "--domain", "bench.test"],
    stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
try:
    for _ in range(100):
        line = srv.stdout.readline()
        if "imap listening" in line:
            break
    else:
        raise SystemExit("server did not start")

    class SMTP:
        def __init__(self):
            self.sock = socket.create_connection(("127.0.0.1", SMTP_PORT))
            self.f = self.sock.makefile("rb")
            self.read()

        def read(self):
            while True:
                line = self.f.readline()
                if len(line) < 4 or line[3:4] != b"-":
                    return int(line[:3])

        def cmd(self, text):
            self.sock.sendall(text.encode() + b"\r\n")
            return self.read()

    smtp = SMTP()
    smtp.cmd("EHLO bench.test")
    smtp.cmd("AUTH PLAIN " + base64.b64encode(b"\0bench\0benchpass").decode())
    body = (b"From: bench@bench.test\r\n\r\n"
            b"Hello benchmark, this is a representative body line with some words.\r\n" * 4)
    N_SMTP = 300
    t0 = time.perf_counter()
    for i in range(N_SMTP):
        smtp.cmd("MAIL FROM:<bench@bench.test>")
        smtp.cmd("RCPT TO:<bench@bench.test>")
        smtp.cmd("DATA")
        smtp.sock.sendall(b"Subject: bench message " + str(i).encode() + b"\r\n" + body + b".\r\n")
        smtp.read()
        smtp.cmd("RSET")
    t_smtp = time.perf_counter() - t0
    smtp.cmd("QUIT")
    print("smtp_delivery: %d messages in %.3fs -> %.0f msg/s" % (N_SMTP, t_smtp, N_SMTP / t_smtp))

    class IMAP:
        def __init__(self):
            self.sock = socket.create_connection(("127.0.0.1", IMAP_PORT))
            self.f = self.sock.makefile("rb")
            self.f.readline()
            self.n = 0

        def read_tagged(self, tag):
            data = b""
            while True:
                line = self.f.readline()
                data += line
                m = re.search(rb"\{(\d+)\}\r\n$", line)
                if m:
                    data += self.f.read(int(m.group(1)))
                    continue
                if line.startswith(tag + b" "):
                    return data

        def cmd(self, text):
            self.n += 1
            tag = ("B%d" % self.n).encode()
            self.sock.sendall(tag + b" " + text.encode() + b"\r\n")
            return self.read_tagged(tag)

    im = IMAP()
    im.cmd("LOGIN bench benchpass")
    inbox = im.cmd("SELECT INBOX")
    n_exists = int(re.search(rb"(\d+) EXISTS", inbox).group(1))
    print("inbox_messages: %d" % n_exists)

    # FETCH full body for all messages, 5 rounds.
    t0 = time.perf_counter()
    rounds = 5
    total = 0
    for _ in range(rounds):
        out = im.cmd("FETCH 1:* (BODY.PEEK[] RFC822.SIZE)")
        total += n_exists
    t_fetch = time.perf_counter() - t0
    print("imap_fetch_body: %d messages in %.3fs -> %.0f msg/s (%.1f MiB/s)" %
          (total, t_fetch, total / t_fetch, len(out) * rounds / t_fetch / (1024 * 1024)))

    # SEARCH ALL x 20
    t0 = time.perf_counter()
    for _ in range(20):
        im.cmd("SEARCH ALL")
    t_search = time.perf_counter() - t0
    print("imap_search_all: 20 searches over %d messages in %.3fs -> %.0f searches/s" %
          (n_exists, t_search, 20 / t_search))

    # FETCH headers only x 20
    t0 = time.perf_counter()
    for _ in range(20):
        im.cmd("FETCH 1:* (FLAGS UID RFC822.SIZE)")
    t_meta = time.perf_counter() - t0
    print("imap_fetch_flags: 20 x %d messages in %.3fs -> %.0f msgs/s" %
          (n_exists, t_meta, 20 * n_exists / t_meta))

    # APPEND into a new mailbox
    im.cmd('CREATE "BenchBox"')
    msg = b"Subject: appended %d\r\n\r\nappended body line\r\n"
    N_APP = 200
    t0 = time.perf_counter()
    for i in range(N_APP):
        data = msg % i
        im.n += 1
        tag = ("B%d" % im.n).encode()
        im.sock.sendall(tag + b' APPEND "BenchBox" {' + str(len(data)).encode() + b"}\r\n")
        plus = im.f.readline()
        assert plus.startswith(b"+"), plus
        im.sock.sendall(data + b"\r\n")
        im.read_tagged(tag)
    t_append = time.perf_counter() - t0
    print("imap_append: %d messages in %.3fs -> %.0f msg/s" % (N_APP, t_append, N_APP / t_append))
finally:
    srv.terminate()
    try:
        srv.wait(timeout=3)
    except subprocess.TimeoutExpired:
        srv.kill()
    shutil.rmtree(TMP, ignore_errors=True)
