# mailvault

A small SMTP submission server and IMAP4rev1 mailbox server in C11, with an
on-disk maildir store, a persistent outbound queue and real TLS (STARTTLS) via
OpenSSL.

## Features

- **SMTP** (`serve --smtp PORT`): EHLO/HELO, STARTTLS, AUTH PLAIN and AUTH LOGIN,
  MAIL FROM (including null sender and `SIZE=`), RCPT TO with local user
  validation, DATA with dot-unstuffing, RSET, NOOP, VRFY, HELP, QUIT. Adds
  `Received`, `From`, `To`, `Date` and `Message-ID` headers when missing.
  Limits: 10 MiB per message, 50 recipients per transaction, 3 failed logins.
- **IMAP4rev1** (`serve --imap PORT`): `CAPABILITY`, `NOOP`, `LOGOUT`, `STARTTLS`,
  `LOGIN`, `AUTHENTICATE PLAIN` (with or without initial response),
  `SELECT`/`EXAMINE`, `CREATE`, `DELETE`, `RENAME`, `LIST`/`LSUB` (with `*` and
  `%` wildcards), `STATUS`, `APPEND` (synchronizing and `{n+}` non-synchronizing
  literals), `UNSELECT`, `CHECK`, `FETCH` (`ALL`, `FAST`, `FULL`, `UID`,
  `FLAGS`, `INTERNALDATE`, `RFC822.SIZE`, `ENVELOPE`, `BODY`, `BODY[...]`,
  `BODY.PEEK[...]`, `RFC822`, `RFC822.HEADER`, `RFC822.TEXT`,
  `BODY[HEADER.FIELDS (...)]`, `BODY[HEADER.FIELDS.NOT (...)]`),
  `STORE`/`+FLAGS`/`-FLAGS` (with `.SILENT`), `COPY`, `SEARCH` (`ALL`, `SEEN`,
  `UNSEEN`, `FLAGGED`, `UNFLAGGED`, `ANSWERED`, `DELETED`, `DRAFT`, `NEW`,
  `RECENT`, `OLD`, `FROM`, `TO`, `CC`, `BCC`, `SUBJECT`, `HEADER`, `TEXT`,
  `BODY`, `UID`, `NOT`, `OR`, grouped criteria), `EXPUNGE`, `CLOSE`, and `UID`
  variants of `FETCH`, `STORE`, `COPY` and `SEARCH`.
- **Storage**: per-user maildir (`Maildir`, `Maildir.<box>`) with `cur/`, `new/`,
  `tmp/`, persistent `UIDVALIDITY`/`UIDNEXT` and standard maildir flags
  (`D`,`F`,`R`,`S`,`T`). Mailbox names are validated: no absolute paths, no
  `..`, no dots inside components, at most 4 levels, `/` separator.
- **Outbound queue**: every remote recipient is written to `queue/<id>.eml`
  with envelope, attempt count and size. A background flush (and
  `mailvault queue flush`) retries deliveries with exponential backoff
  (2, 4, 8 ... seconds). Entries that fail 8 times go to `queue/failed/`;
  corrupt or size-mismatched entries go to `queue/corrupt/` and never stop the
  queue. Relaying uses a small built-in SMTP client.
- **TLS**: STARTTLS on both SMTP and IMAP when `--cert` and `--key` are given.
  Builds against OpenSSL 3 headers when present, otherwise uses the stable
  OpenSSL 3 ABI prototypes, so it also compiles on systems that only ship
  `libssl.so.3`/`libcrypto.so.3`.
- **Users**: `users.txt` stores salted SHA-256 password hashes
  (`user:salt:hash`), written atomically. Password comparison is
  constant-time.

## Layout

```
include/mailvault.h     public types, constants, store/queue/util API
src/mv_internal.h       internal shared declarations
src/util.c              buffers, SHA-256, base64, addresses, headers, users
src/tls.h, src/tls.c    OpenSSL binding and connection helpers (fd or SSL*)
src/store.c             maildir mailboxes, message listing, flags, delivery
src/queue.c             on-disk queue, parser, SMTP relay client, flush
src/smtp.c              SMTP session state machine
src/imap.c              IMAP4rev1 tokenizer, session loop and mailbox commands
src/imap_internal.h     shared IMAP session/token types
src/imap_fetch.c        FETCH items, envelopes, body sections, flag helpers
src/imap_search.c       SEARCH criteria evaluation
src/server.c            listeners, fork-per-connection loop, background flush
src/main.c              CLI (serve, users, queue, version)
tests/test_mailvault.c  179 unit checks
tests/test_fuzz.c       randomized parser fuzzing (b64, address, header, queue)
tests/integration.sh    starts a real server and runs tests/integration.py
tests/integration.py    231 end-to-end checks over SMTP, IMAP, STARTTLS, relay
tests/bench.py          reproducible benchmark script
```

## Build and test

Requires a C11 compiler, `libssl.so.3`/`libcrypto.so.3`, Python 3 and the
`openssl` CLI (only for generating the test certificate).

```
make                 # builds ./mailvault
make test            # unit tests + real server integration tests
make ASAN=1 test fuzz  # AddressSanitizer + UBSan run + 400 fuzz iterations
make bench           # benchmark against a live server
```

## Usage

```
make
./mailvault users add ./mail-data alice secret
./mailvault serve --host 127.0.0.1 --smtp 2525 --imap 2143 \
    --data ./mail-data --domain example.test \
    --relay 127.0.0.1:25 \
    --cert cert.pem --key key.pem
```

CLI helpers:

```
./mailvault users check ./mail-data alice secret
./mailvault queue list ./mail-data
./mailvault queue flush ./mail-data --relay 127.0.0.1:25
./mailvault version
```

## Showcase

The integration test drives a live server (`tests/integration.py`), including a
self-signed certificate, STARTTLS upgrades, AUTH LOGIN/PLAIN, a fake SMTP relay
that goes down and comes back, corrupt queue files and IMAP mailbox operations:

```
$ make test
./build/test_mailvault
mailvault unit tests: 179 checks, 0 failures
./tests/integration.sh ./mailvault
integration checks: 231, failures: 0
integration passed

$ make ASAN=1 test fuzz
mailvault unit tests: 179 checks, 0 failures
integration checks: 231, failures: 0
integration passed
mailvault fuzz passed: 400 iterations (b64=65 addr=260 names=36 queue=387)
```

Small manual SMTP + IMAP session:

```
$ ./mailvault serve --host 127.0.0.1 --smtp 2525 --imap 2143 --data ./mail-data --domain example.test &
$ printf 'EHLO client\r\nAUTH PLAIN AGVsaWNlAHNlY3JldA==\r\nMAIL FROM:<alice@example.test>\r\nRCPT TO:<alice@example.test>\r\nDATA\r\nSubject: hi\r\n\r\nhello\r\n.\r\nQUIT\r\n' | nc 127.0.0.1 2525
220 example.test ESMTP mailvault 0.2.0 ready
250-example.test Hello client
...
235 2.7.0 Authentication successful
250 2.1.0 Sender OK
250 2.1.5 Recipient OK
354 End data with <CR><LF>.<CR><LF>
250 2.0.0 OK id=...
221 2.0.0 Bye
```

## Benchmark

Measured with `make bench` (`tests/bench.py`) on 2 vCPU, gcc 13.3 `-O2`, local
loopback, 300 SMTP messages (~330 B each), then 300 messages in INBOX:

```
smtp_delivery: 300 messages in 0.207s -> 1450 msg/s
imap_fetch_body: 1500 messages in 0.102s -> 14688 msg/s (9.3 MiB/s)
imap_search_all: 20 searches over 300 messages in 0.888s -> 23 searches/s
imap_fetch_flags: 20 x 300 messages in 0.840s -> 7141 msgs/s
imap_append: 200 messages in 0.159s -> 1256 msg/s
```

`SEARCH` is the slow path: each search re-reads message files from disk and
matches criteria linearly. The numbers above are for a warm page cache.

## Limits

- Single node, fork per connection, no shared index cache: `SEARCH` over large
  mailboxes is linear and reads every message file.
- No IDLE, CONDSTORE/QRESYNC, ESEARCH, server-side SORT/THREAD, SIEVE, quota,
  subscriptions persistence (`LSUB` lists existing mailboxes), or mailbox
  hierarchy creation on `CREATE "a/b"`.
- No implicit TLS (SMTPS/IMAPS) ports; TLS is STARTTLS only. Certificates are
  not hot-reloaded. No client certificate verification.
- No DKIM/SPF/DMARC, no spam filtering, no internal message routing between
  local users (local recipients are delivered directly to their INBOX).
- `ENVELOPE` parses a simple comma-separated address list; group addresses and
  RFC 2047 encoded words are returned as-is.
- Per-session message cache is limited to 4096 messages; mailboxes hold at most
  4096 messages for FETCH/SELECT purposes (`MV_MAX_MSGS`).
- `LIST` reports `(\HasNoChildren)`; `\Noselect`/`\HasChildren` are not computed.
- No access control between users beyond per-user maildir isolation; no
  per-user quotas or admin API.
- Queue backoff is time-based on file mtime and resets only on success; there
  are no bounce (DSN) messages, failed entries stay in `queue/failed/`.
- Fuzzing is a deterministic 400-iteration in-process run over the parsers, not
  coverage-guided libFuzzer.

## License

MIT, see `LICENSE`.
