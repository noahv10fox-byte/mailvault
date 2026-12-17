# mailvault

A small SMTP and IMAP mail server in C.

## Features

- SMTP submission with AUTH
- IMAP mailbox access
- TLS via OpenSSL
- On-disk maildir storage

## Build

```
make
```

## Test

```
python3 tests/test_smtp.py
```

## Limits

- Single-node, no clustering
- Minimal IMAP command set
- TLS configuration is basic

## Showcase

```
$ python3 tests/test_smtp.py
SMTP test passed
```
