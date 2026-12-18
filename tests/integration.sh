#!/usr/bin/env bash
# End-to-end test: runs a real mailvault server (SMTP + IMAP + STARTTLS + relay)
# and drives it from Python.
set -u
BIN="${1:-./mailvault}"
if [ ! -x "$BIN" ]; then
    echo "usage: $0 ./mailvault" >&2
    exit 2
fi
TMP="$(mktemp -d /tmp/mailvault-it-XXXXXX)"
PORTFILE="$TMP/ports"
python3 - "$PORTFILE" <<'EOF'
import socket, sys
ports = []
socks = []
for _ in range(3):
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    ports.append(s.getsockname()[1])
    socks.append(s)
open(sys.argv[1], "w").write(" ".join(map(str, ports)))
for s in socks:
    s.close()
EOF
read -r SMTP IMAP RELAY < "$PORTFILE"
DATA="$TMP/data"
CERT="$TMP/cert.pem"
KEY="$TMP/key.pem"
openssl req -x509 -newkey rsa:2048 -nodes -keyout "$KEY" -out "$CERT" -days 2 \
    -subj "/CN=localhost" >/dev/null 2>&1 || { echo "openssl failed to create cert" >&2; exit 2; }

"$BIN" serve --host 127.0.0.1 --smtp "$SMTP" --imap "$IMAP" --data "$DATA" \
    --domain example.test --relay "127.0.0.1:$RELAY" --cert "$CERT" --key "$KEY" \
    >"$TMP/server.log" 2>&1 &
SRV=$!
cleanup() {
    kill "$SRV" 2>/dev/null
    wait "$SRV" 2>/dev/null
    rm -rf "$TMP"
}
trap cleanup EXIT
ok=0
for _ in $(seq 1 100); do
    if grep -q "imap listening" "$TMP/server.log" 2>/dev/null; then ok=1; break; fi
    if ! kill -0 "$SRV" 2>/dev/null; then break; fi
    sleep 0.05
done
if [ "$ok" != 1 ]; then
    echo "server failed to start:" >&2
    cat "$TMP/server.log" >&2
    exit 1
fi

python3 tests/integration.py "$BIN" "$SMTP" "$IMAP" "$DATA" "$RELAY" >"$TMP/it.out" 2>&1
RC=$?
cat "$TMP/it.out"
if [ "$RC" != 0 ]; then
    echo "--- server log ---" >&2
    cat "$TMP/server.log" >&2
    exit 1
fi
echo "integration passed"
