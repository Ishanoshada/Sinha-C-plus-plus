#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
ROOT=$(cd ../.. && pwd)
SINHA_BIN="${SINHA_BIN:-$ROOT/build/bin/sinha}"
if [ ! -x "$SINHA_BIN" ] && [ -f "${SINHA_BIN}.exe" ]; then
    SINHA_BIN="${SINHA_BIN}.exe"
fi
if [ ! -x "$SINHA_BIN" ]; then
    echo "sinha binary not found at $SINHA_BIN (build the project or set SINHA_BIN)" >&2
    exit 1
fi

TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT

echo "== generate key =="
"$SINHA_BIN" keygen > "$TMP/demo.key"
"$SINHA_BIN" keygen > "$TMP/wrong.key"

printf 'Sinha authenticated encryption from the CLI\n' > "$TMP/plain.txt"

echo "== encrypt file with key file =="
"$SINHA_BIN" encrypt --key-file "$TMP/demo.key" --file "$TMP/plain.txt" --out "$TMP/cipher.sinha"
head -c 80 "$TMP/cipher.sinha"
echo "..."

echo "== decrypt file =="
"$SINHA_BIN" decrypt --key-file "$TMP/demo.key" --file "$TMP/cipher.sinha" --out "$TMP/plain.out"
cmp "$TMP/plain.txt" "$TMP/plain.out"
echo "Decrypted file matches original."

echo "== wrong key must be rejected =="
if "$SINHA_BIN" decrypt --key-file "$TMP/wrong.key" --file "$TMP/cipher.sinha" >/dev/null 2>&1; then
    echo "ERROR: wrong key was accepted" >&2
    exit 1
fi
echo "Wrong key rejected."

echo "== password mode via environment variable =="
export SINHA_PW='Correct-Horse-Battery-Staple-2026!'
"$SINHA_BIN" encrypt --password-env SINHA_PW "password mode message" --out "$TMP/pw.sinha"
PLAIN=$("$SINHA_BIN" decrypt --password-env SINHA_PW --file "$TMP/pw.sinha")
if [ "$PLAIN" != "password mode message" ]; then
    echo "ERROR: password decrypt mismatch: $PLAIN" >&2
    exit 1
fi
echo "Password mode OK: $PLAIN"

echo "OK: CLI encrypt/decrypt example completed"
