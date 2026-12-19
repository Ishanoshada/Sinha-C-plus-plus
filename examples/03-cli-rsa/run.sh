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
export SINHA_PW='Correct-Horse-Battery-Staple-2026!'

echo "== generate 2048-bit RSA keypair (private key sealed with password) =="
"$SINHA_BIN" rsa keygen --bits 2048 --pub-out "$TMP/pub.key" --priv-out "$TMP/priv.key" --password-env SINHA_PW

echo "== public key fingerprint =="
"$SINHA_BIN" rsa fingerprint --pub "$TMP/pub.key"

echo "== RSA-OAEP hybrid encrypt =="
MSG='pay 900 LKR to Alice'
"$SINHA_BIN" rsa encrypt --pub "$TMP/pub.key" --out "$TMP/message.rsa" "$MSG"
"$SINHA_BIN" rsa decrypt --priv "$TMP/priv.key" --password-env SINHA_PW --file "$TMP/message.rsa" --out "$TMP/message.txt"
if [ "$(cat "$TMP/message.txt")" != "$MSG" ]; then
    echo "ERROR: RSA decrypt mismatch" >&2
    exit 1
fi
echo "RSA decrypted: $(cat "$TMP/message.txt")"

echo "== RSA-PSS sign =="
"$SINHA_BIN" rsa sign --priv "$TMP/priv.key" --password-env SINHA_PW --out "$TMP/message.sig" "$MSG"
if [ "$("$SINHA_BIN" rsa verify --pub "$TMP/pub.key" --sig "$TMP/message.sig" "$MSG")" != "True" ]; then
    echo "ERROR: RSA signature verification failed" >&2
    exit 1
fi
echo "RSA signature verified."

echo "OK: CLI RSA example completed"
