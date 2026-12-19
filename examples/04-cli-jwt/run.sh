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
KEY="$TMP/jwt.key"

echo "== generate Sinhala-JWT key =="
"$SINHA_BIN" jwt keygen --out "$KEY"
echo "== key info (safe public fingerprint only) =="
"$SINHA_BIN" jwt keyinfo --key-file "$KEY" --quiet

echo "== sign claims =="
TOKEN=$("$SINHA_BIN" jwt sign --key-file "$KEY" \
    --claims '{"role":"admin","scope":"read:reports"}' \
    --sub alice --iss example-issuer --aud demo-app --exp 1h --ascii --quiet)
echo "${TOKEN:0:80}..."

echo "== verify token and print claims =="
"$SINHA_BIN" jwt verify --key-file "$KEY" --iss example-issuer --aud demo-app --claims-only "$TOKEN"

echo "== encrypted token =="
ENC=$("$SINHA_BIN" jwt encrypt --key-file "$KEY" \
    --claims '{"secret":"top-secret","purpose":"demo"}' --exp 10m --ascii --quiet)
echo "${ENC:0:80}..."
"$SINHA_BIN" jwt decrypt --key-file "$KEY" --claims-only "$ENC"

echo "OK: CLI JWT example completed"
