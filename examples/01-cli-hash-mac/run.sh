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

echo "== version =="
"$SINHA_BIN" --version

echo "== sponge hash =="
HASH=$("$SINHA_BIN" hash "hello from Sinha")
echo "$HASH"

echo "== hash-verify =="
"$SINHA_BIN" hash-verify "$HASH" "hello from Sinha"

echo "== keyed MAC =="
TAG=$("$SINHA_BIN" mac "secret-key" "authenticated message")
echo "$TAG"
"$SINHA_BIN" mac-verify "secret-key" "$TAG" "authenticated message"

echo "== GF(2^6) check code over the Sinhala hash text =="
CHECKED=$("$SINHA_BIN" check encode "$HASH")
echo "$CHECKED"
"$SINHA_BIN" check verify "$CHECKED"

echo "== fingerprint =="
"$SINHA_BIN" fingerprint "hello from Sinha"

echo "OK: CLI hash/MAC/check example completed"
