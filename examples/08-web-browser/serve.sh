#!/usr/bin/env bash
set -euo pipefail
DIR=$(cd "$(dirname "$0")" && pwd)
ROOT=$(cd "$DIR/../.." && pwd)
SRC="${SINHA_WEB_DIR:-$ROOT/build-web/web}"
PORT="${PORT:-8080}"

if [ ! -f "$SRC/sinha_web.js" ] || [ ! -f "$SRC/sinha_web.wasm" ]; then
    echo "sinha_web.js / sinha_web.wasm not found in $SRC" >&2
    echo "Build the WebAssembly target or set SINHA_WEB_DIR to an extracted release archive." >&2
    exit 1
fi

STAGE=$(mktemp -d)
trap 'rm -rf "$STAGE"' EXIT
cp "$DIR/index.html" "$DIR/app.js" "$SRC/sinha_web.js" "$SRC/sinha_web.wasm" "$STAGE/"
echo "Serving Sinha WebAssembly example at http://localhost:$PORT (Ctrl+C to stop)"
cd "$STAGE"
if command -v python3 >/dev/null 2>&1; then
    python3 -m http.server "$PORT"
else
    python -m http.server "$PORT"
fi
