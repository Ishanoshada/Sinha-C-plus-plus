#!/usr/bin/env bash
set -euo pipefail
DIR=$(cd "$(dirname "$0")" && pwd)
ROOT=$(cd "$DIR/../.." && pwd)
BUILD="${SINHA_BUILD_DIR:-$ROOT/build}"
CXX="${CXX:-g++}"
OUTDIR="$DIR/.build"
mkdir -p "$OUTDIR"
OUT="$OUTDIR/sinha-dll-loader"
DLL="$BUILD/bin/sinha.dll"

case "$(uname -s)" in
    MINGW*|MSYS*|CYGWIN*) ;;
    *) echo "This example is Windows-only; run it from MSYS2 or PowerShell." >&2; exit 1 ;;
esac

if [ ! -f "$DLL" ]; then
    echo "sinha.dll not found at $DLL (build the project or set SINHA_BUILD_DIR)" >&2
    exit 1
fi

"$CXX" -std=c++17 -O2 -Wall -Wextra "$DIR/main.cpp" -o "$OUT"
if [ -f "${OUT}.exe" ]; then OUT="${OUT}.exe"; fi
if [ -f "$DLL" ] && command -v cygpath >/dev/null 2>&1; then
    DLL=$(cygpath -w "$DLL")
fi
"$OUT" "$DLL"
