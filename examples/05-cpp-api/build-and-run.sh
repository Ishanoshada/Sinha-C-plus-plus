#!/usr/bin/env bash
set -euo pipefail
DIR=$(cd "$(dirname "$0")" && pwd)
ROOT=$(cd "$DIR/../.." && pwd)
BUILD="${SINHA_BUILD_DIR:-$ROOT/build}"
INCLUDE="${SINHA_INCLUDE_DIR:-$ROOT/include}"
if [ ! -f "$INCLUDE/sinha/sinha.hpp" ] && [ -f "$BUILD/include/sinha/sinha.hpp" ]; then
    INCLUDE="$BUILD/include"
fi
CXX="${CXX:-g++}"
OUTDIR="$DIR/.build"
mkdir -p "$OUTDIR"
OUT="$OUTDIR/sinha-cpp-example"

if [ ! -f "$BUILD/lib/libsinha.so" ] && [ ! -f "$BUILD/lib/libsinha.dll.a" ] && [ ! -f "$BUILD/lib/libsinha.a" ]; then
    echo "Sinha library not found in $BUILD/lib (build the project or set SINHA_BUILD_DIR)" >&2
    exit 1
fi

"$CXX" -std=c++17 -O2 -Wall -Wextra -I"$INCLUDE" \
    "$DIR/main.cpp" -L"$BUILD/lib" -lsinha -o "$OUT"

if [ -f "${OUT}.exe" ]; then OUT="${OUT}.exe"; fi
PATH="$BUILD/bin:$PATH" LD_LIBRARY_PATH="$BUILD/lib:${LD_LIBRARY_PATH:-}" "$OUT"
