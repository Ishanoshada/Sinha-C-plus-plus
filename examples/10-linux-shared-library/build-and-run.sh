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
OUT="$OUTDIR/sinha-linux-shared-example"

case "$(uname -s)" in
    Linux*|Darwin*) ;;
    *) echo "This example targets Linux/macOS; on Windows use the DLL examples (05, 06, 07)." >&2; exit 1 ;;
esac

if [ ! -f "$BUILD/lib/libsinha.so" ] && [ ! -f "$BUILD/lib/libsinha.dylib" ]; then
    echo "libsinha.so / libsinha.dylib not found in $BUILD/lib (build the project or set SINHA_BUILD_DIR)" >&2
    exit 1
fi

RPATH_FLAG="-Wl,-rpath,$BUILD/lib"
if [ "$(uname -s)" = "Darwin" ]; then
    RPATH_FLAG="-Wl,-rpath,$BUILD/lib"
fi

"$CXX" -std=c++17 -O2 -Wall -Wextra -I"$INCLUDE" \
    "$DIR/main.cpp" -L"$BUILD/lib" "$RPATH_FLAG" -lsinha -o "$OUT"

LD_LIBRARY_PATH="$BUILD/lib:${LD_LIBRARY_PATH:-}" DYLD_LIBRARY_PATH="$BUILD/lib:${DYLD_LIBRARY_PATH:-}" "$OUT"
