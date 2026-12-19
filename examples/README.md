# Sinha C++ Examples

Ten runnable example apps showing the main ways to use Sinha v1.2.0 from Windows, Linux, and WebAssembly:

| # | Example | Interface / target | Entry points |
| --- | --- | --- | --- |
| 01 | [Hash, MAC, check code](01-cli-hash-mac/) | CLI (`sinha.exe` / `sinha`) | `run.ps1`, `run.sh` |
| 02 | [Encrypt & decrypt files](02-cli-encrypt-decrypt/) | CLI (`sinha.exe` / `sinha`) | `run.ps1`, `run.sh` |
| 03 | [RSA keys, encryption, signatures](03-cli-rsa/) | CLI (`sinha.exe` / `sinha`) | `run.ps1`, `run.sh` |
| 04 | [Sinhala-JWT sign & encrypt](04-cli-jwt/) | CLI (`sinha.exe` / `sinha`) | `run.ps1`, `run.sh` |
| 05 | [C++17 API demo](05-cpp-api/) | C++ library (`sinha.dll` / `libsinha.so` / `libsinha.a`) | `main.cpp`, build scripts |
| 06 | [C ABI demo](06-c-api/) | Stable C ABI (`sinha_api.h`, DLL/SO) | `main.c`, build scripts |
| 07 | [Windows runtime DLL loader](07-windows-dll-loader/) | Windows `sinha.dll` via `LoadLibrary` | `main.cpp`, `build-and-run.ps1`, `build-and-run.sh` |
| 08 | [Browser WebAssembly app](08-web-browser/) | WebAssembly (`sinha_web.js` + `sinha_web.wasm`) | `index.html`, `app.js`, serve scripts |
| 09 | [Node.js WebAssembly CLI](09-node-wasm-cli/) | WebAssembly via Node.js | `sinha-wasm-cli.js` |
| 10 | [Linux shared-library app](10-linux-shared-library/) | Linux `libsinha.so` | `main.cpp`, `build-and-run.sh` |

## Before you run

Build the native project first (from the repository root):

```bash
cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Release -DSINHA_BUILD_STATIC=ON
cmake --build build -j
```

On Windows, use the MSYS2 UCRT64 or MINGW32 environment as described in the main `README.md`.

For the WebAssembly examples, build `sinha_web.js` / `sinha_web.wasm` with Emscripten, or extract the released `sinha-1.2.0-web-wasm.zip` into a directory and point the scripts at it:

```bash
emcmake cmake -S . -B build-web -G Ninja -DCMAKE_BUILD_TYPE=Release \
  -DSINHA_BUILD_WEB=ON -DSINHA_BUILD_SHARED=OFF \
  -DSINHA_BUILD_TESTS=OFF -DSINHA_BUILD_BENCHMARKS=OFF -DSINHA_BUILD_TOOLS=OFF
cmake --build build-web -j 2
```

Examples use `SINHA_BIN`, `SINHA_BUILD_DIR`, `SINHA_INCLUDE_DIR`, `SINHA_WEB_DIR`, or `SINHA_WASM_DIR` environment variables when you want to override the default `build/` locations.

If you extracted the release `sinha-<version>-examples.zip` separately, point the native examples at an extracted full platform package (or DLL/SO package), whose top level contains `include/`, `lib/`, and `bin/`:

```powershell
$env:SINHA_BUILD_DIR = "C:\path\to\sinha-1.2.0-windows-x64"
.\05-cpp-api\build-and-run.ps1
```

```bash
SINHA_BUILD_DIR=/path/to/sinha-1.2.0-linux-x64 ./10-linux-shared-library/build-and-run.sh
```

> **Experimental:** Sinha has not received independent cryptanalysis. Do not use these examples to protect real secrets; use vetted cryptographic libraries for production security.
