# sinha (C++17)

**Sinha (`v1.2.0`)** is a self-contained C++17 port of the Python `sinha` v1.2.0 cryptographic and encoding toolkit. It implements the custom **512-bit wide-trail SPN (`SinhaPerm`)**, sponge hash/MAC/XOF, memory-hard **ROMix** KDF, duplex-sponge **AEAD**, **RSA-OAEP / RSA-PSS** with Sinhala-letter key text, and **Sinhala-JWT** tokens, encoding keys, ciphertexts, hashes, MAC tags, and tokens into the **64-letter Sinhala alphabet**.

The port matches the upstream Python wire format byte-for-byte (verified by a 190-check cross-language interoperability suite) and ships as:

- `sinha.dll` / `libsinha.so` / `libsinha.a` — C++17 library with a stable C ABI (`include/sinha_api.h`)
- `sinha` / `sinha.exe` — CLI mirroring the Python `sinha` CLI
- `sinha_bench` — benchmark executable
- `sinha_interop` + `scripts/interop.py` — Python interoperability harness
- WebAssembly demo (`web/`) — browser/Node.js build via Emscripten

> **Experimental:** Sinha has not received independent cryptanalysis. Use a vetted cryptographic library for real secrets. See [SECURITY.md](SECURITY.md).

## Downloads

Prebuilt artifacts are attached to [GitHub Releases](https://github.com/Ishanoshada/Sinha-C-plus-plus/releases/latest). Each release contains:

| Platform | Archive | Contents |
| --- | --- | --- |
| Windows 64-bit (x64) | `sinha-<version>-windows-x64.zip` | `sinha.exe`, `sinha.dll`, import + static libs, headers, MinGW runtime DLLs |
| Windows 32-bit (x86) | `sinha-<version>-windows-x86.zip` | Same layout for 32-bit Windows (`libgcc_s_dw2-1.dll`) |
| Linux 64-bit (x64) | `sinha-<version>-linux-x64.zip` | `bin/sinha`, shared/static libraries, headers, test data, docs |
| Web / WebAssembly | `sinha-<version>-web-wasm.zip` | `index.html`, `sinha_web.js`, `sinha_web.wasm`, Node smoke test, demo docs |
| Examples (all platforms) | `sinha-<version>-examples.zip` | 10 runnable apps for CLI, DLL, C ABI, `.so`, and WebAssembly |

Separate component archives are published in ZIP form as well:

| Component | Archive | Contents |
| --- | --- | --- |
| Windows DLL library (x64) | `sinha-<version>-windows-x64-dll.zip` | `sinha.dll`, import/static libraries, headers, MinGW runtime DLLs |
| Windows DLL library (x86) | `sinha-<version>-windows-x86-dll.zip` | Same for 32-bit Windows |
| Linux shared library (x64) | `sinha-<version>-linux-x64-so.zip` | `libsinha.so`, versioned `.so` files, `libsinha.a`, headers |
| Windows CLI (x64 / x86) | `sinha-<version>-windows-{x64,x86}-cli.zip` | `sinha.exe`, `sinha.dll`, MinGW runtime DLLs |
| Linux CLI (x64) | `sinha-<version>-linux-x64-cli.zip` | `bin/sinha` with its `lib/libsinha.so` runtime library |

Each archive has a matching `.sha256` file and `SHA256SUMS.txt`; release notes include direct download links, sizes, and SHA-256 digests. Linux archives include headers and libraries for linking; Windows archives include `include/` and both `libsinha.dll.a` and `libsinha.a`. The Windows archives bundle the MinGW runtime DLLs needed by the binaries.

The library is portable C++17 and can also be built for macOS, Android (NDK toolchain), BSD/POSIX systems, and embedded/RTOS environments that provide a C++17 standard library and a CSPRNG backend. The default release matrix publishes the four primary targets above.

## Features

- **Core sponge & permutation:** `SinhaPerm`, 512-bit state, domain-separated XOF.
- **Encoding:** 64-letter Sinhala alphabet, key generation/parsing, grouping, GF(2^6) error check/correction.
- **Hashing:** streaming `SinhaHash`, `sinha_hash`, `sinha_mac`, `mac_verify`, fingerprints, non-cryptographic rolling hash (`SinhaRoll`).
- **KDF:** memory-hard ROMix (`derive_key`, calibration), password entropy/passphrase/crack-time helpers.
- **Authenticated encryption:** `cipher::encrypt` / `cipher::decrypt`, `SinhaCipher`, password/key/dual modes, Padme bucketing, 128-bit tag verification in constant time.
- **RSA:** self-contained big integers with Montgomery modular exponentiation, RSA-OAEP hybrid encryption, RSA-PSS signatures, Sinhala key export/import, scrypt-sealed (`SKS1`) and ROMix-sealed private keys.
- **Sinhala-JWT:** signed (`SMAC144`/`SMAC240`) and encrypted/nested tokens, `SinhaKey` / `KeyRing` / resolver, claims validation, revocation list, issuer helpers.
- **Interfaces:** C++17 API (`include/sinha/`), stable C ABI (`include/sinha_api.h`), CLI, WebAssembly facade, Doxygen docs.
- **Hardening:** OS CSPRNG, constant-time MAC/tag checks, bounded inputs/outputs, strict JSON/JWT parsing limits, atomic/private key writes in the CLI, Windows loader hardening, and built-in known-answer self-tests.

## Build

Requirements: CMake ≥ 3.20, a C++17 compiler, a C11 compiler, and Ninja (recommended). No third-party libraries are required; Windows links the system `bcrypt` library, and POSIX systems use `getrandom`/`arc4random`/`/dev/urandom`.

### Linux / macOS

```bash
cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Release -DSINHA_BUILD_STATIC=ON
cmake --build build -j
ctest --test-dir build --output-on-failure
```

### Windows (MSYS2 UCRT64, 64-bit)

From an MSYS2 UCRT64 shell (with `mingw-w64-ucrt-x86_64-gcc`, `cmake`, and `ninja` installed):

```bash
cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Release -DSINHA_BUILD_STATIC=ON \
  -DCMAKE_CXX_COMPILER=C:/msys64/ucrt64/bin/g++.exe \
  -DCMAKE_C_COMPILER=C:/msys64/ucrt64/bin/gcc.exe
cmake --build build -j
ctest --test-dir build --output-on-failure
```

### Windows (MSYS2 MINGW32, 32-bit)

The 32-bit build uses a portable 128-bit arithmetic fallback and works with the same commands using `C:/msys64/mingw32/bin/i686-w64-mingw32-g++.exe` and `gcc.exe`:

```bash
cmake -S . -B build-win32 -G Ninja -DCMAKE_BUILD_TYPE=Release -DSINHA_BUILD_STATIC=ON \
  -DCMAKE_CXX_COMPILER=C:/msys64/mingw32/bin/i686-w64-mingw32-g++.exe \
  -DCMAKE_C_COMPILER=C:/msys64/mingw32/bin/i686-w64-mingw32-gcc.exe
cmake --build build-win32 -j
ctest --test-dir build-win32 --output-on-failure
```

CMake copies the MinGW runtime DLLs (`libstdc++-6.dll`, `libgcc_s_seh-1.dll` or `libgcc_s_dw2-1.dll`, `libwinpthread-1.dll`, `libssp-0.dll` when present) next to the executables and installs them with the binaries.

### WebAssembly (Emscripten)

```bash
emcmake cmake -S . -B build-web -G Ninja -DCMAKE_BUILD_TYPE=Release \
  -DSINHA_BUILD_WEB=ON -DSINHA_BUILD_SHARED=OFF \
  -DSINHA_BUILD_TESTS=OFF -DSINHA_BUILD_BENCHMARKS=OFF -DSINHA_BUILD_TOOLS=OFF
cmake --build build-web -j 2
node build-web/web/smoke_node.js
```

See [web/README.md](web/README.md) for serving the browser demo and using the JavaScript API.

### Documentation

```bash
mkdir -p docs/doxygen
doxygen Doxyfile        # generates docs/doxygen/html/index.html
# or, with Doxygen installed:
cmake -S . -B build -DSINHA_BUILD_DOCS=ON
cmake --build build --target docs
```

## Test, Self-Test, and Interop

```bash
ctest --test-dir build --output-on-failure
./build/bin/sinha selftest          # 90 built-in known-answer checks
./build/bin/sinha smoke             # Python-parity CLI smoke run
./build/bin/sinha_bench --quick     # quick Markdown benchmark tables

# Cross-language interop (requires the Python reference package sinha==1.2.0)
python -m pip install "Sinha==1.2.0"
PYTHONUTF8=1 python scripts/interop.py
```

`scripts/interop.py` drives `build/bin/sinha_interop` (or `$SINHA_INTEROP_BIN`) and compares primitives, encoding, KDF, AEAD, RSA, sealed keys, JWT, and issuer behavior against Python `sinha` 1.2.0 (190 checks). Use `SINHA_PYTHON_PATH=/path/to/sinha` to test against a local Python checkout.

On Windows PowerShell, use `$env:PYTHONUTF8=1` before running the Python script and add `C:\msys64\ucrt64\bin;build\bin` to `PATH` when invoking binaries directly.

## Benchmarks

`sinha_bench` mirrors the Rust benchmark suite: it measures the C++ library directly (no Python or external packages), warms up each operation, auto-scales loops, and reports median and throughput GitHub-flavoured Markdown tables for `aead`, `kdf`, `rsa`, and `jwt`.

```bash
./build/bin/sinha_bench                                  # full run, Markdown tables
./build/bin/sinha_bench --quick                          # CI smoke run (skips 1 MB)
./build/bin/sinha_bench --only jwt rsa                   # pick sections
./build/bin/sinha_bench --json benchmark_results.json > benchmark_results.md
```

On publish, `.github/workflows/release.yml` runs the full benchmark on Linux and Windows, uploads the Markdown/JSON artifacts, and embeds the tables directly in the GitHub Release notes (composed by `.github/scripts/compose_release_notes.py`).

## CLI Usage

```text
usage: sinha [-h] [--version] COMMAND ...

commands:
  keygen       Generate a 256-bit Sinhala key
  passphrase   Generate a pronounceable passphrase
  encrypt      Encrypt text or file into Sinhala ciphertext
  decrypt      Decrypt and verify Sinhala ciphertext
  hash         Compute sponge hash in Sinhala letters
  hash-file    Compute sponge hash of a file
  hash-verify  Verify text or file against an expected Sinhala hash
  fingerprint  Compute 8-letter human-comparable fingerprint
  mac          Compute keyed MAC tag
  mac-verify   Verify keyed MAC tag
  roll         Non-cryptographic rolling hash utilities
  check        GF(2^6) Sinhala-alphabet error check/correction
  password     Estimate password entropy and crack time
  kdf          Memory-hard KDF utilities
  rsa          Public-key encryption and signatures (RSA-OAEP / RSA-PSS)
  jwt          Sinhala-JWT: signed / encrypted tokens (MAC + AEAD)
  smoke        Run built-in smoke self-test
  selftest     Run the built-in known-answer self-test
```

Examples:

```bash
sinha --version
sinha selftest
sinha smoke

# Sinhala key + authenticated encryption
sinha keygen > demo.key
sinha encrypt --key-file demo.key "hello Sinhala" > message.sinha
sinha decrypt --key-file demo.key --file message.sinha

# Password mode via environment variable (keeps secrets out of argv)
sinha passphrase --bits 128
export SINHA_PW='...strong passphrase...'
sinha encrypt --password-env SINHA_PW "hello" --out secret.sinha
sinha decrypt --password-env SINHA_PW --file secret.sinha

# Hashing, MAC, check codes
sinha hash "hello"
sinha mac "secret-key" "hello"
sinha check encode "hello"

# RSA
sinha rsa keygen --bits 2048 --pub-out pub.key --priv-out priv.key --prompt-password
sinha rsa encrypt --pub pub.key --text "hello" --out msg.rsa
sinha rsa decrypt --priv priv.key --prompt-password --file msg.rsa
sinha rsa sign --priv priv.key --prompt-password --file msg.rsa --out m.sig
sinha rsa verify --pub pub.key --sig m.sig --file msg.rsa

# Sinhala-JWT
sinha jwt keygen --out jwt.key
sinha jwt sign --key-file jwt.key --claims '{"role":"admin"}' --ascii
sinha jwt verify --key-file jwt.key --key-stdin < token.sjwt
```

Key outputs (`rsa keygen`, `jwt keygen`) are written atomically with owner-only permissions (Windows user-only DACL; Unix mode `0600`) and refuse to overwrite existing files unless `--force` is passed for RSA keygen.

## C++ Library Usage

```cpp
#include <iostream>
#include <sinha/sinha.hpp>

int main() {
    using namespace sinha;

    // Hashing / MAC
    std::string h = hashing::sinha_hash("hello world");
    std::string tag = hashing::sinha_mac("secret-key", "message");

    // Key-based AEAD
    cipher::Config cfg;
    cfg.key = encoding::generate_key(11);
    std::string ciphertext = cipher::encrypt("hello Sinhala", cfg);
    std::string plaintext = cipher::decrypt_string(ciphertext, cfg);

    // RSA keygen, signature, hybrid encryption
    auto [pub, priv] = rsa::generate_keypair(2048);
    std::string sig = rsa::sign("pay 900 LKR", priv);
    bool ok = rsa::verify("pay 900 LKR", sig, pub);
    std::string wrapped = rsa::encrypt_pk("secret", pub);
    std::string unwrapped = rsa::decrypt_pk_string(wrapped, priv);

    // Built-in known-answer self-tests
    SelfTestResult st = self_test();
    std::cout << format_self_test_report(st) << "\n";
    return st.ok() ? 0 : 1;
}
```

Link against the built shared library (`-Lbuild/lib -lsinha`, add `-lbcrypt` on Windows when linking statically) or the static library (`build/lib/libsinha.a` / `libsinha.dll.a`). Public headers are in `include/` and aggregate umbrella headers (`sinha.hpp`, `core.hpp`, `encoding.hpp`, `hashing.hpp`, `kdf.hpp`, `cipher.hpp`, `rsa.hpp`, `jwt.hpp`, `selftest.hpp`) are available under `include/sinha/`.

## C ABI Usage

`include/sinha_api.h` exposes a stable `extern "C"` interface with opaque handles, heap-allocated results freed via `sinha_free`/`sinha_free_bytes`, and thread-local error state (`sinha_last_error`, `sinha_last_error_type`, `sinha_last_error_code`).

```c
#include <stdio.h>
#include <sinha_api.h>

int main(void) {
    char *hash = sinha_hash_text("hello", 43, 0);
    if (!hash) {
        fprintf(stderr, "sinha error: %s\n", sinha_last_error());
        return 1;
    }
    puts(hash);
    sinha_free(hash);
    return 0;
}
```

Compile with `-Iinclude` and link `sinha` (define `SINHA_USE_SHARED` when consuming the Windows DLL). See `tests/test_c_api.c` for full coverage of handles, JWT, RSA, cipher, and error paths.

## WebAssembly

The `web/` directory provides `sinha_web.cpp` (an `extern "C"` facade over the C++ library) and a browser demo (`index.html`). The Emscripten build uses Web Crypto (`crypto.getRandomValues`) or Node `crypto.randomFillSync` for randomness, enables memory growth, and runs a Node smoke test in CI (`node build-web/web/smoke_node.js`). The browser demo uses a deliberately low-cost KDF (`logn=14`, ~1 MiB) for interactive use; native defaults use `logn=20` (64 MiB). See [web/README.md](web/README.md).

## Examples

The [`examples/`](examples/) folder contains 10 runnable example apps covering:

- CLI usage on Windows (`sinha.exe`) and Linux/macOS (`sinha`): hash/MAC/check codes, file encryption, RSA, and Sinhala-JWT.
- Native C++17 and C ABI applications linking `sinha.dll` / `libsinha.so` / `libsinha.a`.
- A Windows runtime `LoadLibraryA` / `GetProcAddress` DLL loader demo.
- Browser and Node.js WebAssembly apps using `sinha_web.js` + `sinha_web.wasm`.
- A Linux shared-library build-and-run example.

See [examples/README.md](examples/README.md) for the full index and run instructions.

## Security Notes and Limits

- All randomness comes from an OS CSPRNG: Windows `BCryptGenRandom`, Linux/Android `getrandom` with `/dev/urandom` fallback, macOS/BSD `arc4random_buf`, WASI `getentropy`, and Emscripten Web Crypto/Node crypto.
- MAC and ciphertext tag verification use constant-time comparison.
- Hostile-input limits include: random/XOF output ≤ 1 GiB, ROMix `logn ≤ 22` / `passes ≤ 8`, scrypt `log_n ≤ 24` with bounded memory, RSA modulus bits 1024–4096, JWT/JSON size and nesting limits, duplicate-key rejection, and bounded CLI input sizes.
- The CLI writes secret key files atomically with owner-only permissions, flushes to disk, and refuses to follow insecure overwrite paths unless explicitly forced. Windows executables enable DEP/ASLR/CFG where supported, use high-entropy VA on 64-bit, and restrict DLL search to the system and application directories.
- The self-contained big-integer RSA and scrypt implementations are not designed to be a constant-time boundary against local co-resident attackers, and the custom cryptography is experimental. Do not use Sinha to protect real secrets.

## Releases and CI

- `.github/workflows/ci.yml` runs Linux and Windows (x64 + 32-bit x86) builds, unit tests, CLI self-test/smoke, quick benchmarks, 190-check Python interop, the WebAssembly smoke test, and Doxygen HTML generation.
- `.github/workflows/release.yml` runs only when a GitHub Release is published (`release: types: [published]`). It verifies the release tag against both `CMakeLists.txt` and `include/sinha/common.hpp`, runs tests/interop, builds and packages `windows-x64`, `windows-x86`, `linux-x64`, and `web-wasm` ZIP archives plus separate DLL, shared-library, and CLI ZIP archives with SHA-256 checksums, runs best-effort benchmarks, composes release notes with download links, sizes, hashes, and benchmark tables (links point to `https://github.com/Ishanoshada/Sinha-C-plus-plus/releases/download/<tag>/<asset>`), then updates the release and uploads all assets.

## Platform Support Summary

| Target | Status | Notes |
| --- | --- | --- |
| Windows x64 | Release artifact | MSYS2 UCRT64 / MinGW-w64; `sinha.dll` exports C++ API + C ABI |
| Windows x86 | Release artifact | MSYS2 MINGW32; portable 128-bit fallback; DW2 unwinder DLL bundled |
| Linux x64 | Release artifact | GCC/Clang; shared + static libraries; RPATH `$ORIGIN/../lib` |
| Web / WASM | Release artifact | Emscripten 3.1.61; browser/worker/Node; Web Crypto CSPRNG |
| macOS, Android, BSD, other POSIX | Source portable | Build with CMake + platform toolchain; POSIX CSPRNG path |
| Embedded / RTOS | Source integration | Requires C++17 standard library and a `random_fill`/CSPRNG port |

## License

MIT — see [LICENSE](LICENSE). Security policy — see [SECURITY.md](SECURITY.md).

![Views](https://dynamic-repo-badges.vercel.app/svg/count/7/Repository%20Views/sinha)
