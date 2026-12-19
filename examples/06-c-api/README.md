# 06 — Stable C ABI demo

A pure C11 application using `include/sinha_api.h` only (no C++ headers). It calls the exported C ABI from `sinha.dll` on Windows or `libsinha.so` on Linux: version, hash, MAC verification, AEAD encrypt/decrypt, RSA sign/verify and hybrid encryption, and proper memory cleanup with `sinha_free`.

## Build and run

Windows PowerShell:

```powershell
.\build-and-run.ps1
```

Linux / macOS / MSYS2:

```bash
./build-and-run.sh
```

On Windows the build script defines `SINHA_USE_SHARED` and links against `libsinha.dll.a`; the DLL is loaded from the build `bin/` directory.
