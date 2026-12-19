# 05 — C++17 library API demo

A native C++17 application that links against the Sinha shared/static library (`sinha.dll` on Windows, `libsinha.so` / `libsinha.a` on Linux) and exercises the C++ API: sponge hash/MAC, AEAD with a generated Sinhala key, RSA-PSS/RSA-OAEP, and Sinhala-JWT.

> The RSA demo generates a 1024-bit key for speed. Use the default 2048-bit key size for real applications.

## Build and run

Windows PowerShell:

```powershell
.\build-and-run.ps1
```

Linux / macOS / MSYS2:

```bash
./build-and-run.sh
```

Set `SINHA_BUILD_DIR` to point at a different build directory, or `CXX` to choose a compiler.
