# 07 — Windows runtime DLL loader

A Windows-only C++ application that loads `sinha.dll` at runtime with `LoadLibraryA` / `GetProcAddress` — no import library is linked. It calls the exported C ABI functions `sinha_version`, `sinha_hash_text`, and `sinha_free`.

This is useful for plugins, game mods, scripting hosts, and installers that need to locate `sinha.dll` dynamically at runtime.

## Build and run

From PowerShell:

```powershell
.\build-and-run.ps1
```

Or from an MSYS2 UCRT64 / MINGW32 shell:

```bash
./build-and-run.sh
```

By default the script loads `build/bin/sinha.dll` (override with `SINHA_BUILD_DIR`). You can also run the built executable manually with a custom DLL path:

```powershell
.\.build\sinha-dll-loader.exe C:\path\to\sinha.dll
```
