# 10 — Linux shared-library app

A Linux/macOS C++17 application compiled and linked against `libsinha.so` from the local CMake build directory. The build script sets an RPATH/linker path to the build library directory and runs the app to demonstrate hashing, key generation, and authenticated encryption through the shared library.

On Linux the release archive contains `lib/libsinha.so` and `include/`; see the main `README.md` for linking against an extracted release package.

## Build and run

```bash
chmod +x build-and-run.sh
./build-and-run.sh
```

Or specify a custom build directory/compiler:

```bash
SINHA_BUILD_DIR=/path/to/build CXX=g++ ./build-and-run.sh
```
