#include <windows.h>

#include <cstdio>

namespace {

using VersionFn = const char* (*)();
using HashTextFn = char* (*)(const char*, int, int);
using FreeFn = void (*)(void*);

template <typename Fn>
Fn load_symbol(HMODULE module, const char* name) {
    FARPROC proc = GetProcAddress(module, name);
    return reinterpret_cast<Fn>(reinterpret_cast<void*>(proc));
}

} // namespace

int main(int argc, char** argv) {
    const char* dll_path = argc > 1 ? argv[1] : "sinha.dll";
    HMODULE module = LoadLibraryA(dll_path);
    if (!module) {
        std::fprintf(stderr, "LoadLibraryA(%s) failed: error %lu\n",
                     dll_path, static_cast<unsigned long>(GetLastError()));
        return 1;
    }

    auto version = load_symbol<VersionFn>(module, "sinha_version");
    auto hash_text = load_symbol<HashTextFn>(module, "sinha_hash_text");
    auto free_text = load_symbol<FreeFn>(module, "sinha_free");
    if (!version || !hash_text || !free_text) {
        std::fprintf(stderr, "sinha.dll is missing required C ABI symbols\n");
        FreeLibrary(module);
        return 1;
    }

    std::printf("Loaded %s\n", dll_path);
    std::printf("Sinha C ABI %s\n", version());

    char* hash = hash_text("hello from sinha.dll", 43, 0);
    if (!hash) {
        std::fprintf(stderr, "sinha_hash_text returned null\n");
        FreeLibrary(module);
        return 1;
    }
    std::printf("hash: %s\n", hash);
    free_text(hash);

    FreeLibrary(module);
    std::printf("OK: Windows DLL loader example completed\n");
    return 0;
}
