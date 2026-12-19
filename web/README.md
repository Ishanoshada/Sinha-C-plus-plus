# WebAssembly Demo

This directory contains the Emscripten facade and browser demo for the Sinha
C++17 library.

## Building

Install the [Emscripten SDK](https://emscripten.org/docs/getting_started/downloads.html)
and make sure `emcmake` / `emcc` are on your `PATH`, then run from the repository root:

```bash
emcmake cmake -S . -B build-web -G Ninja \
  -DCMAKE_BUILD_TYPE=Release \
  -DSINHA_BUILD_WEB=ON \
  -DSINHA_BUILD_SHARED=OFF \
  -DSINHA_BUILD_TESTS=OFF \
  -DSINHA_BUILD_BENCHMARKS=OFF \
  -DSINHA_BUILD_TOOLS=OFF
cmake --build build-web -j 2
node build-web/web/smoke_node.js
```

The build produces `build-web/web/sinha_web.js`, `sinha_web.wasm`, `index.html`,
and `smoke_node.js`.

## Running the browser demo

Serve the output directory over HTTP(S) (Web Crypto `crypto.getRandomValues`
is only available in secure contexts, which includes `http://localhost`):

```bash
cd build-web/web
python3 -m http.server 8080
# Open http://localhost:8080/
```

## JavaScript API

The module is built with `-sMODULARIZE=1` and exports a global factory named
`SinhaWeb`. Instantiate it asynchronously:

```js
SinhaWeb().then((Module) => {
  const call = (name, args) => {
    const ptr = Module.ccall(name, 'number', args.map(() => 'string'), args);
    if (!ptr) {
      const errPtr = Module.ccall('sinha_web_last_error', 'number', [], []);
      const message = errPtr ? Module.UTF8ToString(errPtr) : 'unknown error';
      if (errPtr) Module.ccall('sinha_web_free', null, ['number'], [errPtr]);
      throw new Error(message);
    }
    try {
      return Module.UTF8ToString(ptr);
    } finally {
      Module.ccall('sinha_web_free', null, ['number'], [ptr]);
    }
  };

  console.log(call('sinha_web_hash', ['sinha web']));
});
```

Exported functions:

| Function | Result |
| --- | --- |
| `sinha_web_version` | Library version string (`1.2.0`) |
| `sinha_web_hash(text)` | Sinhala sponge hash |
| `sinha_web_mac(key, data)` | Sinhala sponge MAC |
| `sinha_web_keygen()` | JSON object with a 1024-bit demo RSA keypair and fingerprint |
| `sinha_web_encrypt(password, plaintext)` | Sinhala ciphertext |
| `sinha_web_decrypt(password, ciphertext)` | Decrypted UTF-8 text |
| `sinha_web_self_test()` | Human-readable self-test report |
| `sinha_web_last_error()` | Last error message (call after a `nullptr` result) |
| `sinha_web_free(ptr)` | Release any string returned by the API |

Every returned string is heap allocated in Wasm memory and must be released
with `sinha_web_free`.

> **Note:** The browser facade uses a deliberately low-cost KDF (`logn=14`,
> ~1 MiB) for interactive demo encryption. Native CLI/library defaults use
> `logn=20` (64 MiB). Sinha is experimental and has not received independent
> cryptanalysis; do not use it for real secrets.
