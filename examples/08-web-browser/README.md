# 08 — Browser WebAssembly app

A small browser app using the Emscripten build (`sinha_web.js` + `sinha_web.wasm`) to hash, MAC, encrypt, decrypt, generate a demo RSA keypair, and run the built-in self-test entirely in the browser.

## Run

Build the WebAssembly module first (or extract the release `sinha-1.2.0-web-wasm.zip`), then:

Windows PowerShell:

```powershell
.\serve.ps1
```

Linux / macOS / MSYS2:

```bash
./serve.sh
```

Then open <http://localhost:8080> in a browser. The scripts stage `index.html`, `app.js`, and the Wasm files in a temporary directory and serve them with Python's HTTP server so Web Crypto (`crypto.getRandomValues`) works in a secure localhost context.

You can also point `SINHA_WEB_DIR` at a released or custom build directory containing `sinha_web.js` and `sinha_web.wasm`:

```bash
SINHA_WEB_DIR=/path/to/sinha-1.2.0-web-wasm ./serve.sh
```
