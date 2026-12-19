# 09 — Node.js WebAssembly CLI

A command-line Node.js app that loads the Emscripten module (`sinha_web.js` + `sinha_web.wasm`) and exposes hash, MAC, encrypt, decrypt, keygen, version, and self-test commands.

## Run

Build the WebAssembly target first, or point at an extracted release archive:

```bash
node sinha-wasm-cli.js --module-dir ../../build-web/web hash "hello from Node.js"
node sinha-wasm-cli.js --module-dir ../../build-web/web selftest
node sinha-wasm-cli.js --module-dir /path/to/sinha-1.2.0-web-wasm encrypt "demo password" "hello wasm"
```

You can also set `SINHA_WASM_DIR` instead of passing `--module-dir`:

```bash
SINHA_WASM_DIR=../../build-web/web node sinha-wasm-cli.js hash "hello wasm"
```

## Commands

| Command | Arguments | Output |
| --- | --- | --- |
| `version` | none | Library version |
| `hash` | `<text>` | Sinhala sponge hash |
| `mac` | `<key> <data>` | Sinhala MAC tag |
| `encrypt` | `<password> <plaintext>` | Sinhala ciphertext (demo KDF cost) |
| `decrypt` | `<password> <ciphertext>` | Decrypted UTF-8 text |
| `keygen` | none | JSON with a 1024-bit demo RSA keypair |
| `selftest` | none | Built-in self-test report |
