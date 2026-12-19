// Node.js smoke test for the Emscripten WebAssembly build.
// Usage: node smoke_node.js (from the directory containing sinha_web.js)
'use strict';

const path = require('path');
const SinhaWeb = require(path.join(__dirname, 'sinha_web.js'));

function assert(cond, message) {
  if (!cond) throw new Error('assertion failed: ' + message);
}

SinhaWeb().then((mod) => {
  const callString = (name, args) => {
    const ptr = mod.ccall(name, 'number', args.map(() => 'string'), args);
    if (!ptr) {
      const eptr = mod.ccall('sinha_web_last_error', 'number', [], []);
      const msg = eptr ? mod.UTF8ToString(eptr) : 'unknown error';
      if (eptr) mod.ccall('sinha_web_free', null, ['number'], [eptr]);
      throw new Error(name + ' failed: ' + msg);
    }
    try {
      return mod.UTF8ToString(ptr);
    } finally {
      mod.ccall('sinha_web_free', null, ['number'], [ptr]);
    }
  };

  const version = callString('sinha_web_version', []);
  assert(version === '1.2.0', 'version mismatch: ' + version);
  const hash = callString('sinha_web_hash', ['sinha web']);
  assert(hash.length > 0, 'empty hash');
  const mac = callString('sinha_web_mac', ['key', 'data']);
  assert(mac.length > 0, 'empty mac');
  const ciphertext = callString('sinha_web_encrypt', ['demo password', 'hello wasm']);
  assert(ciphertext.length > 0, 'empty ciphertext');
  const plaintext = callString('sinha_web_decrypt', ['demo password', ciphertext]);
  assert(plaintext === 'hello wasm', 'decrypt mismatch: ' + plaintext);
  let rejected = false;
  try {
    callString('sinha_web_decrypt', ['wrong password', ciphertext]);
  } catch (_) {
    rejected = true;
  }
  assert(rejected, 'wrong password was not rejected');
  const report = callString('sinha_web_self_test', []);
  assert(/self-test/.test(report) && !/FAILED/.test(report), 'self-test failed: ' + report);
  console.log('WASM smoke OK: version=' + version + ', hash=' + hash.slice(0, 12) + '…');
}).catch((err) => {
  console.error(err && err.stack ? err.stack : err);
  process.exit(1);
});
