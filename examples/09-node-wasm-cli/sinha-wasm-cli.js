#!/usr/bin/env node
'use strict';

const fs = require('fs');
const path = require('path');

function usage() {
  console.log([
    'Usage: node sinha-wasm-cli.js [--module-dir DIR] <command> [args...]',
    '',
    'Commands:',
    '  version                 Print the Sinha library version',
    '  hash <text>             Sponge hash in Sinhala letters',
    '  mac <key> <data>        Sponge MAC tag in Sinhala letters',
    '  encrypt <password> <text>',
    '  decrypt <password> <ciphertext>',
    '  keygen                  JSON with a 1024-bit demo RSA keypair',
    '  selftest                Run built-in self-test',
    '',
    'The module directory defaults to $SINHA_WASM_DIR or ../../build-web/web.',
  ].join('\n'));
}

function requireArgs(args, count, command) {
  if (args.length < count) {
    throw new Error(command + ' requires ' + count + ' argument(s); run with --help for usage');
  }
}

async function main() {
  const argv = process.argv.slice(2);
  let moduleDir = process.env.SINHA_WASM_DIR || path.join(__dirname, '..', '..', 'build-web', 'web');

  if (argv[0] === '--module-dir' || argv[0] === '-m') {
    if (!argv[1]) throw new Error('--module-dir requires a directory path');
    moduleDir = argv[1];
    argv.splice(0, 2);
  }

  const command = argv.shift();
  if (!command || command === 'help' || command === '--help' || command === '-h') {
    usage();
    return 0;
  }

  const jsPath = path.join(moduleDir, 'sinha_web.js');
  if (!fs.existsSync(jsPath)) {
    throw new Error('sinha_web.js not found in ' + moduleDir +
      ' (build the WebAssembly target or pass --module-dir / SINHA_WASM_DIR)');
  }

  const SinhaWeb = require(jsPath);
  const mod = await SinhaWeb();

  function callString(name, args) {
    const ptr = mod.ccall(name, 'number', args.map(() => 'string'), args);
    if (!ptr) {
      const errPtr = mod.ccall('sinha_web_last_error', 'number', [], []);
      const message = errPtr ? mod.UTF8ToString(errPtr) : 'unknown error';
      if (errPtr) mod.ccall('sinha_web_free', null, ['number'], [errPtr]);
      throw new Error(name + ' failed: ' + message);
    }
    try {
      return mod.UTF8ToString(ptr);
    } finally {
      mod.ccall('sinha_web_free', null, ['number'], [ptr]);
    }
  }

  switch (command) {
    case 'version':
      console.log(callString('sinha_web_version', []));
      break;
    case 'hash':
      requireArgs(argv, 1, 'hash');
      console.log(callString('sinha_web_hash', [argv[0]]));
      break;
    case 'mac':
      requireArgs(argv, 2, 'mac');
      console.log(callString('sinha_web_mac', [argv[0], argv[1]]));
      break;
    case 'encrypt':
      requireArgs(argv, 2, 'encrypt');
      console.log(callString('sinha_web_encrypt', [argv[0], argv[1]]));
      break;
    case 'decrypt':
      requireArgs(argv, 2, 'decrypt');
      console.log(callString('sinha_web_decrypt', [argv[0], argv[1]]));
      break;
    case 'keygen':
      console.log(callString('sinha_web_keygen', []));
      break;
    case 'selftest':
      console.log(callString('sinha_web_self_test', []));
      break;
    default:
      throw new Error('unknown command: ' + command + ' (run with --help for usage)');
  }
  return 0;
}

main().then((code) => {
  if (code) process.exit(code);
}).catch((err) => {
  console.error(err && err.message ? err.message : String(err));
  process.exit(1);
});
