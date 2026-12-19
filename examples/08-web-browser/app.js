(function () {
  'use strict';

  var $ = function (id) { return document.getElementById(id); };
  var mod = null;
  var ready = false;

  function setBusy(busy) {
    document.querySelectorAll('button').forEach(function (b) {
      b.disabled = busy || !ready;
    });
  }

  function callString(name, args) {
    if (!mod) throw new Error('WebAssembly module is not ready');
    var ptr = mod.ccall(name, 'number', args.map(function () { return 'string'; }), args);
    if (!ptr) {
      var errPtr = mod.ccall('sinha_web_last_error', 'number', [], []);
      var message = errPtr ? mod.UTF8ToString(errPtr) : 'unknown error';
      if (errPtr) mod.ccall('sinha_web_free', null, ['number'], [errPtr]);
      throw new Error(message);
    }
    try {
      return mod.UTF8ToString(ptr);
    } finally {
      mod.ccall('sinha_web_free', null, ['number'], [ptr]);
    }
  }

  function run(fn) {
    $('err').textContent = '';
    setBusy(true);
    setTimeout(function () {
      try {
        var value = fn();
        if (typeof value === 'string' && value.indexOf('"fingerprint"') !== -1) {
          try {
            var parsed = JSON.parse(value);
            value = 'Fingerprint: ' + parsed.fingerprint + '\nBits: ' + parsed.bits +
              '\n\nPublic key:\n' + parsed.public + '\n\nPrivate key (demo, unsealed):\n' + parsed.private;
          } catch (_) { /* show raw JSON */ }
        }
        $('output').value = value;
      } catch (e) {
        $('err').textContent = e && e.message ? e.message : String(e);
      } finally {
        setBusy(false);
      }
    }, 0);
  }

  function bind(id, fn) {
    $(id).addEventListener('click', function () { run(fn); });
  }

  window.addEventListener('DOMContentLoaded', function () {
    setBusy(true);
    SinhaWeb().then(function (m) {
      mod = m;
      ready = true;
      $('status').textContent = 'Sinha ' + callString('sinha_web_version', []) +
        ' WebAssembly runtime ready.';
      setBusy(false);

      bind('btn-version', function () { return callString('sinha_web_version', []); });
      bind('btn-hash', function () {
        return callString('sinha_web_hash', [$('text').value]);
      });
      bind('btn-mac', function () {
        return callString('sinha_web_mac', [$('password').value, $('text').value]);
      });
      bind('btn-encrypt', function () {
        var ct = callString('sinha_web_encrypt', [$('password').value, $('text').value]);
        $('ciphertext').value = ct;
        return ct;
      });
      bind('btn-decrypt', function () {
        return callString('sinha_web_decrypt', [$('password').value, $('ciphertext').value]);
      });
      bind('btn-keygen', function () { return callString('sinha_web_keygen', []); });
      bind('btn-selftest', function () { return callString('sinha_web_self_test', []); });
    }).catch(function (err) {
      $('status').textContent = 'Failed to load WebAssembly module.';
      $('err').textContent = err && err.message ? err.message : String(err);
    });
  });
})();
