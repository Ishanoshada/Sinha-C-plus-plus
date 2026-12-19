#!/usr/bin/env python3
"""Cross-language interoperability check: C++ port vs Python reference `sinha`.

The script drives ``build/bin/sinha_interop`` (or ``$SINHA_INTEROP_BIN``) over
its line protocol and compares every result against the upstream Python
``sinha`` 1.2.0 package.

Run from the repository root::

    python scripts/interop.py

Set ``SINHA_PYTHON_PATH`` to a local Python checkout to prepend it to
``sys.path``. If the Python reference is not installed the check is skipped.
"""
from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
EXE = Path(
    os.environ.get("SINHA_INTEROP_BIN")
    or ROOT / "build" / "bin" / ("sinha_interop.exe" if os.name == "nt" else "sinha_interop")
)

if os.environ.get("SINHA_PYTHON_PATH"):
    sys.path.insert(0, os.environ["SINHA_PYTHON_PATH"])

try:
    import sinha  # type: ignore
except ImportError:
    local_ref = ROOT.parent / "sinha"
    if (local_ref / "sinha").is_dir():
        sys.path.insert(0, str(local_ref))
        try:
            import sinha  # type: ignore
        except ImportError:
            sinha = None  # type: ignore
    else:
        sinha = None  # type: ignore


checks = 0


def eq(actual, expected, label: str) -> None:
    global checks
    if actual != expected:
        raise AssertionError(
            f"{label}: mismatch\n  actual  : {actual!r}\n  expected: {expected!r}"
        )
    checks += 1


def ok(value, label: str) -> None:
    global checks
    if not value:
        raise AssertionError(f"{label}: assertion failed")
    checks += 1


def hx(value) -> str:
    if isinstance(value, (bytes, bytearray, memoryview)):
        raw = bytes(value)
    else:
        raw = str(value).encode("utf-8")
    return raw.hex() if raw else "-"


def unhx(token: str) -> bytes:
    if token in ("", "-"):
        return b""
    return bytes.fromhex(token)


def unhex_text(token: str) -> str:
    return unhx(token).decode("utf-8")


def json_token(value) -> str:
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"))


class InteropError(RuntimeError):
    def __init__(self, kind: str, message: str) -> None:
        super().__init__(f"{kind}: {message}")
        self.kind = kind
        self.message = message


class CppInterop:
    def __init__(self, exe: Path) -> None:
        if not exe.is_file():
            raise SystemExit(
                f"missing {exe}; build the C++ project first (sinha_interop target)"
            )
        self._proc = subprocess.Popen(
            [str(exe)],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            bufsize=1,
        )

    def _line(self, line: str) -> str:
        assert self._proc.stdin is not None and self._proc.stdout is not None
        self._proc.stdin.write(line + "\n")
        self._proc.stdin.flush()
        response = self._proc.stdout.readline()
        if not response:
            stderr = self._proc.stderr.read() if self._proc.stderr else ""
            raise RuntimeError(
                f"sinha_interop exited before replying to {line[:80]!r}: {stderr}"
            )
        return response.rstrip("\r\n")

    def call(self, cmd: str, *args) -> list[str]:
        response = self._line(" ".join([cmd] + [str(a) for a in args]))
        if response.startswith("OK"):
            body = response[2:]
            if body.startswith(" "):
                body = body[1:]
            if body == "":
                return []
            return ["" if token == "-" else token for token in body.split(" ")]
        if response.startswith("ERR "):
            rest = response[4:]
            kind, _, message = rest.partition(" ")
            decoded = unhex_text(message) if message and message != "-" else ""
            raise InteropError(kind, decoded)
        raise RuntimeError(f"unexpected sinha_interop response: {response!r}")

    def expect_error(self, cmd: str, *args, kind: str | None = None) -> InteropError:
        global checks
        try:
            self.call(cmd, *args)
        except InteropError as exc:
            if kind is not None:
                eq(exc.kind, kind, f"{cmd} error type")
            else:
                checks += 1
            return exc
        raise AssertionError(f"{cmd}: expected an error response")


# ---------------------------------------------------------------------------
# primitives
# ---------------------------------------------------------------------------
def test_primitives(c: CppInterop) -> None:
    messages = [
        "",
        "hello world",
        "ශ්‍රී ලංකා",
        "ආයුබෝවන්",
        "Sinha v1.2.0 — test",
        "e\u0301",  # decomposed: exercises NFC normalization
    ]
    for index, message in enumerate(messages):
        eq(
            unhex_text(c.call("hash", hx(message), "43", "0", "1")[0]),
            sinha.sinha_hash(message, letters=43, group=0, normalize=True),
            f"hash[{index}] normalized",
        )
        eq(
            unhex_text(c.call("hash", hx(message), "43", "8", "1")[0]),
            sinha.sinha_hash(message, letters=43, group=8, normalize=True),
            f"hash[{index}] grouped",
        )
        eq(
            unhex_text(c.call("hash", hx(message), "43", "0", "0")[0]),
            sinha.sinha_hash(message, letters=43, group=0, normalize=False),
            f"hash[{index}] raw",
        )

    for data in (b"", b"abc", bytes(range(256))):
        eq(
            unhex_text(c.call("hash-bytes", hx(data), "43", "0")[0]),
            sinha.sinha_hash(data, letters=43, group=0),
            f"hash-bytes len={len(data)}",
        )

    eq(
        unhex_text(c.call("fingerprint", hx("ishan"), "8")[0]),
        sinha.fingerprint("ishan"),
        "fingerprint",
    )
    eq(
        unhex_text(c.call("mac", hx("secret-key"), hx("hello world"), "22")[0]),
        sinha.sinha_mac("secret-key", "hello world", 22),
        "mac",
    )
    eq(
        unhex_text(c.call("mac", hx("කේතය-key"), hx("දත්ත-data"), "22")[0]),
        sinha.sinha_mac("කේතය-key", "දත්ත-data", 22),
        "mac unicode",
    )

    for outlen, domain, data in ((0, 8, b""), (32, 0, b""), (64, 8, bytes(range(16))), (75, 255, b"abc")):
        eq(
            unhx(c.call("xof", hx(data), str(outlen), str(domain))[0]),
            sinha.xof(data, outlen, domain),
            f"xof len={outlen} domain={domain}",
        )

    data = bytes(range(255))  # divisible by 3
    letters = sinha._to_letters(data)
    eq(unhex_text(c.call("encode", hx(data))[0]), letters, "to_letters")
    eq(unhx(c.call("decode", hx(letters))[0]), sinha._from_letters(letters), "from_letters")
    eq(
        unhex_text(c.call("key-group", hx(letters[:30]), "4")[0]),
        sinha._group(letters[:30], 4),
        "group",
    )

    py_key_text = sinha.generate_key(11)
    eq(
        unhx(c.call("parse-key", hx(py_key_text))[0]),
        sinha._parse_key(py_key_text),
        "parse-key",
    )
    cpp_key_text = unhex_text(c.call("keygen", "11")[0])
    ok(len(sinha._parse_key(cpp_key_text)) == 32, "C++ generated key parses in Python")

    base = sinha._to_letters(bytes(range(30)))
    coded = sinha.with_check(base)
    eq(unhex_text(c.call("check-add", hx(base))[0]), coded, "with_check")
    eq(c.call("check-verify", hx(coded))[0] == "1", sinha.verify_check(coded), "verify_check")
    typo = base[:3] + sinha.ALPHABET[(sinha.ALPHABET.index(base[3]) + 1) % 64] + base[4:]
    typo_coded = sinha.with_check(typo)
    eq(c.call("check-verify", hx(typo_coded))[0] == "1", sinha.verify_check(typo_coded), "verify typo")
    fixed, status = sinha.correct_check(typo_coded)
    result = c.call("check-correct", hx(typo_coded))
    eq(unhex_text(result[0]), fixed, "correct_check fixed")
    eq(unhex_text(result[1]), status, "correct_check status")

    roll = sinha.SinhaRoll(seed="demo")
    roll_result = c.call("roll", hx("demo"), hx("abc"), "1024")
    eq(int(roll_result[0]), roll.base, "SinhaRoll base")
    eq(int(roll_result[1]), roll.hash("abc"), "SinhaRoll hash")
    eq(int(roll_result[2]), roll.bucket("abc", 1024), "SinhaRoll bucket")
    positions = c.call("roll-find-all", hx("demo"), hx("abcabcabc"), hx("abc"))[0]
    found = [] if positions == "" else [int(x) for x in positions.split(",")]
    eq(found, roll.find_all("abcabcabc", "abc"), "SinhaRoll find_all")

    eq(
        unhx(c.call("kdf", hx(b"password"), hx(b"salt"), "10", "1")[0]),
        sinha.derive_key(b"password", b"salt", 10, 1),
        "ROMix derive_key",
    )

    if hasattr(hashlib, "scrypt"):
        for logn, r, p in ((8, 1, 1), (10, 2, 1)):
            expected = hashlib.scrypt(
                b"password",
                salt=b"salt-1234567890",
                n=1 << logn,
                r=r,
                p=p,
                maxmem=128 * 1024 * 1024,
                dklen=32,
            )
            eq(
                unhx(c.call("scrypt", hx(b"password"), hx(b"salt-1234567890"), str(logn), str(r), str(p))[0]),
                expected,
                f"scrypt logn={logn} r={r} p={p}",
            )

    for password in ("", "MySecret123!", "Vatu-lomi-kora-pale-dina-selu-mira-toka", "pass"):
        got = float(c.call("entropy", hx(password))[0])
        expected = sinha.estimate_entropy(password)
        ok(abs(got - expected) < 1e-5, f"estimate_entropy {password!r}: {got} vs {expected}")

    for bits, gps in ((50, 1e10), (0, 1), (128, 1e6), (500, 1e18)):
        eq(
            unhex_text(c.call("crack-time", str(bits), str(gps))[0]),
            sinha.crack_time(bits, gps),
            f"crack-time bits={bits} gps={gps}",
        )

    print("  primitives: hash/MAC/XOF/encoding/checks/roll/KDF match Python")


# ---------------------------------------------------------------------------
# cipher
# ---------------------------------------------------------------------------
def test_cipher(c: CppInterop) -> None:
    from sinha.cipher import _wrap  # type: ignore

    key_bytes = bytes(range(32))
    nonce = bytes(range(16))
    ad = b"associated-data"
    for size in (0, 1, 15, 16, 17, 64, 100):
        plain = bytes((i * 37) & 0xFF for i in range(size))
        expected_ct, expected_tag = _wrap(key_bytes, nonce, ad, plain, False)
        result = c.call("wrap", hx(key_bytes), hx(nonce), hx(ad), hx(plain), "0")
        eq(unhx(result[0]), expected_ct, f"wrap encrypt size={size}")
        eq(unhx(result[1]), expected_tag, f"wrap tag size={size}")
        dec_result = c.call("wrap", hx(key_bytes), hx(nonce), hx(ad), hx(expected_ct), "1")
        eq(unhx(dec_result[0]), plain, f"wrap decrypt size={size}")

    key_text = sinha.generate_key(8)
    text = "පරීක්ෂණ දත්ත, Hello! — 123"
    plain_bytes = bytes([0x00, 0x01, 0x02, 0xFE, 0xFF, 0x10, 0x20])

    # Python encrypt -> C++ decrypt (key mode)
    py_ct = sinha.encrypt(text, key=key_text, group=8)
    got = c.call("cipher-decrypt", "-", hx(key_text), hx(py_ct), "20", "1", "8", "0")
    eq(unhx(got[0]), text.encode("utf-8"), "C++ decrypts Python key-mode ciphertext")

    # C++ encrypt -> Python decrypt (key mode)
    cpp_ct = unhex_text(c.call("cipher-encrypt", "-", hx(key_text), hx(text.encode("utf-8")), "20", "1", "8", "0")[0])
    eq(sinha.decrypt(cpp_ct, key=key_text, as_str=False), text.encode("utf-8"), "Python decrypts C++ key ciphertext")

    # Raw-byte payloads both ways
    py_bytes_ct = sinha.encrypt(plain_bytes, key=key_text, group=8)
    got = c.call("cipher-decrypt", "-", hx(key_text), hx(py_bytes_ct), "20", "1", "8", "0")
    eq(unhx(got[0]), plain_bytes, "C++ decrypts Python raw-byte ciphertext")
    cpp_bytes_ct = unhex_text(c.call("cipher-encrypt", "-", hx(key_text), hx(plain_bytes), "20", "1", "8", "0")[0])
    eq(sinha.decrypt(cpp_bytes_ct, key=key_text, as_str=False), plain_bytes, "Python decrypts C++ raw-byte ciphertext")

    # Password mode at test-only low cost
    passphrase = "Vatu-lomi-kora-pale-dina-selu-mira-toka"
    py_pw_ct = sinha.encrypt(text, passphrase, logn=8, passes=1, group=8, allow_weak=True, unsafe_low_cost=True)
    got = c.call("cipher-decrypt", hx(passphrase), "-", hx(py_pw_ct), "8", "1", "8", "1")
    eq(unhx(got[0]), text.encode("utf-8"), "C++ decrypts Python password ciphertext")
    cpp_pw_ct = unhex_text(
        c.call("cipher-encrypt", hx(passphrase), "-", hx(text.encode("utf-8")), "8", "1", "8", "1", "1")[0]
    )
    eq(
        sinha.decrypt(cpp_pw_ct, passphrase, logn=8, passes=1, unsafe_low_cost=True, as_str=False),
        text.encode("utf-8"),
        "Python decrypts C++ password ciphertext",
    )

    # Tampering and wrong keys must be rejected
    tampered = cpp_ct[:-1] + ("A" if cpp_ct[-1] != "A" else "B")
    c.expect_error("cipher-decrypt", "-", hx(key_text), hx(tampered), "20", "1", "8", "0")
    wrong_key = sinha.generate_key(8)
    c.expect_error("cipher-decrypt", "-", hx(wrong_key), hx(cpp_ct), "20", "1", "8", "0")

    print("  cipher: key/password/raw-byte/wrap cross-decryption succeeds")


# ---------------------------------------------------------------------------
# RSA
# ---------------------------------------------------------------------------
def test_rsa(c: CppInterop) -> None:
    py_pub, py_priv = sinha.generate_keypair(1024, unsafe_small=True)
    py_pub_text = sinha.export_public(py_pub, group=8)
    py_priv_text = sinha.export_private(py_priv, None, group=8)

    # Python keys -> C++
    eq(
        unhex_text(c.call("rsa-public-export", hx(py_pub_text))[0]),
        sinha.export_public(sinha.import_public(py_pub_text), group=8),
        "C++ re-exports Python public key",
    )
    eq(
        unhex_text(c.call("rsa-public-fingerprint", hx(py_pub_text), "16", "4")[0]),
        sinha.key_fingerprint(py_pub, letters=16, group=4),
        "Python public key fingerprint in C++",
    )
    eq(
        unhex_text(c.call("rsa-private-to-public", hx(py_priv_text), "-")[0]),
        py_pub_text,
        "C++ derives public key from Python private key",
    )

    # C++ keys -> Python
    cpp_pub, cpp_priv, cpp_fp = (unhex_text(t) for t in c.call("rsa-keygen", "1024", "1"))
    py_cpp_pub = sinha.import_public(cpp_pub)
    py_cpp_priv = sinha.import_private(cpp_priv)
    eq(cpp_pub, sinha.export_public(py_cpp_pub, group=8), "Python imports C++ public key")
    eq(cpp_priv, sinha.export_private(py_cpp_priv, None, group=8), "Python imports C++ private key")
    eq(cpp_fp, sinha.key_fingerprint(py_cpp_pub), "C++ keygen fingerprint matches Python")

    # Hybrid encryption both directions
    plain_py = "from python ශ්‍රී ලංකා, Hello!".encode("utf-8")
    py_ct = sinha.encrypt_pk(plain_py, py_pub, group=8)
    got = c.call("rsa-decrypt", hx(py_priv_text), "-", hx(py_ct), "-", "20", "1", "0")
    eq(unhx(got[0]), plain_py, "C++ decrypts Python hybrid ciphertext")

    plain_cpp = b"from c++ \xe0\xb6\x9a\xe0\xb7\x8f\x00\x01\xff"
    cpp_ct = unhex_text(c.call("rsa-encrypt", hx(cpp_pub), hx(plain_cpp), "8")[0])
    eq(sinha.decrypt_pk(cpp_ct, py_cpp_priv, as_str=False), plain_cpp, "Python decrypts C++ hybrid ciphertext")

    # Signatures both directions and forgery rejection
    message = b"pay 100 LKR"
    py_sig = sinha.sign(message, py_priv, group=8)
    eq(c.call("rsa-verify", hx(py_pub_text), hx(message), hx(py_sig))[0], "1", "C++ verifies Python signature")
    eq(c.call("rsa-verify", hx(py_pub_text), hx(b"pay 900 LKR"), hx(py_sig))[0], "0", "C++ rejects forged message")

    cpp_sig = unhex_text(c.call("rsa-sign", hx(py_priv_text), "-", hx(message), "8", "-", "20", "1")[0])
    ok(sinha.verify(message, cpp_sig, py_pub), "Python verifies C++ signature")
    ok(not sinha.verify(b"pay 900 LKR", cpp_sig, py_pub), "Python rejects forged message")

    # scrypt-sealed private keys (format SKS1) both directions
    passphrase = "Vatu-lomi-kora-pale-dina-selu-mira-toka"
    if hasattr(hashlib, "scrypt"):
        py_sealed = sinha.export_private(py_priv, passphrase, scrypt_logn=15, group=8)
        eq(
            unhex_text(c.call("rsa-private-to-public", hx(py_sealed), hx(passphrase), hx("auto"), "20", "1", "0")[0]),
            py_pub_text,
            "C++ opens Python scrypt-sealed private key",
        )
        cpp_sealed = unhex_text(
            c.call(
                "rsa-export-private",
                hx(py_priv_text),
                "-",
                hx(passphrase),
                hx(json_token({"group": 8, "kdf": "scrypt", "scrypt_logn": 15})),
            )[0]
        )
        reopened = sinha.import_private(cpp_sealed, passphrase)
        eq(str(reopened.d), str(py_priv.d), "Python opens C++ scrypt-sealed private key")

    # Sinha ROMix-sealed private keys (test-only low cost) both directions
    py_romix_sealed = sinha.export_private(
        py_priv,
        passphrase,
        kdf="sinha",
        logn=8,
        passes=1,
        group=8,
        allow_weak=True,
        unsafe_low_cost=True,
    )
    eq(
        unhex_text(
            c.call("rsa-private-to-public", hx(py_romix_sealed), hx(passphrase), hx("sinha"), "8", "1", "1")[0]
        ),
        py_pub_text,
        "C++ opens Python ROMix-sealed private key",
    )
    cpp_romix_sealed = unhex_text(
        c.call(
            "rsa-export-private",
            hx(py_priv_text),
            "-",
            hx(passphrase),
            hx(
                json_token(
                    {
                        "group": 8,
                        "kdf": "sinha",
                        "logn": 8,
                        "passes": 1,
                        "allow_weak": True,
                        "unsafe_low_cost": True,
                    }
                )
            ),
        )[0]
    )
    reopened = sinha.import_private(
        cpp_romix_sealed, passphrase, kdf="sinha", logn=8, passes=1, unsafe_low_cost=True
    )
    eq(str(reopened.d), str(py_priv.d), "Python opens C++ ROMix-sealed private key")

    print("  rsa: key import/export, sealed keys, hybrid encryption and signatures interoperate")


# ---------------------------------------------------------------------------
# JWT
# ---------------------------------------------------------------------------
def test_jwt(c: CppInterop) -> None:
    jwt = sinha.jwt
    SinhaKey = jwt.SinhaKey

    raw = bytes(range(32))
    key = SinhaKey.from_bytes(raw)
    key_text = key.to_sinha_key(11)
    payload = {"role": "admin", "n": 1, "tags": ["a", "b"], "active": True}
    payload_json = json_token(payload)
    payload_bytes = payload_json.encode("utf-8")

    # Key objects and derived material
    result = c.call("jwt-key-from-bytes", hx(raw), "-")
    eq(unhex_text(result[0]), key_text, "SinhaKey.from_bytes text")
    eq(unhex_text(result[1]), key.fingerprint, "SinhaKey.from_bytes fingerprint")

    kid_key = SinhaKey.from_bytes(raw, "kid-1")
    result = c.call("jwt-key-from-bytes", hx(raw), hx("kid-1"))
    eq(unhex_text(result[0]), kid_key.to_sinha_key(11), "SinhaKey kid text")
    eq(unhex_text(result[1]), kid_key.fingerprint, "SinhaKey kid fingerprint")

    eq(
        unhex_text(c.call("jwt-key-fingerprint", hx(key_text), "-")[0]),
        key.fingerprint,
        "SinhaKey fingerprint",
    )
    eq(
        unhex_text(c.call("jwt-key-export", hx(key_text), "-", "11")[0]),
        SinhaKey.from_sinha_key(key_text).to_sinha_key(11),
        "SinhaKey export group 11",
    )
    eq(
        unhex_text(c.call("jwt-key-export", hx(key_text), "-", "4")[0]),
        SinhaKey.from_sinha_key(key_text).to_sinha_key(4),
        "SinhaKey export group 4",
    )
    derived = key.derive("app:context", "derived-kid")
    result = c.call("jwt-key-derive", hx(key_text), hx("app:context"), hx("derived-kid"))
    eq(unhex_text(result[0]), derived.to_sinha_key(11), "SinhaKey.derive text")
    eq(unhex_text(result[1]), derived.fingerprint, "SinhaKey.derive fingerprint")

    password = "Vatu-lomi-kora-pale-dina-selu-mira-toka"
    salt = bytes(range(16))
    pw_key = SinhaKey.from_password(password, salt, logn=8, passes=1, kid="pw-kid", unsafe_low_cost=True)
    result = c.call("jwt-key-from-password", hx(password), hx(salt), "8", "1", hx("pw-kid"), "1")
    eq(unhex_text(result[0]), pw_key.to_sinha_key(11), "SinhaKey.from_password text")
    eq(unhex_text(result[1]), pw_key.fingerprint, "SinhaKey.from_password fingerprint")

    # Deterministic signed tokens (exact wire-format comparison)
    for encoding in ("b64", "sinhala"):
        ptoken = jwt.sign(payload, key, alg="SMAC144", encoding=encoding)
        ctoken = unhex_text(
            c.call("jwt-sign", hx(key_text), "-", hx(payload_json), hx("SMAC144"), hx(encoding))[0]
        )
        eq(ctoken, ptoken, f"deterministic signed token ({encoding})")

    raw_payload = b"raw bytes \x00\x01\xff"
    ptoken = jwt.sign(raw_payload, key, alg="SMAC240", encoding="b64")
    ctoken = unhex_text(
        c.call("jwt-sign-bytes", hx(key_text), "-", hx(raw_payload), hx("SMAC240"), hx("b64"))[0]
    )
    eq(ctoken, ptoken, "deterministic signed raw-byte token")

    ptoken_kid = jwt.sign(payload, kid_key, encoding="b64")
    ctoken_kid = unhex_text(
        c.call("jwt-sign", hx(key_text), hx("kid-1"), hx(payload_json), hx("SMAC144"), hx("b64"))[0]
    )
    eq(ctoken_kid, ptoken_kid, "deterministic signed token with kid")

    # Verification both ways
    header, verified_payload = jwt.verify_signature(ptoken_kid, kid_key)
    result = c.call("jwt-verify", hx(ptoken_kid), hx(key_text), "-")
    eq(unhx(result[0]), verified_payload, "C++ verifies Python signed payload")
    eq(json.loads(unhex_text(result[1])), header, "C++ verifies Python signed header")
    py_header, py_payload = jwt.verify_signature(ctoken, key)
    eq(py_payload, raw_payload, "Python verifies C++ raw-byte token payload")
    eq(py_header.get("alg"), "SMAC240", "Python verifies C++ raw-byte token algorithm")
    py_header2, _ = jwt.verify_signature(ctoken_kid, kid_key)
    eq(py_header2.get("kid"), "kid-1", "Python verifies C++ kid token")

    tampered_parts = ctoken_kid.split(".")
    last = tampered_parts[2]
    tampered_parts[2] = ("A" if last[0] != "A" else "B") + last[1:]
    c.expect_error("jwt-verify", hx(".".join(tampered_parts)), hx(key_text), "-", kind="InvalidSignatureError")
    wrong_key_text = SinhaKey.from_bytes(bytes(range(1, 33))).to_sinha_key(11)
    c.expect_error("jwt-verify", hx(ctoken), hx(wrong_key_text), "-", kind="InvalidSignatureError")

    # Encrypted tokens
    for encoding in ("b64", "sinhala"):
        py_enc = jwt.encrypt(payload, key, encoding=encoding)
        py_header, py_plain = jwt.decrypt(py_enc, key)
        result = c.call("jwt-decrypt", hx(py_enc), hx(key_text))
        eq(json.loads(unhex_text(result[0])), py_header, f"C++ decrypts Python encrypted header ({encoding})")
        eq(unhx(result[1]), py_plain, f"C++ decrypts Python encrypted payload ({encoding})")

    cpp_enc = unhex_text(
        c.call("jwt-encrypt", hx(key_text), "-", hx(payload_json), hx("b64"))[0]
    )
    py_header, py_plain = jwt.decrypt(cpp_enc, key)
    eq(py_plain, payload_bytes, "Python decrypts C++ encrypted payload")
    eq(py_header, {"alg": "dir", "enc": "SAEAD", "typ": "SJWE"}, "Python decrypts C++ encrypted header")

    cpp_enc_bytes = unhex_text(
        c.call("jwt-encrypt-bytes", hx(key_text), "-", hx(raw_payload), hx("sinhala"))[0]
    )
    _, py_plain = jwt.decrypt(cpp_enc_bytes, key)
    eq(py_plain, raw_payload, "Python decrypts C++ encrypted raw bytes (sinhala)")

    # encode() parity for signed tokens (deterministic)
    claims = {"role": "admin", "tenant": "acme"}
    claims_json = json_token(claims)
    sign_opts = {
        "expires_in": 3600,
        "not_before": 60,
        "issued_at": True,
        "issuer": "iss1",
        "audience": ["aud-a", "aud-b"],
        "subject": "user-1",
        "jti": "fixed-jti",
        "headers": {"x-trace": "abc", "num": 7},
        "now": 1700000000,
        "encoding": "b64",
        "alg": "SMAC144",
    }
    py_token = jwt.encode(
        claims,
        key,
        expires_in=3600,
        not_before=60,
        issued_at=True,
        issuer="iss1",
        audience=["aud-a", "aud-b"],
        subject="user-1",
        jti="fixed-jti",
        headers={"x-trace": "abc", "num": 7},
        alg="SMAC144",
        encoding="b64",
        now=1700000000,
    )
    cpp_token = unhex_text(
        c.call("jwt-encode", hx(key_text), hx(claims_json), hx(json_token(sign_opts)))[0]
    )
    eq(cpp_token, py_token, "deterministic encode() token with registered and custom claims")

    # expires_in=None
    py_noexp = jwt.encode(claims, key, expires_in=None, issued_at=True, now=1700000000, encoding="b64")
    cpp_noexp = unhex_text(
        c.call(
            "jwt-encode",
            hx(key_text),
            hx(claims_json),
            hx(json_token({"expires_in_null": True, "issued_at": True, "now": 1700000000, "encoding": "b64"})),
        )[0]
    )
    eq(cpp_noexp, py_noexp, "deterministic encode() token without exp")

    # Encrypted / nested encode() cross-decoding
    expected_claims = {
        **claims,
        "iat": 1700000000,
        "exp": 1700003600,
    }
    for mode, encoding in (("encrypt", "b64"), ("nested", "b64"), ("nested", "sinhala")):
        opts = {
            "mode": mode,
            "expires_in": 3600,
            "issued_at": True,
            "now": 1700000000,
            "encoding": encoding,
        }
        cpp_tok = unhex_text(c.call("jwt-encode", hx(key_text), hx(claims_json), hx(json_token(opts)))[0])
        got_claims = jwt.decode(cpp_tok, key, now=1700000001)
        eq(got_claims, expected_claims, f"Python decodes C++ mode={mode} ({encoding})")
        kind = "nested" if mode == "nested" else "encrypted"
        tok_obj = jwt.decode_complete(cpp_tok, key, now=1700000001)
        eq(tok_obj.kind, kind, f"Python token kind for C++ mode={mode}")

        py_tok = jwt.encode(
            claims, key, mode=mode, expires_in=3600, issued_at=True, now=1700000000, encoding="b64"
        )
        decode_opts = {
            "now": 1700000001,
            "require_exp": True,
            "accept": [kind],
            "algorithms": ["SMAC144", "SMAC240"],
        }
        result = c.call(
            "jwt-decode-complete", hx(key_text), hx(json_token(decode_opts)), hx(py_tok)
        )
        decoded = json.loads(unhex_text(result[0]))
        eq(decoded["kind"], kind, f"C++ decode_complete kind mode={mode}")
        eq(decoded["claims"], expected_claims, f"C++ decodes Python mode={mode}")
        if kind == "nested":
            eq(decoded["inner_header"], {"alg": "SMAC144", "typ": "SJWT"}, "nested inner header")
            eq(decoded["header"].get("cty"), "SJWT", "nested outer cty")

    # Nested tokens with a separate encryption key
    raw_enc = bytes(range(0x80, 0xA0))
    enc_key = SinhaKey.from_bytes(raw_enc)
    enc_key_text = enc_key.to_sinha_key(11)
    nested_opts = {
        "mode": "nested",
        "issued_at": True,
        "now": 1700000000,
        "encoding": "b64",
        "encryption_key": enc_key_text,
    }
    cpp_nested_sep = unhex_text(
        c.call("jwt-encode", hx(key_text), hx(claims_json), hx(json_token(nested_opts)))[0]
    )
    decoded_claims = jwt.decode(
        cpp_nested_sep, key, encryption_key=enc_key, now=1700000001
    )
    ok(decoded_claims["role"] == "admin", "Python decodes C++ nested token with separate encryption key")
    py_nested_sep = jwt.encode(
        claims,
        key,
        mode="nested",
        encryption_key=enc_key,
        issued_at=True,
        now=1700000000,
        encoding="b64",
    )
    decode_sep_opts = {
        "now": 1700000001,
        "require_exp": True,
        "accept": ["nested"],
        "encryption_key": enc_key_text,
    }
    result = c.call(
        "jwt-decode-complete", hx(key_text), hx(json_token(decode_sep_opts)), hx(py_nested_sep)
    )
    decoded = json.loads(unhex_text(result[0]))
    eq(decoded["kind"], "nested", "C++ nested decode with separate encryption key")

    # validate_claims / decode options
    py_signed = jwt.sign(
        {
            "role": "admin",
            "iss": "iss1",
            "aud": ["aud-a", "aud-b"],
            "sub": "user-1",
            "iat": 1700000000,
            "exp": 1700003600,
        },
        key,
        encoding="b64",
    )
    decode_opts = {
        "now": 1700000001,
        "require_exp": True,
        "issuer": "iss1",
        "audience": "aud-a",
        "subject": "user-1",
        "required": ["role", "iss"],
        "max_age": "1h",
        "leeway": 0,
        "accept": ["signed"],
        "algorithms": ["SMAC144"],
    }
    py_tok_obj = jwt.decode_complete(
        py_signed,
        key,
        now=1700000001,
        require_exp=True,
        issuer="iss1",
        audience="aud-a",
        subject="user-1",
        required=["role", "iss"],
        max_age="1h",
        leeway=0,
        accept=["signed"],
        algorithms=["SMAC144"],
    )
    result = c.call("jwt-decode-complete", hx(key_text), hx(json_token(decode_opts)), hx(py_signed))
    decoded = json.loads(unhex_text(result[0]))
    eq(decoded["kind"], py_tok_obj.kind, "decode_complete kind")
    eq(decoded["header"], py_tok_obj.header, "decode_complete header")
    eq(decoded["claims"], py_tok_obj.claims, "decode_complete claims")
    eq(decoded.get("key_id"), py_tok_obj.key_id, "decode_complete key_id")

    # decode_complete rejects expired token
    expired_opts = {"now": 1700003600, "require_exp": True}
    c.expect_error("jwt-decode-complete", hx(key_text), hx(json_token(expired_opts)), hx(py_token), kind="ExpiredTokenError")

    # inspect / recode / token_type / extract_bearer
    for tok in (py_token, py_signed, py_enc):
        eq(json.loads(unhex_text(c.call("jwt-inspect", hx(tok))[0])), jwt.inspect_unverified(tok), "inspect_unverified")
        eq(unhex_text(c.call("jwt-token-type", hx(tok))[0]), jwt.token_type(tok), "token_type")

    for target in ("sinhala", "b64"):
        expected = jwt.recode(py_token, target)
        got = unhex_text(c.call("jwt-recode", hx(py_token), hx(target))[0])
        eq(got, expected, f"recode signed -> {target}")
        expected = jwt.recode(py_enc, target)
        got = unhex_text(c.call("jwt-recode", hx(py_enc), hx(target))[0])
        eq(got, expected, f"recode encrypted -> {target}")
        expected = jwt.recode(py_nested_sep, target)
        got = unhex_text(c.call("jwt-recode", hx(py_nested_sep), hx(target))[0])
        eq(got, expected, f"recode nested -> {target}")

    for header_value in ("Bearer " + py_token, "bearer " + py_enc):
        eq(
            unhex_text(c.call("jwt-extract-bearer", hx(header_value))[0]),
            jwt.extract_bearer(header_value),
            "extract_bearer",
        )
    c.expect_error("jwt-extract-bearer", hx("Basic xyz"), kind="DecodeError")
    c.expect_error("jwt-extract-bearer", hx("Bearer"), kind="DecodeError")

    # High-level SinhaJWT issuer (deterministic sign mode)
    issuer_opts = {
        "mode": "sign",
        "issuer": "iss1",
        "audience": "aud1",
        "leeway": 0,
        "access_ttl": "15m",
        "refresh_ttl": "7d",
        "family_ttl": "30d",
        "algorithm": "SMAC144",
        "encoding": "b64",
        "now": 1700000000,
    }
    py_issuer = jwt.SinhaJWT(
        key,
        mode="sign",
        issuer="iss1",
        audience="aud1",
        leeway=0,
        access_ttl="15m",
        refresh_ttl="7d",
        family_ttl="30d",
        algorithm="SMAC144",
        encoding="b64",
        clock=lambda: 1700000000,
    )
    py_issued = py_issuer.issue(
        "user-1",
        claims,
        ttl=300,
        audience=["aud-x", "aud-y"],
        token_use="access",
        not_before=60,
        jti="fixed-jti",
        headers={"x-api": "v1"},
    )
    io_json = {
        "ttl": 300,
        "not_before": 60,
        "token_use": "access",
        "audience": ["aud-x", "aud-y"],
        "jti": "fixed-jti",
        "headers": {"x-api": "v1"},
    }
    cpp_issued = unhex_text(
        c.call(
            "jwt-issuer-issue",
            hx(key_text),
            hx(json_token(issuer_opts)),
            hx("user-1"),
            hx(json_token(claims)),
            hx(json_token(io_json)),
        )[0]
    )
    eq(cpp_issued, py_issued, "deterministic SinhaJWT.issue token")

    # C++ verifies Python-issued token via issuer (after nbf becomes valid)
    vo = {
        "audience": ["aud-x", "aud-y"],
        "subject": "user-1",
        "token_use": "access",
        "required": ["role"],
        "check_revocation": True,
    }
    verify_issuer_opts = dict(issuer_opts)
    verify_issuer_opts["now"] = 1700000100
    py_verify_issuer = jwt.SinhaJWT(
        key,
        mode="sign",
        issuer="iss1",
        audience="aud1",
        leeway=0,
        access_ttl="15m",
        refresh_ttl="7d",
        family_ttl="30d",
        algorithm="SMAC144",
        encoding="b64",
        clock=lambda: 1700000100,
    )
    result = c.call(
        "jwt-issuer-verify",
        hx(key_text),
        hx(json_token(verify_issuer_opts)),
        hx(py_issued),
        hx(json_token(vo)),
    )
    verified = json.loads(unhex_text(result[0]))
    py_verified = py_verify_issuer.verify_complete(
        py_issued,
        audience=["aud-x", "aud-y"],
        subject="user-1",
        token_use="access",
        required=["role"],
    )
    eq(verified["claims"], py_verified.claims, "C++ SinhaJWT.verify_complete claims")
    eq(verified["header"], py_verified.header, "C++ SinhaJWT.verify_complete header")

    # Python verifies C++-issued token
    py_verified_cpp = py_verify_issuer.verify_complete(
        cpp_issued,
        audience=["aud-x", "aud-y"],
        subject="user-1",
        token_use="access",
        required=["role"],
    )
    eq(py_verified_cpp.claims, verified["claims"], "Python verifies C++ SinhaJWT token")

    # Access/refresh pair and cross-verification
    pair_opts = {"family": "fam-1", "family_start": 1700000000}
    pair_claims = {"role": "admin"}
    cpp_pair = json.loads(
        unhex_text(
            c.call(
                "jwt-issuer-issue-pair",
                hx(key_text),
                hx(json_token(issuer_opts)),
                hx("user-1"),
                hx(json_token(pair_claims)),
                hx(json_token(pair_opts)),
            )[0]
        )
    )
    py_pair = py_issuer.issue_pair("user-1", pair_claims, family="fam-1", family_start=1700000000)
    eq(cpp_pair["family"], py_pair.family, "issue_pair family")
    eq(cpp_pair["access_expires_at"], py_pair.access_expires_at, "issue_pair access_expires_at")
    eq(cpp_pair["refresh_expires_at"], py_pair.refresh_expires_at, "issue_pair refresh_expires_at")

    py_verified_pair = py_issuer.verify_complete(
        cpp_pair["access"], audience="aud1", subject="user-1", token_use="access", required=["role"]
    )
    eq(py_verified_pair.claims["fam"], "fam-1", "Python verifies C++ access token family")
    eq(py_verified_pair.claims["use"], "access", "Python verifies C++ access token use")
    eq(py_verified_pair.claims["fiat"], 1700000000, "Python verifies C++ access token fiat")
    result = c.call(
        "jwt-issuer-verify",
        hx(key_text),
        hx(json_token(issuer_opts)),
        hx(py_pair.refresh),
        hx(
            json_token(
                {
                    "audience": ["aud1"],
                    "subject": "user-1",
                    "token_use": "refresh",
                    "required": ["fam"],
                }
            )
        ),
    )
    verified_refresh = json.loads(unhex_text(result[0]))
    py_refresh = py_issuer.verify_complete(
        py_pair.refresh, audience="aud1", subject="user-1", token_use="refresh", required=["fam"]
    )
    eq(verified_refresh["claims"], py_refresh.claims, "C++ verifies Python refresh token")

    # Issuer encrypted / nested modes, including a separate encryption key
    for mode in ("encrypt", "nested"):
        mode_opts = {
            "mode": mode,
            "issuer": "iss1",
            "audience": "aud1",
            "leeway": 0,
            "access_ttl": "15m",
            "refresh_ttl": "7d",
            "family_ttl": "30d",
            "algorithm": "SMAC144",
            "encoding": "b64",
            "now": 1700000000,
        }
        cpp_mode_tok = unhex_text(
            c.call(
                "jwt-issuer-issue",
                hx(key_text),
                hx(json_token(mode_opts)),
                hx("user-9"),
                hx(json_token(claims)),
                hx(json_token({"jti": "fixed-mode", "token_use": "access"})),
            )[0]
        )
        py_mode_issuer = jwt.SinhaJWT(
            key,
            mode=mode,
            issuer="iss1",
            audience="aud1",
            leeway=0,
            access_ttl="15m",
            refresh_ttl="7d",
            family_ttl="30d",
            algorithm="SMAC144",
            encoding="b64",
            clock=lambda: 1700000000,
        )
        py_mode_verified = py_mode_issuer.verify_complete(
            cpp_mode_tok, audience="aud1", subject="user-9", token_use="access", required=["role"]
        )
        expected_kind = "nested" if mode == "nested" else "encrypted"
        eq(py_mode_verified.kind, expected_kind, f"Python verifies C++ issuer mode={mode}")
        eq(py_mode_verified.claims["jti"], "fixed-mode", f"Python issuer mode={mode} claims")

        py_mode_tok = py_mode_issuer.issue(
            "user-9", claims, token_use="access", jti="fixed-mode"
        )
        result = c.call(
            "jwt-issuer-verify",
            hx(key_text),
            hx(json_token(mode_opts)),
            hx(py_mode_tok),
            hx(json_token({"audience": ["aud1"], "subject": "user-9", "token_use": "access", "required": ["role"]})),
        )
        verified_mode = json.loads(unhex_text(result[0]))
        eq(verified_mode["kind"], expected_kind, f"C++ verifies Python issuer mode={mode}")
        eq(verified_mode["claims"]["jti"], "fixed-mode", f"C++ issuer mode={mode} claims")

    nested_issuer_opts = {
        "mode": "nested",
        "issuer": "iss1",
        "audience": "aud1",
        "leeway": 0,
        "access_ttl": "15m",
        "refresh_ttl": "7d",
        "family_ttl": "30d",
        "algorithm": "SMAC144",
        "encoding": "b64",
        "encryption_key": enc_key_text,
        "now": 1700000000,
    }
    py_sep_issuer = jwt.SinhaJWT(
        key,
        encryption_key=enc_key,
        mode="nested",
        issuer="iss1",
        audience="aud1",
        leeway=0,
        access_ttl="15m",
        refresh_ttl="7d",
        family_ttl="30d",
        algorithm="SMAC144",
        encoding="b64",
        clock=lambda: 1700000000,
    )
    cpp_sep_tok = unhex_text(
        c.call(
            "jwt-issuer-issue",
            hx(key_text),
            hx(json_token(nested_issuer_opts)),
            hx("user-9"),
            hx(json_token(claims)),
            hx(json_token({"jti": "fixed-sep", "token_use": "access"})),
        )[0]
    )
    sep_verified = py_sep_issuer.verify_complete(
        cpp_sep_tok, audience="aud1", subject="user-9", token_use="access", required=["role"]
    )
    eq(sep_verified.kind, "nested", "Python verifies C++ nested issuer with separate key")

    py_sep_tok = py_sep_issuer.issue("user-9", claims, token_use="access", jti="fixed-sep")
    result = c.call(
        "jwt-issuer-verify",
        hx(key_text),
        hx(json_token(nested_issuer_opts)),
        hx(py_sep_tok),
        hx(json_token({"audience": ["aud1"], "subject": "user-9", "token_use": "access", "required": ["role"]})),
    )
    verified_sep = json.loads(unhex_text(result[0]))
    eq(verified_sep["kind"], "nested", "C++ verifies Python nested issuer with separate key")
    eq(verified_sep["claims"]["jti"], "fixed-sep", "C++ nested separate key claims")

    print("  jwt: keys, tokens, encodings, encoding modes and issuer interoperate")


def main() -> int:
    if sinha is None:
        print(
            "SKIP: Python reference package `sinha` is not available "
            "(set SINHA_PYTHON_PATH or install sinha==1.2.0)"
        )
        return 0
    if getattr(sinha, "__version__", None) != "1.2.0":
        print(
            f"SKIP: Python reference version {getattr(sinha, '__version__', None)!r} "
            "is not 1.2.0"
        )
        return 0

    print(f"Interop against Python reference at {Path(sinha.__file__).parent}")
    cpp = CppInterop(EXE)
    try:
        test_primitives(cpp)
        test_cipher(cpp)
        test_rsa(cpp)
        test_jwt(cpp)
    finally:
        if cpp._proc.stdin:
            cpp._proc.stdin.close()
        try:
            cpp._proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            cpp._proc.kill()

    print(f"Interop OK ({checks} checks)")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except AssertionError as exc:
        print(f"FAIL: {exc}", file=sys.stderr)
        sys.exit(1)
    except Exception as exc:  # pragma: no cover - diagnostic path
        import traceback

        traceback.print_exc()
        print(f"ERROR: {exc}", file=sys.stderr)
        sys.exit(1)
