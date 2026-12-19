# 03 — CLI RSA key generation, encryption, and signatures

Creates a password-sealed 2048-bit RSA key pair, encrypts a message with RSA-OAEP hybrid encryption, decrypts it, signs a message with RSA-PSS, and verifies the signature.

The private key is protected with a password passed through `SINHA_PW` (never on the command line). The demo password is only for this example; use your own strong passphrase in real code.

## Run

Windows PowerShell:

```powershell
.\run.ps1
```

Linux / macOS / MSYS2:

```bash
./run.sh
```
