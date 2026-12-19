$ErrorActionPreference = "Stop"
[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false)
$OutputEncoding = [System.Text.UTF8Encoding]::new($false)

$Root = (Resolve-Path (Join-Path $PSScriptRoot "..\..")).Path
$Sinha = if ($env:SINHA_BIN) { $env:SINHA_BIN } else { Join-Path $Root "build\bin\sinha.exe" }
if (-not (Test-Path $Sinha)) {
    Write-Error "sinha.exe not found at $Sinha (build the project or set SINHA_BIN)"
    exit 1
}

function Invoke-Sinha {
    $previous = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    try {
        $output = & $Sinha @args 2>&1
        $code = $LASTEXITCODE
    } finally {
        $ErrorActionPreference = $previous
    }
    $text = ($output | ForEach-Object { "$_" }) -join "`n"
    if ($code -ne 0) {
        throw "sinha $($args -join ' ') failed with exit code ${code}: $text"
    }
    return $text
}

$tmp = Join-Path ([System.IO.Path]::GetTempPath()) ("sinha-example-" + [guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Path $tmp | Out-Null
$oldPw = $env:SINHA_PW
try {
    $pub = Join-Path $tmp "pub.key"
    $priv = Join-Path $tmp "priv.key"
    $msg = "pay 900 LKR to Alice"
    $cipher = Join-Path $tmp "message.rsa"
    $plain = Join-Path $tmp "message.txt"
    $sig = Join-Path $tmp "message.sig"

    $env:SINHA_PW = "Correct-Horse-Battery-Staple-2026!"

    Write-Host "== generate 2048-bit RSA keypair (private key sealed with password) =="
    Invoke-Sinha rsa keygen --bits 2048 --pub-out $pub --priv-out $priv --password-env SINHA_PW | Out-Null

    Write-Host "== public key fingerprint =="
    Invoke-Sinha rsa fingerprint --pub $pub

    Write-Host "== RSA-OAEP hybrid encrypt =="
    Invoke-Sinha rsa encrypt --pub $pub --out $cipher $msg | Out-Null
    Invoke-Sinha rsa decrypt --priv $priv --password-env SINHA_PW --file $cipher --out $plain | Out-Null
    $decrypted = Get-Content -Raw $plain
    if ($decrypted -ne $msg) {
        throw "RSA decrypt mismatch: $decrypted"
    }
    Write-Host "RSA decrypted: $decrypted"

    Write-Host "== RSA-PSS sign =="
    Invoke-Sinha rsa sign --priv $priv --password-env SINHA_PW --out $sig $msg | Out-Null
    $verified = Invoke-Sinha rsa verify --pub $pub --sig $sig $msg
    if ($verified -ne "True") {
        throw "RSA signature verification failed: $verified"
    }
    Write-Host "RSA signature verified."

    Write-Host "OK: CLI RSA example completed"
}
finally {
    Remove-Item -Recurse -Force $tmp -ErrorAction SilentlyContinue
    if ($null -eq $oldPw) { Remove-Item Env:SINHA_PW -ErrorAction SilentlyContinue } else { $env:SINHA_PW = $oldPw }
}
