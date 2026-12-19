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

function Write-Utf8NoBom([string]$Path, [string]$Text) {
    [System.IO.File]::WriteAllText($Path, $Text, [System.Text.UTF8Encoding]::new($false))
}

$tmp = Join-Path ([System.IO.Path]::GetTempPath()) ("sinha-example-" + [guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Path $tmp | Out-Null
try {
    $key = Join-Path $tmp "demo.key"
    $wrongKey = Join-Path $tmp "wrong.key"
    $plain = Join-Path $tmp "plain.txt"
    $cipher = Join-Path $tmp "cipher.sinha"
    $out = Join-Path $tmp "plain.out"
    $pwCipher = Join-Path $tmp "password.sinha"

    Write-Host "== generate key =="
    Write-Utf8NoBom $key ((Invoke-Sinha keygen) + "`n")
    Write-Utf8NoBom $wrongKey ((Invoke-Sinha keygen) + "`n")
    Write-Utf8NoBom $plain "Sinha authenticated encryption from the CLI`n"

    Write-Host "== encrypt file with key file =="
    Invoke-Sinha encrypt --key-file $key --file $plain --out $cipher | Out-Null

    Write-Host "== decrypt file =="
    Invoke-Sinha decrypt --key-file $key --file $cipher --out $out | Out-Null
    if ((Get-Content -Raw $plain) -ne (Get-Content -Raw $out)) {
        throw "decrypted file does not match original"
    }
    Write-Host "Decrypted file matches original."

    Write-Host "== wrong key must be rejected =="
    $oldPreference = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    & $Sinha decrypt --key-file $wrongKey --file $cipher *> $null
    $wrongExit = $LASTEXITCODE
    $ErrorActionPreference = $oldPreference
    if ($wrongExit -eq 0) {
        throw "wrong key was accepted"
    }
    Write-Host "Wrong key rejected."

    Write-Host "== password mode via environment variable =="
    $env:SINHA_PW = "Correct-Horse-Battery-Staple-2026!"
    Invoke-Sinha encrypt --password-env SINHA_PW "password mode message" --out $pwCipher | Out-Null
    $plainText = Invoke-Sinha decrypt --password-env SINHA_PW --file $pwCipher
    if ($plainText -ne "password mode message") {
        throw "password decrypt mismatch: $plainText"
    }
    Write-Host "Password mode OK: $plainText"

    Write-Host "OK: CLI encrypt/decrypt example completed"
}
finally {
    Remove-Item -Recurse -Force $tmp -ErrorAction SilentlyContinue
    Remove-Item Env:SINHA_PW -ErrorAction SilentlyContinue
}
