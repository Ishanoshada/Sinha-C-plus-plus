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
    $key = Join-Path $tmp "jwt.key"
    $signClaims = Join-Path $tmp "sign-claims.json"
    $encClaims = Join-Path $tmp "enc-claims.json"
    Write-Utf8NoBom $signClaims '{"role":"admin","scope":"read:reports"}'
    Write-Utf8NoBom $encClaims '{"secret":"top-secret","purpose":"demo"}'

    Write-Host "== generate Sinhala-JWT key =="
    Invoke-Sinha jwt keygen --out $key | Out-Null

    Write-Host "== key info (safe public fingerprint only) =="
    Invoke-Sinha jwt keyinfo --key-file $key --quiet

    Write-Host "== sign claims =="
    $token = Invoke-Sinha jwt sign --key-file $key `
        --claims-file $signClaims `
        --sub alice --iss example-issuer --aud demo-app --exp 1h --ascii --quiet
    Write-Host ($token.Substring(0, [Math]::Min(80, $token.Length)) + "...")

    Write-Host "== verify token and print claims =="
    Invoke-Sinha jwt verify --key-file $key --iss example-issuer --aud demo-app --claims-only $token

    Write-Host "== encrypted token =="
    $enc = Invoke-Sinha jwt encrypt --key-file $key `
        --claims-file $encClaims --exp 10m --ascii --quiet
    Write-Host ($enc.Substring(0, [Math]::Min(80, $enc.Length)) + "...")
    Invoke-Sinha jwt decrypt --key-file $key --claims-only $enc

    Write-Host "OK: CLI JWT example completed"
}
finally {
    Remove-Item -Recurse -Force $tmp -ErrorAction SilentlyContinue
}
