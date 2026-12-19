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

Write-Host "== version =="
Invoke-Sinha --version

Write-Host "== sponge hash =="
$hash = Invoke-Sinha hash "hello from Sinha"
Write-Host $hash

Write-Host "== hash-verify =="
Invoke-Sinha hash-verify $hash "hello from Sinha"

Write-Host "== keyed MAC =="
$tag = Invoke-Sinha mac "secret-key" "authenticated message"
Write-Host $tag
Invoke-Sinha mac-verify "secret-key" $tag "authenticated message"

Write-Host "== GF(2^6) check code over the Sinhala hash text =="
$checked = Invoke-Sinha check encode $hash
Write-Host $checked
Invoke-Sinha check verify $checked

Write-Host "== fingerprint =="
Invoke-Sinha fingerprint "hello from Sinha"

Write-Host "OK: CLI hash/MAC/check example completed"
