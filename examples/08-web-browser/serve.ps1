param(
    [string]$WebDir = $env:SINHA_WEB_DIR,
    [int]$Port = 8080
)
$ErrorActionPreference = "Stop"
$Root = (Resolve-Path (Join-Path $PSScriptRoot "..\..")).Path
if (-not $WebDir) { $WebDir = Join-Path $Root "build-web\web" }

$Js = Join-Path $WebDir "sinha_web.js"
$Wasm = Join-Path $WebDir "sinha_web.wasm"
if (-not (Test-Path $Js) -or -not (Test-Path $Wasm)) {
    Write-Error "sinha_web.js / sinha_web.wasm not found in $WebDir (build the WebAssembly target or set SINHA_WEB_DIR)"
    exit 1
}

if ($env:PORT) { $Port = [int]$env:PORT }
$Stage = Join-Path ([System.IO.Path]::GetTempPath()) ("sinha-web-example-" + [guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Path $Stage | Out-Null
try {
    Copy-Item (Join-Path $PSScriptRoot "index.html") $Stage
    Copy-Item (Join-Path $PSScriptRoot "app.js") $Stage
    Copy-Item $Js $Stage
    Copy-Item $Wasm $Stage
    Write-Host "Serving Sinha WebAssembly example at http://localhost:$Port (Ctrl+C to stop)"
    Push-Location $Stage
    try {
        & python -m http.server $Port
    } finally {
        Pop-Location
    }
}
finally {
    Remove-Item -Recurse -Force $Stage -ErrorAction SilentlyContinue
}
