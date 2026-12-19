$ErrorActionPreference = "Stop"
$Root = (Resolve-Path (Join-Path $PSScriptRoot "..\..")).Path
$Build = if ($env:SINHA_BUILD_DIR) { $env:SINHA_BUILD_DIR } else { Join-Path $Root "build" }
$Include = if ($env:SINHA_INCLUDE_DIR) {
    $env:SINHA_INCLUDE_DIR
} elseif (Test-Path (Join-Path $Root "include\sinha_api.h")) {
    Join-Path $Root "include"
} else {
    Join-Path $Build "include"
}
$Cc = if ($env:CC) {
    $env:CC
} elseif (Get-Command gcc -ErrorAction SilentlyContinue) {
    "gcc"
} elseif (Test-Path "C:\msys64\ucrt64\bin\gcc.exe") {
    "C:\msys64\ucrt64\bin\gcc.exe"
} else {
    "gcc"
}
$OutDir = Join-Path $PSScriptRoot ".build"
New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
$Out = Join-Path $OutDir "sinha-c-api-example.exe"

$Defs = @()
if ([System.Environment]::OSVersion.Platform -eq [System.PlatformID]::Win32NT) {
    $Defs += "-DSINHA_USE_SHARED"
}

& $Cc -std=c11 -O2 -Wall -Wextra "-I$Include" @Defs `
    (Join-Path $PSScriptRoot "main.c") "-L$Build\lib" -lsinha -o $Out
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

$env:PATH = "$Build\bin;$env:PATH"
& $Out
exit $LASTEXITCODE
