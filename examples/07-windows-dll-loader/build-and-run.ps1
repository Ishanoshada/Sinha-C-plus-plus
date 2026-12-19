$ErrorActionPreference = "Stop"
[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false)

$Root = (Resolve-Path (Join-Path $PSScriptRoot "..\..")).Path
$Build = if ($env:SINHA_BUILD_DIR) { $env:SINHA_BUILD_DIR } else { Join-Path $Root "build" }
$Cxx = if ($env:CXX) {
    $env:CXX
} elseif (Get-Command g++ -ErrorAction SilentlyContinue) {
    "g++"
} elseif (Test-Path "C:\msys64\ucrt64\bin\g++.exe") {
    "C:\msys64\ucrt64\bin\g++.exe"
} else {
    "g++"
}
$OutDir = Join-Path $PSScriptRoot ".build"
New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
$Out = Join-Path $OutDir "sinha-dll-loader.exe"

& $Cxx -std=c++17 -O2 -Wall -Wextra (Join-Path $PSScriptRoot "main.cpp") -o $Out
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

$Dll = Join-Path $Build "bin\sinha.dll"
if (-not (Test-Path $Dll)) {
    Write-Error "sinha.dll not found at $Dll (build the project or set SINHA_BUILD_DIR)"
    exit 1
}
& $Out $Dll
exit $LASTEXITCODE
