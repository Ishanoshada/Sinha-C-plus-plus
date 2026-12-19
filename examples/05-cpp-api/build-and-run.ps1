$ErrorActionPreference = "Stop"
$Root = (Resolve-Path (Join-Path $PSScriptRoot "..\..")).Path
$Build = if ($env:SINHA_BUILD_DIR) { $env:SINHA_BUILD_DIR } else { Join-Path $Root "build" }
$Include = if ($env:SINHA_INCLUDE_DIR) {
    $env:SINHA_INCLUDE_DIR
} elseif (Test-Path (Join-Path $Root "include\sinha\sinha.hpp")) {
    Join-Path $Root "include"
} else {
    Join-Path $Build "include"
}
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
$Out = Join-Path $OutDir "sinha-cpp-example.exe"

& $Cxx -std=c++17 -O2 -Wall -Wextra "-I$Include" `
    (Join-Path $PSScriptRoot "main.cpp") "-L$Build\lib" -lsinha -o $Out
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

$env:PATH = "$Build\bin;$env:PATH"
& $Out
exit $LASTEXITCODE
