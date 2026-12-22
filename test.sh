#!/usr/bin/env bash
# Build and run the tests with cl.exe, output in x64/test.
set -euo pipefail
cd "$(dirname "$0")"
VSWHERE="/c/Program Files (x86)/Microsoft Visual Studio/Installer/vswhere.exe"
VCVARS="$("$VSWHERE" -latest -products '*' -find 'VC/Auxiliary/Build/vcvars64.bat')"
mkdir -p x64/test
cat > x64/test/build.bat <<BAT
@echo off
call "$VCVARS" >nul 2>&1
cl /nologo /std:c++latest /EHsc /utf-8 /MP /MT /w /DFMT_HEADER_ONLY /DGPU_SUPPORT /D_CRT_SECURE_NO_WARNINGS /D_CRT_NONSTDC_NO_WARNINGS ^
 /DUNICODE /D_UNICODE /Isrc /Isrc\windows /Isrc\windows\compat /Iinclude /Itests\compat ^
 tests\*.cpp src\btop*.cpp src\windows\*.cpp /Fox64\test\ /Fex64\test\test.exe
BAT
cmd //c 'x64\test\build.bat' | grep -E 'error|warning' || true
x64/test/test.exe
