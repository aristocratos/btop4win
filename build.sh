#!/usr/bin/env bash
# Build btop-win with the installed Visual Studio Build Tools (v145 toolset).
# Usage: ./build.sh [Release|Debug|Release-LHM|Debug-LHM]
set -euo pipefail
CONF="${1:-Release}"
MSBUILD="/c/Program Files (x86)/Microsoft Visual Studio/18/BuildTools/MSBuild/Current/Bin/MSBuild.exe"
"$MSBUILD" btop4win.sln -p:Configuration="$CONF" -p:Platform=x64 -p:PlatformToolset=v145 -m -v:minimal
