#!/usr/bin/env bash
# Build btop-win with the installed Visual Studio Build Tools (v145 toolset).
# Usage: ./build.sh [Release|Debug|Release-LHM|Debug-LHM]
set -euo pipefail
CONF="${1:-Release}"
MSBUILD="/c/Program Files (x86)/Microsoft Visual Studio/18/BuildTools/MSBuild/Current/Bin/MSBuild.exe"
GIT_COMMIT="$(git rev-parse --short HEAD 2>/dev/null || true)"
"$MSBUILD" btop4win.sln -p:Configuration="$CONF" -p:Platform=x64 -p:PlatformToolset=v145 -p:GitCommit="$GIT_COMMIT" -m -v:minimal
