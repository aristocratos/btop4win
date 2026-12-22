#!/usr/bin/env bash
# Build with the latest installed Visual Studio (Build Tools) from Git Bash.
# Usage: ./build.sh [Release|Debug|Release-LHM|Debug-LHM]
set -euo pipefail
cd "$(dirname "$0")"
VSWHERE="/c/Program Files (x86)/Microsoft Visual Studio/Installer/vswhere.exe"
MSBUILD="$("$VSWHERE" -latest -products '*' -find 'MSBuild/Current/Bin/MSBuild.exe')"
case "$("$VSWHERE" -latest -products '*' -property installationVersion)" in
	17.*) TOOLSET=v143 ;;
	*) TOOLSET=v145 ;;
esac
GIT_COMMIT="$(git rev-parse --short HEAD 2>/dev/null || true)"
"$(cygpath "$MSBUILD")" btop4win.sln -p:Configuration="${1:-Release}" -p:Platform=x64 -p:PlatformToolset="$TOOLSET" -p:GitCommit="$GIT_COMMIT" -m -v:minimal
