# Run in an x64 Visual Studio Developer PowerShell with symbolic link privileges.
$ErrorActionPreference = 'Stop'
$repo = Split-Path $PSScriptRoot
$root = Join-Path $repo "build\paths-$([guid]::NewGuid())"
New-Item -ItemType Directory -Path "$root\Package\themes","$root\Links\themes" | Out-Null
Copy-Item -LiteralPath "$repo\themes" -Destination "$root\Bundled" -Recurse
Push-Location $root
try {
    $sources = 'paths','theme','tools','config' | ForEach-Object { "$repo\src\btop_$_.cpp" }
    & cl.exe /nologo /std:c++latest /EHsc /MT /MP /bigobj /UNDEBUG /DUNICODE /D_UNICODE `
        "/I$repo\src" "/I$repo\include" @sources "$PSScriptRoot\paths.cpp" /Fe:Package\btop4win.exe `
        /link user32.lib advapi32.lib shell32.lib ole32.lib oleaut32.lib uuid.lib
    if ($LASTEXITCODE) { throw 'Test build failed' }
    New-Item -ItemType SymbolicLink -Path "$root\Links\btop.exe" -Target "$root\Package\btop4win.exe" | Out-Null
    & "$root\Links\btop.exe"
    if ($LASTEXITCODE) { throw 'Path tests failed' }
    'Path tests passed.'
} finally {
    Pop-Location
}
