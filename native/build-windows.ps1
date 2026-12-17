<#
.SYNOPSIS
Builds hyperdht.dll (libsodium static) and the pinned shared libuv (uv.dll) for win-x64 or win-arm64 (-Arch, default:
the host architecture), then optionally
runs the ABI probe and the native tests with ITNET_REQUIRE_NATIVE=1.

.DESCRIPTION
Requires Visual Studio 2022+ with the C++ workload and its Clang (clang-cl) component, plus git and the .NET SDK.
Dependencies come from vcpkg pinned to the commit in native/vcpkg/vcpkg.json (libuv 1.51.0 shared,
libsodium 1.0.22 static, triplet native/vcpkg/triplets/<arch>-windows-itnet.cmake). win-arm64 must be built on an
ARM64 host with the Visual Studio ARM64 C++ and Clang components; cross-compiling is not used, so the tests run natively. libhyperdht and libudx
are compiled with clang-cl because libudx uses the GNU "?:" extension that MSVC cl rejects.
#>
[CmdletBinding()]
param(
    [ValidateSet('x64', 'arm64')]
    [string] $Arch = $(if ([System.Runtime.InteropServices.RuntimeInformation]::OSArchitecture -eq 'Arm64') { 'arm64' } else { 'x64' }),
    [string] $OutputDir,
    [string] $WorkDir,
    [switch] $Verify
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

function Invoke-Checked([string] $File, [string[]] $Arguments) {
    & $File @Arguments
    if ($LASTEXITCODE -ne 0) { throw "$File failed with exit code $LASTEXITCODE" }
}

$root = Split-Path $PSScriptRoot -Parent
$src = Join-Path $PSScriptRoot 'hyperdht-cpp'
$manifestDir = Join-Path $PSScriptRoot 'vcpkg'
$rid = "win-$Arch"
if (-not $OutputDir) { $OutputDir = Join-Path $PSScriptRoot "artifacts\$rid" }
if (-not $WorkDir) { $WorkDir = Join-Path $PSScriptRoot "artifacts\work-$rid" }
$triplet = "$Arch-windows-itnet"
$hostArch = if ([System.Runtime.InteropServices.RuntimeInformation]::OSArchitecture -eq 'Arm64') { 'arm64' } else { 'x64' }
if ($hostArch -ne $Arch) { throw "Building $rid on a $hostArch host is not supported: the ABI probe and tests must run natively." }
$baseline = (Get-Content (Join-Path $manifestDir 'vcpkg.json') -Raw | ConvertFrom-Json).'builtin-baseline'
New-Item -ItemType Directory -Force $OutputDir, $WorkDir | Out-Null
$OutputDir = (Resolve-Path $OutputDir).Path
$WorkDir = (Resolve-Path $WorkDir).Path

# Visual Studio developer environment (imported into this process).
$vswhere = Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio\Installer\vswhere.exe'
$vcComponent = if ($Arch -eq 'arm64') { 'Microsoft.VisualStudio.Component.VC.Tools.ARM64' } else { 'Microsoft.VisualStudio.Component.VC.Tools.x86.x64' }
$vs = & $vswhere -latest -products * -requires $vcComponent -property installationPath
if (-not $vs) { throw "Visual Studio with the C++ $Arch tools was not found." }
$vcvars = Join-Path $vs $(if ($Arch -eq 'arm64') { 'VC\Auxiliary\Build\vcvarsarm64.bat' } else { 'VC\Auxiliary\Build\vcvars64.bat' })
& $env:ComSpec /c "`"$vcvars`" >nul && set" | ForEach-Object {
    if ($_ -match '^([^=]+)=(.*)$') { [Environment]::SetEnvironmentVariable($Matches[1], $Matches[2]) }
}
$clangCl = Join-Path $vs $(if ($Arch -eq 'arm64') { 'VC\Tools\Llvm\ARM64\bin\clang-cl.exe' } else { 'VC\Tools\Llvm\x64\bin\clang-cl.exe' })
if (-not (Test-Path $clangCl)) { throw "clang-cl not found at $clangCl (install the VS 'C++ Clang tools' component)." }
foreach ($tool in 'cmake', 'ninja', 'dumpbin') {
    if (-not (Get-Command $tool -ErrorAction SilentlyContinue)) { throw "$tool not found in the Visual Studio developer environment." }
}

# vcpkg pinned to the manifest baseline.
$vcpkgRoot = Join-Path $WorkDir 'vcpkg'
if (-not (Test-Path (Join-Path $vcpkgRoot '.git'))) {
    Invoke-Checked git @('clone', '--quiet', 'https://github.com/microsoft/vcpkg.git', $vcpkgRoot)
}
Invoke-Checked git @('-C', $vcpkgRoot, 'fetch', '--quiet', 'origin', $baseline)
Invoke-Checked git @('-C', $vcpkgRoot, 'checkout', '--quiet', $baseline)
if (-not (Test-Path (Join-Path $vcpkgRoot 'vcpkg.exe'))) {
    Invoke-Checked (Join-Path $vcpkgRoot 'bootstrap-vcpkg.bat') @('-disableMetrics')
}
$installed = Join-Path $WorkDir 'vcpkg_installed'
Invoke-Checked (Join-Path $vcpkgRoot 'vcpkg.exe') @(
    'install', "--triplet=$triplet", "--overlay-triplets=$(Join-Path $manifestDir 'triplets')",
    "--x-manifest-root=$manifestDir", "--x-install-root=$installed", '--disable-metrics')
$prefix = Join-Path $installed $triplet

$uvVersion = Get-Content (Join-Path $prefix 'include\uv\version.h') -Raw
if ($uvVersion -notmatch '#define UV_VERSION_MAJOR 1\s' -or $uvVersion -notmatch '#define UV_VERSION_MINOR 51\s') {
    throw 'vcpkg libuv is not the required 1.51.x.'
}
$sodiumVersion = Get-Content (Join-Path $prefix 'include\sodium\version.h') -Raw
if ($sodiumVersion -notmatch 'SODIUM_VERSION_STRING\s+"1\.0\.22"') { throw 'vcpkg libsodium is not 1.0.22.' }
if (Test-Path (Join-Path $prefix 'bin\libsodium.dll')) { throw 'libsodium must be static, but a DLL was installed.' }
# Objects compiled with /guard:cf carry .gfids sections; the static libsodium is linked into hyperdht.dll.
$sodiumGfids = @((& dumpbin /nologo /headers (Join-Path $prefix 'lib\libsodium.lib')) -match '\.gfids').Count
if ($sodiumGfids -eq 0) { throw 'libsodium.lib has no .gfids sections: it was not compiled with /guard:cf.' }
Write-Host "libsodium.lib: $sodiumGfids .gfids section headers (/guard:cf)"

# libhyperdht (shared) with clang-cl.
$build = Join-Path $WorkDir 'hyperdht'
Invoke-Checked cmake @(
    '-S', $src, '-B', $build, '-G', 'Ninja',
    '-DCMAKE_BUILD_TYPE=Release', '-DBUILD_SHARED_LIBS=ON', '-DHYPERDHT_BUILD_TESTS=OFF',
    "-DCMAKE_C_COMPILER=$clangCl", "-DCMAKE_CXX_COMPILER=$clangCl",
    # libudx passes int* to Winsock setsockopt(const char*); Clang 20+ errors where MSVC cl only warns (C4133).
    # Control Flow Guard (owner decision, docs/STATUS.md 8.7): compile and link with /guard:cf.
    '-DCMAKE_C_FLAGS_INIT=-Wno-error=incompatible-pointer-types /guard:cf', '-DCMAKE_CXX_FLAGS_INIT=/guard:cf',
    '-DCMAKE_SHARED_LINKER_FLAGS_INIT=/guard:cf', '-DCMAKE_EXPORT_COMPILE_COMMANDS=ON',
    "-DCMAKE_TOOLCHAIN_FILE=$(Join-Path $vcpkgRoot 'scripts\buildsystems\vcpkg.cmake')",
    "-DVCPKG_TARGET_TRIPLET=$triplet", "-DVCPKG_INSTALLED_DIR=$installed", '-DVCPKG_MANIFEST_MODE=OFF')
Invoke-Checked cmake @('--build', $build)

# Every hyperdht/libudx translation unit must be CF-instrumented; scan-native.py checks the linked images.
$commands = Get-Content (Join-Path $build 'compile_commands.json') -Raw | ConvertFrom-Json
$unguarded = @($commands | ForEach-Object { $_ } | Where-Object { $_.command -notmatch '(^|\s)[/-]guard:cf(\s|$)' })
if (@($commands).Count -eq 0 -or $unguarded.Count -gt 0) {
    throw "Compile commands without /guard:cf: $(@($unguarded | ForEach-Object { $_.file }) -join ', ')"
}
Write-Host "/guard:cf on all $(@($commands).Count) hyperdht/libudx compile commands"

Copy-Item (Join-Path $build 'hyperdht.dll') $OutputDir -Force
Copy-Item (Join-Path $prefix 'bin\uv.dll') $OutputDir -Force

# Linkage evidence.
$deps = (& dumpbin /nologo /dependents (Join-Path $OutputDir 'hyperdht.dll')) -match '^\s+\S+\.dll$' | ForEach-Object { $_.Trim() }
$exports = & dumpbin /nologo /exports (Join-Path $OutputDir 'hyperdht.dll')
$hyperdhtExports = @($exports -match '\shyperdht_\w+$').Count
$foreignExports = @($exports -match '\s(uv_|sodium_|crypto_)\w+$').Count
Write-Host "hyperdht.dll dependencies: $($deps -join ', ')"
Write-Host "hyperdht_* exports: $hyperdhtExports; uv_/sodium_/crypto_ exports (must be 0): $foreignExports"
if ($deps -notcontains 'uv.dll') { throw 'hyperdht.dll does not import the shared uv.dll.' }
if ($deps | Where-Object { $_ -match 'sodium' }) { throw 'hyperdht.dll must not depend on a shared libsodium.' }
# Every HYPERDHT_API declaration in the public header must be exported, and nothing else.
$header = Join-Path $PSScriptRoot 'hyperdht-cpp/include/hyperdht/hyperdht.h'
$expectedExports = @(Select-String -Path $header -Pattern '^\s*HYPERDHT_API\b').Count
if ($expectedExports -lt 1 -or $hyperdhtExports -ne $expectedExports -or $foreignExports -ne 0) { throw "Unexpected hyperdht.dll export table (expected $expectedExports hyperdht_* exports)." }
Write-Host 'libuv 1.51.x (shared), libsodium 1.0.22 (static)'
Get-ChildItem $OutputDir | Format-Table Name, Length

if ($Verify) {
    $probe = Join-Path $WorkDir 'abi_probe.exe'
    Invoke-Checked $clangCl @('/nologo', '/std:c11', '/W4', '/WX', "/I$(Join-Path $src 'include')",
        (Join-Path $PSScriptRoot 'abi-probe\abi_probe.c'), "/Fe$probe", "/Fo$WorkDir\")
    $probeOutput = Join-Path (Split-Path $OutputDir -Parent) "abi-probe-$rid.txt"
    & $probe | Set-Content -Encoding ascii $probeOutput
    if ($LASTEXITCODE -ne 0) { throw 'ABI probe failed.' }

    $env:ITNET_REQUIRE_NATIVE = '1'
    $env:ITNET_ABI_PROBE_OUTPUT = $probeOutput
    Push-Location $root
    try {
        Invoke-Checked dotnet @('test', '--project', 'tests/IT.Cryptography.Tests', '-c', 'Release')
        Invoke-Checked dotnet @('test', '--project', 'tests/IT.Identity.Tests', '-c', 'Release')
        Invoke-Checked dotnet @('test', '--project', 'tests/IT.HyperDHT.Native.Tests', '-c', 'Release')
        Invoke-Checked dotnet @('test', '--project', 'tests/IT.HyperDHT.Tests', '-c', 'Release')
        Invoke-Checked dotnet @('test', '--project', 'tests/IT.Network.TestHarness.Tests', '-c', 'Release')
        Invoke-Checked dotnet @('test', '--project', 'tests/IT.Network.NatProbe.Tests', '-c', 'Release')
        Invoke-Checked dotnet @('test', '--project', 'tests/IT.Network.Relay.Tests', '-c', 'Release')
        Invoke-Checked dotnet @('test', '--project', 'tests/IT.Network.Tests', '-c', 'Release')
    }
    finally {
        Pop-Location
    }
}
