<#
.SYNOPSIS
  Package-layout consumer test for the host Windows RID (win-x64 or win-arm64): packs IT.Network.Abstractions, IT.HyperDHT.Native and IT.HyperDHT with the
  built native assets of that RID into a temporary local feed, then restores, runs and publishes tests/consumer outside the
  repository. The packages are test-only and never published.
.NOTES
  Unlike native/consumer-test.sh (Linux, clean container), this runs on the build host, which has the MSVC runtime
  installed. A clean Windows load depends on the open VC++ runtime packaging decision (docs/STATUS.md).
  Requires native/artifacts/<rid> (native/build-windows.ps1).
#>
[CmdletBinding()]
param(
    [string] $WorkDir = (Join-Path ([IO.Path]::GetTempPath()) "itnet-consumer-$PID")
)

$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot -Parent
$suffix = 'consumertest'
$version = "0.0.0-$suffix"
$rid = if ([System.Runtime.InteropServices.RuntimeInformation]::OSArchitecture -eq 'Arm64') { 'win-arm64' } else { 'win-x64' }

function Invoke-Checked([scriptblock] $Command) {
    & $Command
    if ($LASTEXITCODE -ne 0) { throw "Command failed with exit code $LASTEXITCODE`: $Command" }
}

foreach ($asset in 'hyperdht.dll', 'uv.dll') {
    if (-not (Test-Path (Join-Path $root "native\artifacts\$rid\$asset"))) {
        throw "missing native\artifacts\$rid\$asset; run native/build-windows.ps1 first"
    }
}

if (Test-Path $WorkDir) { Remove-Item $WorkDir -Recurse -Force }
$feed = Join-Path $WorkDir 'feed'
$consumer = Join-Path $WorkDir 'consumer'
New-Item -ItemType Directory -Force $feed, $consumer | Out-Null
try {
    foreach ($project in 'IT.Network.Abstractions', 'IT.HyperDHT.Native', 'IT.HyperDHT') {
        Invoke-Checked { dotnet pack (Join-Path $root "src\$project") -c Release -p:IsPackable=true -p:VersionSuffix=$suffix -o $feed --nologo -v:q }
    }

    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $zip = [IO.Compression.ZipFile]::OpenRead((Join-Path $feed "IT.HyperDHT.Native.$version.nupkg"))
    try { $names = $zip.Entries.FullName } finally { $zip.Dispose() }
    Write-Host "native package assets: $(($names | Where-Object { $_ -like 'runtimes/*' }) -join ', ')"
    foreach ($required in "runtimes/$rid/native/hyperdht.dll", "runtimes/$rid/native/uv.dll") {
        if ($names -notcontains $required) { throw "missing from package: $required" }
    }

    Copy-Item (Join-Path $root 'tests\consumer\Consumer.csproj'), (Join-Path $root 'tests\consumer\Program.cs') $consumer
    # IT.* packages may only come from the local feed (no dependency confusion); everything else from nuget.org.
    @"
<?xml version="1.0" encoding="utf-8"?>
<configuration>
  <packageSources>
    <clear />
    <add key="local" value="$feed" />
    <add key="nuget.org" value="https://api.nuget.org/v3/index.json" />
  </packageSources>
  <packageSourceMapping>
    <packageSource key="local"><package pattern="IT.*" /></packageSource>
    <packageSource key="nuget.org"><package pattern="*" /></packageSource>
  </packageSourceMapping>
</configuration>
"@ | Set-Content -Path (Join-Path $consumer 'nuget.config') -Encoding utf8

    $env:NUGET_PACKAGES = Join-Path $WorkDir 'packages'
    Push-Location $consumer
    try {
        Write-Host '== dotnet run (portable, runtimes/<rid>/native via deps.json)'
        Invoke-Checked { dotnet run -c Release -p:ItNetPackageVersion=$version }
        Write-Host "== dotnet publish -r $rid (framework-dependent, RID-specific)"
        $out = Join-Path $WorkDir 'out'
        Invoke-Checked { dotnet publish -c Release -r $rid --self-contained false -p:ItNetPackageVersion=$version -o $out --nologo -v:q }
        Get-ChildItem $out -Name | Where-Object { $_ -match 'hyperdht|^uv' }
        Invoke-Checked { & (Join-Path $out 'Consumer.exe') }
    }
    finally {
        Pop-Location
        Remove-Item Env:\NUGET_PACKAGES
    }

    Write-Host 'consumer test passed (package layout; host is not a clean machine)'
}
finally {
    Remove-Item $WorkDir -Recurse -Force -ErrorAction SilentlyContinue
}
