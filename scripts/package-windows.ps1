<#
.SYNOPSIS
    Builds a Release coro-ldap-browser for Windows and packages it as a zip.

.DESCRIPTION
    -Flavor dlls    coro-ldap-browser.exe with every DLL it needs (Slint, coro-ldap,
                    Capy/Corosio, ICU, OpenSSL and its legacy provider) and the
                    VC++ runtime DLLs it imports, taken from Visual Studio's redist folder.
    -Flavor static  one self-contained coro-ldap-browser.exe: static CRT (/MT), vcpkg's
                    x64-windows-static ICU (data included) and OpenSSL, Slint built from
                    source as a static library (needs cargo / rustup, stable MSVC toolchain).

    ICU and OpenSSL come from vcpkg in manifest mode (packaging/windows/vcpkg.json),
    installed under build/vcpkg_installed/<triplet>. coro-ldap (v0.3.0) and Slint are fetched
    at the versions CMakeLists.txt pins, never an installed copy; -CoroLdapSourceDir builds
    a local coro-ldap checkout instead (FETCHCONTENT_SOURCE_DIR_CORO_LDAP).

    Output: build/dist/coro-ldap-browser-<version>-win64-<flavor>/ and a .zip of it.
    After packaging, every DLL the executables import is checked with dumpbin
    (dlls: each one is shipped or a Windows system DLL; static: system DLLs only),
    and the packaged exe is started once in its headless screenshot mode.

.EXAMPLE
    pwsh -File scripts/package-windows.ps1 -Flavor dlls
    pwsh -File scripts/package-windows.ps1 -Flavor static
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][ValidateSet('dlls', 'static')][string]$Flavor,
    # Visual Studio installation (found with vswhere when empty).
    [string]$VsInstallDir = '',
    # Build tree (default build/pkg-<flavor>).
    [string]$BuildDir = '',
    # Where packages go (default build/dist).
    [string]$OutDir = '',
    # A local coro-ldap checkout instead of the pinned release.
    [string]$CoroLdapSourceDir = '',
    # Also build the tests and run them with ctest before packaging.
    [switch]$Test,
    # Delete the build tree first.
    [switch]$Clean,
    # Skip starting the packaged executable.
    [switch]$SkipSmokeTest
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 3

$repo = Split-Path -Parent $PSScriptRoot
if (-not $BuildDir) { $BuildDir = Join-Path $repo "build/pkg-$Flavor" }
if (-not $OutDir) { $OutDir = Join-Path $repo 'build/dist' }
$triplet = if ($Flavor -eq 'static') { 'x64-windows-static' } else { 'x64-windows' }
# One tree per triplet: a manifest-mode install removes the other triplets' packages.
$vcpkgInstalled = Join-Path $repo "build/vcpkg_installed/$triplet"

function Write-Step([string]$m) { Write-Host "==> $m" -ForegroundColor Cyan }

# --- the MSVC x64 developer environment ---------------------------------------------------
if (-not $VsInstallDir) {
    $vswhere = Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio/Installer/vswhere.exe'
    if (Test-Path $vswhere) {
        # The latest one with the C++ tools; with several installed, pass -VsInstallDir.
        $VsInstallDir = & $vswhere -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath
    }
}
if (-not $VsInstallDir -or -not (Test-Path $VsInstallDir)) { throw 'Visual Studio with the C++ tools not found: pass -VsInstallDir' }
$vcvars = Join-Path $VsInstallDir 'VC/Auxiliary/Build/vcvars64.bat'
if (-not $env:VCToolsRedistDir -or -not (Get-Command cl.exe -ErrorAction SilentlyContinue)) {
    Write-Step "MSVC environment from $vcvars"
    $envDump = & cmd.exe /d /s /c "`"$vcvars`" >nul 2>&1 && set"
    if ($LASTEXITCODE -ne 0) { throw "vcvars64.bat failed" }
    foreach ($line in $envDump) {
        if ($line -match '^([^=]+)=(.*)$') { [Environment]::SetEnvironmentVariable($Matches[1], $Matches[2]) }
    }
}
if (-not $env:VCPKG_ROOT) { $env:VCPKG_ROOT = Join-Path $VsInstallDir 'VC/vcpkg' }
$toolchain = Join-Path $env:VCPKG_ROOT 'scripts/buildsystems/vcpkg.cmake'
if (-not (Test-Path $toolchain)) { throw "vcpkg toolchain not found: $toolchain (set VCPKG_ROOT)" }
if (-not (Get-Command cargo -ErrorAction SilentlyContinue)) {
    throw 'cargo not found: Slint is built from source and needs Rust (https://rustup.rs, stable-x86_64-pc-windows-msvc)'
}

# --- configure and build ------------------------------------------------------------------
if ($Clean -and (Test-Path $BuildDir)) { Remove-Item -Recurse -Force $BuildDir }
$cmakeArgs = @(
    '-S', $repo, '-B', $BuildDir, '-G', 'Ninja',
    '-DCMAKE_BUILD_TYPE=Release',
    "-DCMAKE_TOOLCHAIN_FILE=$toolchain",
    "-DVCPKG_TARGET_TRIPLET=$triplet",
    '-DVCPKG_MANIFEST_MODE=ON',
    "-DVCPKG_MANIFEST_DIR=$(Join-Path $repo 'packaging/windows')",
    "-DVCPKG_INSTALLED_DIR=$vcpkgInstalled",
    "-DBROWSER_BUILD_TESTS=$(if ($Test) { 'ON' } else { 'OFF' })",
    '-DBROWSER_BUILD_GUI=ON',
    # The pinned coro-ldap release, not whatever jhetz_ldap package this machine has.
    '-DCMAKE_DISABLE_FIND_PACKAGE_jhetz_ldap=ON'
)
if ($CoroLdapSourceDir) { $cmakeArgs += "-DFETCHCONTENT_SOURCE_DIR_CORO_LDAP=$((Resolve-Path $CoroLdapSourceDir).Path)" }
if ($Flavor -eq 'static') {
    $cmakeArgs += '-DBUILD_SHARED_LIBS=OFF', '-DCMAKE_MSVC_RUNTIME_LIBRARY=MultiThreaded', '-DCMAKE_POLICY_DEFAULT_CMP0091=NEW'
} else {
    $cmakeArgs += '-DBUILD_SHARED_LIBS=ON', '-DCMAKE_MSVC_RUNTIME_LIBRARY=MultiThreadedDLL', '-DCMAKE_POLICY_DEFAULT_CMP0091=NEW'
}
Write-Step "Configure ($Flavor, $triplet) in $BuildDir"
& cmake @cmakeArgs
if ($LASTEXITCODE -ne 0) { throw 'cmake configure failed' }
Write-Step 'Build'
if ($Test) { & cmake --build $BuildDir --config Release } else { & cmake --build $BuildDir --config Release --target coro-ldap-browser }
if ($LASTEXITCODE -ne 0) { throw 'cmake build failed' }
if ($Test) {
    Write-Step 'Tests'
    & ctest --test-dir $BuildDir --output-on-failure
    if ($LASTEXITCODE -ne 0) { throw 'tests failed' }
}

$cache = Get-Content (Join-Path $BuildDir 'CMakeCache.txt')
$buildType = ($cache | Select-String '^CMAKE_BUILD_TYPE:STRING=(.*)$').Matches[0].Groups[1].Value
if ($buildType -ne 'Release') { throw "refusing to package a $buildType build" }
$version = (Select-String -Path (Join-Path $repo 'CMakeLists.txt') -Pattern 'project\(\S+ VERSION (\S+)').Matches[0].Groups[1].Value
$exe = Join-Path $BuildDir 'coro-ldap-browser.exe'
if (-not (Test-Path $exe)) { throw "not built: $exe" }

# --- dependency checks --------------------------------------------------------------------
function Get-Imports([string]$file) {
    $out = & dumpbin.exe /nologo /dependents $file
    if ($LASTEXITCODE -ne 0) { throw "dumpbin failed on $file" }
    $out | Where-Object { $_ -match '^\s+(\S+\.dll)\s*$' } | ForEach-Object { $Matches[1] }
}
$system32 = Join-Path $env:SystemRoot 'System32'
$crtDir = Get-ChildItem -Directory (Join-Path $env:VCToolsRedistDir 'x64') -Filter 'Microsoft.VC*.CRT' | Select-Object -First 1
if (-not $crtDir) { throw "no Microsoft.VC*.CRT under $env:VCToolsRedistDir\x64" }
$crtNames = Get-ChildItem $crtDir.FullName -Filter *.dll | ForEach-Object { $_.Name.ToLowerInvariant() }
# Debug runtimes never ship (and are not redistributable).
$debugCrt = '^(msvcp\d+d|vcruntime\d+(_\d)?d|ucrtbased|concrt\d+d|vccorlib\d+d)\.dll$'
function Test-SystemDll([string]$name) {
    $n = $name.ToLowerInvariant()
    if ($crtNames -contains $n) { return $false }   # installed in System32 here, not on a clean PC
    if ($n -match '^(api|ext)-ms-') { return $true }
    return Test-Path (Join-Path $system32 $name)
}

$stage = Join-Path $OutDir "coro-ldap-browser-$version-win64-$Flavor"
$zip = "$stage.zip"
if (Test-Path $stage) { Remove-Item -Recurse -Force $stage }
if (Test-Path $zip) { Remove-Item -Force $zip }
New-Item -ItemType Directory -Force $stage | Out-Null
Copy-Item $exe $stage

if ($Flavor -eq 'dlls') {
    Write-Step 'Collect the DLLs the executable imports'
    # Plugins loaded at run time rather than imported: OpenSSL's legacy provider.
    $queue = [System.Collections.Generic.Queue[string]]::new()
    $queue.Enqueue($exe)
    $legacy = Join-Path $BuildDir 'legacy.dll'
    if (Test-Path $legacy) { $queue.Enqueue($legacy); Copy-Item $legacy $stage }
    $seen = @{}
    $missing = @()
    while ($queue.Count -gt 0) {
        foreach ($dll in Get-Imports $queue.Dequeue()) {
            $key = $dll.ToLowerInvariant()
            if ($seen.ContainsKey($key)) { continue }
            $seen[$key] = $true
            if ($key -match $debugCrt) { throw "Debug runtime imported: $dll" }
            $local = Join-Path $BuildDir $dll
            # vcpkg copies DLLs only next to what links them directly (not libssl, which Corosio's DLL imports).
            if (-not (Test-Path $local)) { $local = Join-Path $vcpkgInstalled "$triplet/bin/$dll" }
            $crt = Join-Path $crtDir.FullName $dll
            if (Test-Path $local) {
                Copy-Item $local $stage; $queue.Enqueue($local)
            } elseif (Test-Path $crt) {
                Copy-Item $crt $stage; $queue.Enqueue($crt)
            } elseif (-not (Test-SystemDll $dll)) {
                $missing += $dll
            }
        }
    }
    if ($missing) { throw "imported but neither built, VC runtime nor system: $($missing -join ', ')" }
} else {
    Write-Step 'Check the executable imports only Windows system DLLs'
    $report = & dumpbin.exe /nologo /dependents $exe
    $report | Set-Content (Join-Path $OutDir "coro-ldap-browser-$version-win64-static.dependents.txt")
    $report | Write-Host
    $bad = Get-Imports $exe | Where-Object { -not (Test-SystemDll $_) -or $_ -match '^api-ms-win-crt-' -or $_ -match $debugCrt }
    if ($bad) { throw "the static executable still imports: $($bad -join ', ')" }
}

# --- smoke test: the packaged exe renders its welcome screen headless -----------------------
if (-not $SkipSmokeTest) {
    Write-Step 'Start the packaged executable (--screenshot)'
    $ppm = Join-Path ([IO.Path]::GetTempPath()) "coro-ldap-browser-$Flavor-smoke.ppm"
    if (Test-Path $ppm) { Remove-Item -Force $ppm }
    $p = Start-Process -FilePath (Join-Path $stage 'coro-ldap-browser.exe') -WorkingDirectory $stage `
        -ArgumentList '--screenshot', "`"$ppm`"", '--scene', 'welcome' -PassThru
    if (-not $p.WaitForExit(60000)) { $p.Kill(); throw 'the packaged executable did not finish within 60 s' }
    if ($p.ExitCode -ne 0 -or -not (Test-Path $ppm)) { throw "the packaged executable failed (exit code $($p.ExitCode))" }
    Write-Host "ok: exit code 0, $((Get-Item $ppm).Length) bytes of screenshot"
    Remove-Item -Force $ppm
}

Compress-Archive -Path (Join-Path $stage '*') -DestinationPath $zip
Write-Step 'Package'
Get-ChildItem $stage | Sort-Object Name | Format-Table Name, Length -AutoSize | Out-String | Write-Host
$exeSize = (Get-Item (Join-Path $stage 'coro-ldap-browser.exe')).Length
$dirSize = (Get-ChildItem $stage | Measure-Object Length -Sum).Sum
Write-Host ("{0}`n  exe {1:N1} MB, folder {2:N1} MB, zip {3:N1} MB" -f $zip, ($exeSize / 1MB), ($dirSize / 1MB), ((Get-Item $zip).Length / 1MB))
