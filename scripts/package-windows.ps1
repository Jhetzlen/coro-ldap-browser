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
    installed under build/vcpkg_installed/<triplet>. coro-ldap (v0.5.0) and Slint are fetched
    at the versions CMakeLists.txt pins, never an installed copy; -CoroLdapSourceDir builds
    a local coro-ldap checkout instead (FETCHCONTENT_SOURCE_DIR_CORO_LDAP).

    Output: build/dist/coro-ldap-browser-<version>-win64-<flavor>/ and a .zip of it.
    After packaging, every DLL the executables import is checked with dumpbin
    (dlls: each one is shipped or a Windows system DLL; static: system DLLs only),
    and the packaged exe is started once in its headless screenshot mode.

    -Sign Authenticode-signs coro-ldap-browser.exe and, in the dlls flavour, our own DLLs
    (jhetz_ldap*, boost_capy*, boost_corosio*; skipped when already validly signed) with
    signtool from the Windows SDK, SHA-256 digest and an RFC 3161 timestamp (-TimestampUrl),
    before zipping, then checks them with `signtool verify /pa`; any failure fails the package.
    The certificate is -CertThumbprint (CurrentUser\My or LocalMachine\My) or -PfxPath, whose
    password is read from $env:CORO_LDAP_BROWSER_PFX_PASSWORD (never a parameter, never printed).
    With -AllowUntrustedRoot (a self-signed certificate), its public part is packaged beside the
    exe as coro-ldap-browser-signing.cer, with TRUST-THE-CERTIFICATE.txt on how to trust it.

.EXAMPLE
    pwsh -File scripts/package-windows.ps1 -Flavor dlls
    pwsh -File scripts/package-windows.ps1 -Flavor static
    pwsh -File scripts/package-windows.ps1 -Flavor dlls -Sign -CertThumbprint <sha1>
    $env:CORO_LDAP_BROWSER_PFX_PASSWORD = '...'
    pwsh -File scripts/package-windows.ps1 -Flavor static -Sign -PfxPath C:\keys\codesign.pfx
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
    [switch]$SkipSmokeTest,
    # Authenticode-sign the exe (and, in the dlls flavour, our own DLLs) before zipping.
    [switch]$Sign,
    # -Sign: SHA-1 thumbprint of a code-signing certificate in Cert:\CurrentUser\My or Cert:\LocalMachine\My.
    [string]$CertThumbprint = '',
    # -Sign: a .pfx file instead; its password comes from $env:CORO_LDAP_BROWSER_PFX_PASSWORD.
    [string]$PfxPath = '',
    # -Sign: RFC 3161 timestamp server.
    [string]$TimestampUrl = 'http://timestamp.digicert.com',
    # -Sign, testing only: accept a signature whose chain ends in an untrusted root
    # (a self-signed test certificate); still checks each file carries a well-formed signature.
    [switch]$AllowUntrustedRoot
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
        # The newest one with the C++ tools, previews included (VS 2026's MSVC 19.5x:
        # real symmetric transfer, no capy workaround); -VsInstallDir picks another.
        $VsInstallDir = & $vswhere -latest -prerelease -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath
    }
}
if (-not $VsInstallDir -or -not (Test-Path $VsInstallDir)) { throw 'Visual Studio with the C++ tools not found: pass -VsInstallDir' }
$vcvars = Join-Path $VsInstallDir 'VC/Auxiliary/Build/vcvars64.bat'
if (-not $env:VCToolsRedistDir -or -not (Get-Command cl.exe -ErrorAction SilentlyContinue)) {
    Write-Step "MSVC environment from $vcvars"
    $envDump = & cmd.exe /d /s /c "`"$vcvars`" >nul 2>&1 && set"
    if ($LASTEXITCODE -ne 0) { throw "vcvars64.bat failed" }
    foreach ($line in $envDump) {
        # A VCPKG_ROOT given by the caller wins over Visual Studio's own vcpkg.
        if ($line -match '^([^=]+)=(.*)$' -and -not ($Matches[1] -eq 'VCPKG_ROOT' -and $env:VCPKG_ROOT)) { [Environment]::SetEnvironmentVariable($Matches[1], $Matches[2]) }
    }
}
if (-not $env:VCPKG_ROOT) { $env:VCPKG_ROOT = Join-Path $VsInstallDir 'VC/vcpkg' }
$toolchain = Join-Path $env:VCPKG_ROOT 'scripts/buildsystems/vcpkg.cmake'
if (-not (Test-Path $toolchain)) { throw "vcpkg toolchain not found: $toolchain (set VCPKG_ROOT)" }
if (-not (Get-Command cargo -ErrorAction SilentlyContinue)) {
    throw 'cargo not found: Slint is built from source and needs Rust (https://rustup.rs, stable-x86_64-pc-windows-msvc)'
}

# --- signing setup (checked before the build, so a bad certificate fails fast) -------------
$codeSigningEku = '1.3.6.1.5.5.7.3.3'
if (-not $Sign -and ($CertThumbprint -or $PfxPath -or $AllowUntrustedRoot)) {
    throw '-CertThumbprint, -PfxPath and -AllowUntrustedRoot only apply with -Sign'
}
if ($Sign) {
    if ([bool]$CertThumbprint -eq [bool]$PfxPath) { throw '-Sign needs exactly one of -CertThumbprint or -PfxPath' }
    if ($CertThumbprint) {
        $CertThumbprint = ($CertThumbprint -replace '[^0-9A-Fa-f]', '').ToUpperInvariant()
        if ($CertThumbprint.Length -ne 40) { throw '-CertThumbprint must be a SHA-1 thumbprint (40 hex digits)' }
        $signCert = $null
        $signStoreArgs = @()
        foreach ($store in 'CurrentUser', 'LocalMachine') {
            $c = Get-Item "Cert:\$store\My\$CertThumbprint" -ErrorAction SilentlyContinue
            if ($c) { $signCert = $c; if ($store -eq 'LocalMachine') { $signStoreArgs = @('/sm') }; break }
        }
        if (-not $signCert) { throw "certificate $CertThumbprint not found in Cert:\CurrentUser\My or Cert:\LocalMachine\My" }
        if (-not $signCert.HasPrivateKey) { throw "certificate $CertThumbprint has no private key on this machine" }
        $signArgs = @('/sha1', $CertThumbprint, '/s', 'My') + $signStoreArgs
    } else {
        $PfxPath = (Resolve-Path $PfxPath).Path
        $pfxPassword = $env:CORO_LDAP_BROWSER_PFX_PASSWORD
        if (-not $pfxPassword) { throw "-PfxPath needs the password in the environment variable CORO_LDAP_BROWSER_PFX_PASSWORD" }
        try {
            $signCert = [System.Security.Cryptography.X509Certificates.X509Certificate2]::new(
                $PfxPath, $pfxPassword, [System.Security.Cryptography.X509Certificates.X509KeyStorageFlags]::EphemeralKeySet)
        } catch {
            throw "cannot open $PfxPath with the password from CORO_LDAP_BROWSER_PFX_PASSWORD"
        }
        if (-not $signCert.HasPrivateKey) { throw "$PfxPath holds no private key" }
        # signtool takes the password only as /p; it is passed straight through, never echoed.
        $signArgs = @('/f', $PfxPath, '/p', $pfxPassword)
    }
    if (-not ($signCert.EnhancedKeyUsageList | Where-Object { $_.ObjectId -eq $codeSigningEku })) {
        throw "certificate $($signCert.Subject) is not a code-signing certificate (no EKU $codeSigningEku)"
    }
    if ($signCert.NotAfter -lt (Get-Date)) { throw "certificate $($signCert.Subject) expired on $($signCert.NotAfter)" }

    # signtool.exe from the Windows SDK: the VS environment's SDK first, then the kits root.
    $candidates = @()
    if ($env:WindowsSdkVerBinPath) { $candidates += Join-Path $env:WindowsSdkVerBinPath 'x64/signtool.exe' }
    $kitsRoots = @($env:WindowsSdkDir)
    foreach ($key in 'HKLM:\SOFTWARE\Microsoft\Windows Kits\Installed Roots', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows Kits\Installed Roots') {
        $p = Get-ItemProperty $key -Name KitsRoot10 -ErrorAction SilentlyContinue
        if ($p) { $kitsRoots += $p.KitsRoot10 }
    }
    foreach ($root in $kitsRoots | Where-Object { $_ } | Select-Object -Unique) {
        $candidates += Get-ChildItem (Join-Path $root 'bin') -Directory -Filter '10.*' -ErrorAction SilentlyContinue |
            Sort-Object { [version]$_.Name } -Descending | ForEach-Object { Join-Path $_.FullName 'x64/signtool.exe' }
    }
    $signTool = $candidates | Where-Object { Test-Path $_ } | Select-Object -First 1
    if (-not $signTool) {
        throw 'signtool.exe not found: install the Windows SDK (Visual Studio Installer, "Windows 11 SDK") or run from a VS developer prompt'
    }
    Write-Step "Signing with $($signCert.Subject) ($($signCert.Thumbprint)), $signTool"
}

# --- configure and build ------------------------------------------------------------------
# A build tree configured with another cl.exe (another Visual Studio) starts afresh:
# CMake would otherwise mix the two compilers' objects.
$cache = Join-Path $BuildDir 'CMakeCache.txt'
if (-not $Clean -and (Test-Path $cache)) {
    $cl = (Get-Command cl.exe -ErrorAction SilentlyContinue).Source
    $cached = Select-String -Path $cache -Pattern '^CMAKE_CXX_COMPILER:\w+=(.*)$' | Select-Object -First 1
    if ($cl -and $cached -and ([IO.Path]::GetFullPath($cached.Matches[0].Groups[1].Value) -ne [IO.Path]::GetFullPath($cl))) {
        Write-Step "$BuildDir was configured with another compiler: starting afresh"
        $Clean = $true
    }
}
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

# --- licences of what the package contains ------------------------------------------------
if (-not (Get-Command python -ErrorAction SilentlyContinue)) {
    throw 'python not found: scripts/third-party-notices.py collects the licence texts the package must carry'
}
Write-Step 'Licences of the bundled software'
$share = Join-Path $vcpkgInstalled "$triplet/share"
& python (Join-Path $PSScriptRoot 'third-party-notices.py') (Join-Path $stage 'THIRD-PARTY-NOTICES.txt') $BuildDir `
    "ICU=$share/icu/copyright" "OpenSSL=$share/openssl/copyright"
if ($LASTEXITCODE -ne 0) { throw 'third-party-notices.py failed' }

# --- Authenticode signing, before the smoke test and the zip -------------------------------
if ($Sign) {
    $toSign = @(Join-Path $stage 'coro-ldap-browser.exe')
    if ($Flavor -eq 'dlls') {
        # Our own DLLs only; third-party ones are left as they come (and never re-signed).
        foreach ($dll in Get-ChildItem $stage -Filter *.dll | Where-Object { $_.Name -match '^(jhetz_ldap|boost_capy|boost_corosio)' }) {
            if ((Get-AuthenticodeSignature $dll.FullName).Status -eq 'Valid') {
                Write-Host "already signed (Valid), skipped: $($dll.Name)"
            } else {
                $toSign += $dll.FullName
            }
        }
    }
    Write-Step "Sign $($toSign.Count) file(s), SHA-256, timestamp $TimestampUrl"
    $signed = $false
    for ($attempt = 1; $attempt -le 3 -and -not $signed; $attempt++) {
        # $signArgs may hold the PFX password: never print it.
        & $signTool sign @signArgs /fd sha256 /tr $TimestampUrl /td sha256 /d 'coro-ldap-browser' @toSign
        if ($LASTEXITCODE -eq 0) { $signed = $true }
        elseif ($attempt -lt 3) { Write-Warning "signtool sign failed (attempt $attempt, often the timestamp server): retrying"; Start-Sleep -Seconds 5 }
    }
    if (-not $signed) { throw "signtool sign failed (certificate, or timestamp server $TimestampUrl unreachable)" }

    Write-Step 'Verify the signatures'
    foreach ($file in $toSign) {
        $sig = Get-AuthenticodeSignature $file
        if (-not $sig.SignerCertificate -or $sig.SignerCertificate.Thumbprint -ne $signCert.Thumbprint) {
            throw "not signed with $($signCert.Thumbprint): $file ($($sig.Status))"
        }
        if (-not $sig.TimeStamperCertificate) { throw "no timestamp on $file" }
        if ($AllowUntrustedRoot) {
            # Test certificates: the signature must be present and intact (no HashMismatch / NotSigned);
            # the only chain problem allowed is the untrusted (self-signed) root.
            if ($sig.Status -notin 'Valid', 'UnknownError') { throw "bad signature on ${file}: $($sig.Status)" }
            $chain = [System.Security.Cryptography.X509Certificates.X509Chain]::new()
            $chain.ChainPolicy.RevocationMode = 'NoCheck'
            $chain.ChainPolicy.ApplicationPolicy.Add([System.Security.Cryptography.Oid]::new($codeSigningEku)) | Out-Null
            [void]$chain.Build($sig.SignerCertificate)
            $problems = $chain.ChainStatus | Where-Object { $_.Status -ne 'UntrustedRoot' -and $_.Status -ne 'NoError' }
            if ($problems) { throw "certificate chain problem on ${file}: $(($problems | ForEach-Object Status) -join ', ')" }
            Write-Warning "-AllowUntrustedRoot: $(Split-Path -Leaf $file) signed ($($sig.Status)), root not trusted, timestamp by $($sig.TimeStamperCertificate.Subject)"
        } else {
            & $signTool verify /pa $file
            if ($LASTEXITCODE -ne 0) { throw "signtool verify /pa failed on $file" }
        }
    }
    if ($AllowUntrustedRoot) {
        # A self-signed certificate: its public part (never the key) beside the exe, for the
        # PCs that are to trust it, with how to.
        $cerName = 'coro-ldap-browser-signing.cer'
        [IO.File]::WriteAllBytes((Join-Path $stage $cerName), $signCert.Export('Cert'))
        @"
coro-ldap-browser is signed with a self-signed certificate:
  $($signCert.Subject)
  thumbprint (SHA-1) $($signCert.Thumbprint), valid until $($signCert.NotAfter.ToString('yyyy-MM-dd'))

Windows shows the publisher as unknown until a PC trusts this certificate. To trust it
(administrator), in PowerShell from this folder:

  Import-Certificate -FilePath .\$cerName -CertStoreLocation Cert:\LocalMachine\Root
  Import-Certificate -FilePath .\$cerName -CertStoreLocation Cert:\LocalMachine\TrustedPublisher

or double-click $cerName > Install Certificate > Local Machine, once into "Trusted Root
Certification Authorities" and once into "Trusted Publishers".

Check first that the thumbprint above matches the one you were given. A trusted root is
trusted for anything signed with it: only install a certificate whose origin you know.
Managed antivirus (Bitdefender GravityZone, ...) may still need its own allow rule.
"@ | Set-Content -Encoding utf8 (Join-Path $stage 'TRUST-THE-CERTIFICATE.txt')
        Write-Host "public certificate and TRUST-THE-CERTIFICATE.txt added beside the exe"
    }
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
