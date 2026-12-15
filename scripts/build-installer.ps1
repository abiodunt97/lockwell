<#
.SYNOPSIS
Builds the Lockwell setup program for Windows (64-bit).

.DESCRIPTION
Makes target\installer\Lockwell_<version>_x64-setup.exe, 1 program that installs
everything Lockwell needs:

  - the app (lockwell-desktop.exe) and the CLI and controller (lockwell.exe)
  - the encryption worker (engine\lockwell-worker.jar)
  - a trimmed Java runtime (runtime\), made with jdeps and jlink
  - the worker's startup cache (engine\lockwell-worker.aot), made by scripts\worker_aot.py when
    Python is on PATH
  - the WinFsp installer, which the setup program offers when WinFsp is missing
  - the File Explorer entries, for the user who installs (packaging\windows\installer-hooks.nsh)
  - Lockwell's licence (LICENSE.txt) and the third-party notices (NOTICE.md)

It installs for all users in C:\Program Files\Lockwell and asks for admin rights.

Steps:
  1. Builds the desktop frontend, the Java worker and both programs in release mode.
     -SkipBuild reuses what's in target\release and engine\cryptomator-worker\target.
  2. Makes the Java runtime from the JDK 25 that build-worker.ps1 uses: the newest
     ~\.jdks\jdk-25*, else JAVA_HOME.
  3. Downloads the WinFsp installer, once, and checks its SHA-256.
  4. Checks the install folder layout: runs "lockwell.exe doctor" from the staging folder,
     which starts the worker on the trimmed runtime. -SkipCheck leaves this out.
  5. Packages it all with the Tauri NSIS bundler (npx tauri bundle).

Needs the tools in "Build from source" in README.md. The first run also needs the internet:
Tauri downloads NSIS, and this script downloads WinFsp. Run it from a normal (not
administrator) PowerShell window, because Lockwell refuses to run as administrator and step 4
runs it.

Usage:
    .\scripts\build-installer.ps1
    .\scripts\build-installer.ps1 -SkipBuild

Exit status: 0 on success, 1 when a build step fails, 2 on setup problems.

.PARAMETER SkipBuild
Reuses the frontend, the worker and the programs as they are.

.PARAMETER SkipCheck
Doesn't run "lockwell.exe doctor" from the staging folder.
#>
[CmdletBinding()]
param(
    [switch]$SkipBuild,
    [switch]$SkipCheck
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 3.0

# The WinFsp release the setup program carries. Change all 3 together.
$winfspVersion = '2.2'
$winfspUrl = 'https://github.com/winfsp/winfsp/releases/download/v2.2/winfsp-2.2.26323.msi'
$winfspSha256 = '36ce01f9eedbbe6842b7fb4bedc79d7d4f71983e8aceb6877b46a07b331c7e19'
# The only target: the JDK, the worker and WinFsp's driver are all x64 here.
$triple = 'x86_64-pc-windows-msvc'

$repo = Split-Path -Parent $PSScriptRoot
$desktop = Join-Path $repo 'apps\desktop'
$release = Join-Path $repo 'target\release'
$jar = Join-Path $repo 'engine\cryptomator-worker\target\lockwell-worker.jar'
$work = Join-Path $repo 'target\installer'
$stage = Join-Path $work 'windows\app'
$binaries = Join-Path $work 'windows\binaries'
$hooks = Join-Path $work 'windows\hooks.nsh'
$config = Join-Path $work 'windows\tauri.installer.json'
$msi = Join-Path $work ('downloads\' + [IO.Path]::GetFileName($winfspUrl))

function Stop-Build([string]$message, [int]$status = 2) {
    Write-Host "build-installer: $message" -ForegroundColor Red
    exit $status
}

# Runs a native program and stops when it fails. Windows PowerShell 5.1 turns the stderr lines
# of native programs into error records, so they mustn't stop the script: the exit status
# decides.
function Invoke-Step([string]$what, [scriptblock]$run) {
    Write-Host ""
    Write-Host "== $what" -ForegroundColor Cyan
    $ErrorActionPreference = 'Continue'
    & $run
    $status = $LASTEXITCODE
    $ErrorActionPreference = 'Stop'
    if ($status -ne 0) { Stop-Build "$what failed (exit status $status)" 1 }
}

function Get-VersionKey([string]$name) {
    $nums = [regex]::Matches($name, '\d+') | ForEach-Object { $_.Value.PadLeft(6, '0') }
    return ($nums -join '.')
}

if ($env:OS -ne 'Windows_NT') { Stop-Build 'this script builds the Windows setup program and runs on Windows only' }
# The generated NSIS file names these paths, and NSIS reads "$" and double quotes in them.
if ($repo -match '[$"]') { Stop-Build "the repository path can't contain `$ or a double quote: $repo" }

$host_ = (& rustc -vV | Select-String '^host: (.+)$').Matches[0].Groups[1].Value
if ($host_ -ne $triple) { Stop-Build "this script builds for $triple, and Rust here builds for $host_" }

$version = (Select-String -LiteralPath (Join-Path $repo 'Cargo.toml') -Pattern '^version\s*=\s*"([^"]+)"' |
    Select-Object -First 1).Matches[0].Groups[1].Value
if (-not $version) { Stop-Build "can't read the workspace version from Cargo.toml" }

# The same JDK choice as build-worker.ps1.
$jdk = $null
$jdkRoot = Join-Path $HOME '.jdks'
if (Test-Path -LiteralPath $jdkRoot -PathType Container) {
    $found = Get-ChildItem -LiteralPath $jdkRoot -Directory -Filter 'jdk-25*' -ErrorAction SilentlyContinue |
        Where-Object { Test-Path -LiteralPath (Join-Path $_.FullName 'bin\jlink.exe') -PathType Leaf } |
        Sort-Object { Get-VersionKey $_.Name } -Descending |
        Select-Object -First 1
    if ($found) { $jdk = $found.FullName }
}
if (-not $jdk -and $env:JAVA_HOME) { $jdk = $env:JAVA_HOME }
if (-not $jdk -or -not (Test-Path -LiteralPath (Join-Path $jdk 'bin\jlink.exe') -PathType Leaf)) {
    Stop-Build "no JDK with jlink found. Install a JDK 25 into $jdkRoot or set JAVA_HOME."
}

Write-Host "Lockwell $version for $triple"
Write-Host "JDK: $jdk"

# 1. Build
if (-not $SkipBuild) {
    Invoke-Step 'Install the frontend packages' { & npm.cmd --prefix $desktop ci }
    Invoke-Step 'Build the frontend' { & npm.cmd --prefix $desktop run build }
    Invoke-Step 'Build the Java worker' {
        & powershell.exe -NoProfile -ExecutionPolicy Bypass -File (Join-Path $PSScriptRoot 'build-worker.ps1') -SkipTests
    }
    Invoke-Step 'Build the programs' {
        & cargo build --release --locked -p lockwell-launcher -p lockwell-desktop
    }
}
foreach ($file in @((Join-Path $release 'lockwell.exe'), (Join-Path $release 'lockwell-desktop.exe'), $jar)) {
    if (-not (Test-Path -LiteralPath $file -PathType Leaf)) { Stop-Build "$file is missing. Run without -SkipBuild." }
}

# 2. The install folder layout, as README.md describes it, with a trimmed Java runtime.
Write-Host ""
Write-Host "== Stage the install folder in $stage" -ForegroundColor Cyan
if (Test-Path -LiteralPath $stage) { Remove-Item -LiteralPath $stage -Recurse -Force }
New-Item -ItemType Directory -Force -Path (Join-Path $stage 'engine'), $binaries | Out-Null
Copy-Item -LiteralPath (Join-Path $release 'lockwell.exe'), (Join-Path $release 'lockwell-desktop.exe') -Destination $stage
Copy-Item -LiteralPath $jar -Destination (Join-Path $stage 'engine')
# The licence and the third-party notices go with every copy (docs/licensing-gate.md).
Copy-Item -LiteralPath (Join-Path $repo 'LICENSE') -Destination (Join-Path $stage 'LICENSE.txt')
Copy-Item -LiteralPath (Join-Path $repo 'NOTICE.md') -Destination (Join-Path $stage 'NOTICE.md')
# Tauri installs a sidecar from <name>-<target triple>.exe as <name>.exe.
Copy-Item -LiteralPath (Join-Path $release 'lockwell.exe') -Destination (Join-Path $binaries "lockwell-$triple.exe") -Force

$modules = $null
Invoke-Step 'Find the Java modules the worker uses' {
    $script:modules = & (Join-Path $jdk 'bin\jdeps.exe') --multi-release 25 --ignore-missing-deps --print-module-deps $jar
}
$modules = ($modules | Select-Object -Last 1).Trim()
if (-not $modules) { Stop-Build "jdeps found no modules in $jar" }
# java.exe reads paths in the ANSI code page. The East Asian ones (932, 936, 949, 950) are in
# jdk.charsets, which jdeps can't see.
$modules = "$modules,jdk.charsets"
Write-Host "Modules: $modules"
Invoke-Step 'Make the Java runtime' {
    & (Join-Path $jdk 'bin\jlink.exe') --add-modules $modules --strip-debug --no-header-files --no-man-pages `
        --output (Join-Path $stage 'runtime')
}

# The worker's startup cache, made from the staged runtime and jar themselves: Java only uses it
# with the exact files it was made from (scripts/worker_aot.py). NSIS keeps their modification
# times when it installs them, which Java checks too.
$aot = Join-Path $stage 'engine\lockwell-worker.aot'
$python = Get-Command 'python.exe', 'python3.exe' -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
if ($python) {
    Invoke-Step 'Make the worker startup cache' {
        & $python.Source -I (Join-Path $repo 'scripts\worker_aot.py') (Join-Path $stage 'runtime\bin\java.exe') `
            (Join-Path $stage 'engine\lockwell-worker.jar') $aot
    }
} else {
    Write-Warning "Python isn't on PATH, so the setup program has no worker startup cache. Lockwell works without it, but each lock and unlock starts about half a second slower."
}

# 3. WinFsp, once, checked every time.
$haveMsi = (Test-Path -LiteralPath $msi -PathType Leaf) -and
    ((Get-FileHash -LiteralPath $msi -Algorithm SHA256).Hash.ToLowerInvariant() -eq $winfspSha256)
if (-not $haveMsi) {
    Write-Host ""
    Write-Host "== Download WinFsp $winfspVersion" -ForegroundColor Cyan
    New-Item -ItemType Directory -Force -Path (Split-Path -Parent $msi) | Out-Null
    $partial = "$msi.partial"
    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
    $saved = $ProgressPreference
    $ProgressPreference = 'SilentlyContinue'
    try {
        Invoke-WebRequest -Uri $winfspUrl -OutFile $partial -UseBasicParsing
    } finally {
        $ProgressPreference = $saved
    }
    $hash = (Get-FileHash -LiteralPath $partial -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($hash -ne $winfspSha256) {
        Remove-Item -LiteralPath $partial -Force
        Stop-Build "the WinFsp download has SHA-256 $hash, expected $winfspSha256"
    }
    Move-Item -LiteralPath $partial -Destination $msi -Force
}
Write-Host "WinFsp: $msi"

# 4. The staged folder must work as an install: a release build only uses the runtime and
# worker beside it.
if (-not $SkipCheck) {
    Invoke-Step 'Check the install folder (lockwell.exe doctor)' { & (Join-Path $stage 'lockwell.exe') doctor }
}

# 5. Package. The hooks file and the config are generated, because they name files in target\.
$utf8Bom = New-Object System.Text.UTF8Encoding $true
$hooksText = @(
    '# Generated by scripts/build-installer.ps1. Edit packaging/windows/installer-hooks.nsh instead.'
    "!define LOCKWELL_WINFSP_MSI `"$msi`""
    "!define LOCKWELL_WINFSP_VERSION `"$winfspVersion`""
    "!include `"$(Join-Path $repo 'packaging\windows\installer-hooks.nsh')`""
) -join "`r`n"
[IO.File]::WriteAllText($hooks, $hooksText + "`r`n", $utf8Bom)

$settings = [ordered]@{
    version        = $version
    # Keep the cargo name. Tauri would otherwise install the app as Lockwell.exe, which is the
    # same file as lockwell.exe on Windows.
    mainBinaryName = 'lockwell-desktop'
    bundle         = [ordered]@{
        active           = $true
        targets          = @('nsis')
        publisher        = 'Lockwell'
        category         = 'Utility'
        shortDescription = 'Password-protect folders and files'
        externalBin      = @((Join-Path $binaries 'lockwell'))
        resources        = [ordered]@{
            ((Join-Path $stage 'runtime') + '\')                = 'runtime/'
            (Join-Path $stage 'engine\lockwell-worker.jar')     = 'engine/lockwell-worker.jar'
            (Join-Path $stage 'LICENSE.txt')                    = 'LICENSE.txt'
            (Join-Path $stage 'NOTICE.md')                      = 'NOTICE.md'
        }
        windows          = [ordered]@{
            nsis = [ordered]@{
                installMode             = 'perMachine'
                installerHooks          = $hooks
                installerIcon           = 'icons/icon.ico'
                uninstallerIcon         = 'icons/icon.ico'
                sidebarImage            = Join-Path $repo 'packaging\windows\sidebar.bmp'
                headerImage             = Join-Path $repo 'packaging\windows\header.bmp'
                uninstallerHeaderImage  = Join-Path $repo 'packaging\windows\header.bmp'
                displayLanguageSelector = $false
            }
        }
    }
}
if (Test-Path -LiteralPath $aot -PathType Leaf) {
    $settings.bundle.resources[$aot] = 'engine/lockwell-worker.aot'
}
[IO.File]::WriteAllText($config, ($settings | ConvertTo-Json -Depth 10), (New-Object System.Text.UTF8Encoding $false))

$bundleDir = Join-Path $release 'bundle\nsis'
if (Test-Path -LiteralPath $bundleDir) { Remove-Item -LiteralPath $bundleDir -Recurse -Force }
# The Tauri CLI rewrites the app's Cargo.toml to match its settings (it adds "features = []"
# to tauri-build). Put the file back as it was, byte for byte.
$manifest = Join-Path $desktop 'src-tauri\Cargo.toml'
$manifestBytes = [IO.File]::ReadAllBytes($manifest)
Push-Location -LiteralPath $desktop
try {
    Invoke-Step 'Package the setup program' {
        & node (Join-Path $desktop 'node_modules\@tauri-apps\cli\tauri.js') bundle --bundles nsis --config $config
    }
} finally {
    Pop-Location
    [IO.File]::WriteAllBytes($manifest, $manifestBytes)
}

$built = Get-ChildItem -LiteralPath $bundleDir -Filter '*-setup.exe' | Select-Object -First 1
if (-not $built) { Stop-Build "the bundler finished, but $bundleDir has no setup program" 1 }
$setup = Join-Path $work $built.Name
Copy-Item -LiteralPath $built.FullName -Destination $setup -Force
$hash = (Get-FileHash -LiteralPath $setup -Algorithm SHA256).Hash.ToLowerInvariant()
$mb = [Math]::Round($built.Length / 1MB, 1)
Write-Host ""
Write-Host "Setup program: $setup ($mb MB)"
Write-Host "SHA-256:       $hash"
Write-Host "It isn't signed, so Windows SmartScreen warns before it runs. Click More info, then Run anyway."
exit 0
