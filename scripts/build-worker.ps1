<#
.SYNOPSIS
Builds the Lockwell Java engine worker jar with Maven.

.DESCRIPTION
Runs "mvn -B -ntp verify" (or "package" with -SkipTests) in engine\cryptomator-worker
and checks that target\lockwell-worker.jar exists afterwards.

JDK selection, first match wins:
  1. the newest portable JDK 25 in ~\.jdks (jdk-25*)
  2. JAVA_HOME
The chosen JDK must be version 25 or later. JAVA_HOME and PATH are changed only while
Maven runs and are restored afterwards.

Every Maven artifact the build resolves must match its SHA-256 in
engine\cryptomator-worker\.mvn\checksums\checksums.sha256, or the build fails. The options
for that are in .mvn\maven.config next to it, which every mvn in that folder reads (Maven
3.9.2 or later). After a version change, scripts/build-worker.sh --update-pins records the
new ones (Git Bash runs it on Windows).

Usage:
    .\scripts\build-worker.ps1
    .\scripts\build-worker.ps1 -SkipTests
    .\scripts\build-worker.ps1 -Offline

Exit status: 0 on success, Maven's exit status if Maven fails, 2 on setup problems.

.PARAMETER SkipTests
Runs "package -DskipTests" instead of "verify". Use it only for quick local builds.

.PARAMETER Offline
Passes -o to Maven, so it uses only the local repository (~\.m2).

.PARAMETER WorkerDir
Maven project folder. Defaults to engine\cryptomator-worker in this repository.
#>
[CmdletBinding()]
param(
    [switch]$SkipTests,
    [switch]$Offline,
    [string]$WorkerDir
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 3.0

$onWindows = ($env:OS -eq 'Windows_NT')
$exe = ''
if ($onWindows) { $exe = '.exe' }
$sep = [IO.Path]::PathSeparator
$repo = Split-Path -Parent $PSScriptRoot
if (-not $WorkerDir) {
    $WorkerDir = Join-Path (Join-Path $repo 'engine') 'cryptomator-worker'
}
$WorkerDir = [IO.Path]::GetFullPath($WorkerDir)
$jarName = 'lockwell-worker.jar'

function Stop-Build([string]$message) {
    Write-Host "build-worker: $message" -ForegroundColor Red
    exit 2
}

function Get-JdkMajor([string]$jdkHome) {
    $release = Join-Path $jdkHome 'release'
    if (-not (Test-Path -LiteralPath $release -PathType Leaf)) { return $null }
    $line = Select-String -LiteralPath $release -Pattern '^JAVA_VERSION="(\d+)' | Select-Object -First 1
    if ($null -eq $line) { return $null }
    return [int]$line.Matches[0].Groups[1].Value
}

function Get-VersionKey([string]$name) {
    $nums = [regex]::Matches($name, '\d+') | ForEach-Object { $_.Value.PadLeft(6, '0') }
    return ($nums -join '.')
}

if (-not (Test-Path -LiteralPath (Join-Path $WorkerDir 'pom.xml') -PathType Leaf)) {
    Stop-Build "no pom.xml in $WorkerDir"
}
# Without either file Maven would check nothing, or nothing could pass.
$mvnDir = Join-Path $WorkerDir '.mvn'
foreach ($needed in (Join-Path $mvnDir 'maven.config'), (Join-Path (Join-Path $mvnDir 'checksums') 'checksums.sha256')) {
    if (-not (Test-Path -LiteralPath $needed -PathType Leaf)) {
        Stop-Build "no $needed, so the Maven artifacts can't be checked against their pinned hashes"
    }
}

# JDK
$jdk = $null
$jdkRoot = Join-Path $HOME '.jdks'
if (Test-Path -LiteralPath $jdkRoot -PathType Container) {
    $found = Get-ChildItem -LiteralPath $jdkRoot -Directory -Filter 'jdk-25*' -ErrorAction SilentlyContinue |
        Where-Object { Test-Path -LiteralPath (Join-Path (Join-Path $_.FullName 'bin') "java$exe") -PathType Leaf } |
        Sort-Object { Get-VersionKey $_.Name } -Descending |
        Select-Object -First 1
    if ($found) { $jdk = $found.FullName }
}
if (-not $jdk -and $env:JAVA_HOME) { $jdk = $env:JAVA_HOME }
if (-not $jdk) {
    Stop-Build "no JDK found. Install a JDK 25 into $jdkRoot or set JAVA_HOME."
}
if (-not (Test-Path -LiteralPath (Join-Path (Join-Path $jdk 'bin') "java$exe") -PathType Leaf)) {
    Stop-Build "$jdk has no bin\java$exe"
}
$major = Get-JdkMajor $jdk
if ($null -eq $major) {
    Stop-Build "can't read the Java version from $jdk\release"
}
if ($major -lt 25) {
    Stop-Build "$jdk is JDK $major. The worker needs JDK 25 or later."
}

# Maven
$mvn = Get-Command 'mvn.cmd', 'mvn' -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
if (-not $mvn) {
    Stop-Build "Maven (mvn) isn't on PATH"
}

# Classes of its own, never the ones an editor compiled into target\classes (see pom.xml).
$mvnArgs = @('-B', '-ntp', '-Dworker.classes=script-classes')
if ($Offline) { $mvnArgs += '-o' }
if ($SkipTests) {
    $mvnArgs += @('package', '-DskipTests')
} else {
    $mvnArgs += 'verify'
}

Write-Host "Worker project: $WorkerDir"
Write-Host "JDK:            $jdk (Java $major)"
Write-Host "Maven:          $($mvn.Source) $($mvnArgs -join ' ')"

$savedJavaHome = $env:JAVA_HOME
$savedPath = $env:PATH
$exitCode = 0
Push-Location -LiteralPath $WorkerDir
try {
    $env:JAVA_HOME = $jdk
    $env:PATH = (Join-Path $jdk 'bin') + $sep + $env:PATH
    # Argument array, run from the project folder: no paths go through cmd.exe parsing.
    # Windows PowerShell 5.1 turns redirected stderr lines from native programs into
    # error records. Java and Maven print warnings there, so don't let those stop the
    # script. Maven's exit status decides success.
    $ErrorActionPreference = 'Continue'
    & $mvn.Source @mvnArgs
    $exitCode = $LASTEXITCODE
    $ErrorActionPreference = 'Stop'
} finally {
    Pop-Location
    $env:JAVA_HOME = $savedJavaHome
    $env:PATH = $savedPath
}

if ($exitCode -ne 0) {
    Write-Host "build-worker: Maven failed with exit status $exitCode" -ForegroundColor Red
    exit $exitCode
}

$jar = Join-Path (Join-Path $WorkerDir 'target') $jarName
if (-not (Test-Path -LiteralPath $jar -PathType Leaf)) {
    Stop-Build "Maven finished but $jar is missing"
}
$hash = (Get-FileHash -LiteralPath $jar -Algorithm SHA256).Hash.ToLowerInvariant()
Write-Host ""
Write-Host "Worker jar: $jar"
Write-Host "SHA-256:    $hash"
Write-Host "Use it in tests with:  . .\scripts\dev-env.ps1"
exit 0
