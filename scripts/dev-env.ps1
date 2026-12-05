<#
.SYNOPSIS
Sets up the current PowerShell session for Lockwell development.

.DESCRIPTION
Dot-source this script, so the changes stay in your session:

    . .\scripts\dev-env.ps1
    . .\scripts\dev-env.ps1 -RequireWorker

It does 4 things, for the current session only:
  1. Puts Cargo (CARGO_HOME\bin, default ~\.cargo\bin) on PATH.
  2. Sets JAVA_HOME to the newest portable JDK 25 in ~\.jdks (jdk-25*) when one is
     there, and puts its bin folder on PATH. Otherwise it keeps an existing JAVA_HOME.
  3. Sets LOCKWELL_JAVA to that JDK's java executable.
  4. Sets LOCKWELL_WORKER_JAR to
     engine\cryptomator-worker\target\lockwell-worker.jar.

It never writes files, installs anything or changes user or system settings.
Works in Windows PowerShell 5.1 and PowerShell 7.

.PARAMETER RequireWorker
Also sets LOCKWELL_REQUIRE_WORKER=1, so real-worker tests fail instead of skipping
when the worker or Java can't be found.
#>
[CmdletBinding()]
param(
    [switch]$RequireWorker
)

if ($MyInvocation.InvocationName -ne '.') {
    Write-Warning "Run this script with a leading dot so the changes stay in your session:  . $($MyInvocation.MyCommand.Path)"
}

# Everything runs inside a function, so no helper variables leak into the caller's
# session. Only environment variables change.
function Set-LockwellDevEnv {
    param([bool]$RequireWorker)

    $onWindows = ($env:OS -eq 'Windows_NT')
    $sep = [IO.Path]::PathSeparator
    $exe = ''
    if ($onWindows) { $exe = '.exe' }
    $repo = Split-Path -Parent $PSScriptRoot

    function Add-PathFront([string]$dir) {
        $parts = @($env:PATH -split [regex]::Escape($sep) | Where-Object { $_ -ne '' })
        $norm = $dir.TrimEnd('\', '/')
        $present = $parts | Where-Object { $_.TrimEnd('\', '/') -ieq $norm }
        if (-not $present) {
            $env:PATH = $dir + $sep + $env:PATH
        }
    }

    function Get-JdkMajor([string]$jdkHome) {
        # The JDK's "release" file has a line like JAVA_VERSION="25.0.5.1".
        $release = Join-Path $jdkHome 'release'
        if (-not (Test-Path -LiteralPath $release -PathType Leaf)) { return $null }
        $line = Select-String -LiteralPath $release -Pattern '^JAVA_VERSION="(\d+)' | Select-Object -First 1
        if ($null -eq $line) { return $null }
        return [int]$line.Matches[0].Groups[1].Value
    }

    function Get-VersionKey([string]$name) {
        # jdk-25.0.5.1+2 sorts as 25.0.5.1.2, with each part zero-padded.
        $nums = [regex]::Matches($name, '\d+') | ForEach-Object { $_.Value.PadLeft(6, '0') }
        return ($nums -join '.')
    }

    # 1. Cargo
    $cargoHome = $env:CARGO_HOME
    if (-not $cargoHome) { $cargoHome = Join-Path $HOME '.cargo' }
    $cargoBin = Join-Path $cargoHome 'bin'
    if (Test-Path -LiteralPath $cargoBin -PathType Container) {
        Add-PathFront $cargoBin
    } else {
        Write-Warning "Cargo not found at $cargoBin. Install Rust with rustup first."
    }

    # 2. JDK 25
    $jdkRoot = Join-Path $HOME '.jdks'
    $portable = $null
    if (Test-Path -LiteralPath $jdkRoot -PathType Container) {
        $portable = Get-ChildItem -LiteralPath $jdkRoot -Directory -Filter 'jdk-25*' -ErrorAction SilentlyContinue |
            Where-Object { Test-Path -LiteralPath (Join-Path (Join-Path $_.FullName 'bin') "java$exe") -PathType Leaf } |
            Sort-Object { Get-VersionKey $_.Name } -Descending |
            Select-Object -First 1
    }
    if ($portable) {
        $env:JAVA_HOME = $portable.FullName
    } elseif ($env:JAVA_HOME) {
        Write-Host "No portable JDK 25 in $jdkRoot. Keeping JAVA_HOME=$env:JAVA_HOME"
    }

    $java = $null
    if ($env:JAVA_HOME) {
        $candidate = Join-Path (Join-Path $env:JAVA_HOME 'bin') "java$exe"
        if (Test-Path -LiteralPath $candidate -PathType Leaf) {
            $java = $candidate
            Add-PathFront (Join-Path $env:JAVA_HOME 'bin')
            $major = Get-JdkMajor $env:JAVA_HOME
            if ($null -eq $major) {
                Write-Warning "Can't read the Java version from $env:JAVA_HOME\release. The worker needs JDK 25 or later."
            } elseif ($major -lt 25) {
                Write-Warning "JAVA_HOME is JDK $major. The worker needs JDK 25 or later."
            }
        } else {
            Write-Warning "JAVA_HOME=$env:JAVA_HOME has no bin\java$exe."
        }
    }
    if (-not $java) {
        $onPath = Get-Command "java$exe" -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
        if ($onPath) {
            $java = $onPath.Source
            Write-Warning "Using java from PATH ($java). Check that it's JDK 25 or later."
        } else {
            Write-Warning "No Java found. Install a JDK 25 into $jdkRoot or set JAVA_HOME."
        }
    }

    # 3. and 4. Real-worker test variables
    if ($java) { $env:LOCKWELL_JAVA = $java }
    $jar = Join-Path $repo (Join-Path 'engine' (Join-Path 'cryptomator-worker' (Join-Path 'target' 'lockwell-worker.jar')))
    $env:LOCKWELL_WORKER_JAR = $jar
    if (-not (Test-Path -LiteralPath $jar -PathType Leaf)) {
        Write-Warning "The worker jar isn't built yet. Build it with: .\scripts\build-worker.ps1"
    }
    if ($RequireWorker) { $env:LOCKWELL_REQUIRE_WORKER = '1' }

    Write-Host "Lockwell dev environment"
    Write-Host "  cargo                     $((Get-Command "cargo$exe" -ErrorAction SilentlyContinue | Select-Object -First 1).Source)"
    Write-Host "  JAVA_HOME                 $env:JAVA_HOME"
    Write-Host "  LOCKWELL_JAVA           $env:LOCKWELL_JAVA"
    Write-Host "  LOCKWELL_WORKER_JAR     $env:LOCKWELL_WORKER_JAR"
    if ($env:LOCKWELL_REQUIRE_WORKER) {
        Write-Host "  LOCKWELL_REQUIRE_WORKER $env:LOCKWELL_REQUIRE_WORKER"
    }
}

Set-LockwellDevEnv -RequireWorker:$RequireWorker.IsPresent
Remove-Item -Path Function:\Set-LockwellDevEnv -ErrorAction SilentlyContinue
