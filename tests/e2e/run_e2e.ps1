#Requires -Version 5.1
<#
.SYNOPSIS
Runs the Lockwell end-to-end CLI scenarios on this machine with the real Java worker.

.DESCRIPTION
The suite uses a private copy of the debug lockwell.exe under $env:TEMP. Every scenario
runs with
LOCKWELL_HOME set to a private folder there, synthetic fixtures from
scripts\make_fixtures.py, passwords on standard input (--password-stdin) and --yes. The
real profile, its controller and the user's files are never touched. Nothing is
installed and nothing needs administrator rights.

Scenarios (ids for -Only):
  a    protect --delete-original: package, launcher and byte-level leak checks
  b    protect --keep-original keeps the original
  c    with a mount provider: a wrong password mounts nothing, the right one mounts the
       item, edits through the drive, lock, reopen, a lock refused while a file is open,
       restore. Without one: open gives DEPENDENCY_MISSING before any password prompt
  d    change-password
  e    restore --delete-package and a destination conflict
  f01  killed-process recovery, 1 row per fault point (f01 to f16, or f for all)
  g    password isolation between 2 items
  h    hostile launchers and package folders, also through the double-click form
  i    a source file changes while protect copies
  j    a retired file changes before an interrupted cleanup is recovered
  k    an unreadable journal record next to a readable one
  l    mount provider only: the controller is killed while the item is unlocked and a file
       on the drive is open. The worker keeps the drive until the file closes, the claim
       stays (ITEM_BUSY), and recover-claim clears it once the drive is gone
  m    recover-claim refuses while an operation is pending, and finds nothing to clear
       after its recovery
  n    the keep-original setting: on, protect without a flag keeps the original. Off, it's
       deleted. Protect says which before the password prompt
  p1   protect-file --delete-original: a PDF-like file and a file without an extension,
       launchers and byte-level leak checks
  p2   with a mount provider: open --no-launch on a protected file. A wrong password mounts
       nothing, only the file is on the drive, an editor-style save (a temporary file renamed
       over it) and an editor's lock file survive lock and reopen, lock refused while the
       file is open, restore with the extra file. Without one: DEPENDENCY_MISSING
  p3   2 files and a folder in 1 parent with different passwords: each password fails on
       the others. With a mount provider, locking 1 file leaves the other unlocked, and a
       file in use is never reported as locked
  p4   change-password on a protected file
  p5   killed-process recovery of protect-file, 1 row per fault point (p5 to p8)
  p9   mount provider only: a file restore with an extra file killed between its 2
       publishes
c (without a mount provider), d and e continue with the item that a protects, so selecting
c, d or e runs a too. p selects every p scenario, f every f scenario.

Every open uses --no-launch, so no file manager and no app is ever started. A protected
file's open also prints the file's path, which the file scenarios use.

At the end the run writes tests\e2e\RESULTS.md: date, machine, versions and the result of
every selected scenario. Paths in it show as <repo> and <temp>. The file isn't committed.

The mount provider comes from lockwell doctor at the start. A test that mounts uses only
its own synthetic vault in the run's temp folder, locks it in a finally block also when a
check fails, and checks that its drive letter is gone. The drive letters that existed
before the run are never read or written, and the run fails if a new one is left.

Needs LOCKWELL_JAVA and LOCKWELL_WORKER_JAR (scripts\dev-env.ps1 sets both) and
python on PATH. Builds the debug binary with cargo unless -NoBuild is given. Uses
CARGO_TARGET_DIR when it's set.

Exit code 0 when every selected scenario passed, 1 when any failed, 2 when the setup
failed. The temp folder is deleted after a clean run and kept after a failure or with
-KeepTemp. A log of every command (never a password) is in e2e.log in that folder.

.EXAMPLE
.\tests\e2e\run_e2e.ps1
.\tests\e2e\run_e2e.ps1 -Only a,c -KeepTemp
#>
[CmdletBinding()]
param(
    [string[]]$Only = @(),
    [switch]$NoBuild,
    [switch]$KeepTemp,
    [ValidateSet('small', 'medium', 'large')]
    [string]$FixtureProfile = 'small'
)

Set-StrictMode -Version 3.0
$ErrorActionPreference = 'Stop'

# powershell -File passes "-Only a,b" as 1 string. Accept both forms.
$Only = @($Only | ForEach-Object { $_ -split ',' } | ForEach-Object { $_.Trim() } | Where-Object { $_ })

$Repo = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$MakeFixtures = Join-Path $Repo 'scripts\make_fixtures.py'
$Tools = Join-Path $PSScriptRoot 'e2e_tools.py'
$SpareKeyFile = 'masterkey.cryptomator.lockwell-spare'
$RecoveryCodes = @('RECOVERY_REQUIRED', 'PLAINTEXT_CLEANUP_INCOMPLETE', 'WRITE_OUTCOME_UNKNOWN')
$Utf8 = New-Object System.Text.UTF8Encoding($false)

# Synthetic passwords. Spaces at both ends and a non-ASCII letter check that standard
# input is taken byte for byte. The script file stays ASCII, so the letter is built here.
$Umlaut = [string][char]0x00E4
$PwOne = " e2e first p${Umlaut}ss phrase "
$PwTwo = "e2e second pass phrase 2"
$PwThree = "e2e third pass phrase 3"
$PwFour = "e2e fourth pass phrase 4"
$AllPasswords = @($PwOne, $PwTwo, $PwThree, $PwFour, $PwOne.Trim())

$Results = New-Object System.Collections.Generic.List[object]
$Contexts = New-Object System.Collections.Generic.List[object]
# File streams a scenario holds open on a mounted drive. Closed in its finally block.
$HeldFiles = New-Object System.Collections.Generic.List[object]
$script:MountProvider = ''
$script:DrivesBefore = @()
$script:Life = $null
$script:Note = ''
$script:Bin = $null
$script:RunRoot = $null
$script:LogFile = $null
# Date, machine and versions for tests\e2e\RESULTS.md, set by Initialize-Run.
$script:RunInfo = $null
$ResultsFile = Join-Path $PSScriptRoot 'RESULTS.md'

# ---------------------------------------------------------------------------------------
# Process helpers
# ---------------------------------------------------------------------------------------

function Format-WinArg([string]$Value) {
    # Quoting that CommandLineToArgvW and the Rust standard library read back exactly.
    if ($Value.Length -gt 0 -and $Value -notmatch '[\s"]') { return $Value }
    $sb = New-Object System.Text.StringBuilder
    [void]$sb.Append('"')
    $slashes = 0
    foreach ($ch in $Value.ToCharArray()) {
        if ($ch -eq '\') {
            $slashes++
            continue
        }
        if ($ch -eq '"') {
            [void]$sb.Append('\', 2 * $slashes + 1)
            [void]$sb.Append('"')
        } else {
            [void]$sb.Append('\', $slashes)
            [void]$sb.Append($ch)
        }
        $slashes = 0
    }
    [void]$sb.Append('\', 2 * $slashes)
    [void]$sb.Append('"')
    return $sb.ToString()
}

function Write-Log([string]$Text) {
    Write-Host $Text
    if ($script:LogFile) {
        [System.IO.File]::AppendAllText($script:LogFile, $Text + "`r`n", $Utf8)
    }
}

function Start-Native {
    param(
        [string]$FilePath,
        [string[]]$ArgumentList = @(),
        [string]$Stdin = '',
        [hashtable]$Environment = @{},
        [string]$WorkingDirectory = ''
    )
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $FilePath
    $psi.Arguments = (@($ArgumentList) | ForEach-Object { Format-WinArg $_ }) -join ' '
    $psi.UseShellExecute = $false
    $psi.CreateNoWindow = $true
    $psi.RedirectStandardInput = $true
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $psi.StandardOutputEncoding = $Utf8
    $psi.StandardErrorEncoding = $Utf8
    if ($WorkingDirectory) { $psi.WorkingDirectory = $WorkingDirectory }
    foreach ($key in @($Environment.Keys)) {
        $value = $Environment[$key]
        if ([string]::IsNullOrEmpty($value)) {
            $psi.EnvironmentVariables.Remove($key)
        } else {
            $psi.EnvironmentVariables[$key] = $value
        }
    }
    # .NET Framework wraps the child's stdin in a writer with the console input encoding
    # and writes that encoding's byte order mark the moment the process starts. A UTF-8
    # console would put one in front of the first password line, so the encoding is
    # switched to UTF-8 without one for the start. Without a console there's nothing to set.
    $savedEncoding = $null
    try {
        $savedEncoding = [Console]::InputEncoding
        [Console]::InputEncoding = $Utf8
    } catch {
        $savedEncoding = $null
    }
    try {
        $process = [System.Diagnostics.Process]::Start($psi)
    } finally {
        if ($null -ne $savedEncoding) {
            try { [Console]::InputEncoding = $savedEncoding } catch { }
        }
    }
    $out = $process.StandardOutput.ReadToEndAsync()
    $err = $process.StandardError.ReadToEndAsync()
    # Raw bytes on the base stream: the stdin writer of .NET Framework would use the
    # console code page and could add a byte order mark.
    $bytes = $Utf8.GetBytes($Stdin)
    try {
        if ($bytes.Length -gt 0) {
            $process.StandardInput.BaseStream.Write($bytes, 0, $bytes.Length)
            $process.StandardInput.BaseStream.Flush()
        }
    } catch {
        # The process may exit before it reads (a usage error, for example).
    }
    try { $process.StandardInput.BaseStream.Close() } catch { }
    return [pscustomobject]@{ Process = $process; Out = $out; Err = $err; Arguments = $psi.Arguments }
}

function Complete-Native($Started, [int]$TimeoutSec = 900) {
    $process = $Started.Process
    if (-not $process.WaitForExit($TimeoutSec * 1000)) {
        try { $process.Kill() } catch { }
        throw "timed out after $TimeoutSec s: $($Started.Arguments)"
    }
    $process.WaitForExit()
    if (-not $Started.Out.Wait(15000) -or -not $Started.Err.Wait(15000)) {
        throw "the output of $($Started.Arguments) stayed open after it exited, so a child process holds it"
    }
    return [pscustomobject]@{ Code = $process.ExitCode; Out = $Started.Out.Result; Err = $Started.Err.Result }
}

function Invoke-Native {
    param(
        [string]$FilePath,
        [string[]]$ArgumentList = @(),
        [string]$Stdin = '',
        [hashtable]$Environment = @{},
        [string]$WorkingDirectory = '',
        [int]$TimeoutSec = 900
    )
    $started = Start-Native -FilePath $FilePath -ArgumentList $ArgumentList -Stdin $Stdin `
        -Environment $Environment -WorkingDirectory $WorkingDirectory
    return Complete-Native $started $TimeoutSec
}

function Invoke-Python([string[]]$ArgumentList, [string]$Stdin = '') {
    return Invoke-Native -FilePath 'python' -ArgumentList $ArgumentList -Stdin $Stdin -WorkingDirectory $Repo
}

function Get-LwEnvironment($Ctx, [string]$CrashAt = '') {
    return @{ LOCKWELL_HOME = $Ctx.HomeDir; LOCKWELL_DEBUG_CRASH_AT = $CrashAt }
}

function Add-RunInfo($Run, [string[]]$CliArgs, [double]$Seconds) {
    $code = $null
    foreach ($line in ($Run.Err -split "`r?`n")) {
        if ($line -match '^Error ([A-Z_]+): ') {
            $code = $Matches[1]
            break
        }
    }
    $Run | Add-Member -NotePropertyName ErrorCode -NotePropertyValue $code
    $Run | Add-Member -NotePropertyName Command -NotePropertyValue ('lockwell ' + ($CliArgs -join ' '))
    $shown = if ($code) { " $code" } else { '' }
    Write-Log ("    > {0}  (exit {1}{2}, {3:N1} s)" -f $Run.Command, $Run.Code, $shown, $Seconds)
    foreach ($line in (($Run.Out.TrimEnd() + "`n" + $Run.Err.TrimEnd()) -split "`r?`n")) {
        if ($line.Trim()) { [System.IO.File]::AppendAllText($script:LogFile, "      $line`r`n", $Utf8) }
    }
    return $Run
}

# Run the CLI. $Lines go to standard input, 1 per line. $CrashAt sets
# LOCKWELL_DEBUG_CRASH_AT for this process and any controller it starts.
function Invoke-Fl {
    param($Ctx, [string[]]$CliArgs, [string[]]$Lines = @(), [string]$CrashAt = '', [int]$TimeoutSec = 900)
    $stdin = (@($Lines) | ForEach-Object { $_ + "`n" }) -join ''
    $watch = [System.Diagnostics.Stopwatch]::StartNew()
    $run = Invoke-Native -FilePath $script:Bin -ArgumentList $CliArgs -Stdin $stdin `
        -Environment (Get-LwEnvironment $Ctx $CrashAt) -WorkingDirectory $Ctx.Dir -TimeoutSec $TimeoutSec
    return Add-RunInfo $run $CliArgs $watch.Elapsed.TotalSeconds
}

# ---------------------------------------------------------------------------------------
# Checks
# ---------------------------------------------------------------------------------------

function Assert-That([bool]$Condition, [string]$Message) {
    if (-not $Condition) { throw "check failed: $Message" }
}

function Format-Run($Run) {
    return "$($Run.Command)`nexit $($Run.Code)`nstdout: $($Run.Out.Trim())`nstderr: $($Run.Err.Trim())"
}

function Assert-Success($Run) {
    if ($Run.Code -ne 0) { throw "expected success: $(Format-Run $Run)" }
}

function Assert-LwError($Run, [string]$Code, [switch]$Usage) {
    $exit = if ($Usage) { 2 } elseif ($RecoveryCodes -contains $Code) { 3 } else { 1 }
    if ($Run.ErrorCode -ne $Code -or $Run.Code -ne $exit) {
        throw "expected $Code with exit $exit, got $($Run.ErrorCode): $(Format-Run $Run)"
    }
    Assert-That ($Run.Err -match '(?m)^Details: \S') "the error has a Details line: $(Format-Run $Run)"
}

function Add-Note([string]$Text) {
    if ($script:Note) { $script:Note += ' ' }
    $script:Note += $Text
}

function Wait-Until([scriptblock]$Condition, [int]$Seconds, [string]$What) {
    $deadline = (Get-Date).AddSeconds($Seconds)
    while (-not (& $Condition)) {
        if ((Get-Date) -gt $deadline) { throw "timed out after $Seconds s waiting until $What" }
        Start-Sleep -Milliseconds 200
    }
}

function Get-OurControllers {
    return @(Get-CimInstance Win32_Process -Filter "Name='lockwell.exe'" | Where-Object {
            $_.ExecutablePath -and $_.ExecutablePath -ieq $script:Bin -and $_.CommandLine -match '\scontroller\s*$'
        })
}

# Java workers started for this run: their crash folder is inside the run folder. With
# $Under, only the workers whose crash folder is under that folder (a scenario's home).
function Get-OurWorkers([string]$Under = '') {
    $root = if ($Under) { $Under } else { $script:RunRoot }
    return @(Get-CimInstance Win32_Process -Filter "Name='java.exe'" | Where-Object {
            $_.CommandLine -and $_.CommandLine.IndexOf($root, [System.StringComparison]::OrdinalIgnoreCase) -ge 0
        })
}

function Assert-NoWorkers {
    Wait-Until { @(Get-OurWorkers).Count -eq 0 } 30 'no worker process of this run is left'
}

function Assert-Manifest([string]$Tree, [string]$Manifest, [switch]$Nfc) {
    $arguments = @($MakeFixtures, '--verify', $Tree, $Manifest)
    # A vault stores names in NFC (docs/limitations.md section 10), so trees read back
    # from a vault are compared after NFC normalisation.
    if ($Nfc) { $arguments += @('--names', 'nfc') }
    $run = Invoke-Python $arguments
    if ($run.Code -ne 0) { throw "make_fixtures.py --verify failed for ${Tree}:`n$($run.Out)$($run.Err)" }
    Write-Log "    verified $Tree against the manifest$(if ($Nfc) { ' (names in NFC)' })"
}

function Assert-NoFixtureLeak([string[]]$Roots) {
    $run = Invoke-Python (@($Tools, 'fixture-leaks', '--profile', $FixtureProfile) + $Roots)
    if ($run.Code -ne 0) { throw "fixture names or content found:`n$($run.Out)$($run.Err)" }
    Write-Log "    leak check: $($run.Out.Trim())"
    return $run.Out.Trim()
}

function Assert-NoSecretLeak([string[]]$Roots) {
    $stdin = (@($AllPasswords) | ForEach-Object { $_ + "`n" }) -join ''
    $run = Invoke-Python (@($Tools, 'secret-leaks') + $Roots) $stdin
    if ($run.Code -ne 0) { throw "a password was found on disk:`n$($run.Out)$($run.Err)" }
    Write-Log "    secret check: $($run.Out.Trim())"
}

function Get-TreeHashes([string]$Root) {
    $run = Invoke-Python @($Tools, 'hashes', $Root)
    if ($run.Code -ne 0) { throw "hashing $Root failed: $($run.Err)" }
    $map = @{}
    foreach ($line in ($run.Out -split "`r?`n")) {
        if ($line -match '^([0-9a-f]{64}) (.+)$') { $map[$Matches[2]] = $Matches[1] }
    }
    return $map
}

# ---------------------------------------------------------------------------------------
# Scenario folders and items
# ---------------------------------------------------------------------------------------

function New-Context([string]$Name, [string]$ItemName = 'Fixture Folder') {
    $dir = Join-Path $script:RunRoot $Name
    New-Item -ItemType Directory -Path $dir | Out-Null
    $fx = Join-Path $dir 'fx'
    $ctx = [pscustomobject]@{
        Name       = $Name
        Dir        = $dir
        HomeDir    = Join-Path $dir 'home'
        FixtureDir = $fx
        Source     = Join-Path $fx $ItemName
        Manifest   = Join-Path $fx 'manifest.json'
        Launcher   = Join-Path $fx "$ItemName.lwfolder"
        DataRoot   = Join-Path $fx '.lockwell-data'
        ItemName   = $ItemName
        Password   = $null
        # Every mount point this context's item was mounted at.
        Mounts     = New-Object System.Collections.Generic.List[string]
    }
    $Contexts.Add($ctx)
    return $ctx
}

# Generate the fixture into <dir>\fx\tree and rename it to the item name. The manifest
# stays next to it, outside the folder that gets protected.
function New-Fixture($Ctx, [int]$Seed = 1) {
    $run = Invoke-Python @($MakeFixtures, '--out', $Ctx.FixtureDir, '--profile', $FixtureProfile, '--seed', "$Seed")
    if ($run.Code -ne 0) { throw "make_fixtures.py failed: $($run.Out)$($run.Err)" }
    Rename-Item -LiteralPath (Join-Path $Ctx.FixtureDir 'tree') -NewName $Ctx.ItemName
}

function Get-ManifestTotals([string]$Manifest) {
    return (Get-Content -LiteralPath $Manifest -Raw | ConvertFrom-Json).totals
}

# A size as the CLI prints it (size_text in apps/launcher/src/main.rs): "1 byte" or
# "N bytes" under 1 KiB, else 1 decimal in the largest unit the size reaches, with ".0"
# dropped. Rust rounds an exact tie to even (1.25 KiB is "1.2 KiB"), so this does too.
function Format-Size([long]$Bytes) {
    if ($Bytes -eq 1) { return '1 byte' }
    if ($Bytes -lt 1024) { return "$Bytes bytes" }
    $units = @('KiB', 'MiB', 'GiB', 'TiB', 'PiB')
    $size = [decimal]$Bytes / 1024
    $unit = 0
    while ($size -ge 1024 -and $unit -lt $units.Count - 1) {
        $size /= 1024
        $unit++
    }
    $rounded = [Math]::Round($size, 1, [MidpointRounding]::ToEven)
    $text = $rounded.ToString('0.0', [Globalization.CultureInfo]::InvariantCulture)
    if ($text.EndsWith('.0')) { $text = $text.Substring(0, $text.Length - 2) }
    return "$text $($units[$unit])"
}

function Protect-Item($Ctx, [string]$Password, [switch]$Keep) {
    $cli = @('protect', $Ctx.Source, '--yes', '--password-stdin')
    if ($Keep) { $cli += '--keep-original' } else { $cli += '--delete-original' }
    $run = Invoke-Fl $Ctx $cli @($Password, $Password)
    Assert-Success $run
    Assert-That ($run.Out -match ('(?m)^Encrypted package launcher: ' + [regex]::Escape($Ctx.Launcher) + '\r?$')) `
        "protect names the launcher $($Ctx.Launcher)"
    $Ctx.Password = $Password
    return $run
}

function Stop-Controller($Ctx) {
    $deadline = (Get-Date).AddSeconds(60)
    while ($true) {
        $run = Invoke-Fl $Ctx @('shutdown') -TimeoutSec 60
        if ($run.Code -eq 0 -and $run.Out -match "isn't running") { return }
        if ((Get-Date) -gt $deadline) { throw "the controller of $($Ctx.Name) didn't stop: $(Format-Run $run)" }
        Start-Sleep -Milliseconds 250
    }
}

function Get-Descriptor($Ctx) {
    return Get-Content -LiteralPath $Ctx.Launcher -Raw | ConvertFrom-Json
}

function Get-Pending($Ctx) {
    $run = Invoke-Fl $Ctx @('pending')
    Assert-Success $run
    $items = @()
    foreach ($line in ($run.Out -split "`r?`n")) {
        if (-not $line.Trim()) { continue }
        # "<id>  Protecting the folder X was interrupted (phase copying)", then the password note.
        if ($line -notmatch '^([0-9a-f-]{36})  (.+?) \(phase (\S+)\)( \(may require the vault password\))?$') {
            throw "unexpected pending line: $line"
        }
        $id = $Matches[1]
        $description = $Matches[2]
        $phase = $Matches[3]
        $needsPassword = [bool]$Matches[4]
        $items += [pscustomobject]@{ Id = $id; Description = $description; NeedsPassword = $needsPassword; Phase = $phase }
    }
    return , $items
}

function Assert-NoPending($Ctx) {
    $pending = Get-Pending $Ctx
    Assert-That ($pending.Count -eq 0) "nothing is pending, found: $(($pending | ForEach-Object Description) -join ', ')"
}

# Names Lockwell gives its temporary siblings. None may be left in the parent.
function Get-Leftovers([string]$Parent) {
    return @(Get-ChildItem -LiteralPath $Parent -Force | Where-Object {
            $_.Name -match '\.lockwell-(retired|restoring|tmp)-' -or $_.Name -like '.lockwell-probe-*'
        } | ForEach-Object Name)
}

# The data root holds exactly $Packages (package IDs), plus at most an unclaimed
# .conversion folder, and every package is free: no claim, no pending marker.
function Assert-DataRoot([string]$DataRoot, [string[]]$Packages = @()) {
    if (-not (Test-Path -LiteralPath $DataRoot)) {
        Assert-That ($Packages.Count -eq 0) "the data root $DataRoot exists"
        return
    }
    $names = @(Get-ChildItem -LiteralPath $DataRoot -Force | ForEach-Object Name)
    $extra = @($names | Where-Object { $_ -ne '.conversion' -and $Packages -notcontains $_ })
    $missing = @($Packages | Where-Object { $names -notcontains $_ })
    Assert-That ($extra.Count -eq 0) "the data root holds only the expected packages, extra: $($extra -join ', ')"
    Assert-That ($missing.Count -eq 0) "the data root holds every expected package, missing: $($missing -join ', ')"
    $conversion = Join-Path $DataRoot '.conversion'
    if (Test-Path -LiteralPath $conversion) {
        $held = @(Get-ChildItem -LiteralPath $conversion -Force | ForEach-Object Name)
        Assert-That ($held.Count -eq 0) "no conversion claim is left, found: $($held -join ', ')"
    }
    foreach ($package in $Packages) {
        $coordination = Join-Path (Join-Path $DataRoot $package) 'coordination'
        $held = @(Get-ChildItem -LiteralPath $coordination -Force | ForEach-Object Name)
        Assert-That ($held.Count -eq 0) "package $package has no claim or pending marker, found: $($held -join ', ')"
    }
}

# A finished protected item: launcher, 1 free package, no original, no leftovers.
function Assert-Protected($Ctx) {
    Assert-That (Test-Path -LiteralPath $Ctx.Launcher -PathType Leaf) 'the launcher exists'
    Assert-That (-not (Test-Path -LiteralPath $Ctx.Source)) 'the original folder is gone'
    $left = @(Get-Leftovers $Ctx.FixtureDir)
    Assert-That ($left.Count -eq 0) "no retired, restoring or temporary copy is left: $($left -join ', ')"
    $descriptor = Get-Descriptor $Ctx
    Assert-That (Test-Path -LiteralPath (Join-Path $Ctx.DataRoot "$($descriptor.packageId)\vault\masterkey.cryptomator") -PathType Leaf) `
        'the package holds a vault'
    Assert-DataRoot $Ctx.DataRoot @($descriptor.packageId)
    $run = Invoke-Fl $Ctx @('inspect', $Ctx.Launcher)
    Assert-Success $run
    Assert-That ($run.Out -match "(?m)^$([regex]::Escape($Ctx.ItemName)) \(directory, $($descriptor.packageId)\)") 'inspect names the item'
    Assert-That ($run.Out -match 'no claim is held') 'inspect shows no claim'
    Assert-That ($run.Out -notmatch 'Pending operation') 'inspect shows no pending operation'
}

# Back to an ordinary folder: the original verifies, nothing of Lockwell is left.
function Assert-Unprotected($Ctx) {
    Assert-Manifest $Ctx.Source $Ctx.Manifest
    Assert-That (-not (Test-Path -LiteralPath $Ctx.Launcher)) 'no launcher exists'
    $left = @(Get-Leftovers $Ctx.FixtureDir)
    Assert-That ($left.Count -eq 0) "no retired, restoring or temporary copy is left: $($left -join ', ')"
    Assert-DataRoot $Ctx.DataRoot @()
    Assert-NoPending $Ctx
}

# Restore with --delete-package into a new folder and compare it with the manifest (or with
# $Manifest, for an item edited through its mount). Proves the package holds every byte and
# that $Password opens it.
function Restore-AndVerify($Ctx, [string]$Password, [string]$Name = 'Restored Folder', [string[]]$OtherPackages = @(), [string]$Manifest = '') {
    if (-not $Manifest) { $Manifest = $Ctx.Manifest }
    $run = Invoke-Fl $Ctx @('restore', $Ctx.Launcher, '--acknowledge-plaintext', '--delete-package',
        '--destination-name', $Name, '--password-stdin') @($Password)
    Assert-Success $run
    $restored = Join-Path $Ctx.FixtureDir $Name
    Assert-That ($run.Out -match ('(?m)^Plaintext restored at ' + [regex]::Escape($restored) + '\r?$')) 'restore names the folder'
    Assert-Manifest $restored $Manifest -Nfc
    Assert-That (-not (Test-Path -LiteralPath $Ctx.Launcher)) 'the launcher is gone after --delete-package'
    Assert-DataRoot $Ctx.DataRoot $OtherPackages
    if ($OtherPackages.Count -eq 0) {
        # The last package of this folder: the empty data root goes with it.
        Assert-That (-not (Test-Path -LiteralPath $Ctx.DataRoot)) 'no empty .lockwell-data is left after the last package'
    }
    $left = @(Get-Leftovers $Ctx.FixtureDir)
    Assert-That ($left.Count -eq 0) "no restoring or temporary copy is left: $($left -join ', ')"
    Assert-NoPending $Ctx
    return $restored
}

function Assert-WrongPassword($Ctx, [string]$Password) {
    $check = 'Wrong Password Check'
    $run = Invoke-Fl $Ctx @('restore', $Ctx.Launcher, '--acknowledge-plaintext', '--destination-name', $check,
        '--password-stdin') @($Password)
    Assert-LwError $run 'AUTH_FAILED_OR_KEY_METADATA_INVALID'
    Assert-That (-not (Test-Path -LiteralPath (Join-Path $Ctx.FixtureDir $check))) 'a refused password restores nothing'
    $left = @(Get-Leftovers $Ctx.FixtureDir)
    Assert-That ($left.Count -eq 0) "a refused password leaves nothing behind: $($left -join ', ')"
    Assert-NoPending $Ctx
}

function Get-KeyFiles($Ctx) {
    $vault = Join-Path $Ctx.DataRoot "$((Get-Descriptor $Ctx).packageId)\vault"
    return @(Get-ChildItem -LiteralPath $vault -Force -File | Where-Object Name -like 'masterkey.cryptomator*' | ForEach-Object Name)
}

# The live key file and its spare copy, byte for byte the same, and nothing a password change left.
function Assert-KeyFilesClean($Ctx) {
    $keys = @(Get-KeyFiles $Ctx | Sort-Object)
    Assert-That (($keys -join '|') -eq "masterkey.cryptomator|$SpareKeyFile") "no staged or old key file is left: $($keys -join ', ')"
    $vault = Join-Path $Ctx.DataRoot "$((Get-Descriptor $Ctx).packageId)\vault"
    $hashes = @($keys | ForEach-Object { (Get-FileHash -LiteralPath (Join-Path $vault $_) -Algorithm SHA256).Hash } | Select-Object -Unique)
    Assert-That ($hashes.Count -eq 1) 'the spare key file is a copy of the live one'
}

# ---------------------------------------------------------------------------------------
# Protected files (AC-21 to AC-24)
# ---------------------------------------------------------------------------------------

# Synthetic bytes: a text header, then $Length bytes from a seeded generator.
function New-SyntheticBytes([string]$Header, [int]$Length, [int]$Seed) {
    $head = $Utf8.GetBytes($Header)
    $body = New-Object byte[] $Length
    (New-Object System.Random $Seed).NextBytes($body)
    $stream = New-Object System.IO.MemoryStream
    $stream.Write($head, 0, $head.Length)
    $stream.Write($body, 0, $body.Length)
    # The comma keeps the array 1 object, so PowerShell doesn't unroll it.
    return , $stream.ToArray()
}

function Get-Sha256([byte[]]$Bytes) {
    # A null or empty array hashes as no bytes.
    if ($null -eq $Bytes) { $Bytes = New-Object byte[] 0 }
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try { return [System.BitConverter]::ToString($sha.ComputeHash($Bytes)) } finally { $sha.Dispose() }
}

# The file at $Path holds exactly $Bytes.
function Assert-SameBytes([string]$Path, [byte[]]$Bytes, [string]$What) {
    Assert-That (Test-Path -LiteralPath $Path -PathType Leaf) "${What}: $Path exists"
    $actual = [System.IO.File]::ReadAllBytes($Path)
    Assert-That ($actual.Length -eq $Bytes.Length -and (Get-Sha256 $actual) -eq (Get-Sha256 $Bytes)) `
        "${What}: $Path holds the expected $($Bytes.Length) bytes, found $($actual.Length) bytes with another hash"
}

# A file to protect in the folder of $Base: its own source, launcher and mount list, the
# same home and data root. A copy of the bytes stays outside that folder, for the leak check.
function Add-FileItem($Base, [string]$FileName, [byte[]]$Bytes) {
    if (-not (Test-Path -LiteralPath $Base.FixtureDir)) { New-Item -ItemType Directory -Path $Base.FixtureDir | Out-Null }
    $item = [pscustomobject]@{
        Name       = $Base.Name
        Dir        = $Base.Dir
        HomeDir    = $Base.HomeDir
        FixtureDir = $Base.FixtureDir
        Source     = Join-Path $Base.FixtureDir $FileName
        Manifest   = $null
        Launcher   = Join-Path $Base.FixtureDir "$FileName.lwfile"
        DataRoot   = $Base.DataRoot
        ItemName   = $FileName
        Password   = $null
        Mounts     = New-Object System.Collections.Generic.List[string]
        Bytes      = $Bytes
        Copy       = Join-Path $Base.Dir "original $FileName"
    }
    [System.IO.File]::WriteAllBytes($item.Source, $Bytes)
    [System.IO.File]::WriteAllBytes($item.Copy, $Bytes)
    return $item
}

# A scenario folder with 1 file to protect. The folder's context (in $Contexts) stops the
# controller after a failure. The file item shares its home.
function New-FileContext([string]$Name, [string]$FileName, [byte[]]$Bytes) {
    $base = New-Context $Name $FileName
    return Add-FileItem $base $FileName $Bytes
}

function Protect-File($Ctx, [string]$Password, [switch]$Keep) {
    $cli = @('protect-file', $Ctx.Source, '--yes', '--password-stdin')
    if ($Keep) { $cli += '--keep-original' } else { $cli += '--delete-original' }
    $run = Invoke-Fl $Ctx $cli @($Password, $Password)
    Assert-Success $run
    Assert-That ($run.Out -match ('(?m)^Encrypted package launcher: ' + [regex]::Escape($Ctx.Launcher) + '\r?$')) `
        "protect-file names the launcher $($Ctx.Launcher)"
    $Ctx.Password = $Password
    return $run
}

# A finished protected file: launcher of kind file, 1 free package, no original, no
# leftovers. $OtherPackages are the other items' packages in the same data root.
function Assert-FileProtected($Ctx, [string[]]$OtherPackages = @()) {
    Assert-That (Test-Path -LiteralPath $Ctx.Launcher -PathType Leaf) 'the launcher exists'
    Assert-That (-not (Test-Path -LiteralPath $Ctx.Source)) 'the original file is gone'
    $left = @(Get-Leftovers $Ctx.FixtureDir)
    Assert-That ($left.Count -eq 0) "no retired, restoring or temporary copy is left: $($left -join ', ')"
    $descriptor = Get-Descriptor $Ctx
    Assert-That ($descriptor.kind -eq 'file') "the launcher is of kind file, not $($descriptor.kind)"
    Assert-That (Test-Path -LiteralPath (Join-Path $Ctx.DataRoot "$($descriptor.packageId)\vault\masterkey.cryptomator") -PathType Leaf) `
        'the package holds a vault'
    Assert-DataRoot $Ctx.DataRoot (@($descriptor.packageId) + @($OtherPackages))
    $run = Invoke-Fl $Ctx @('inspect', $Ctx.Launcher)
    Assert-Success $run
    Assert-That ($run.Out -match "(?m)^$([regex]::Escape($Ctx.ItemName)) \(file, $($descriptor.packageId)\)") 'inspect names the file'
    Assert-That ($run.Out -match 'no claim is held') 'inspect shows no claim'
    Assert-That ($run.Out -notmatch 'Pending operation') 'inspect shows no pending operation'
}

# Back to an ordinary file with its first bytes: nothing of Lockwell is left.
function Assert-FileUnprotected($Ctx) {
    Assert-SameBytes $Ctx.Source $Ctx.Bytes 'the original file'
    Assert-That (-not (Test-Path -LiteralPath $Ctx.Launcher)) 'no launcher exists'
    $left = @(Get-Leftovers $Ctx.FixtureDir)
    Assert-That ($left.Count -eq 0) "no retired, restoring or temporary copy is left: $($left -join ', ')"
    Assert-DataRoot $Ctx.DataRoot @()
    Assert-NoPending $Ctx
}

# AC-02 for a file: under the data root, no byte or path holds the file's name (or its
# name without the extension) or a sample of its content. $Content names a file with the
# bytes to sample, the copy made with the item by default.
function Assert-NoFileLeak($Ctx, [string]$Content = '') {
    if (-not $Content) { $Content = $Ctx.Copy }
    $run = Invoke-Python @($Tools, 'file-leaks', '--name', $Ctx.ItemName, '--content', $Content, $Ctx.DataRoot)
    if ($run.Code -ne 0) { throw "the file's name or content was found:`n$($run.Out)$($run.Err)" }
    Write-Log "    file leak check: $($run.Out.Trim())"
    return $run.Out.Trim()
}

# restore --delete-package: the file comes back under its own name with $Bytes. With
# $ExtraName, the other file saved next to it on the drive comes back in the new folder
# "<name>.lockwell-extra-files" with $ExtraBytes. Without it, no such folder is made.
function Restore-FileAndVerify {
    param($Ctx, [string]$Password, [byte[]]$Bytes, [string[]]$OtherPackages = @(), [string]$ExtraName = '', [byte[]]$ExtraBytes = $null)
    $run = Invoke-Fl $Ctx @('restore', $Ctx.Launcher, '--acknowledge-plaintext', '--delete-package', '--password-stdin') @($Password)
    Assert-Success $run
    Assert-That ($run.Out -match ('(?m)^Plaintext restored at ' + [regex]::Escape($Ctx.Source) + '\r?$')) 'the file is restored under its own name'
    Assert-SameBytes $Ctx.Source $Bytes 'the restored file'
    $extra = "$($Ctx.Source).lockwell-extra-files"
    if ($ExtraName) {
        Assert-That ($run.Out -match ('(?m)^Extra files from the unlocked folder restored at ' + [regex]::Escape($extra) + '\r?$')) `
            "restore names the folder with the other files: $(Format-Run $run)"
        $names = @(Get-ChildItem -LiteralPath $extra -Force | ForEach-Object Name)
        Assert-That ((@($names) -join '|') -eq $ExtraName) "the extra files folder holds only $ExtraName, found: $($names -join ', ')"
        Assert-SameBytes (Join-Path $extra $ExtraName) $ExtraBytes 'the restored file from next to it'
    } else {
        Assert-That ($run.Out -notmatch 'Extra files') "no extra files are reported: $(Format-Run $run)"
        Assert-That (-not (Test-Path -LiteralPath $extra)) 'no extra files folder is made'
    }
    Assert-That (-not (Test-Path -LiteralPath $Ctx.Launcher)) 'the launcher is gone after --delete-package'
    Assert-DataRoot $Ctx.DataRoot $OtherPackages
    $left = @(Get-Leftovers $Ctx.FixtureDir)
    Assert-That ($left.Count -eq 0) "no restoring or temporary copy is left: $($left -join ', ')"
    Assert-NoPending $Ctx
}

# ---------------------------------------------------------------------------------------
# Mounted items (needs a mount provider)
# ---------------------------------------------------------------------------------------

# Drive roots as Windows lists them. Reads no drive.
function Get-DriveLetters {
    return @([System.IO.Directory]::GetLogicalDrives() | Sort-Object)
}

function Assert-SameDrives([string[]]$Before, [string]$What) {
    $now = Get-DriveLetters
    Assert-That ((@($now) -join ',') -eq (@($Before) -join ',')) "${What}: drives were $($Before -join ' '), now $($now -join ' ')"
}

function Assert-ItemFree($Ctx) {
    $run = Invoke-Fl $Ctx @('inspect', $Ctx.Launcher)
    Assert-Success $run
    Assert-That ($run.Out -match 'no claim is held') "inspect shows no claim: $($run.Out.Trim())"
}

function Assert-ClaimHeld($Ctx, [string]$Phrase = 'for an unlock session') {
    $run = Invoke-Fl $Ctx @('inspect', $Ctx.Launcher)
    Assert-Success $run
    Assert-That ($run.Out -match [regex]::Escape("claimed $Phrase")) "inspect shows a claim $Phrase`: $($run.Out.Trim())"
}

# What the claim of a device that stopped long ago looks like: its record and heartbeat say
# an hour ago, and so do their file times and their folder's (the share's clock). The guided
# recovery refuses a claim written in the last 3 minutes.
function Set-ClaimWrittenLongAgo($Ctx) {
    $descriptor = Get-Descriptor $Ctx
    $claim = Join-Path $Ctx.DataRoot "$($descriptor.packageId)\coordination\claim"
    $past = (Get-Date).ToUniversalTime().AddHours(-1)
    foreach ($pair in @(@('claim.json', 'createdAtUnix'), @('heartbeat.json', 'updatedAtUnix'))) {
        $file = Join-Path $claim $pair[0]
        if (Test-Path -LiteralPath $file) {
            $record = Get-Content -LiteralPath $file -Raw | ConvertFrom-Json
            $record.($pair[1]) = [int64]$record.($pair[1]) - 3600
            [System.IO.File]::WriteAllText($file, ($record | ConvertTo-Json -Compress), $Utf8)
            [System.IO.File]::SetLastWriteTimeUtc($file, $past)
        }
    }
    [System.IO.Directory]::SetLastWriteTimeUtc($claim, $past)
}

function Assert-NoSessions($Ctx) {
    $run = Invoke-Fl $Ctx @('sessions')
    Assert-Success $run
    Assert-That ($run.Out.Trim() -eq '') "no session is listed: $($run.Out.Trim())"
}

# open --no-launch with the password: it unlocks and starts no file manager and no app.
# Returns the session ID and the mount point from the first line, and for a protected file
# the file's path from the "File: " line. Remembers the mount point for the cleanup.
function Open-Item($Ctx, [string]$Password) {
    $run = Invoke-Fl $Ctx @('open', $Ctx.Launcher, '--no-launch', '--password-stdin') @($Password)
    Assert-Success $run
    $lines = @($run.Out -split "`r?`n" | Where-Object { $_.Trim() })
    if ($lines.Count -eq 0 -or $lines[0] -notmatch '^([0-9a-f-]{36})  (.+)$') { throw "open printed no session and mount point: $(Format-Run $run)" }
    $opened = [pscustomobject]@{ Session = $Matches[1]; Mount = $Matches[2].Trim(); File = $null }
    $Ctx.Mounts.Add($opened.Mount)
    foreach ($line in @($lines | Select-Object -Skip 1)) {
        if ($line -match '^File: (.+)$') { $opened.File = $Matches[1].Trim() }
    }
    $isFile = $Ctx.Launcher -like '*.lwfile'
    Assert-That ($isFile -eq ($null -ne $opened.File)) "open names a file only for a protected file: $(Format-Run $run)"
    Assert-That (Test-Path -LiteralPath $opened.Mount -PathType Container) "the mount point $($opened.Mount) is there"
    Write-Log "    mounted at $($opened.Mount)"
    return $opened
}

function Wait-DriveGone([string]$Mount, [int]$Seconds = 15) {
    Wait-Until { -not (Test-Path -LiteralPath $Mount) } $Seconds "$Mount is gone"
}

# lock by launcher: prints "Locked <name>", and the drive is gone.
function Lock-Item($Ctx, $Opened) {
    $run = Invoke-Fl $Ctx @('lock', $Ctx.Launcher)
    Assert-Success $run
    Assert-That ($run.Out.Trim() -eq "Locked $($Ctx.ItemName)") "lock prints 'Locked $($Ctx.ItemName)': $(Format-Run $run)"
    Wait-DriveGone $Opened.Mount
}

# Open $Path on a mounted drive for writing, the way an editor holds a document, and write
# $Bytes. Without -Flush part of it stays in the stream's own buffer. The stream is closed
# by Close-HeldFile or by the cleanup.
function Open-HeldFile([string]$Path, [byte[]]$Bytes, [switch]$Flush) {
    $stream = [System.IO.File]::Open($Path, [System.IO.FileMode]::CreateNew, [System.IO.FileAccess]::Write, [System.IO.FileShare]::None)
    $HeldFiles.Add($stream)
    $stream.Write($Bytes, 0, $Bytes.Length)
    if ($Flush) { $stream.Flush() }
    return $stream
}

function Close-HeldFile($Stream) {
    $Stream.Dispose()
    [void]$HeldFiles.Remove($Stream)
}

# Open an existing file on a mounted drive the way an editor holds its document: read and
# write access, other programs may only read. Nothing is written. Closed by Close-HeldFile
# or by the cleanup.
function Open-HeldExisting([string]$Path) {
    $stream = [System.IO.File]::Open($Path, [System.IO.FileMode]::Open, [System.IO.FileAccess]::ReadWrite, [System.IO.FileShare]::Read)
    $HeldFiles.Add($stream)
    return $stream
}

# Cleanup for a scenario that mounts, also after a failed check: close every held file,
# lock every item of $Items that was mounted (graceful, retried for up to 90 s), then wait
# until every drive they used is gone. The items share 1 home, so 1 controller. A drive
# left by a killed controller goes once its worker could unmount.
function Close-Mounts([object[]]$Items) {
    foreach ($stream in $HeldFiles.ToArray()) {
        try { $stream.Dispose() } catch { }
    }
    $HeldFiles.Clear()
    $used = @($Items | Where-Object { $_.Mounts.Count -gt 0 })
    if ($used.Count -eq 0) { return }
    $deadline = (Get-Date).AddSeconds(90)
    while ($true) {
        $sessions = Invoke-Fl $used[0] @('sessions') -TimeoutSec 120
        if ($sessions.Code -eq 0 -and -not $sessions.Out.Trim()) { break }
        if ((Get-Date) -gt $deadline) {
            Write-Log "    cleanup: $($used[0].Name) still lists a session: $($sessions.Out.Trim())"
            break
        }
        foreach ($item in $used) {
            Invoke-Fl $item @('lock', $item.Launcher) | Out-Null
        }
        Start-Sleep -Seconds 1
    }
    foreach ($item in $used) {
        foreach ($mount in $item.Mounts.ToArray()) {
            Wait-DriveGone $mount 60
        }
    }
}

# Write the manifest the tree must match after edits: e2e_tools.py derive-manifest with
# $Edits (its options), sizes and hashes from the edit sources, times from $Mount.
function New-DerivedManifest($Ctx, [string]$Base, [string]$Name, [string]$Mount, [string[]]$Edits) {
    $out = Join-Path $Ctx.Dir $Name
    $run = Invoke-Python (@($Tools, 'derive-manifest', $Base, $out, '--tree', $Mount) + $Edits)
    if ($run.Code -ne 0) { throw "derive-manifest failed:`n$($run.Out)$($run.Err)" }
    return $out
}

# AC-04 edits through the mounted drive: change a file the way an editor saves it, add a
# 3 MiB file, add a folder (with a file and an empty folder in it), rename a folder, delete
# a file in a subfolder. Every new byte is also kept in a source file outside the mount.
# Returns the manifest the tree must match now.
function Edit-ThroughMount($Ctx, [string]$Mount) {
    $paths = @((Get-Content -LiteralPath $Ctx.Manifest -Raw | ConvertFrom-Json).files | ForEach-Object path)
    $changed = 'many/b0000/f000000.txt'
    $deleted = @($paths | Where-Object { $_ -like 'many/b0001/*' } | Sort-Object)[0]
    Assert-That (($paths -contains $changed) -and $deleted) 'the fixture has the files the edits need'
    $sources = Join-Path $Ctx.Dir 'edit sources'
    New-Item -ItemType Directory -Path $sources | Out-Null
    $onMount = { param([string]$Rel) Join-Path $Mount ($Rel -replace '/', '\') }
    $write = {
        param([string]$Rel, [byte[]]$Bytes, [string]$Source)
        [System.IO.File]::WriteAllBytes((Join-Path $sources $Source), $Bytes)
        [System.IO.File]::WriteAllBytes((& $onMount $Rel), $Bytes)
    }
    & $write $changed $Utf8.GetBytes(("synthetic text saved again through the mount`r`n" * 40)) 'changed.txt'
    $big = New-Object byte[] (3 * 1024 * 1024)
    (New-Object System.Random 20261204).NextBytes($big)
    & $write 'e2e added 3 MiB.bin' $big 'three-mib.bin'
    [void][System.IO.Directory]::CreateDirectory((& $onMount 'e2e added folder/empty inside'))
    & $write 'e2e added folder/inside.txt' $Utf8.GetBytes("synthetic file in a folder made through the mount`n") 'inside.txt'
    [System.IO.Directory]::Move((& $onMount 'many/b0002'), (& $onMount 'many/b0002 renamed'))
    [System.IO.File]::Delete((& $onMount $deleted))
    Add-Note "Edits through the mount: changed $changed, added a 3 MiB file, added a folder with a file and an empty folder, renamed many/b0002, deleted $deleted."
    return New-DerivedManifest $Ctx $Ctx.Manifest 'manifest after edits.json' $Mount @(
        '--rename-dir', 'many/b0002', 'many/b0002 renamed',
        '--remove', $deleted,
        '--add-dir', 'e2e added folder', '--add-dir', 'e2e added folder/empty inside',
        '--set', $changed, (Join-Path $sources 'changed.txt'),
        '--set', 'e2e added 3 MiB.bin', (Join-Path $sources 'three-mib.bin'),
        '--set', 'e2e added folder/inside.txt', (Join-Path $sources 'inside.txt'))
}

# ---------------------------------------------------------------------------------------
# Killed-process recovery (docs/recovery-runbook.md)
# ---------------------------------------------------------------------------------------

# Run 1 command with LOCKWELL_DEBUG_CRASH_AT. The controller that runs it dies at the
# fault point (exit code 86, no cleanup), so the CLI reports WRITE_OUTCOME_UNKNOWN.
function Invoke-Crash($Ctx, [string]$Point, [string[]]$CliArgs, [string[]]$Lines) {
    # A running controller keeps its old environment: stop it so the next one gets the variable.
    Stop-Controller $Ctx
    $run = Invoke-Fl $Ctx $CliArgs $Lines -CrashAt $Point
    if ($run.Code -eq 0) { throw "the command finished, so fault point $Point was never reached" }
    Assert-LwError $run 'WRITE_OUTCOME_UNKNOWN'
    $gone = Invoke-Fl $Ctx @('shutdown')
    Assert-That ($gone.Code -eq 0 -and $gone.Out -match "isn't running") 'the controller died at the fault point'
    Assert-NoWorkers
}

# Exactly 1 pending operation, at $Phase. Returns it.
function Get-SinglePending($Ctx, [string]$Phase) {
    $pending = Get-Pending $Ctx
    Assert-That ($pending.Count -eq 1) "exactly 1 pending operation, found $($pending.Count)"
    Assert-That ($pending[0].Phase -eq $Phase) "the operation stopped at phase $Phase, pending says: $($pending[0].Description)"
    Add-Note "Pending: '$($pending[0].Description)$(if ($pending[0].NeedsPassword) { ' (may require the vault password)' })'."
    return $pending[0]
}

# What docs/recovery-runbook.md tells the user to run for this pending line.
#   Section 4 (protect): recover <id>, plus --with-password when pending says the operation
#     may require the vault password.
#   Section 5 (restore): recover <id> --finish --with-password to continue an interrupted
#     package deletion once the restored folder holds all the files (for a protected file:
#     once the restored file holds the right bytes), otherwise as section 4.
#   Section 6 (password change): validated or claimed: recover <id>. staging or staged:
#     recover <id> --with-password with the current password. committing or committed:
#     recover-password-change <id> with the current and the new password.
function Invoke-RunbookRecovery {
    param($Ctx, $Pending, [string]$Current, [string]$Replacement = '', [string]$Restored = '', [switch]$DeletionWanted)
    $id = $Pending.Id
    $how = ''
    $run = $null
    if ($Pending.Description -like 'Protecting *') {
        if ($Pending.NeedsPassword) {
            $how = "runbook 4: recover --with-password"
            $run = Invoke-Fl $Ctx @('recover', $id, '--with-password', '--password-stdin') @($Current)
        } else {
            $how = "runbook 4: recover"
            $run = Invoke-Fl $Ctx @('recover', $id)
        }
    } elseif ($Pending.Description -like 'Removing protection *') {
        $holdsAll = $false
        if ($DeletionWanted -and $Restored -and (Test-Path -LiteralPath $Restored)) {
            if ($Ctx.Launcher -like '*.lwfile') {
                $holdsAll = (Get-Sha256 ([System.IO.File]::ReadAllBytes($Restored))) -eq (Get-Sha256 $Ctx.Bytes)
            } else {
                $check = Invoke-Python @($MakeFixtures, '--verify', $Restored, $Ctx.Manifest, '--names', 'nfc')
                $holdsAll = ($check.Code -eq 0)
            }
        }
        if ($holdsAll) {
            $how = "runbook 5: restored item verified, recover --finish --with-password"
            $run = Invoke-Fl $Ctx @('recover', $id, '--finish', '--with-password', '--password-stdin') @($Current)
        } elseif ($Pending.NeedsPassword) {
            $how = "runbook 5: recover --with-password"
            $run = Invoke-Fl $Ctx @('recover', $id, '--with-password', '--password-stdin') @($Current)
        } else {
            $how = "runbook 5: recover"
            $run = Invoke-Fl $Ctx @('recover', $id)
        }
    } elseif ($Pending.Description -like 'Changing the password *') {
        switch ($Pending.Phase) {
            { $_ -in 'validated', 'claimed' } {
                $how = "runbook 6: recover"
                $run = Invoke-Fl $Ctx @('recover', $id)
            }
            { $_ -in 'staging', 'staged' } {
                $how = "runbook 6: recover --with-password (current password)"
                $run = Invoke-Fl $Ctx @('recover', $id, '--with-password', '--password-stdin') @($Current)
            }
            { $_ -in 'committing', 'committed' } {
                $how = "runbook 6: recover-password-change (current and new password)"
                $run = Invoke-Fl $Ctx @('recover-password-change', $id, '--password-stdin') @($Current, $Replacement)
            }
            default { throw "the runbook has no step for password change phase $($Pending.Phase)" }
        }
    } else {
        throw "the runbook has no section for: $($Pending.Description)"
    }
    Assert-Success $run
    $message = ($run.Out.Trim() -split "`r?`n")[-1]
    Add-Note "Recovery ($how): '$message'."
    return $run
}

# ---------------------------------------------------------------------------------------
# Runner
# ---------------------------------------------------------------------------------------

function Test-Selected([string]$Id) {
    if ($Only.Count -eq 0) { return $true }
    foreach ($wanted in $Only) {
        if ($Id -eq $wanted -or ($wanted -eq 'f' -and $Id -like 'f*') -or ($wanted -eq 'p' -and $Id -like 'p*')) { return $true }
        if ($Id -eq 'a' -and $wanted -in 'c', 'd', 'e') { return $true }
    }
    return $false
}

function Invoke-Scenario([string]$Id, [string]$Title, [string]$AC, [scriptblock]$Body) {
    if (-not (Test-Selected $Id)) { return }
    Write-Log ''
    Write-Log "=== [$Id] $Title ($AC)"
    $watch = [System.Diagnostics.Stopwatch]::StartNew()
    $script:Note = ''
    $result = 'PASS'
    try {
        & $Body | Out-Null
    } catch {
        $result = 'FAIL'
        Add-Note "FAILED: $($_.Exception.Message)"
        Write-Log "    FAILED: $($_.Exception.Message)"
        Write-Log "    at $($_.InvocationInfo.ScriptLineNumber): $($_.InvocationInfo.Line.Trim())"
        # A failed scenario may leave its controller running. Later scenarios count
        # controllers, so stop every one this run started (the next command restarts it).
        # PowerShell 5.1 throws on @() of a generic list of objects, so ToArray().
        foreach ($ctx in $Contexts.ToArray()) {
            try { Stop-Controller $ctx } catch { Write-Log "    couldn't stop the controller of $($ctx.Name)" }
        }
    }
    $seconds = [math]::Round($watch.Elapsed.TotalSeconds)
    Write-Log "    $result in $seconds s"
    $Results.Add([pscustomobject]@{ Id = $Id; Title = $Title; AC = $AC; Result = $result; Seconds = $seconds; Note = $script:Note })
}

# Paths as tests\e2e\RESULTS.md and the summary table show them: the run's temp folder and
# the system temp folder as <temp>, the repository as <repo>, and anything else in the
# user profile as <home>. No user name is left.
function Hide-Paths([string]$Text) {
    $hidden = @(
        @{ Path = $script:RunRoot; Shown = '<temp>' },
        @{ Path = [System.IO.Path]::GetTempPath().TrimEnd('\'); Shown = '<temp>' },
        @{ Path = $Repo; Shown = '<repo>' },
        @{ Path = $env:USERPROFILE; Shown = '<home>' })
    foreach ($entry in $hidden) {
        if ($entry.Path) { $Text = $Text -replace ('(?i)' + [regex]::Escape($entry.Path)), $entry.Shown }
    }
    return $Text
}

# Write tests\e2e\RESULTS.md: when and where the run ran, the versions, and every selected
# scenario's result. It replaces the file of the last run and isn't committed.
function Write-ResultsFile([int]$Failed, [int]$Skipped, [int]$Seconds) {
    $info = $script:RunInfo
    $selected = if ($Only.Count) { "-Only $($Only -join ',')" } else { 'all scenarios' }
    $passed = @($Results | Where-Object Result -eq 'PASS').Count
    $lines = New-Object System.Collections.Generic.List[string]
    $lines.Add('# End-to-end results')
    $lines.Add('')
    $lines.Add('Written by `tests/e2e/run_e2e.ps1` at the end of a run. Each run replaces this file, and')
    $lines.Add('it isn''t committed. Paths show as `<repo>` (the repository) and `<temp>` (the temp folder).')
    $lines.Add('What each scenario checks, and which acceptance criteria this machine can''t run, is in')
    $lines.Add('[COVERAGE.md](COVERAGE.md).')
    $lines.Add('')
    $lines.Add("- Date: $($info.Started.ToString('yyyy-MM-dd HH:mm:ss zzz'))")
    $lines.Add("- Machine: $($info.Machine)")
    $lines.Add("- Lockwell: $($info.Lockwell)")
    $lines.Add(('- Worker: `{0}`' -f $info.Worker))
    $lines.Add("- Java: $($info.Java)")
    $lines.Add("- Python: $($info.Python)")
    $lines.Add("- Mount provider: $($info.Mount)")
    $lines.Add("- Drives: $($info.Drives)")
    $lines.Add("- Fixtures: $($info.Fixtures)")
    $lines.Add("- Selected: $selected")
    $lines.Add("- Result: $($Results.Count) scenarios, $passed passed, $Failed failed, $Skipped skipped, in $Seconds s")
    $lines.Add('')
    $lines.Add('| Id | Scenario | AC | Result | Seconds | Notes |')
    $lines.Add('| --- | --- | --- | --- | --- | --- |')
    foreach ($row in $Results) {
        $lines.Add(('| {0} | {1} | {2} | {3} | {4} | {5} |' -f $row.Id, ($row.Title -replace '\|', '/'), $row.AC, $row.Result, $row.Seconds, ($row.Note -replace '\|', '/')))
    }
    $text = Hide-Paths (($lines -join "`r`n") + "`r`n")
    [System.IO.File]::WriteAllText($ResultsFile, $text, $Utf8)
    Write-Host "Wrote $ResultsFile"
}

# A scenario this machine can't run. Listed as SKIP with the reason, never as a pass.
function Skip-Scenario([string]$Id, [string]$Title, [string]$AC, [string]$Reason) {
    if (-not (Test-Selected $Id)) { return }
    Write-Log ''
    Write-Log "=== [$Id] $Title ($AC)"
    Write-Log "    SKIP: $Reason"
    $Results.Add([pscustomobject]@{ Id = $Id; Title = $Title; AC = $AC; Result = 'SKIP'; Seconds = 0; Note = "Skipped: $Reason" })
}

function Initialize-Run {
    if (-not $env:LOCKWELL_JAVA -or -not $env:LOCKWELL_WORKER_JAR) {
        . (Join-Path $Repo 'scripts\dev-env.ps1') -RequireWorker | Out-Null
    }
    foreach ($name in 'LOCKWELL_JAVA', 'LOCKWELL_WORKER_JAR') {
        $value = [Environment]::GetEnvironmentVariable($name)
        if (-not $value -or -not (Test-Path -LiteralPath $value -PathType Leaf)) {
            throw "$name must name an existing file (build the worker with scripts\build-worker.ps1)"
        }
    }
    $python = Get-Command python -CommandType Application -ErrorAction SilentlyContinue
    if (-not $python) { throw 'python must be on PATH' }
    $target = if ($env:CARGO_TARGET_DIR) { $env:CARGO_TARGET_DIR } else { Join-Path $Repo 'target' }
    $builtBin = [System.IO.Path]::GetFullPath((Join-Path $target 'debug\lockwell.exe'))
    if (-not $NoBuild) {
        Write-Host 'Building the debug CLI (cargo build -p lockwell-launcher --locked)'
        $build = Invoke-Native -FilePath 'cargo' -ArgumentList @('build', '-p', 'lockwell-launcher', '--locked') -WorkingDirectory $Repo -TimeoutSec 1800
        if ($build.Code -ne 0) { throw "cargo build failed:`n$($build.Err)" }
    }
    if (-not (Test-Path -LiteralPath $builtBin -PathType Leaf)) { throw "no debug binary at $builtBin" }
    $stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
    $script:RunRoot = Join-Path ([System.IO.Path]::GetTempPath()) "lockwell-e2e-$stamp-$([guid]::NewGuid().ToString('N').Substring(0, 6))"
    New-Item -ItemType Directory -Path $script:RunRoot | Out-Null
    # Controller enumeration uses the executable path. A per-run copy excludes other
    # test runs and development controllers and pins the executable while tests run.
    $script:Bin = Join-Path $script:RunRoot 'lockwell.exe'
    Copy-Item -LiteralPath $builtBin -Destination $script:Bin
    $script:LogFile = Join-Path $script:RunRoot 'e2e.log'
    $os = Get-CimInstance Win32_OperatingSystem
    $cpu = (Get-CimInstance Win32_Processor | Select-Object -First 1).Name.Trim()
    $javaVersion = (Invoke-Native -FilePath $env:LOCKWELL_JAVA -ArgumentList @('-version')).Err.Trim() -split "`r?`n" | Select-Object -First 1
    $pythonVersion = (Invoke-Native -FilePath 'python' -ArgumentList @('--version')).Out.Trim()
    $lockwellVersion = (Invoke-Native -FilePath $script:Bin -ArgumentList @('--version')).Out.Trim()
    # Drives that exist before the run. No scenario reads or writes them, and the run fails
    # if it leaves a new one.
    $script:DrivesBefore = Get-DriveLetters
    # The mount provider decides scenario c and whether l runs: what lockwell doctor finds.
    $doctor = Invoke-Native -FilePath $script:Bin -ArgumentList @('doctor') -WorkingDirectory $script:RunRoot `
        -Environment @{ LOCKWELL_HOME = (Join-Path $script:RunRoot 'doctor-home'); LOCKWELL_DEBUG_CRASH_AT = '' } -TimeoutSec 180
    if ($doctor.Code -ne 0) { throw "lockwell doctor failed:`n$($doctor.Out)$($doctor.Err)" }
    foreach ($line in ($doctor.Out -split "`r?`n")) {
        if ($line -match '^Mount providers: (.+)$') { $script:MountProvider = $Matches[1].Trim() }
    }
    $mountText = 'none, so c checks DEPENDENCY_MISSING and l is skipped'
    if ($script:MountProvider) {
        $mountText = $script:MountProvider
        $dll = Join-Path ${env:ProgramFiles(x86)} 'WinFsp\bin\winfsp-x64.dll'
        if ($script:MountProvider -match 'WinFsp' -and (Test-Path -LiteralPath $dll)) {
            # WinFsp's product version is only the year. The file version is the release.
            $mountText += " $((Get-Item -LiteralPath $dll).VersionInfo.FileVersion)"
        }
    }
    $script:RunInfo = [pscustomobject]@{
        Started  = Get-Date
        Machine  = "$($os.Caption) $($os.Version), $cpu"
        Lockwell = "$lockwellVersion, debug build"
        Worker   = $env:LOCKWELL_WORKER_JAR
        Java     = $javaVersion
        Python   = $pythonVersion
        Mount    = "$mountText (lockwell doctor)"
        Drives   = "$($script:DrivesBefore -join ' ') before the run"
        Fixtures = "profile $FixtureProfile"
    }
    Write-Log "Lockwell e2e run $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss zzz')"
    Write-Log "  machine   $($os.Caption) $($os.Version), $cpu"
    Write-Log "  lockwell  $lockwellVersion"
    Write-Log "  binary    $($script:Bin)"
    Write-Log "  worker    $env:LOCKWELL_WORKER_JAR"
    Write-Log "  java      $env:LOCKWELL_JAVA ($javaVersion)"
    Write-Log "  python    $pythonVersion"
    Write-Log "  mount     $mountText (lockwell doctor)"
    Write-Log "  drives    $($script:DrivesBefore -join ' ') before the run"
    Write-Log "  fixtures  profile $FixtureProfile"
    Write-Log "  temp      $($script:RunRoot)"
}

# ---------------------------------------------------------------------------------------
# Scenarios
# ---------------------------------------------------------------------------------------

function Invoke-AllScenarios {
    Invoke-Scenario 'a' 'protect --delete-original: launcher, package, no plaintext names or content in the package' 'AC-01, AC-02, AC-18' {
        $ctx = New-Context 'a-lifecycle'
        New-Fixture $ctx
        $script:Life = $ctx
        $totals = Get-ManifestTotals $ctx.Manifest
        # Positive control: the leak check finds the fixture in its own plaintext.
        $control = Invoke-Python @($Tools, 'fixture-leaks', '--profile', $FixtureProfile, $ctx.Source)
        Assert-That ($control.Code -eq 1) 'the leak check finds names and content in the plaintext fixture'
        $preflight = Invoke-Fl $ctx @('preflight', $ctx.Source)
        Assert-Success $preflight
        $counted = "contains $($totals.files) files ($(Format-Size $totals.bytes))"
        Assert-That ($preflight.Out -match ('(?m)^' + [regex]::Escape($ctx.Source) + ' ' + [regex]::Escape($counted) + '\r?$')) "preflight counts every file and byte, expected '$counted': $(Format-Run $preflight)"
        # A mismatched confirmation changes nothing (AC-01).
        $mismatch = Invoke-Fl $ctx @('protect', $ctx.Source, '--delete-original', '--yes', '--password-stdin') @($PwOne, $PwTwo)
        Assert-LwError $mismatch 'INVALID_SELECTION'
        Assert-Manifest $ctx.Source $ctx.Manifest
        Assert-That (-not (Test-Path -LiteralPath $ctx.Launcher)) 'a mismatched confirmation creates no launcher'
        Assert-DataRoot $ctx.DataRoot @()
        $run = Protect-Item $ctx $PwOne
        Assert-That ($run.Out -notmatch 'original still exists') 'protect --delete-original reports no kept original'
        Assert-Protected $ctx
        $listing = @(Get-ChildItem -LiteralPath $ctx.FixtureDir -Force | ForEach-Object Name | Sort-Object)
        $expected = @('.lockwell-data', "$($ctx.ItemName).lwfolder", 'manifest.json') | Sort-Object
        Assert-That ((@($listing) -join '|') -eq ($expected -join '|')) "the parent holds only the launcher, the data root and the manifest: $($listing -join ', ')"
        $leak = Assert-NoFixtureLeak @($ctx.DataRoot)
        Assert-NoSecretLeak @($ctx.HomeDir, $ctx.Dir)
        Assert-NoWorkers
        Add-Note "$($totals.files) files, $($totals.bytes) bytes. Leak check of .lockwell-data: $leak."
    }

    Invoke-Scenario 'b' 'protect --keep-original keeps the original and says it isn''t protected' 'AC-01' {
        $ctx = New-Context 'b-keep-original'
        New-Fixture $ctx
        $run = Protect-Item $ctx $PwOne -Keep
        $retired = @(Get-ChildItem -LiteralPath $ctx.FixtureDir -Force -Directory | Where-Object Name -like "$($ctx.ItemName).lockwell-retired-*")
        Assert-That ($retired.Count -eq 1) 'exactly 1 retired copy exists'
        Assert-That ($run.Out -match ('(?m)^Encrypted copy created\. The original still exists at ' + [regex]::Escape($retired[0].FullName))) `
            'the output names the kept original'
        Assert-That ($run.Out -match "isn't protected") "the output says the folder isn't protected yet"
        Assert-Manifest $retired[0].FullName $ctx.Manifest
        Assert-That (-not (Test-Path -LiteralPath $ctx.Source)) 'the original name is free'
        Assert-That (Test-Path -LiteralPath $ctx.Launcher -PathType Leaf) 'the launcher exists'
        Assert-DataRoot $ctx.DataRoot @((Get-Descriptor $ctx).packageId)
        # Runbook 4.2: a kept original isn't a pending operation.
        Assert-NoPending $ctx
        $leak = Assert-NoFixtureLeak @($ctx.DataRoot)
        # Runbook 4.2: check the encrypted copy, then delete the retired folder to finish
        # protecting the item. Without a mount driver the check is a restore that keeps the
        # package, compared with the manifest and then deleted (synthetic data in temp).
        $copy = Join-Path $ctx.FixtureDir 'Check Copy'
        $check = Invoke-Fl $ctx @('restore', $ctx.Launcher, '--acknowledge-plaintext', '--destination-name', 'Check Copy', '--password-stdin') @($PwOne)
        Assert-Success $check
        Assert-That ($check.Out -match 'Encrypted package remains at') 'restore without --delete-package keeps the package'
        Assert-Manifest $copy $ctx.Manifest -Nfc
        foreach ($path in $copy, $retired[0].FullName) {
            $removed = Invoke-Python @($Tools, 'rmtree', $path)
            Assert-That ($removed.Code -eq 0) "deleting $path failed: $($removed.Err)"
        }
        Assert-Protected $ctx
        Assert-NoPending $ctx
        Stop-Controller $ctx
        Add-Note "Output: '$((($run.Out.Trim() -split "`r?`n") | Select-Object -Last 2) -join ' ')' Leak check: $leak."
    }

    if ($script:MountProvider) {
        Invoke-Scenario 'c' 'unlock: a wrong password mounts nothing, the right one mounts the item, edits through the drive survive lock and reopen, lock refused while a file is open, restore' 'AC-03, AC-04, AC-07' {
            $ctx = New-Context 'c-unlock'
            New-Fixture $ctx
            Protect-Item $ctx $PwOne | Out-Null
            $drives = Get-DriveLetters
            try {
                # The double-click form started without a console window, like this script
                # starts it: no prompt can be answered, so it ends at once and points to the
                # desktop app. Nothing is claimed or mounted.
                $click = Invoke-Fl $ctx @($ctx.Launcher) -TimeoutSec 120
                Assert-LwError $click 'DEPENDENCY_MISSING'
                Assert-That ($click.Err -match 'lockwell-desktop\.exe') "the double-click form points to the desktop app: $(Format-Run $click)"
                # No password line: cancelled before anything is mounted.
                $none = Invoke-Fl $ctx @('open', $ctx.Launcher, '--no-launch', '--password-stdin')
                Assert-LwError $none 'CANCELLED'
                # A wrong password mounts nothing and leaves no claim and no session (AC-03).
                $wrong = Invoke-Fl $ctx @('open', $ctx.Launcher, '--no-launch', '--password-stdin') @($PwFour)
                Assert-LwError $wrong 'AUTH_FAILED_OR_KEY_METADATA_INVALID'
                Assert-SameDrives $drives 'a refused password mounts nothing'
                Assert-ItemFree $ctx
                Assert-NoSessions $ctx
                # The right password mounts the item at a drive letter that was free, and
                # every name, size, hash and time matches the original.
                $first = Open-Item $ctx $PwOne
                Assert-That ($drives -notcontains $first.Mount) "the item got a free drive letter, not $($first.Mount)"
                Assert-Manifest $first.Mount $ctx.Manifest -Nfc
                $sessions = Invoke-Fl $ctx @('sessions')
                Assert-Success $sessions
                Assert-That ($sessions.Out -match [regex]::Escape("$($first.Session)  $($ctx.ItemName)  $($first.Mount)")) 'sessions lists the unlocked item'
                Assert-ClaimHeld $ctx
                # This computer has it open, so its claim is never cleared.
                $keep = Invoke-Fl $ctx @('recover-claim', '--yes', $ctx.Launcher)
                Assert-LwError $keep 'ITEM_BUSY'
                Assert-That ($keep.Err -match 'lockwell lock') "recover-claim says to lock instead: $(Format-Run $keep)"
                Assert-ClaimHeld $ctx
                # AC-04: edits through the drive, seen at once.
                $edited = Edit-ThroughMount $ctx $first.Mount
                Assert-Manifest $first.Mount $edited -Nfc
                # Lock: the drive goes, the session and the claim with it, and the worker exits.
                Lock-Item $ctx $first
                Assert-SameDrives $drives 'lock removes the drive'
                Assert-NoSessions $ctx
                Assert-ItemFree $ctx
                Assert-NoWorkers
                # Locked again: lock says so instead of the action about picking a folder.
                $again = Invoke-Fl $ctx @('lock', $ctx.Launcher)
                Assert-LwError $again 'INVALID_SELECTION'
                Assert-That ($again.Err -match "(?m)^Error INVALID_SELECTION: This item isn't unlocked on this computer") "lock says the item isn't unlocked: $(Format-Run $again)"
                # Reopen: a new password prompt, and every edit was kept.
                $second = Open-Item $ctx $PwOne
                Assert-Manifest $second.Mount $edited -Nfc
                # Plan 6.4: a program holds a file open for writing, part of its text still in
                # its own buffer. Lock refuses, and the drive, session and claim stay.
                $heldName = 'e2e held open while locking.txt'
                $heldBytes = $Utf8.GetBytes(("synthetic text a program was still writing`r`n" * 300))
                $held = Open-HeldFile (Join-Path $second.Mount $heldName) $heldBytes
                $busy = Invoke-Fl $ctx @('lock', $ctx.Launcher)
                Assert-LwError $busy 'OPEN_HANDLES'
                Assert-That (Test-Path -LiteralPath $second.Mount) 'the drive stays while the file is open'
                $sessions = Invoke-Fl $ctx @('sessions')
                Assert-Success $sessions
                Assert-That ($sessions.Out -match [regex]::Escape("$($second.Session)  $($ctx.ItemName)  $($second.Mount)")) 'the session stays'
                Assert-That ($sessions.Err -match 'OPEN_HANDLES') 'sessions shows the item needs attention'
                Assert-ClaimHeld $ctx
                # The program saves and closes the file. Now lock succeeds and keeps every byte.
                Close-HeldFile $held
                $heldSource = Join-Path $ctx.Dir 'edit sources\held.txt'
                [System.IO.File]::WriteAllBytes($heldSource, $heldBytes)
                $final = New-DerivedManifest $ctx $edited 'manifest after the held file.json' $second.Mount @('--set', $heldName, $heldSource)
                Lock-Item $ctx $second
                Assert-SameDrives $drives 'lock removes the drive again'
                Assert-NoSessions $ctx
                Assert-ItemFree $ctx
                Assert-NoWorkers
                # Restore holds the original files with every edit and the held file.
                Restore-AndVerify $ctx $PwOne -Manifest $final | Out-Null
                Assert-NoSecretLeak @($ctx.HomeDir, $ctx.Dir)
                Add-Note "Mounted at $($first.Mount) and verified against the manifest. Wrong password: AUTH_FAILED_OR_KEY_METADATA_INVALID, no drive, claim or session. After lock the drive, session, claim and worker were gone and the reopened drive held every edit. With a file open for writing (part of it still in the program's buffer), lock gave OPEN_HANDLES (exit 1) and the drive, session and claim stayed. After the file was closed, lock printed 'Locked $($ctx.ItemName)' and the restore matched the edited tree and the held file."
            } finally {
                Close-Mounts $ctx
            }
            Stop-Controller $ctx
            Assert-NoWorkers
        }
    } else {
    Invoke-Scenario 'c' 'inspect, then open without WinFsp gives DEPENDENCY_MISSING before any password prompt' 'AC-03 (partial), AC-14' {
        $ctx = $script:Life
        Assert-That ($null -ne $ctx -and (Test-Path -LiteralPath $ctx.Launcher)) 'scenario a protected the item'
        $id = (Get-Descriptor $ctx).packageId
        $inspect = Invoke-Fl $ctx @('inspect', $ctx.Launcher)
        Assert-Success $inspect
        Assert-That ($inspect.Out -match "no claim is held") 'inspect shows the item is free'
        $open = Invoke-Fl $ctx @('open', $ctx.Launcher, '--no-launch', '--password-stdin') @($ctx.Password)
        Assert-LwError $open 'DEPENDENCY_MISSING'
        $coordination = Join-Path $ctx.DataRoot "$id\coordination"
        Assert-That (@(Get-ChildItem -LiteralPath $coordination -Force).Count -eq 0) 'no claim is held'
        # Plan 6.3 step 2: the mount provider is checked before the password is asked for,
        # so open needs no password at all to find out.
        $noPassword = Invoke-Fl $ctx @('open', $ctx.Launcher, '--no-launch', '--password-stdin')
        Assert-LwError $noPassword 'DEPENDENCY_MISSING'
        Assert-That ($noPassword.Err -notmatch 'standard input ended') 'open stopped before it asked for a password'
        # The double-click form, started without a console window like this script starts
        # it, ends at once instead of waiting for a prompt nobody can answer.
        $click = Invoke-Fl $ctx @($ctx.Launcher) -TimeoutSec 120
        Assert-LwError $click 'DEPENDENCY_MISSING'
        $inspect = Invoke-Fl $ctx @('inspect', $ctx.Launcher)
        Assert-That ($inspect.Out -match "no claim is held") 'inspect after the failed open shows no claim'
        $sessions = Invoke-Fl $ctx @('sessions')
        Assert-Success $sessions
        Assert-That ($sessions.Out.Trim() -eq '') 'no session is listed'
        # A wrong password gets the same answer: the mount provider is checked before the
        # password, so a password can't be tested through open on this machine.
        $wrong = Invoke-Fl $ctx @('open', $ctx.Launcher, '--no-launch', '--password-stdin') @($PwFour)
        Assert-LwError $wrong 'DEPENDENCY_MISSING'
        Assert-That (@(Get-ChildItem -LiteralPath $coordination -Force).Count -eq 0) 'the claim was released again'
        Assert-NoWorkers
        Add-Note "open: '$((($open.Err.Trim() -split "`r?`n") | Select-Object -Last 1))'. The mount provider is checked before the password prompt: open without any password line and the double-click form give the same answer at once. No claim held, no session listed."
    }
    }

    Invoke-Scenario 'd' 'change-password: current required, old fails, new works, ciphertext unchanged' 'AC-08' {
        $ctx = $script:Life
        Assert-That ($null -ne $ctx -and (Test-Path -LiteralPath $ctx.Launcher)) 'scenario a protected the item'
        $vault = Join-Path $ctx.DataRoot "$((Get-Descriptor $ctx).packageId)\vault"
        $before = Get-TreeHashes $vault
        # The current password is required, and a mismatched confirmation is refused.
        $wrong = Invoke-Fl $ctx @('change-password', $ctx.Launcher, '--password-stdin') @($PwThree, $PwTwo, $PwTwo)
        Assert-LwError $wrong 'AUTH_FAILED_OR_KEY_METADATA_INVALID'
        $mismatch = Invoke-Fl $ctx @('change-password', $ctx.Launcher, '--password-stdin') @($PwOne, $PwTwo, $PwThree)
        Assert-LwError $mismatch 'INVALID_SELECTION'
        $same = Get-TreeHashes $vault
        Assert-That ($same['masterkey.cryptomator'] -eq $before['masterkey.cryptomator']) 'refused changes leave the key file alone'
        Assert-NoPending $ctx
        $run = Invoke-Fl $ctx @('change-password', $ctx.Launcher, '--password-stdin') @($PwOne, $PwTwo, $PwTwo)
        Assert-Success $run
        Assert-That ($run.Out -match 'The new password is active') 'change-password reports the new password'
        $after = Get-TreeHashes $vault
        $changed = @($before.Keys | Where-Object { $after.ContainsKey($_) -and $after[$_] -ne $before[$_] })
        $removed = @($before.Keys | Where-Object { -not $after.ContainsKey($_) })
        $added = @($after.Keys | Where-Object { -not $before.ContainsKey($_) })
        Assert-That ((($changed | Sort-Object) -join '|') -eq "masterkey.cryptomator|$SpareKeyFile") "only the key file and its spare changed, changed: $($changed -join ', ')"
        Assert-That ($removed.Count -eq 0) "no file was removed: $($removed -join ', ')"
        $badAdded = @($added | Where-Object { $_ -notmatch '^[^/]+\.bkup$' })
        Assert-That ($badAdded.Count -eq 0) "only engine backup files were added: $($added -join ', ')"
        Assert-KeyFilesClean $ctx
        Assert-WrongPassword $ctx $PwOne
        $ctx.Password = $PwTwo
        $dFiles = @($before.Keys | Where-Object { $_ -like 'd/*' }).Count
        Add-Note "$dFiles encrypted files under vault\d unchanged, masterkey.cryptomator rewrapped$(if ($added.Count) { ", added: $($added -join ', ')" }). Old password refused, new password used in e."
    }

    Invoke-Scenario 'e' 'restore --acknowledge-plaintext --delete-package, destination conflict refused' 'AC-09' {
        $ctx = $script:Life
        Assert-That ($null -ne $ctx -and (Test-Path -LiteralPath $ctx.Launcher)) 'scenario a protected the item'
        # A folder already at the destination is never overwritten.
        New-Item -ItemType Directory -Path $ctx.Source | Out-Null
        $keep = Join-Path $ctx.Source 'keep.txt'
        [System.IO.File]::WriteAllText($keep, 'synthetic conflict marker', $Utf8)
        $conflict = Invoke-Fl $ctx @('restore', $ctx.Launcher, '--acknowledge-plaintext', '--delete-package', '--password-stdin') @($ctx.Password)
        Assert-LwError $conflict 'DESTINATION_EXISTS'
        Assert-That ([System.IO.File]::ReadAllText($keep) -eq 'synthetic conflict marker') 'the existing folder is untouched'
        Assert-That (@(Get-ChildItem -LiteralPath $ctx.Source -Force).Count -eq 1) 'nothing was added to the existing folder'
        Assert-That (Test-Path -LiteralPath $ctx.Launcher) 'the launcher stays after a refused restore'
        Assert-NoPending $ctx
        $restored = Restore-AndVerify $ctx $ctx.Password
        Assert-NoSecretLeak @($ctx.HomeDir, $ctx.Dir)
        Stop-Controller $ctx
        Assert-NoWorkers
        Assert-That (-not (Test-Path -LiteralPath $ctx.DataRoot)) 'the empty .lockwell-data folder was removed with the last package'
        Add-Note "Restored to $(Split-Path -Leaf $restored), verified with make_fixtures.py --verify --names nfc. Launcher, package and the empty .lockwell-data folder gone."
    }

    # Killed-process recovery. Each row: own folder, own LOCKWELL_HOME, own fixture.
    $protectPoints = @(
        @{ Id = 'f01'; Point = 'protect:before-retiring'; Phase = 'copying'; End = 'unprotected'; Partial = $false },
        @{ Id = 'f02'; Point = 'protect:after-retired'; Phase = 'retired'; End = 'unprotected'; Partial = $false },
        @{ Id = 'f03'; Point = 'protect:after-promoted'; Phase = 'promoted'; End = 'protected'; Partial = $false },
        @{ Id = 'f04'; Point = 'protect:after-published'; Phase = 'published'; End = 'protected'; Partial = $false },
        @{ Id = 'f05'; Point = 'protect:after-cleaning'; Phase = 'cleaning'; End = 'protected'; Partial = $false },
        @{ Id = 'f06'; Point = 'protect:after-cleaning'; Phase = 'cleaning'; End = 'protected'; Partial = $true },
        @{ Id = 'f07'; Point = 'protect:before-complete'; Phase = 'cleaning'; End = 'protected'; Partial = $false }
    )
    foreach ($case in $protectPoints) {
        $title = if ($case.Partial) { "protect killed during cleaning ($($case.Point), then part of the retired copy removed)" } else { "protect killed at $($case.Point)" }
        Invoke-Scenario $case.Id $title 'AC-10' {
            $ctx = New-Context "$($case.Id)-$($case.Point -replace '[:]', '-')"
            New-Fixture $ctx
            Invoke-Crash $ctx $case.Point @('protect', $ctx.Source, '--delete-original', '--yes', '--password-stdin') @($PwOne, $PwOne)
            if ($case.Partial) {
                # What a process killed in the middle of the verified removal leaves behind:
                # some files and folders are gone, the rest are untouched.
                $retired = @(Get-ChildItem -LiteralPath $ctx.FixtureDir -Force -Directory | Where-Object Name -like "$($ctx.ItemName).lockwell-retired-*")
                Assert-That ($retired.Count -eq 1) 'the retired copy exists'
                foreach ($part in 'many', 'large', 'sizes\size-0004096.bin', 'README-SYNTHETIC.txt') {
                    Remove-Item -LiteralPath (Join-Path $retired[0].FullName $part) -Recurse -Force
                }
                Add-Note 'Removed many\, large\, 1 file in sizes\ and README-SYNTHETIC.txt from the retired copy before recovery.'
            }
            if (Test-Path -LiteralPath $ctx.Launcher) {
                # A launcher whose package still has a pending marker must not open (no premature Locked).
                $open = Invoke-Fl $ctx @('open', $ctx.Launcher, '--no-launch', '--password-stdin') @($PwOne)
                Assert-LwError $open 'RECOVERY_REQUIRED'
                Add-Note 'open before recovery: RECOVERY_REQUIRED.'
            }
            $pending = Get-SinglePending $ctx $case.Phase
            Invoke-RunbookRecovery $ctx $pending $PwOne | Out-Null
            Assert-NoPending $ctx
            if ($case.End -eq 'unprotected') {
                Assert-Unprotected $ctx
                Add-Note 'End state: original back at its name, verified against the manifest, no launcher, package or claim.'
            } else {
                Assert-Protected $ctx
                Assert-NoFixtureLeak @($ctx.DataRoot) | Out-Null
                Restore-AndVerify $ctx $PwOne | Out-Null
                Add-Note 'End state: protected, no plaintext left, then restored and verified against the manifest.'
            }
            Stop-Controller $ctx
            Assert-NoWorkers
        }
    }

    Invoke-Scenario 'f08' 'protect: controller process killed (TerminateProcess) while copying' 'AC-10' {
        $ctx = New-Context 'f08-kill-while-copying'
        New-Fixture $ctx
        Stop-Controller $ctx
        $cli = @('protect', $ctx.Source, '--delete-original', '--yes', '--password-stdin')
        $started = Start-Native -FilePath $script:Bin -ArgumentList $cli -Stdin "$PwOne`n$PwOne`n" `
            -Environment (Get-LwEnvironment $ctx) -WorkingDirectory $ctx.Dir
        $journal = Join-Path $ctx.HomeDir 'journal'
        $copying = {
            if ($started.Process.HasExited) { throw 'protect ended before the copy phase was seen' }
            foreach ($file in @(Get-ChildItem -LiteralPath $journal -Filter '*.json' -ErrorAction SilentlyContinue)) {
                try {
                    if ((Get-Content -LiteralPath $file.FullName -Raw | ConvertFrom-Json).phase -eq 'copying') { return $true }
                } catch { }
            }
            return $false
        }
        Wait-Until $copying 300 'the journal shows phase copying'
        $controllers = @(Get-OurControllers)
        Assert-That ($controllers.Count -eq 1) "exactly 1 controller of this binary runs, found $($controllers.Count)"
        # AC-18: no password on the command line of the controller or the worker.
        $workers = @(Get-OurWorkers)
        Assert-That ($workers.Count -ge 1) 'the running worker is found by its crash folder'
        foreach ($process in @($controllers) + @($workers)) {
            foreach ($secret in $AllPasswords) {
                Assert-That ($process.CommandLine.IndexOf($secret.Trim(), [System.StringComparison]::Ordinal) -lt 0) `
                    "process $($process.ProcessId) has no password in its command line"
            }
        }
        Stop-Process -Id $controllers[0].ProcessId -Force
        $run = Add-RunInfo (Complete-Native $started) $cli 0
        Assert-LwError $run 'WRITE_OUTCOME_UNKNOWN'
        Assert-NoWorkers
        $pending = Get-SinglePending $ctx 'copying'
        Invoke-RunbookRecovery $ctx $pending $PwOne | Out-Null
        Assert-Unprotected $ctx
        Stop-Controller $ctx
        Assert-NoWorkers
        Add-Note 'The worker exited by itself after its controller was killed. End state: original verified, no launcher, package or claim.'
    }

    $passwordPoints = @(
        @{ Id = 'f09'; Point = 'changePassword:after-staged'; Phase = 'staged'; Active = 'old' },
        @{ Id = 'f10'; Point = 'changePassword:after-committing'; Phase = 'committing'; Active = 'old' },
        @{ Id = 'f11'; Point = 'changePassword:before-committed'; Phase = 'committing'; Active = 'new' }
    )
    foreach ($case in $passwordPoints) {
        Invoke-Scenario $case.Id "change-password killed at $($case.Point)" 'AC-10, AC-08' {
            $ctx = New-Context "$($case.Id)-$($case.Point -replace '[:]', '-')"
            New-Fixture $ctx
            Protect-Item $ctx $PwOne | Out-Null
            Invoke-Crash $ctx $case.Point @('change-password', $ctx.Launcher, '--password-stdin') @($PwOne, $PwTwo, $PwTwo)
            $open = Invoke-Fl $ctx @('open', $ctx.Launcher, '--no-launch', '--password-stdin') @($PwOne)
            Assert-LwError $open 'RECOVERY_REQUIRED'
            $pending = Get-SinglePending $ctx $case.Phase
            Invoke-RunbookRecovery $ctx $pending $PwOne $PwTwo | Out-Null
            Assert-NoPending $ctx
            Assert-Protected $ctx
            Assert-KeyFilesClean $ctx
            $good = if ($case.Active -eq 'new') { $PwTwo } else { $PwOne }
            $bad = if ($case.Active -eq 'new') { $PwOne } else { $PwTwo }
            Assert-WrongPassword $ctx $bad
            Restore-AndVerify $ctx $good | Out-Null
            Stop-Controller $ctx
            Assert-NoWorkers
            Add-Note "End state: the $($case.Active) password opens the item and the other is refused, contents verified."
        }
    }

    $restorePoints = @(
        @{ Id = 'f12'; Point = 'removeProtection:after-staging'; Phase = 'staging' },
        @{ Id = 'f13'; Point = 'removeProtection:after-publishing'; Phase = 'publishing' },
        @{ Id = 'f14'; Point = 'removeProtection:after-quarantining'; Phase = 'quarantining' },
        @{ Id = 'f15'; Point = 'removeProtection:before-deleting'; Phase = 'quarantining' },
        @{ Id = 'f16'; Point = 'removeProtection:after-deleting'; Phase = 'deleting' }
    )
    foreach ($case in $restorePoints) {
        Invoke-Scenario $case.Id "restore --delete-package killed at $($case.Point)" 'AC-10, AC-09' {
            $ctx = New-Context "$($case.Id)-$($case.Point -replace '[:]', '-')"
            New-Fixture $ctx
            Protect-Item $ctx $PwOne | Out-Null
            $restored = Join-Path $ctx.FixtureDir 'Restored Folder'
            Invoke-Crash $ctx $case.Point @('restore', $ctx.Launcher, '--acknowledge-plaintext', '--delete-package',
                '--destination-name', 'Restored Folder', '--password-stdin') @($PwOne)
            if ($case.Phase -in 'staging', 'publishing') {
                $open = Invoke-Fl $ctx @('open', $ctx.Launcher, '--no-launch', '--password-stdin') @($PwOne)
                Assert-LwError $open 'RECOVERY_REQUIRED'
                Add-Note 'open before recovery: RECOVERY_REQUIRED.'
            }
            $pending = Get-SinglePending $ctx $case.Phase
            Invoke-RunbookRecovery $ctx $pending $PwOne -Restored $restored -DeletionWanted | Out-Null
            Assert-NoPending $ctx
            if ($case.Phase -in 'staging', 'publishing') {
                Assert-That (-not (Test-Path -LiteralPath $restored)) 'the rolled back restore left no folder'
                Assert-Protected $ctx
                Restore-AndVerify $ctx $PwOne | Out-Null
                Add-Note 'End state: restore rolled back, package intact, then restored and verified against the manifest.'
            } else {
                Assert-Manifest $restored $ctx.Manifest -Nfc
                Assert-That (-not (Test-Path -LiteralPath $ctx.Launcher)) 'the launcher is gone'
                Assert-DataRoot $ctx.DataRoot @()
                $left = @(Get-Leftovers $ctx.FixtureDir)
                Assert-That ($left.Count -eq 0) "no restoring or temporary copy is left: $($left -join ', ')"
                Add-Note 'End state: restored folder verified against the manifest, launcher, package and tombstone gone.'
            }
            Stop-Controller $ctx
            Assert-NoWorkers
        }
    }

    Invoke-Scenario 'i' 'changed original: a source file changes while protect copies' 'AC-11' {
        $ctx = New-Context 'i-source-changed'
        New-Fixture $ctx
        Stop-Controller $ctx
        $file = Join-Path $ctx.Source 'README-SYNTHETIC.txt'
        $bytes = [System.IO.File]::ReadAllBytes($file)
        $mtime = [System.IO.File]::GetLastWriteTimeUtc($file)
        $cli = @('protect', $ctx.Source, '--delete-original', '--yes', '--password-stdin')
        $started = Start-Native -FilePath $script:Bin -ArgumentList $cli -Stdin "$PwOne`n$PwOne`n" `
            -Environment (Get-LwEnvironment $ctx) -WorkingDirectory $ctx.Dir
        $journal = Join-Path $ctx.HomeDir 'journal'
        $copying = {
            if ($started.Process.HasExited) { throw 'protect ended before the copy phase was seen' }
            foreach ($entry in @(Get-ChildItem -LiteralPath $journal -Filter '*.json' -ErrorAction SilentlyContinue)) {
                try {
                    if ((Get-Content -LiteralPath $entry.FullName -Raw | ConvertFrom-Json).phase -eq 'copying') { return $true }
                } catch { }
            }
            return $false
        }
        Wait-Until $copying 300 'the journal shows phase copying'
        # Another program writes to the folder while it's being converted.
        [System.IO.File]::AppendAllText($file, "synthetic change while copying`n", $Utf8)
        $run = Add-RunInfo (Complete-Native $started) $cli 0
        Assert-That ($run.Code -eq 1 -and $run.ErrorCode -in 'SOURCE_CHANGED', 'VERIFICATION_FAILED') `
            "protect refuses a folder that changed while copying: $(Format-Run $run)"
        Assert-That ([System.IO.File]::ReadAllText($file).EndsWith("synthetic change while copying`n")) 'the changed file is kept as it was written'
        Assert-That (-not (Test-Path -LiteralPath $ctx.Launcher)) 'no launcher was published'
        $left = @(Get-Leftovers $ctx.FixtureDir)
        Assert-That ($left.Count -eq 0) "no retired or temporary copy is left: $($left -join ', ')"
        Assert-DataRoot $ctx.DataRoot @()
        Assert-NoPending $ctx
        # Put the file back as the fixture made it: the rest of the folder is untouched.
        [System.IO.File]::WriteAllBytes($file, $bytes)
        [System.IO.File]::SetLastWriteTimeUtc($file, $mtime)
        Assert-Manifest $ctx.Source $ctx.Manifest
        Stop-Controller $ctx
        Assert-NoWorkers
        Add-Note "protect: $($run.ErrorCode). The original stayed in place with the change, nothing else was left."
    }

    Invoke-Scenario 'j' 'changed original: a retired file changes before the cleanup is recovered' 'AC-11, AC-10' {
        $ctx = New-Context 'j-retired-changed'
        New-Fixture $ctx
        Invoke-Crash $ctx 'protect:after-cleaning' @('protect', $ctx.Source, '--delete-original', '--yes', '--password-stdin') @($PwOne, $PwOne)
        $retired = @(Get-ChildItem -LiteralPath $ctx.FixtureDir -Force -Directory | Where-Object Name -like "$($ctx.ItemName).lockwell-retired-*")
        Assert-That ($retired.Count -eq 1) 'the retired copy exists'
        $file = Join-Path $retired[0].FullName 'README-SYNTHETIC.txt'
        [System.IO.File]::AppendAllText($file, "synthetic change after the crash`n", $Utf8)
        $pending = Get-SinglePending $ctx 'cleaning'
        # A changed original is never deleted, and it doesn't keep the protect from finishing.
        $run = Invoke-RunbookRecovery $ctx $pending $PwOne
        Assert-That ($run.Out -match 'kept what changed or is new' -and $run.Out -match 'only copy of your newest changes') "recovery says the changed copy was kept: $(Format-Run $run)"
        Assert-That ([System.IO.File]::ReadAllText($file).EndsWith("synthetic change after the crash`n")) 'the changed retired copy is kept'
        Assert-That (Test-Path -LiteralPath $ctx.Launcher) 'the launcher stays'
        Assert-NoPending $ctx
        # The user checks the kept copy and deletes it: it isn't encrypted.
        Remove-Item -LiteralPath $retired[0].FullName -Recurse -Force
        Assert-Protected $ctx
        Restore-AndVerify $ctx $PwOne | Out-Null
        Stop-Controller $ctx
        Assert-NoWorkers
        Add-Note "Recovery finished the protect, kept the changed retired copy and said so. After it was deleted by hand the restore verified."
    }

    Invoke-Scenario 'g' 'password isolation: same password gives independent keys, different passwords fail on each other' 'AC-06' {
        $base = New-Context 'g-isolation' 'Folder A'
        $a = $base
        $b = [pscustomobject]@{
            Name = $base.Name; Dir = $base.Dir; HomeDir = $base.HomeDir; FixtureDir = $base.FixtureDir
            Source = Join-Path $base.FixtureDir 'Folder B'; Manifest = Join-Path $base.Dir 'manifest-b.json'
            Launcher = Join-Path $base.FixtureDir 'Folder B.lwfolder'; DataRoot = $base.DataRoot; ItemName = 'Folder B'; Password = $null
        }
        New-Fixture $a 1
        $gen = Join-Path $base.Dir 'gen-b'
        $made = Invoke-Python @($MakeFixtures, '--out', $gen, '--profile', $FixtureProfile, '--seed', '2')
        Assert-That ($made.Code -eq 0) "make_fixtures.py for B: $($made.Err)"
        Move-Item -LiteralPath (Join-Path $gen 'tree') -Destination $b.Source
        Move-Item -LiteralPath (Join-Path $gen 'manifest.json') -Destination $b.Manifest
        Protect-Item $a $PwOne | Out-Null
        Protect-Item $b $PwOne | Out-Null
        $da = Get-Descriptor $a
        $db = Get-Descriptor $b
        Assert-That ($da.packageId -ne $db.packageId) 'different package IDs'
        Assert-That ($da.engineVaultId -ne $db.engineVaultId) 'different vault IDs'
        $ka = Get-Content -LiteralPath (Join-Path $a.DataRoot "$($da.packageId)\vault\masterkey.cryptomator") -Raw | ConvertFrom-Json
        $kb = Get-Content -LiteralPath (Join-Path $b.DataRoot "$($db.packageId)\vault\masterkey.cryptomator") -Raw | ConvertFrom-Json
        Assert-That ($ka.scryptSalt -ne $kb.scryptSalt) 'different key derivation salts'
        Assert-That ($ka.primaryMasterKey -ne $kb.primaryMasterKey -and $ka.hmacMasterKey -ne $kb.hmacMasterKey) 'different wrapped master keys'
        Assert-DataRoot $a.DataRoot @($da.packageId, $db.packageId)
        # Different passwords: B gets its own.
        $change = Invoke-Fl $b @('change-password', $b.Launcher, '--password-stdin') @($PwOne, $PwThree, $PwThree)
        Assert-Success $change
        $b.Password = $PwThree
        Assert-WrongPassword $a $PwThree
        Assert-WrongPassword $b $PwOne
        Restore-AndVerify $a $PwOne 'Restored A' @($db.packageId) | Out-Null
        Restore-AndVerify $b $PwThree 'Restored B' | Out-Null
        Assert-NoSecretLeak @($base.HomeDir, $base.Dir)
        Stop-Controller $base
        Assert-NoWorkers
        Add-Note 'Same password: different package IDs, vault IDs, scrypt salts and wrapped keys. After B changed its password, A''s password fails on B and B''s fails on A, and each item restores with its own.'
    }

    Invoke-Scenario 'h' 'hostile launchers and package folders fail with the right code, no crash' 'AC-17' {
        $ctx = New-Context 'h-hostile'
        New-Fixture $ctx
        Protect-Item $ctx $PwOne | Out-Null
        $descriptor = Get-Descriptor $ctx
        $good = Get-Content -LiteralPath $ctx.Launcher -Raw
        $controllersBefore = @(Get-OurControllers | ForEach-Object ProcessId)
        Assert-That ($controllersBefore.Count -ge 1) 'the controller of this scenario runs'
        $write = {
            param([string]$Name, [string]$Text)
            $path = Join-Path $ctx.FixtureDir $Name
            [System.IO.File]::WriteAllText($path, $Text, $Utf8)
            return $path
        }
        $expectations = New-Object System.Collections.Generic.List[string]
        $check = {
            param([string]$Label, [string]$Path, [string]$Code)
            foreach ($cli in @(@('inspect', $Path), @('open', $Path, '--no-launch', '--password-stdin'))) {
                $run = Invoke-Fl $ctx $cli @($PwOne)
                Assert-LwError $run $Code
            }
            $restore = Invoke-Fl $ctx @('restore', $Path, '--acknowledge-plaintext', '--destination-name', 'Hostile Restore', '--password-stdin') @($PwOne)
            Assert-LwError $restore $Code
            # The double-click form (the launcher path alone) must fail before any prompt.
            $click = Invoke-Fl $ctx @($Path) -TimeoutSec 120
            Assert-LwError $click $Code
            Assert-That (-not (Test-Path -LiteralPath (Join-Path $ctx.FixtureDir 'Hostile Restore'))) "$Label restores nothing"
            $expectations.Add("${Label}: $Code")
        }
        # Malformed JSON.
        & $check 'malformed launcher' (& $write 'Malformed.lwfolder' '{"magic": "Lockwell", "schemaVersion": 1,') 'INVALID_DESCRIPTOR'
        # Oversized: valid JSON padded with whitespace past the 16 KiB limit. Exactly at the
        # limit it's still accepted, so the size is what's refused.
        $atLimit = & $write 'At Limit.lwfolder' ($good.TrimEnd() + (' ' * (16384 - $Utf8.GetByteCount($good.TrimEnd()))))
        Assert-That ((Get-Item -LiteralPath $atLimit).Length -eq 16384) 'the boundary launcher is 16384 bytes'
        Assert-Success (Invoke-Fl $ctx @('inspect', $atLimit))
        Remove-Item -LiteralPath $atLimit
        & $check 'oversized launcher (16385 bytes)' (& $write 'Oversized.lwfolder' ($good.TrimEnd() + (' ' * (16385 - $Utf8.GetByteCount($good.TrimEnd()))))) 'INVALID_DESCRIPTOR'
        # Uppercase package ID: on NTFS it would name the same folder, so it must be refused.
        & $check 'uppercase packageId' (& $write 'Upper.lwfolder' ($good -replace $descriptor.packageId, $descriptor.packageId.ToUpperInvariant())) 'INVALID_DESCRIPTOR'
        # Traversal in the package ID.
        & $check 'traversal packageId' (& $write 'Traversal.lwfolder' ($good -replace $descriptor.packageId, '..\\..\\..\\Windows')) 'INVALID_DESCRIPTOR'
        # A launcher that is a folder.
        New-Item -ItemType Directory -Path (Join-Path $ctx.FixtureDir 'Folder.lwfolder') | Out-Null
        & $check 'launcher that is a folder' (Join-Path $ctx.FixtureDir 'Folder.lwfolder') 'INVALID_DESCRIPTOR'
        # A swapped vault ID: only the password check can find it.
        $swapped = & $write 'Swapped.lwfolder' ($good -replace $descriptor.engineVaultId, [guid]::NewGuid().ToString())
        Assert-Success (Invoke-Fl $ctx @('inspect', $swapped))
        $run = Invoke-Fl $ctx @('restore', $swapped, '--acknowledge-plaintext', '--destination-name', 'Hostile Restore', '--password-stdin') @($PwOne)
        Assert-LwError $run 'VAULT_ID_MISMATCH'
        Assert-That (-not (Test-Path -LiteralPath (Join-Path $ctx.FixtureDir 'Hostile Restore'))) 'a swapped vault ID restores nothing'
        $expectations.Add('swapped engineVaultId: VAULT_ID_MISMATCH after the password check')
        Assert-NoPending $ctx
        # The package folder is a junction to the real package moved elsewhere.
        $package = Join-Path $ctx.DataRoot $descriptor.packageId
        $elsewhere = Join-Path $ctx.Dir 'elsewhere'
        New-Item -ItemType Directory -Path $elsewhere | Out-Null
        $moved = Join-Path $elsewhere $descriptor.packageId
        Move-Item -LiteralPath $package -Destination $moved
        $before = Get-TreeHashes $moved
        $link = Invoke-Native -FilePath 'cmd.exe' -ArgumentList @('/c', 'mklink', '/J', $package, $moved)
        Assert-That ($link.Code -eq 0) "mklink /J failed: $($link.Out)$($link.Err)"
        try {
            & $check 'package folder that is a junction' $ctx.Launcher 'PATH_UNSAFE'
            $change = Invoke-Fl $ctx @('change-password', $ctx.Launcher, '--password-stdin') @($PwOne, $PwTwo, $PwTwo)
            Assert-LwError $change 'PATH_UNSAFE'
            $after = Get-TreeHashes $moved
            Assert-That ((($before.Keys | Sort-Object | ForEach-Object { "$_=$($before[$_])" }) -join '|') -eq (($after.Keys | Sort-Object | ForEach-Object { "$_=$($after[$_])" }) -join '|')) `
                'nothing was written through the junction'
        } finally {
            # rmdir removes the junction itself, never what it points to.
            $unlink = Invoke-Native -FilePath 'cmd.exe' -ArgumentList @('/c', 'rmdir', $package)
            if ($unlink.Code -ne 0) { throw "removing the junction failed: $($unlink.Err)" }
        }
        Move-Item -LiteralPath $moved -Destination $package
        Assert-NoPending $ctx
        $controllersAfter = @(Get-OurControllers | ForEach-Object ProcessId)
        Assert-That ((($controllersBefore | Sort-Object) -join ',') -eq (($controllersAfter | Sort-Object) -join ',')) 'the same controller process answered every hostile request'
        foreach ($name in 'Malformed.lwfolder', 'Oversized.lwfolder', 'Upper.lwfolder', 'Traversal.lwfolder', 'Swapped.lwfolder') {
            Remove-Item -LiteralPath (Join-Path $ctx.FixtureDir $name)
        }
        Remove-Item -LiteralPath (Join-Path $ctx.FixtureDir 'Folder.lwfolder')
        Restore-AndVerify $ctx $PwOne | Out-Null
        Stop-Controller $ctx
        Assert-NoWorkers
        Add-Note ("Each checked with inspect, open and restore: " + ($expectations -join '. ') + '. change-password through the junction: PATH_UNSAFE. The item still restored and verified afterwards.')
    }

    Invoke-Scenario 'k' 'an unreadable journal record is listed next to a readable one and never deleted' 'AC-10' {
        $ctx = New-Context 'k-unreadable-journal'
        New-Fixture $ctx
        Invoke-Crash $ctx 'protect:before-retiring' @('protect', $ctx.Source, '--delete-original', '--yes', '--password-stdin') @($PwOne, $PwOne)
        $journal = Join-Path $ctx.HomeDir 'journal'
        $corrupt = Join-Path $journal "$([guid]::NewGuid().ToString()).json"
        [System.IO.File]::WriteAllText($corrupt, '{"schemaVersion": 1, cut off', $Utf8)
        $run = Invoke-Fl $ctx @('pending')
        Assert-Success $run
        $lines = @($run.Out -split "`r?`n" | Where-Object { $_.Trim() })
        Assert-That ($lines.Count -eq 2) "pending lists 2 lines, got: $($lines -join ' / ')"
        Assert-That ($lines[0] -match '^[0-9a-f-]{36}  Protecting .+ was interrupted \(phase copying\)$') "the readable operation is listed first: $($lines[0])"
        $expected = 'Unreadable journal record ' + [regex]::Escape($corrupt) + ' \(RECOVERY_REQUIRED\): journal record unreadable'
        Assert-That ($lines[1] -match "^$expected") "the unreadable record is listed with its path and error: $($lines[1])"
        $id = ($lines[0] -split '  ')[0]
        $recover = Invoke-Fl $ctx @('recover', $id)
        Assert-Success $recover
        Assert-Manifest $ctx.Source $ctx.Manifest
        Assert-That (Test-Path -LiteralPath $corrupt) 'the unreadable record is never deleted'
        $after = Invoke-Fl $ctx @('pending')
        Assert-Success $after
        Assert-That ((@($after.Out -split "`r?`n" | Where-Object { $_.Trim() })).Count -eq 1) 'only the unreadable record is left'
        # The test removes its synthetic record (temp folder), then nothing is pending.
        Remove-Item -LiteralPath $corrupt
        Assert-NoPending $ctx
        Stop-Controller $ctx
        Assert-NoWorkers
        Add-Note "pending: '$($lines[1] -replace [regex]::Escape($corrupt), '<record>')'. The readable operation was still listed and recovered, and the unreadable file stayed."
    }

    $lTitle = 'controller killed while unlocked: the worker unmounts by itself, the claim stays (ITEM_BUSY), recover-claim clears it. Again with a file open: the worker keeps the drive until the file closes, and recover-claim waits for that'
    $lAC = 'AC-13 (crash part), AC-07, AC-12 (process part)'
    if (-not $script:MountProvider) {
        Skip-Scenario 'l' $lTitle $lAC 'lockwell doctor found no mount provider, so nothing can be unlocked'
    } else {
        Invoke-Scenario 'l' $lTitle $lAC {
            $ctx = New-Context 'l-stale-claim'
            New-Fixture $ctx
            # Controllers of earlier scenarios may still run. This scenario's is a new one.
            $others = @(Get-OurControllers | ForEach-Object ProcessId)
            Protect-Item $ctx $PwOne | Out-Null
            $drives = Get-DriveLetters
            # Stop-Process on this scenario's controller only (TerminateProcess): no lock, no
            # cleanup. Its worker is left running with the drive.
            $killController = {
                $mine = @(Get-OurControllers | Where-Object { $others -notcontains $_.ProcessId })
                Assert-That ($mine.Count -eq 1) "exactly 1 controller of this scenario runs, found $($mine.Count)"
                # The worker of the mount provider check before the password may still be exiting.
                Wait-Until { @(Get-OurWorkers $ctx.HomeDir).Count -eq 1 } 30 'the unlocked item has exactly 1 worker'
                $id = $mine[0].ProcessId
                Stop-Process -Id $id -Force
                Wait-Until { -not (Get-Process -Id $id -ErrorAction SilentlyContinue) } 30 'the controller process is gone'
            }
            try {
                # Round 1: nothing open on the drive. The worker sees standard input end,
                # unmounts gracefully and exits. The claim stays.
                $first = Open-Item $ctx $PwOne
                & $killController
                Wait-DriveGone $first.Mount 30
                Wait-Until { @(Get-OurWorkers $ctx.HomeDir).Count -eq 0 } 30 'the worker exits by itself'
                Assert-SameDrives $drives 'the worker unmounted by itself'
                Assert-ClaimHeld $ctx
                $busy = Invoke-Fl $ctx @('open', $ctx.Launcher, '--no-launch', '--password-stdin') @($PwOne)
                Assert-LwError $busy 'ITEM_BUSY'
                Assert-SameDrives $drives 'a busy open mounts nothing'
                # Written moments ago: the device may still be using it.
                $recent = Invoke-Fl $ctx @('recover-claim', '--yes', $ctx.Launcher)
                Assert-LwError $recent 'ITEM_BUSY'
                Assert-That ($recent.Err -match 'seconds ago') "recover-claim refuses a recent claim: $(Format-Run $recent)"
                Set-ClaimWrittenLongAgo $ctx
                $cleared = Invoke-Fl $ctx @('recover-claim', '--yes', $ctx.Launcher)
                Assert-Success $cleared
                Assert-That ($cleared.Out -match [regex]::Escape("Cleared the claim on $($ctx.ItemName).")) "recover-claim reports the clear: $(Format-Run $cleared)"
                Assert-ItemFree $ctx

                # Round 2: open works again. Now a program has a file open on the drive,
                # its text already written, when the controller dies.
                $opened = Open-Item $ctx $PwOne
                Assert-Manifest $opened.Mount $ctx.Manifest -Nfc
                $heldName = 'e2e open when the controller died.txt'
                $heldBytes = $Utf8.GetBytes(("synthetic text saved before the controller died`r`n" * 100))
                $held = Open-HeldFile (Join-Path $opened.Mount $heldName) $heldBytes -Flush
                & $killController
                # The worker's graceful unmount is stopped by the open file. It keeps the
                # drive and tries again every 10 seconds.
                Start-Sleep -Seconds 6
                Assert-That (Test-Path -LiteralPath $opened.Mount) 'the worker keeps the drive while a file on it is open'
                Assert-That (@(Get-OurWorkers $ctx.HomeDir).Count -eq 1) 'the worker still runs'
                # The claim stays: the next open (a new controller starts for it) is busy.
                $busy = Invoke-Fl $ctx @('open', $ctx.Launcher, '--no-launch', '--password-stdin') @($PwOne)
                Assert-LwError $busy 'ITEM_BUSY'
                Assert-SameDrives (@($drives) + @($opened.Mount) | Sort-Object) 'a busy open mounts nothing more'
                # The new controller hasn't unlocked it, and lock points to recover-claim.
                $lock = Invoke-Fl $ctx @('lock', $ctx.Launcher)
                Assert-LwError $lock 'INVALID_SELECTION'
                Assert-That ($lock.Err -match "isn't unlocked on this computer" -and $lock.Err -match 'recover-claim') "lock explains the claim: $(Format-Run $lock)"
                # The worker may still write to the vault: recover-claim refuses and names the drive.
                $refused = Invoke-Fl $ctx @('recover-claim', '--yes', $ctx.Launcher)
                Assert-LwError $refused 'ITEM_BUSY'
                Assert-That ($refused.Err -match [regex]::Escape($opened.Mount)) "recover-claim names the drive: $(Format-Run $refused)"
                Assert-ClaimHeld $ctx
                # The program closes its file. The worker's next try unmounts, then it exits.
                Close-HeldFile $held
                Wait-DriveGone $opened.Mount 60
                Wait-Until { @(Get-OurWorkers $ctx.HomeDir).Count -eq 0 } 30 'the orphaned worker exits by itself'
                Assert-SameDrives $drives 'the orphaned drive is gone'
                # Nothing expires: still busy, still the same claim.
                $still = Invoke-Fl $ctx @('open', $ctx.Launcher, '--no-launch', '--password-stdin') @($PwOne)
                Assert-LwError $still 'ITEM_BUSY'
                # Without --yes and without a terminal: the claim is shown, then refused.
                $ask = Invoke-Fl $ctx @('recover-claim', $ctx.Launcher)
                Assert-LwError $ask 'INVALID_SELECTION' -Usage
                Assert-That ($ask.Err -match 'no other device has the item open' -and $ask.Err -match '--yes') "recover-claim asks for --yes: $(Format-Run $ask)"
                foreach ($shown in '(?m)^Purpose: session\r?$', '(?m)^Created: \d{4}-\d\d-\d\d \d\d:\d\d:\d\d UTC \(Unix time \d+\)\r?$', "(?m)^Device label: $([regex]::Escape($env:COMPUTERNAME))\r?`$", '(?m)^Session: [0-9a-f-]{36}\r?$') {
                    Assert-That ($ask.Out -match $shown) "recover-claim shows $shown`: $($ask.Out.Trim())"
                }
                Assert-ClaimHeld $ctx
                # Guided recovery with the confirmation, once the claim is old.
                Set-ClaimWrittenLongAgo $ctx
                $cleared = Invoke-Fl $ctx @('recover-claim', '--yes', $ctx.Launcher)
                Assert-Success $cleared
                Assert-That ($cleared.Out -match [regex]::Escape("Cleared the claim on $($ctx.ItemName).")) "recover-claim reports the clear: $(Format-Run $cleared)"
                Assert-ItemFree $ctx
                # The item opens again and holds the file that was open when the controller died.
                $reopened = Open-Item $ctx $PwOne
                $back = [System.IO.File]::ReadAllBytes((Join-Path $reopened.Mount $heldName))
                Assert-That ([Convert]::ToBase64String($back) -eq [Convert]::ToBase64String($heldBytes)) 'the file written before the controller died is kept'
                $heldSource = Join-Path $ctx.Dir 'held.txt'
                [System.IO.File]::WriteAllBytes($heldSource, $heldBytes)
                $final = New-DerivedManifest $ctx $ctx.Manifest 'manifest with the held file.json' $reopened.Mount @('--set', $heldName, $heldSource)
                Assert-Manifest $reopened.Mount $final -Nfc
                Lock-Item $ctx $reopened
                Assert-NoSessions $ctx
                Assert-ItemFree $ctx
                Restore-AndVerify $ctx $PwOne -Manifest $final | Out-Null
                Add-Note "Round 1, controller killed with nothing open: the worker unmounted $($first.Mount) and exited by itself, the claim stayed, open gave ITEM_BUSY, recover-claim --yes cleared it and open worked again. Round 2, killed with a file open on $($opened.Mount): the worker kept the drive, open gave ITEM_BUSY, lock pointed to recover-claim, and recover-claim --yes refused with ITEM_BUSY naming the drive. After the file was closed the worker unmounted and exited by itself, open still gave ITEM_BUSY, recover-claim without --yes showed the claim and refused, and recover-claim --yes cleared it. The item opened again with the file intact, locked, and restored to the manifest plus that file."
            } finally {
                Close-Mounts $ctx
            }
            Stop-Controller $ctx
            Assert-NoWorkers
        }
    }

    Invoke-Scenario 'm' 'recover-claim refuses while an operation is pending and finds nothing to clear after its recovery' 'AC-13 (guided recovery), AC-10' {
        $ctx = New-Context 'm-claim-pending'
        New-Fixture $ctx
        Protect-Item $ctx $PwOne | Out-Null
        $free = Invoke-Fl $ctx @('recover-claim', '--yes', $ctx.Launcher)
        Assert-Success $free
        Assert-That ($free.Out -match "No claim is held, so there's nothing to clear\.") "a free item has nothing to clear: $(Format-Run $free)"
        # A password change dies after staging: its maintenance claim and shared marker stay.
        Invoke-Crash $ctx 'changePassword:after-staged' @('change-password', $ctx.Launcher, '--password-stdin') @($PwOne, $PwTwo, $PwTwo)
        Assert-ClaimHeld $ctx 'for maintenance'
        $refused = Invoke-Fl $ctx @('recover-claim', '--yes', $ctx.Launcher)
        Assert-LwError $refused 'RECOVERY_REQUIRED'
        Assert-That ($refused.Err -match 'lockwell pending' -and $refused.Err -match 'lockwell recover') "recover-claim points to pending and recover: $(Format-Run $refused)"
        Assert-ClaimHeld $ctx 'for maintenance'
        # The runbook step for the operation releases its own claim.
        $pending = Get-SinglePending $ctx 'staged'
        Invoke-RunbookRecovery $ctx $pending $PwOne $PwTwo | Out-Null
        Assert-NoPending $ctx
        Assert-ItemFree $ctx
        $after = Invoke-Fl $ctx @('recover-claim', '--yes', $ctx.Launcher)
        Assert-Success $after
        Assert-That ($after.Out -match "No claim is held, so there's nothing to clear\.") 'nothing is left to clear'
        Restore-AndVerify $ctx $PwOne | Out-Null
        Stop-Controller $ctx
        Assert-NoWorkers
        Add-Note "recover-claim on a free item: nothing to clear. After a password change died at changePassword:after-staged: RECOVERY_REQUIRED (exit 3) pointing to pending and recover, claim kept. The runbook recovery released the claim, recover-claim found nothing to clear, and the restore verified."
    }

    Invoke-Scenario 'n' 'the keep-original setting: on, protect without a flag keeps the original. Off, it deletes it' 'AC-01' {
        $a = New-Context 'n-keep-setting' 'Kept Folder'
        New-Fixture $a 4
        # A second folder in the same parent, for the setting turned off.
        $b = [pscustomobject]@{
            Name = $a.Name; Dir = $a.Dir; HomeDir = $a.HomeDir; FixtureDir = $a.FixtureDir
            Source = Join-Path $a.FixtureDir 'Deleted Folder'; Manifest = Join-Path $a.Dir 'manifest-b.json'
            Launcher = Join-Path $a.FixtureDir 'Deleted Folder.lwfolder'; DataRoot = $a.DataRoot; ItemName = 'Deleted Folder'
            Password = $null; Mounts = New-Object System.Collections.Generic.List[string]
        }
        $gen = Join-Path $a.Dir 'gen-b'
        $made = Invoke-Python @($MakeFixtures, '--out', $gen, '--profile', $FixtureProfile, '--seed', '5')
        Assert-That ($made.Code -eq 0) "make_fixtures.py for the second folder: $($made.Err)"
        Move-Item -LiteralPath (Join-Path $gen 'tree') -Destination $b.Source
        Move-Item -LiteralPath (Join-Path $gen 'manifest.json') -Destination $b.Manifest
        $keptLine = "The original will be kept next to the launcher. The folder isn't protected until you delete it."
        $deletedLine = 'The original will be deleted after verification. Backups and snapshots may still hold unencrypted copies.'
        # The warning settings prints while keep-original is on, the same as in the desktop app.
        $keepWarning = "Lockwell won't delete the original. It stays unprotected next to the locked copy. Anyone who can open it can read your files until you delete it yourself."
        # Off until the user turns it on.
        $shown = Invoke-Fl $a @('settings')
        Assert-Success $shown
        Assert-That ($shown.Out -match '(?m)^Keep the original after locking: off\r?$') "keep-original is off by default: $(Format-Run $shown)"
        $on = Invoke-Fl $a @('settings', '--keep-original', 'on')
        Assert-Success $on
        Assert-That ($on.Out -match '(?m)^Keep the original after locking: on\r?$') "settings turns keep-original on: $(Format-Run $on)"
        Assert-That ($on.Out -match [regex]::Escape($keepWarning)) "settings shows the disclaimer while it's on: $(Format-Run $on)"
        # On, and no flag: the original is kept. protect says so before the password prompt.
        $kept = Invoke-Fl $a @('protect', $a.Source, '--yes', '--password-stdin') @($PwOne, $PwOne)
        Assert-Success $kept
        Assert-That ($kept.Err -match [regex]::Escape($keptLine)) "protect says the original is kept: $(Format-Run $kept)"
        Assert-That ($kept.Err -notmatch 'will be deleted') "protect doesn't say the original is deleted: $(Format-Run $kept)"
        $retired = @(Get-ChildItem -LiteralPath $a.FixtureDir -Force -Directory | Where-Object Name -like "$($a.ItemName).lockwell-retired-*")
        Assert-That ($retired.Count -eq 1) 'the original is kept as 1 retired copy'
        Assert-That ($kept.Out -match ('(?m)^Encrypted copy created\. The original still exists at ' + [regex]::Escape($retired[0].FullName))) "protect names the kept original: $(Format-Run $kept)"
        Assert-Manifest $retired[0].FullName $a.Manifest
        # The user moves the kept copy out of the parent as a backup. Then the item is protected.
        $backup = Join-Path $a.Dir 'kept backup'
        Move-Item -LiteralPath $retired[0].FullName -Destination $backup
        Assert-Manifest $backup $a.Manifest
        $a.Password = $PwOne
        Assert-Protected $a
        Restore-AndVerify $a $PwOne 'Restored Kept' | Out-Null
        # Off, and no flag: the original is deleted once the encrypted copy is verified.
        $off = Invoke-Fl $a @('settings', '--keep-original', 'off')
        Assert-Success $off
        Assert-That ($off.Out -match '(?m)^Keep the original after locking: off\r?$') "settings turns keep-original off: $(Format-Run $off)"
        Assert-That ($off.Out -notmatch [regex]::Escape($keepWarning)) "no disclaimer while it's off: $(Format-Run $off)"
        $deleted = Invoke-Fl $b @('protect', $b.Source, '--yes', '--password-stdin') @($PwTwo, $PwTwo)
        Assert-Success $deleted
        Assert-That ($deleted.Err -match [regex]::Escape($deletedLine)) "protect says the original is deleted: $(Format-Run $deleted)"
        Assert-That ($deleted.Out -notmatch 'original still exists') "protect reports no kept original: $(Format-Run $deleted)"
        $b.Password = $PwTwo
        Assert-Protected $b
        Restore-AndVerify $b $PwTwo 'Restored Deleted' | Out-Null
        Stop-Controller $a
        Assert-NoWorkers
        Add-Note "settings showed keep-original off by default. With it on, protect without a flag printed '$keptLine' before the password prompt and kept the original as a retired copy that matched the manifest. With it off, protect printed '$deletedLine' and deleted the original. Both packages restored and verified."
    }

    Invoke-Scenario 'p1' 'protect-file --delete-original: a PDF-like file and a file without an extension, launchers, no name or content in the package' 'AC-21, AC-02, AC-18' {
        $pdf = New-FileContext 'p1-protect-file' 'Tax return 2025.pdf' (New-SyntheticBytes "%PDF-1.7`n% Synthetic e2e test document. Not real data.`n" 300000 2101)
        $notes = Add-FileItem $pdf 'Scan notes' (New-SyntheticBytes "Synthetic e2e notes in a file without an extension. Not real data.`r`n" 40000 2102)
        # Positive control: the leak check finds each file in its own plaintext.
        foreach ($item in @($pdf, $notes)) {
            $control = Invoke-Python @($Tools, 'file-leaks', '--name', $item.ItemName, '--content', $item.Copy, $item.FixtureDir)
            Assert-That ($control.Code -eq 1) "the leak check finds $($item.ItemName) in the plaintext: $($control.Out)$($control.Err)"
        }
        $preflight = Invoke-Fl $pdf @('preflight', $pdf.Source)
        Assert-Success $preflight
        Assert-That ($preflight.Out -match ('(?m)^' + [regex]::Escape("$($pdf.Source) is a file of $(Format-Size $pdf.Bytes.Length)") + '\r?$')) "preflight reports a file and its size: $(Format-Run $preflight)"
        # A mismatched confirmation changes nothing (AC-21).
        $mismatch = Invoke-Fl $pdf @('protect-file', $pdf.Source, '--delete-original', '--yes', '--password-stdin') @($PwOne, $PwTwo)
        Assert-LwError $mismatch 'INVALID_SELECTION'
        Assert-SameBytes $pdf.Source $pdf.Bytes 'the file after a mismatched confirmation'
        Assert-That (-not (Test-Path -LiteralPath $pdf.Launcher)) 'a mismatched confirmation creates no launcher'
        Assert-DataRoot $pdf.DataRoot @()
        $run = Protect-File $pdf $PwOne
        Assert-That ($run.Err -match [regex]::Escape('The original will be deleted after verification.')) "protect-file says the original is deleted: $(Format-Run $run)"
        Assert-That ($run.Out -notmatch 'original still exists') 'protect-file --delete-original reports no kept original'
        Assert-FileProtected $pdf
        $first = (Get-Descriptor $pdf).packageId
        Protect-File $notes $PwTwo | Out-Null
        Assert-FileProtected $notes @($first)
        $second = (Get-Descriptor $notes).packageId
        $listing = @(Get-ChildItem -LiteralPath $pdf.FixtureDir -Force | ForEach-Object Name | Sort-Object)
        $expected = @('.lockwell-data', 'Scan notes.lwfile', 'Tax return 2025.pdf.lwfile') | Sort-Object
        Assert-That ((@($listing) -join '|') -eq (@($expected) -join '|')) "the parent holds only the 2 launchers and the data root: $($listing -join ', ')"
        $leakPdf = Assert-NoFileLeak $pdf
        $leakNotes = Assert-NoFileLeak $notes
        Assert-NoSecretLeak @($pdf.HomeDir, $pdf.Dir)
        # A wrong password restores nothing (AC-21).
        Assert-WrongPassword $pdf $PwFour
        Restore-FileAndVerify $pdf $PwOne $pdf.Bytes @($second)
        Restore-FileAndVerify $notes $PwTwo $notes.Bytes
        Stop-Controller $pdf
        Assert-NoWorkers
        Add-Note "Tax return 2025.pdf ($($pdf.Bytes.Length) bytes) and Scan notes ($($notes.Bytes.Length) bytes, no extension). preflight named a file, a mismatched confirmation changed nothing, and each file became 1 .lwfile launcher and 1 package with the original deleted. Leak check of .lockwell-data for the PDF: $leakPdf. For the notes: $leakNotes. A wrong password restored nothing. Both restored under their own names with the same bytes."
    }

    if ($script:MountProvider) {
        Invoke-Scenario 'p2' 'unlock a protected file with open --no-launch: a wrong password mounts nothing, only the file is on the drive, an editor-style save and an editor''s lock file survive lock and reopen, lock refused while the file is open, restore with the extra file' 'AC-21, AC-22, AC-07, AC-24' {
            $ctx = New-FileContext 'p2-unlock-file' 'Quarterly report 2025.pdf' (New-SyntheticBytes "%PDF-1.7`n% Synthetic e2e report to edit. Not real data.`n" 200000 2201)
            Protect-File $ctx $PwOne | Out-Null
            $drives = Get-DriveLetters
            try {
                # No password line: cancelled before anything is mounted.
                $none = Invoke-Fl $ctx @('open', $ctx.Launcher, '--no-launch', '--password-stdin')
                Assert-LwError $none 'CANCELLED'
                # A wrong password mounts nothing and leaves no claim and no session (AC-21).
                $wrong = Invoke-Fl $ctx @('open', $ctx.Launcher, '--no-launch', '--password-stdin') @($PwFour)
                Assert-LwError $wrong 'AUTH_FAILED_OR_KEY_METADATA_INVALID'
                Assert-SameDrives $drives 'a refused password mounts nothing'
                Assert-ItemFree $ctx
                Assert-NoSessions $ctx
                # The right password mounts the file's vault at a free drive letter. open names
                # the file, and the drive shows only that file, with its bytes.
                $first = Open-Item $ctx $PwOne
                Assert-That ($drives -notcontains $first.Mount) "the file got a free drive letter, not $($first.Mount)"
                Assert-That ($first.File -eq (Join-Path $first.Mount $ctx.ItemName)) "open names the file on the drive: $($first.File)"
                $shown = @(Get-ChildItem -LiteralPath $first.Mount -Force | ForEach-Object Name)
                Assert-That ((@($shown) -join '|') -eq $ctx.ItemName) "the drive shows only the file, found: $($shown -join ', ')"
                Assert-SameBytes $first.File $ctx.Bytes 'the unlocked file'
                $sessions = Invoke-Fl $ctx @('sessions')
                Assert-Success $sessions
                Assert-That ($sessions.Out -match [regex]::Escape("$($first.Session)  $($ctx.ItemName)  $($first.Mount)")) "sessions lists the unlocked file: $(Format-Run $sessions)"
                Assert-ClaimHeld $ctx
                # AC-22: an editor saves the way many do. It writes a temporary file next to the
                # file and renames it over the file in 1 step (os.replace, a native rename).
                $edited = New-SyntheticBytes "%PDF-1.7`n% Synthetic e2e report after an edit. Not real data.`n" 210000 2202
                $editSource = Join-Path $ctx.Dir 'edited report.bin'
                [System.IO.File]::WriteAllBytes($editSource, $edited)
                $save = Invoke-Python @($Tools, 'save-replace', $first.File, $editSource)
                Assert-That ($save.Code -eq 0) "the save through a renamed temporary file worked: $($save.Out)$($save.Err)"
                Assert-SameBytes $first.File $edited 'the file after the save'
                # The editor also keeps its lock file next to the document.
                $sidecarName = '~$arterly report 2025.pdf'
                $sidecarBytes = $Utf8.GetBytes("synthetic editor lock file`r`n")
                [System.IO.File]::WriteAllBytes((Join-Path $first.Mount $sidecarName), $sidecarBytes)
                $shown = @(Get-ChildItem -LiteralPath $first.Mount -Force | ForEach-Object Name | Sort-Object)
                $both = @($ctx.ItemName, $sidecarName) | Sort-Object
                Assert-That ((@($shown) -join '|') -eq (@($both) -join '|')) "the drive holds the file and the lock file, and no temporary file: $($shown -join ', ')"
                # Plan 6.4: the file is still open in the editor. Lock refuses, and the drive,
                # session and claim stay. There's no Locked line, so it's never reported locked.
                $held = Open-HeldExisting $first.File
                $busy = Invoke-Fl $ctx @('lock', $ctx.Launcher)
                Assert-LwError $busy 'OPEN_HANDLES'
                Assert-That ($busy.Out -notmatch 'Locked') "a refused lock prints no Locked line: $(Format-Run $busy)"
                Assert-That (Test-Path -LiteralPath $first.File) "the file stays on the drive while it's open"
                $sessions = Invoke-Fl $ctx @('sessions')
                Assert-Success $sessions
                Assert-That ($sessions.Out -match [regex]::Escape("$($first.Session)  $($ctx.ItemName)  $($first.Mount)")) 'the session stays'
                Assert-That ($sessions.Err -match 'OPEN_HANDLES') 'sessions shows the file needs attention'
                Assert-ClaimHeld $ctx
                # The editor closes the file. Now lock succeeds.
                Close-HeldFile $held
                Lock-Item $ctx $first
                Assert-SameDrives $drives 'lock removes the drive'
                Assert-NoSessions $ctx
                Assert-ItemFree $ctx
                Assert-NoWorkers
                # Reopen: the saved bytes and the lock file are both there.
                $second = Open-Item $ctx $PwOne
                Assert-SameBytes $second.File $edited 'the reopened file'
                Assert-SameBytes (Join-Path $second.Mount $sidecarName) $sidecarBytes 'the reopened lock file'
                Lock-Item $ctx $second
                Assert-SameDrives $drives 'lock removes the drive again'
                Assert-NoWorkers
                # The package holds neither the name nor the saved content in readable form.
                $leak = Assert-NoFileLeak $ctx $editSource
                # Restore: the file comes back under its own name with the saved bytes, and the
                # lock file goes to a new folder next to it. Nothing is dropped.
                $ctx.Bytes = $edited
                Restore-FileAndVerify $ctx $PwOne $edited -ExtraName $sidecarName -ExtraBytes $sidecarBytes
                Assert-NoSecretLeak @($ctx.HomeDir, $ctx.Dir)
                Add-Note "Mounted at $($first.Mount). open --no-launch printed 'File: $($first.File)' and the drive held only the file. Wrong password: AUTH_FAILED_OR_KEY_METADATA_INVALID, no drive, claim or session. The save through a temporary file renamed with os.replace and the lock file $sidecarName were both on the drive. With the file open, lock gave OPEN_HANDLES and the drive, session and claim stayed. After closing it, lock printed 'Locked $($ctx.ItemName)', and the reopened drive held the saved bytes and the lock file. Leak check after the edit: $leak. The restore put the file back with the saved bytes and the lock file in '$($ctx.ItemName).lockwell-extra-files'."
            } finally {
                Close-Mounts $ctx
            }
            Stop-Controller $ctx
            Assert-NoWorkers
        }
    } else {
        Invoke-Scenario 'p2' 'open --no-launch on a protected file without a mount provider gives DEPENDENCY_MISSING before any password prompt' 'AC-21 (partial), AC-14' {
            $ctx = New-FileContext 'p2-open-file' 'Quarterly report 2025.pdf' (New-SyntheticBytes "%PDF-1.7`n% Synthetic e2e report. Not real data.`n" 200000 2201)
            Protect-File $ctx $PwOne | Out-Null
            $noPassword = Invoke-Fl $ctx @('open', $ctx.Launcher, '--no-launch', '--password-stdin')
            Assert-LwError $noPassword 'DEPENDENCY_MISSING'
            Assert-That ($noPassword.Err -notmatch 'standard input ended') 'open stopped before it asked for a password'
            $wrong = Invoke-Fl $ctx @('open', $ctx.Launcher, '--no-launch', '--password-stdin') @($PwFour)
            Assert-LwError $wrong 'DEPENDENCY_MISSING'
            Assert-ItemFree $ctx
            Assert-NoSessions $ctx
            Restore-FileAndVerify $ctx $PwOne $ctx.Bytes
            Stop-Controller $ctx
            Assert-NoWorkers
            Add-Note 'open --no-launch gave DEPENDENCY_MISSING with and without a password line. No claim, no session. The file restored with its bytes.'
        }
    }

    Invoke-Scenario 'p3' 'isolation: 2 files and a folder in 1 parent with different passwords, each password fails on the others, locking 1 file leaves the others alone' 'AC-23, AC-06, AC-24' {
        $folder = New-Context 'p3-isolation' 'Folder Three'
        New-Fixture $folder 6
        $one = Add-FileItem $folder 'Letter one.txt' (New-SyntheticBytes "Synthetic e2e letter one. Not real data.`r`n" 30000 2301)
        $two = Add-FileItem $folder 'Budget two.xlsx' (New-SyntheticBytes "PK synthetic e2e workbook two. Not real data.`r`n" 60000 2302)
        Protect-File $one $PwOne | Out-Null
        Protect-File $two $PwTwo | Out-Null
        Protect-Item $folder $PwThree | Out-Null
        $descriptors = @(@($one, $two, $folder) | ForEach-Object { Get-Descriptor $_ })
        $ids = @($descriptors | ForEach-Object packageId)
        Assert-That (@($ids | Sort-Object -Unique).Count -eq 3) "every item has its own package: $($ids -join ', ')"
        Assert-That (@($descriptors | ForEach-Object engineVaultId | Sort-Object -Unique).Count -eq 3) 'every item has its own vault ID'
        Assert-That ((@($descriptors | ForEach-Object kind) -join ',') -eq 'file,file,directory') 'the launchers name 2 files and a folder'
        $salts = @($descriptors | ForEach-Object {
                (Get-Content -LiteralPath (Join-Path $folder.DataRoot "$($_.packageId)\vault\masterkey.cryptomator") -Raw | ConvertFrom-Json).scryptSalt
            })
        Assert-That (@($salts | Sort-Object -Unique -CaseSensitive).Count -eq 3) 'every item has its own key derivation salt'
        Assert-DataRoot $folder.DataRoot $ids
        # Each password opens only its own item. The others refuse it and restore nothing.
        foreach ($pair in @(
                @{ Item = $one; Password = $PwTwo }, @{ Item = $one; Password = $PwThree },
                @{ Item = $two; Password = $PwOne }, @{ Item = $two; Password = $PwThree },
                @{ Item = $folder; Password = $PwOne }, @{ Item = $folder; Password = $PwTwo })) {
            Assert-WrongPassword $pair.Item $pair.Password
        }
        if ($script:MountProvider) {
            $drives = Get-DriveLetters
            try {
                $a = Open-Item $one $PwOne
                $b = Open-Item $two $PwTwo
                Assert-That ($a.Mount -ne $b.Mount) "each file gets its own drive: $($a.Mount) and $($b.Mount)"
                foreach ($pair in @(@{ Opened = $a; Item = $one }, @{ Opened = $b; Item = $two })) {
                    $shown = @(Get-ChildItem -LiteralPath $pair.Opened.Mount -Force | ForEach-Object Name)
                    Assert-That ((@($shown) -join '|') -eq $pair.Item.ItemName) "the drive of $($pair.Item.ItemName) shows only that file: $($shown -join ', ')"
                    Assert-SameBytes $pair.Opened.File $pair.Item.Bytes "$($pair.Item.ItemName) on its drive"
                }
                # The folder stays locked.
                Assert-ItemFree $folder
                # Locking 1 file leaves the other unlocked.
                Lock-Item $one $a
                $sessions = Invoke-Fl $two @('sessions')
                Assert-Success $sessions
                $lines = @($sessions.Out -split "`r?`n" | Where-Object { $_.Trim() })
                Assert-That ($lines.Count -eq 1 -and $lines[0] -eq "$($b.Session)  $($two.ItemName)  $($b.Mount)") "only $($two.ItemName) is still unlocked: $($sessions.Out.Trim())"
                Assert-SameBytes $b.File $two.Bytes "$($two.ItemName) after the other file was locked"
                Assert-ItemFree $one
                Assert-ClaimHeld $two
                # A file in use is never reported as locked.
                $held = Open-HeldExisting $b.File
                $busy = Invoke-Fl $two @('lock', $two.Launcher)
                Assert-LwError $busy 'OPEN_HANDLES'
                Assert-That ($busy.Out -notmatch 'Locked') "a refused lock prints no Locked line: $(Format-Run $busy)"
                Assert-That (Test-Path -LiteralPath $b.File) "the file stays on its drive while it's open"
                Assert-ClaimHeld $two
                Close-HeldFile $held
                Lock-Item $two $b
                Assert-SameDrives $drives 'every drive is gone'
                Assert-NoSessions $folder
                Assert-NoWorkers
                Add-Note "Both files unlocked at once on $($a.Mount) and $($b.Mount), each drive showing only its own file. Locking $($one.ItemName) left $($two.ItemName) unlocked and the folder locked. With $($two.ItemName) open, lock gave OPEN_HANDLES and the claim stayed. After closing it, lock worked."
            } finally {
                Close-Mounts @($one, $two)
            }
        } else {
            Add-Note 'No mount provider, so locking 1 file while the other is unlocked, and the lock of a file in use, weren''t checked.'
        }
        Restore-FileAndVerify $one $PwOne $one.Bytes @($ids[1], $ids[2])
        Restore-FileAndVerify $two $PwTwo $two.Bytes @($ids[2])
        Restore-AndVerify $folder $PwThree 'Restored Three' | Out-Null
        Assert-NoSecretLeak @($folder.HomeDir, $folder.Dir)
        Stop-Controller $folder
        Assert-NoWorkers
        Add-Note 'Different package IDs, vault IDs and scrypt salts. Each password was refused by the 2 other items, which restored nothing. Each item restored with its own password.'
    }

    Invoke-Scenario 'p4' 'change-password on a protected file: current required, old fails, new works, only the key file changes' 'AC-24, AC-08' {
        $ctx = New-FileContext 'p4-file-password' 'Contract draft.docx' (New-SyntheticBytes "PK synthetic e2e contract draft. Not real data.`r`n" 120000 2401)
        Protect-File $ctx $PwOne | Out-Null
        $vault = Join-Path $ctx.DataRoot "$((Get-Descriptor $ctx).packageId)\vault"
        $before = Get-TreeHashes $vault
        # The current password is required, and a mismatched confirmation is refused.
        $wrong = Invoke-Fl $ctx @('change-password', $ctx.Launcher, '--password-stdin') @($PwThree, $PwTwo, $PwTwo)
        Assert-LwError $wrong 'AUTH_FAILED_OR_KEY_METADATA_INVALID'
        $mismatch = Invoke-Fl $ctx @('change-password', $ctx.Launcher, '--password-stdin') @($PwOne, $PwTwo, $PwThree)
        Assert-LwError $mismatch 'INVALID_SELECTION'
        $same = Get-TreeHashes $vault
        Assert-That ($same['masterkey.cryptomator'] -eq $before['masterkey.cryptomator']) 'refused changes leave the key file alone'
        Assert-NoPending $ctx
        $run = Invoke-Fl $ctx @('change-password', $ctx.Launcher, '--password-stdin') @($PwOne, $PwTwo, $PwTwo)
        Assert-Success $run
        Assert-That ($run.Out -match 'The new password is active') 'change-password reports the new password'
        $after = Get-TreeHashes $vault
        $changed = @($before.Keys | Where-Object { $after.ContainsKey($_) -and $after[$_] -ne $before[$_] })
        $removed = @($before.Keys | Where-Object { -not $after.ContainsKey($_) })
        $added = @($after.Keys | Where-Object { -not $before.ContainsKey($_) })
        Assert-That ((($changed | Sort-Object) -join '|') -eq "masterkey.cryptomator|$SpareKeyFile") "only the key file and its spare changed, changed: $($changed -join ', ')"
        Assert-That ($removed.Count -eq 0) "no file was removed: $($removed -join ', ')"
        $badAdded = @($added | Where-Object { $_ -notmatch '^[^/]+\.bkup$' })
        Assert-That ($badAdded.Count -eq 0) "only engine backup files were added: $($added -join ', ')"
        Assert-KeyFilesClean $ctx
        Assert-WrongPassword $ctx $PwOne
        Assert-FileProtected $ctx
        Restore-FileAndVerify $ctx $PwTwo $ctx.Bytes
        Stop-Controller $ctx
        Assert-NoWorkers
        $encrypted = @($before.Keys | Where-Object { $_ -like 'd/*' }).Count
        Add-Note "$encrypted encrypted files under vault\d unchanged, masterkey.cryptomator rewrapped. The original password was refused afterwards, and the new one restored the file with its bytes."
    }

    # Killed-process recovery of protect-file. Each row: own folder, own LOCKWELL_HOME, own file.
    $filePoints = @(
        @{ Id = 'p5'; Point = 'protect:before-retiring'; Phase = 'copying'; End = 'unprotected'; Seed = 2505 },
        @{ Id = 'p6'; Point = 'protect:after-retired'; Phase = 'retired'; End = 'unprotected'; Seed = 2506 },
        @{ Id = 'p7'; Point = 'protect:after-promoted'; Phase = 'promoted'; End = 'protected'; Seed = 2507 },
        @{ Id = 'p8'; Point = 'protect:after-cleaning'; Phase = 'cleaning'; End = 'protected'; Seed = 2508 }
    )
    foreach ($case in $filePoints) {
        Invoke-Scenario $case.Id "protect-file killed at $($case.Point)" 'AC-24, AC-10' {
            $ctx = New-FileContext "$($case.Id)-$($case.Point -replace '[:]', '-')" 'Invoice 0042.pdf' (New-SyntheticBytes "%PDF-1.7`n% Synthetic e2e invoice. Not real data.`n" 80000 $case.Seed)
            Invoke-Crash $ctx $case.Point @('protect-file', $ctx.Source, '--delete-original', '--yes', '--password-stdin') @($PwOne, $PwOne)
            if (Test-Path -LiteralPath $ctx.Launcher) {
                # A launcher whose package still has a pending marker must not open (no premature Locked).
                $open = Invoke-Fl $ctx @('open', $ctx.Launcher, '--no-launch', '--password-stdin') @($PwOne)
                Assert-LwError $open 'RECOVERY_REQUIRED'
                Add-Note 'open before recovery: RECOVERY_REQUIRED.'
            }
            $pending = Get-SinglePending $ctx $case.Phase
            Assert-That ($pending.Description -like 'Protecting the file *') "pending names a file conversion: $($pending.Description)"
            Invoke-RunbookRecovery $ctx $pending $PwOne | Out-Null
            Assert-NoPending $ctx
            if ($case.End -eq 'unprotected') {
                Assert-FileUnprotected $ctx
                Add-Note 'End state: the file back at its name with the same bytes, no launcher, package or claim.'
            } else {
                Assert-FileProtected $ctx
                Assert-NoFileLeak $ctx | Out-Null
                Restore-FileAndVerify $ctx $PwOne $ctx.Bytes
                Add-Note 'End state: protected, no plaintext copy left, then restored with the same bytes.'
            }
            Stop-Controller $ctx
            Assert-NoWorkers
        }
    }

    $p9Title = 'restore --delete-package of a file with an extra file killed between its 2 publishes (removeProtection:after-publish-file): the runbook step publishes the extra file and finishes'
    $p9AC = 'AC-24, AC-10, AC-09'
    if (-not $script:MountProvider) {
        Skip-Scenario 'p9' $p9Title $p9AC 'lockwell doctor found no mount provider, so no extra file can be saved next to the file'
    } else {
        Invoke-Scenario 'p9' $p9Title $p9AC {
            $ctx = New-FileContext 'p9-file-restore-killed' 'Scan 2025-03.pdf' (New-SyntheticBytes "%PDF-1.7`n% Synthetic e2e scan. Not real data.`n" 90000 2901)
            Protect-File $ctx $PwOne | Out-Null
            $extraName = 'notes saved next to the scan.txt'
            $extraBytes = $Utf8.GetBytes("synthetic note saved next to the file on its drive`r`n")
            $drives = Get-DriveLetters
            try {
                $opened = Open-Item $ctx $PwOne
                [System.IO.File]::WriteAllBytes((Join-Path $opened.Mount $extraName), $extraBytes)
                Lock-Item $ctx $opened
                Assert-SameDrives $drives 'lock removes the drive'
            } finally {
                Close-Mounts $ctx
            }
            Invoke-Crash $ctx 'removeProtection:after-publish-file' @('restore', $ctx.Launcher, '--acknowledge-plaintext', '--delete-package', '--password-stdin') @($PwOne)
            # Stopped between the 2 publishes: the file is at its name, the extra file is still
            # in the restoring folder, and the item needs recovery before it opens.
            $extra = "$($ctx.Source).lockwell-extra-files"
            Assert-SameBytes $ctx.Source $ctx.Bytes 'the file published before the stop'
            Assert-That (-not (Test-Path -LiteralPath $extra)) "the extra files folder isn't published yet"
            $open = Invoke-Fl $ctx @('open', $ctx.Launcher, '--no-launch', '--password-stdin') @($PwOne)
            Assert-LwError $open 'RECOVERY_REQUIRED'
            $pending = Get-SinglePending $ctx 'publishing'
            $recovered = Invoke-RunbookRecovery $ctx $pending $PwOne -Restored $ctx.Source -DeletionWanted
            Assert-That ($recovered.Out -match [regex]::Escape("Extra files from the unlocked folder are at $extra")) "recover says where the extra files are: $(Format-Run $recovered)"
            Assert-NoPending $ctx
            Assert-SameBytes $ctx.Source $ctx.Bytes 'the restored file'
            $names = @(Get-ChildItem -LiteralPath $extra -Force | ForEach-Object Name)
            Assert-That ((@($names) -join '|') -eq $extraName) "the extra files folder holds only $extraName, found: $($names -join ', ')"
            Assert-SameBytes (Join-Path $extra $extraName) $extraBytes 'the extra file'
            Assert-That (-not (Test-Path -LiteralPath $ctx.Launcher)) 'the launcher is gone'
            Assert-DataRoot $ctx.DataRoot @()
            $left = @(Get-Leftovers $ctx.FixtureDir)
            Assert-That ($left.Count -eq 0) "no restoring or temporary copy is left: $($left -join ', ')"
            Stop-Controller $ctx
            Assert-NoWorkers
            Add-Note "Before recovery: the file at its name with its bytes, no extra files folder yet, and open gave RECOVERY_REQUIRED. End state: the extra file in '$($ctx.ItemName).lockwell-extra-files', launcher and package deleted, no restoring folder left."
        }
    }
}

# ---------------------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------------------

$runWatch = [System.Diagnostics.Stopwatch]::StartNew()
try {
    Initialize-Run
} catch {
    Write-Host "Setup failed: $($_.Exception.Message)"
    exit 2
}

$harnessFailed = $false
try {
    Invoke-AllScenarios
} catch {
    $harnessFailed = $true
    Write-Log "The run stopped outside a scenario: $($_.Exception.Message)"
    Write-Log $_.ScriptStackTrace
} finally {
    foreach ($ctx in $Contexts) {
        try { Stop-Controller $ctx } catch { Write-Log "    couldn't stop the controller of $($ctx.Name): $($_.Exception.Message)" }
    }
}

$failed = @($Results | Where-Object Result -eq 'FAIL').Count
$skipped = @($Results | Where-Object Result -eq 'SKIP').Count
if ($harnessFailed) { $failed++ }
try {
    Assert-NoWorkers
} catch {
    $failed++
    Write-Log "A worker process of this run is still running: $($_.Exception.Message)"
}
$drivesAfter = Get-DriveLetters
if ((@($drivesAfter) -join ',') -ne (@($script:DrivesBefore) -join ',')) {
    $failed++
    Write-Log "Drives before the run: $($script:DrivesBefore -join ' '). After: $($drivesAfter -join ' ')"
}

Write-Log ''
Write-Log '| Id | Scenario | AC | Result | Seconds | Notes |'
Write-Log '| --- | --- | --- | --- | --- | --- |'
foreach ($row in $Results) {
    $note = (Hide-Paths $row.Note) -replace '\|', '/'
    Write-Log "| $($row.Id) | $($row.Title) | $($row.AC) | $($row.Result) | $($row.Seconds) | $note |"
}
Write-Log ''
$totalSeconds = [math]::Round($runWatch.Elapsed.TotalSeconds)
Write-Log "$($Results.Count) scenarios, $failed failed, $skipped skipped, in $totalSeconds s. Log: $($script:LogFile)"
try {
    Write-ResultsFile $failed $skipped $totalSeconds
} catch {
    $failed++
    Write-Log "Writing $ResultsFile failed: $($_.Exception.Message)"
}

if ($failed -eq 0 -and -not $KeepTemp) {
    $removed = Invoke-Python @($Tools, 'rmtree', $script:RunRoot)
    if ($removed.Code -eq 0) {
        Write-Host "Deleted $($script:RunRoot)"
    } else {
        Write-Host "Couldn't delete $($script:RunRoot): $($removed.Err)"
    }
} else {
    Write-Host "Kept $($script:RunRoot)"
}
if ($failed -gt 0) { exit 1 }
exit 0
