# Makes the desktop chrome plates and the native installer artwork in packaging/.
# The tonal profiles in Plates.cs were sampled from the user's padlock art, so running this
# again gives the same files. Needs Windows PowerShell 5.1 (System.Drawing) and ffmpeg on
# PATH for the WebP plates.
$ErrorActionPreference = 'Stop'
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$repo = Resolve-Path (Join-Path $here '..\..')
$assets = Join-Path $repo 'apps\desktop\src\assets'
$work = Join-Path ([IO.Path]::GetTempPath()) ('lockwell-plates-' + [guid]::NewGuid())
New-Item -ItemType Directory -Path $work | Out-Null
try {
    Add-Type -AssemblyName System.Drawing
    Add-Type -TypeDefinition (Get-Content -Raw (Join-Path $here 'Plates.cs')) -ReferencedAssemblies System.Drawing
    [Plates]::All($work, (Join-Path $assets 'fonts\ChakraPetch-Bold.ttf'))
    Add-Type -TypeDefinition (Get-Content -Raw (Join-Path $here 'Installers.cs')) -ReferencedAssemblies System.Drawing
    [Installers]::All($work, $assets, (Join-Path $repo 'packaging'))
    $out = Join-Path $assets 'chrome'
    foreach ($name in 'chrome-ground', 'chrome-pillar', 'chrome-bar') {
        & ffmpeg -v error -y -i (Join-Path $work "$name.png") -c:v libwebp -quality 96 -compression_level 6 (Join-Path $out "$name.webp")
        if ($LASTEXITCODE -ne 0) { throw "ffmpeg failed for $name" }
    }
    foreach ($name in 'chrome-lip-bottom', 'chrome-lip-top', 'key-silver', 'key-silver-hover', 'key-silver-pressed', 'key-black', 'key-black-hover', 'key-black-pressed', 'key-silver-focus', 'key-black-focus', 'slot-field', 'slot-field-focus', 'slot-plate', 'key-cut', 'key-cut-focus', 'groove', 'radio', 'radio-on', 'wordmark') {
        Copy-Item (Join-Path $work "$name.png") $out -Force
    }
    Write-Host "Wrote the chrome plates to $out"
} finally {
    Remove-Item -Recurse -Force $work
}
