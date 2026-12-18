<#
.SYNOPSIS
    Builds android-dynamic-analyzer.exe and optionally packages a minimal portable dist/ folder.
#>
[CmdletBinding()]
param(
    [ValidateSet('Release', 'Debug')][string]$Configuration = 'Release',
    [switch]$PackagePortable,
    [switch]$Locked
)
$ErrorActionPreference = 'Stop'

$cargoBin = Join-Path $env:USERPROFILE '.cargo\bin'
if ((Test-Path $cargoBin) -and ($env:PATH -notlike "*$cargoBin*")) {
    $env:PATH = "$cargoBin;$env:PATH"
}
if ($env:SSL_CERT_FILE -and -not $env:CARGO_HTTP_CAINFO) {
    $env:CARGO_HTTP_CAINFO = $env:SSL_CERT_FILE
    $env:CARGO_HTTP_CHECK_REVOKE = 'false'
}

$cargoArgs = @('build', '--bin', 'android-dynamic-analyzer')
if ($Configuration -eq 'Release') { $cargoArgs += '--release' }
if ($Locked) { $cargoArgs += '--locked' }

Write-Host "Running: cargo $($cargoArgs -join ' ')" -ForegroundColor Cyan
Push-Location $PSScriptRoot
try {
    & cargo @cargoArgs
    if ($LASTEXITCODE -ne 0) { throw "Cargo build failed with exit code $LASTEXITCODE" }
} finally {
    Pop-Location
}

$targetDir = if ($Configuration -eq 'Release') { 'target\release' } else { 'target\debug' }
$exePath = Join-Path $PSScriptRoot "$targetDir\android-dynamic-analyzer.exe"
if (-not (Test-Path -LiteralPath $exePath)) { throw "Expected binary missing: $exePath" }
$sizeMb = [math]::Round((Get-Item -LiteralPath $exePath).Length / 1MB, 2)
Write-Host "[OK] Built $exePath ($sizeMb MB)" -ForegroundColor Green

if ($PackagePortable) {
    $dist = Join-Path $PSScriptRoot 'dist'
    New-Item -ItemType Directory -Force -Path $dist | Out-Null
    Copy-Item -LiteralPath $exePath -Destination (Join-Path $dist 'android-dynamic-analyzer.exe') -Force
    foreach ($item in @('Android-Frida-Manager.ps1', 'README.md')) {
        Copy-Item -LiteralPath (Join-Path $PSScriptRoot $item) -Destination (Join-Path $dist $item) -Force
    }
    foreach ($dirName in @('data', 'rules')) {
        $srcDir = Join-Path $PSScriptRoot $dirName
        if (Test-Path $srcDir) {
            $dstDir = Join-Path $dist $dirName
            if (Test-Path $dstDir) { Remove-Item -LiteralPath $dstDir -Recurse -Force }
            Copy-Item -Path $srcDir -Destination $dstDir -Recurse -Force
        }
    }
    $totalMb = [math]::Round(((Get-ChildItem $dist -Recurse -File | Measure-Object Length -Sum).Sum) / 1MB, 2)
    Write-Host "[OK] Minimal portable dist/ created at $dist ($totalMb MB total)" -ForegroundColor Green
}
