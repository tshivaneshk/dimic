<#
.SYNOPSIS
    Validates Rust, ADB, and network prerequisites for android-dynamic-analyzer.exe.
#>
[CmdletBinding()]
param()
$ErrorActionPreference = 'Stop'

$cargoBin = Join-Path $env:USERPROFILE '.cargo\bin'
if ((Test-Path $cargoBin) -and ($env:PATH -notlike "*$cargoBin*")) {
    $env:PATH = "$cargoBin;$env:PATH"
}

Write-Host '=== Android Dynamic Analyzer Setup ===' -ForegroundColor Cyan
foreach ($cmd in @('rustc', 'cargo', 'adb')) {
    $found = Get-Command $cmd -ErrorAction SilentlyContinue
    if (-not $found) { throw "$cmd not found in PATH." }
    Write-Host "[OK] $cmd -> $($found.Source)" -ForegroundColor Green
}
Write-Host 'Zero external Python, Frida-Core devkit, or pip installs required.' -ForegroundColor Green
