#requires -Version 5.1
<#
.SYNOPSIS
    Prepares an Android emulator for dynamic analysis with Frida: optional app transfer from another
    device, ABI inspection, optional native-library repair, frida-server provisioning, and attach/spawn.

.EXAMPLE
    .\Android-Frida-Manager.ps1                       # fully interactive
.EXAMPLE
    .\Android-Frida-Manager.ps1 -Serial emulator-5554 -Package com.example.hello -Mode Spawn -ObserveScript .\observe.js
.EXAMPLE
    .\Android-Frida-Manager.ps1 -SourceSerial emulator-5554  -Package com.example.app -Mode ServerOnly -NonInteractive
#>
[CmdletBinding()]
param(
    [string[]]$ObserveScript = @(),          # one or more Frida scripts (default: .\observe.js if present)
    [string]$FridaServerPath,                # optional custom frida-server binary (default: auto-download matching client)
    [string]$Serial,                         # target device serial (skips the menu)
    [string]$Package,                        # package name (skips the menu)
    [string]$SourceSerial,                   # transfer the package from this device to the target
    [ValidateSet('Menu', 'Attach', 'Spawn', 'ServerOnly')][string]$Mode = 'Menu',
    [string]$WorkDir = '',
    [ValidateSet('lightweight', 'standard', 'deep', 'custom')][string]$Profile = 'standard',
    [string]$OutputDir = '',
    [string]$AnalyzerPath,                   # optional path to android-dynamic-analyzer.exe
    [switch]$NoTui,                          # disable Ratatui TUI (plain-text logs)
    [switch]$Offline,                        # disable outbound vulnerability intelligence requests
    [switch]$LegacyFridaCli,                 # fallback to legacy frida.exe REPL instead of Rust analyzer
    [switch]$IncludeSystemApps,
    [switch]$AllowPhysical,                  # allow rooted physical devices / non-"emulator-*" targets
    [switch]$NonInteractive                  # never prompt; unanswered yes/no questions use their default
)
$ErrorActionPreference = 'Stop'
if ([string]::IsNullOrWhiteSpace($WorkDir)) { $WorkDir = Join-Path $PSScriptRoot 'frida-manager' }
if ([string]::IsNullOrWhiteSpace($OutputDir)) { $OutputDir = Join-Path $PSScriptRoot 'reports' }
Add-Type -AssemblyName System.IO.Compression
Add-Type -AssemblyName System.IO.Compression.FileSystem

$script:CacheDir  = Join-Path $WorkDir 'cache'
$script:BackupDir = Join-Path $WorkDir 'apk-backups'
$script:LogDir    = Join-Path $WorkDir 'logs'
$script:LogFile   = $null
$script:RootMode  = @{}     # serial -> 'adbd' | 'su'
$RemoteDir        = '/data/local/tmp'
$RemoteServer     = "$RemoteDir/frida-server"

# ----------------------------------------------------------------------------- infrastructure
function Write-Log([string]$Message, [string]$Level = 'INFO') {
    $color = switch ($Level) { 'WARN' { 'Yellow' } 'ERROR' { 'Red' } 'OK' { 'Green' } 'STEP' { 'Cyan' } default { 'Gray' } }
    Write-Host $Message -ForegroundColor $color
    if ($script:LogFile) {
        Add-Content -LiteralPath $script:LogFile -Value ('{0} [{1}] {2}' -f (Get-Date -Format s), $Level, $Message)
    }
}

# Runs a native command without PowerShell turning stderr into terminating errors (PS 5.1 quirk).
function Invoke-Native([string]$Exe, [string[]]$Arguments = @()) {
    $prev = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        $lines = @(& $Exe @Arguments 2>&1 | ForEach-Object { ([string]$_).TrimEnd("`r", "`n") })
        $code = $LASTEXITCODE
    } finally { $ErrorActionPreference = $prev }
    [pscustomobject]@{ Code = $code; Lines = $lines; Text = ($lines -join "`n").Trim() }
}

function Invoke-Adb([string]$Serial, [string[]]$Arguments, [switch]$AllowFail) {
    $full = @()
    if ($Serial) { $full += @('-s', $Serial) }
    $full += $Arguments
    $r = Invoke-Native 'adb' $full
    if ($r.Code -ne 0 -and -not $AllowFail) {
        throw "adb $($full -join ' ') failed (exit $($r.Code)): $($r.Text)"
    }
    return $r
}

# Runs a command as root on the device (adbd root, or su as a fallback). Commands must not contain double quotes.
function Invoke-Root([string]$Serial, [string]$Command, [switch]$AllowFail) {
    if ($script:RootMode[$Serial] -eq 'su') {
        $Command = "su 0 sh -c '" + $Command.Replace("'", "'\''") + "'"
    }
    return Invoke-Adb $Serial @('shell', $Command) -AllowFail:$AllowFail
}

function Wait-Device([string]$Serial, [int]$TimeoutSec = 30) {
    $deadline = (Get-Date).AddSeconds($TimeoutSec)
    while ((Get-Date) -lt $deadline) {
        $r = Invoke-Adb $Serial @('shell', 'echo ok') -AllowFail
        if ($r.Code -eq 0 -and $r.Text -eq 'ok') { return }
        Start-Sleep -Seconds 1
    }
    throw "Device $Serial did not come back within $TimeoutSec s."
}

function Ensure-Root([string]$Serial) {
    if ($script:RootMode.ContainsKey($Serial)) { return }
    $null = Invoke-Adb $Serial @('root') -AllowFail
    Wait-Device $Serial
    if ((Invoke-Adb $Serial @('shell', 'id') -AllowFail).Text -match 'uid=0') {
        $script:RootMode[$Serial] = 'adbd'; return
    }
    if ((Invoke-Adb $Serial @('shell', "su 0 sh -c 'id'") -AllowFail).Text -match 'uid=0') {
        $script:RootMode[$Serial] = 'su'; return
    }
    throw "No root on $Serial. Use an AOSP / 'Google APIs' (non-Play) emulator image, or a rooted device."
}

function Ask-YesNo([string]$Question, [bool]$Default = $false) {
    if ($NonInteractive) { return $Default }
    $suffix = if ($Default) { '[Y/n]' } else { '[y/N]' }
    $answer = (Read-Host "$Question $suffix").Trim()
    if (-not $answer) { return $Default }
    return $answer -match '^(y|yes)$'
}

function Choose-Item([object[]]$Items, [string]$Title, [scriptblock]$Display, [switch]$AutoSelectSingle) {
    $Items = @($Items)
    if ($Items.Count -eq 0) { throw "No entries available: $Title" }
    if ($Items.Count -eq 1 -and ($NonInteractive -or $AutoSelectSingle)) {
        Write-Log ("{0}: auto-selected {1}" -f $Title, (& $Display $Items[0]))
        return $Items[0]
    }
    if ($NonInteractive) { throw "$Title needs a choice; pass the matching parameter or drop -NonInteractive." }
    $view = @($Items)
    if ($Items.Count -gt 20) {
        $filter = (Read-Host "$Title - $($Items.Count) entries. Filter text (blank = all)").Trim()
        if ($filter) {
            $matched = @($Items | Where-Object { (& $Display $_) -like "*$filter*" })
            if ($matched.Count -gt 0) { $view = $matched } else { Write-Host 'No match; showing all.' -ForegroundColor Yellow }
        }
    }
    Write-Host "`n$Title" -ForegroundColor Cyan
    for ($i = 0; $i -lt $view.Count; $i++) { Write-Host ('{0,4}. {1}' -f ($i + 1), (& $Display $view[$i])) }
    while ($true) {
        $answer = (Read-Host 'Enter number (or q to quit)').Trim()
        if ($answer -eq 'q') { throw 'Cancelled by user.' }
        $n = 0
        if ([int]::TryParse($answer, [ref]$n) -and $n -ge 1 -and $n -le $view.Count) { return $view[$n - 1] }
        Write-Host 'Invalid selection.' -ForegroundColor Yellow
    }
}

function Choose-Package([string]$Serial) {
    $userPkgs = @(Get-Packages $Serial $false)
    $allPkgs = @(Get-Packages $Serial $true)
    if ($allPkgs.Count -eq 0) { throw "No packages found on $Serial" }

    $showAll = [bool]$IncludeSystemApps -or ($userPkgs.Count -le 1)
    $filter = ''

    while ($true) {
        $base = @(if ($showAll) { $allPkgs } else { $userPkgs })
        if ($base.Count -eq 0) { $base = @($allPkgs); $showAll = $true }
        $view = @(if ($filter) { $base | Where-Object { $_ -like "*$filter*" } } else { $base })

        $modeLabel = if ($showAll) { "ALL packages ($($allPkgs.Count))" } else { "3rd-party/user packages ($($userPkgs.Count); $($allPkgs.Count) total)" }
        Write-Host "`nPackages on $Serial - $modeLabel" -ForegroundColor Cyan
        if ($filter) { Write-Host "  Active filter: '$filter' ($($view.Count) shown)" -ForegroundColor DarkCyan }

        if ($view.Count -eq 0) {
            Write-Host '  No packages match the filter.' -ForegroundColor Yellow
        } else {
            for ($i = 0; $i -lt $view.Count; $i++) {
                Write-Host ('{0,4}. {1}' -f ($i + 1), $view[$i])
            }
        }

        $answer = (Read-Host "Select number, 'a' to toggle all/3rd-party, 'f <text>' to filter (or 'f' to clear), or 'q' to quit").Trim()
        if ($answer -eq 'q') { throw 'Cancelled by user.' }
        if ($answer -eq 'a') { $showAll = -not $showAll; continue }
        if ($answer -eq 'f') { $filter = ''; continue }
        if ($answer -match '^f\s+(.+)$') { $filter = $Matches[1].Trim(); continue }

        $n = 0
        if ([int]::TryParse($answer, [ref]$n) -and $n -ge 1 -and $n -le $view.Count) {
            return $view[$n - 1]
        }
        Write-Host 'Invalid selection.' -ForegroundColor Yellow
    }
}

# ----------------------------------------------------------------------------- device / package helpers
function Get-Devices {
    $r = Invoke-Adb -Arguments @('devices', '-l')
    $result = @()
    foreach ($line in $r.Lines) {
        if ($line -match '^(\S+)\s+(device|unauthorized|offline)\b') {
            $s = $Matches[1]; $state = $Matches[2]
            if ($state -ne 'device') { Write-Log "Skipping $s ($state)" 'WARN'; continue }
            $p = Invoke-Adb $s @('shell', 'getprop ro.product.cpu.abi; getprop ro.product.model; getprop ro.kernel.qemu; getprop ro.product.cpu.abilist') -AllowFail
            $f = @($p.Lines | ForEach-Object { $_.Trim() }) + @('', '', '', '')
            $result += [pscustomobject]@{
                Serial   = $s
                ABI      = $f[0]
                Model    = $f[1]
                Emulator = ($s -match '^emulator-') -or ($f[2] -eq '1')
                AbiList  = @($f[3] -split ',' | Where-Object { $_ })
            }
        }
    }
    return $result
}

function Get-Packages([string]$Serial, [bool]$All = [bool]$IncludeSystemApps) {
    $cmd = if ($All) { 'pm list packages' } else { 'pm list packages -3' }
    $r = Invoke-Adb $Serial @('shell', $cmd)
    return @($r.Lines | ForEach-Object { if ($_ -match '^package:(\S+)') { $Matches[1] } } | Sort-Object -Unique)
}

function Test-ValidPackageName([string]$Pkg) {
    if (-not $Pkg -or $Pkg -notmatch '^[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z][A-Za-z0-9_]*)+$') {
        throw "Invalid Android package name: '$Pkg'"
    }
}

function ConvertTo-ShSingleQuoted([string]$Value) {
    return "'" + $Value.Replace("'", "'\''") + "'"
}

function Get-ApkPaths([string]$Serial, [string]$Pkg) {
    Test-ValidPackageName $Pkg
    $r = Invoke-Adb $Serial @('shell', "pm path $Pkg") -AllowFail
    return @($r.Lines | ForEach-Object { if ($_ -match '^package:(.+\.apk)\s*$') { $Matches[1].Trim() } })
}

function Get-PackageInfo([string]$Serial, [string]$Pkg) {
    Test-ValidPackageName $Pkg
    $dump = (Invoke-Adb $Serial @('shell', "dumpsys package $Pkg")).Text
    $get = { param($rx) if ($dump -match $rx) { $Matches[1] } else { $null } }
    [pscustomobject]@{
        Primary   = (& $get 'primaryCpuAbi=(\S+)')   ; Secondary = (& $get 'secondaryCpuAbi=(\S+)')
        NativeDir = (& $get 'nativeLibraryDir=(\S+)'); Version   = (& $get 'versionName=(\S+)')
    }
}

function Save-Apks([string]$Serial, [string]$Pkg, [string]$Directory) {
    $paths = @(Get-ApkPaths $Serial $Pkg)
    if ($paths.Count -eq 0) { throw "No APK paths for $Pkg on $Serial" }
    New-Item -ItemType Directory -Force -Path $Directory | Out-Null
    $local = @()
    foreach ($p in $paths) {
        $file = Join-Path $Directory ([IO.Path]::GetFileName($p))
        Write-Log "Pulling $p" 'STEP'
        $null = Invoke-Adb $Serial @('pull', $p, $file)
        if (-not (Test-Path -LiteralPath $file)) { throw "Pull failed: $file" }
        $local += $file
    }
    return $local
}

function Get-NativeAbis([string[]]$Apks) {
    $abis = New-Object 'System.Collections.Generic.HashSet[string]'
    foreach ($apk in $Apks) {
        $zip = [IO.Compression.ZipFile]::OpenRead($apk)
        try {
            foreach ($e in $zip.Entries) { if ($e.FullName -match '^lib/([^/]+)/[^/]+\.so$') { $null = $abis.Add($Matches[1]) } }
        } finally { $zip.Dispose() }
    }
    return @($abis | Sort-Object)
}

function Install-ApkSet([string]$Serial, [string]$Pkg, [string[]]$Apks) {
    $r = Invoke-Native 'adb' (@('-s', $Serial, 'install-multiple', '-r', '-d', '-g') + $Apks)
    if ($r.Code -ne 0 -and $r.Text -match 'INSTALL_FAILED_UPDATE_INCOMPATIBLE|signatures do not match') {
        Write-Log 'A copy with a different signature is already installed.' 'WARN'
        if (Ask-YesNo "Uninstall existing $Pkg from $Serial (app data is lost) and retry?") {
            $null = Invoke-Adb $Serial @('uninstall', $Pkg) -AllowFail
            $r = Invoke-Native 'adb' (@('-s', $Serial, 'install-multiple', '-d', '-g') + $Apks)
        }
    }
    if ($r.Code -ne 0) {
        $hint = if ($r.Text -match 'NO_MATCHING_ABIS') { ' The app has no native libs for this emulator ABI (use an ARM-translation image or an x86/x86_64 build).' } else { '' }
        throw "APK installation failed: $($r.Text)$hint"
    }
}

function Repair-NativeLibraries([string]$Serial, [string]$Pkg, [string[]]$Apks, [string]$WorkingDir) {
    $abis = @(Get-NativeAbis $Apks)
    if ($abis.Count -eq 0) { Write-Log 'No native .so libraries found in APKs.'; return }
    $info = Get-PackageInfo $Serial $Pkg
    $abi = $info.Primary
    if ($abi -notin $abis -or -not "$abi".StartsWith('arm')) { Write-Log "Repair skipped (installed ABI '$abi' vs APK ABIs: $($abis -join ', '))." 'WARN'; return }
    if (-not $info.NativeDir -or $info.NativeDir -eq 'null') { Write-Log 'nativeLibraryDir not reported; repair skipped.' 'WARN'; return }
    Write-Log "Target native directory: $($info.NativeDir)"
    if (-not (Ask-YesNo "Extract $abi libraries from the APKs and copy them into the installed app?")) { return }
    Ensure-Root $Serial
    $extractDir = Join-Path $WorkingDir "native-$abi"
    New-Item -ItemType Directory -Force -Path $extractDir | Out-Null
    $found = @{}
    foreach ($apk in $Apks) {
        $zip = [IO.Compression.ZipFile]::OpenRead($apk)
        try {
            foreach ($e in $zip.Entries) {
                if ($e.FullName.StartsWith("lib/$abi/") -and $e.FullName.EndsWith('.so')) {
                    $dest = Join-Path $extractDir ([IO.Path]::GetFileName($e.FullName))
                    $in = $e.Open(); $out = [IO.File]::Create($dest)
                    try { $in.CopyTo($out) } finally { $out.Dispose(); $in.Dispose() }
                    $found[[IO.Path]::GetFileName($e.FullName)] = $dest
                }
            }
        } finally { $zip.Dispose() }
    }
    if ($found.Count -eq 0) { Write-Log 'No matching native libraries found.' 'WARN'; return }
    $stage = "$RemoteDir/frida-manager-libs"
    $null = Invoke-Adb $Serial @('shell', "rm -rf $stage; mkdir -p $stage")
    try {
        foreach ($f in $found.Values) { $null = Invoke-Adb $Serial @('push', $f, "$stage/") }
        $dirQ = ConvertTo-ShSingleQuoted $info.NativeDir
        $null = Invoke-Root $Serial "mkdir -p $dirQ && cp $stage/*.so $dirQ/ && chmod 755 $dirQ/*.so && (restorecon -R $dirQ 2>/dev/null; true)"
        Write-Log "Copied $($found.Count) libraries. Restart the app to reload them." 'OK'
    } finally {
        $null = Invoke-Adb $Serial @('shell', "rm -rf $stage") -AllowFail
    }
}

# ----------------------------------------------------------------------------- frida
function Get-FridaArch([string]$Abi) {
    switch -Regex ($Abi) {
        '^arm64'          { return 'arm64' }
        '^x86_64'         { return 'x86_64' }
        '^x86$'           { return 'x86' }
        '^(armeabi|arm$)' { return 'arm' }
        default           { throw "Unsupported device ABI for frida-server: '$Abi'" }
    }
}

$script:PinnedFridaServerSha256 = @{
    '17.27.4-arm'    = 'c32ed403b81bd32fd63c73b2f8013b38c5079e63301963d0fabea325626bdfde'
    '17.27.4-arm64'  = 'a2007a0f3a8bcbbc3ee165b5d7904970a59b2a769310d751d68cfa405145432f'
    '17.27.4-x86'    = '187ebb84197303e96a8beee2a6220fbbee39faf00a7a20689eacccfafaff5a8d'
    '17.27.4-x86_64' = 'e30e8d8dcefa6d8b78b5b6a613b42c102d5dfa0e0e47ac7ce27590dc8f05a4db'
}

function Get-FileSha256Lower([string]$Path) {
    return (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant()
}

function Get-FridaServerBinary([string]$Version, [string]$Arch) {
    if ($FridaServerPath) {
        if (-not (Test-Path -LiteralPath $FridaServerPath)) { throw "Frida server not found: $FridaServerPath" }
        return (Resolve-Path -LiteralPath $FridaServerPath).Path
    }
    New-Item -ItemType Directory -Force -Path $script:CacheDir | Out-Null
    $name = "frida-server-$Version-android-$Arch"
    $bin = Join-Path $script:CacheDir $name
    $sidecar = "$bin.sha256"
    if ((Test-Path -LiteralPath $bin) -and (Test-Path -LiteralPath $sidecar)) {
        $expectedBin = (Get-Content -LiteralPath $sidecar -Raw).Trim().ToLowerInvariant()
        $actualBin = Get-FileSha256Lower $bin
        if ($expectedBin -and $actualBin -eq $expectedBin) { return $bin }
        Write-Log "Cached frida-server failed SHA-256 check; re-downloading." 'WARN'
        Remove-Item -LiteralPath $bin -Force -ErrorAction SilentlyContinue
        Remove-Item -LiteralPath $sidecar -Force -ErrorAction SilentlyContinue
    }

    $pinKey = "$Version-$Arch"
    if (-not $script:PinnedFridaServerSha256.ContainsKey($pinKey)) {
        throw "Refusing to download unpinned frida-server version '$Version' ($Arch). Pass -FridaServerPath or pin its official SHA-256."
    }
    $expectedXz = $script:PinnedFridaServerSha256[$pinKey]

    $xz = "$bin.xz"
    $url = "https://github.com/frida/frida/releases/download/$Version/$name.xz"
    Write-Log "Downloading $url" 'STEP'
    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
    Invoke-WebRequest -Uri $url -OutFile $xz -UseBasicParsing

    $actualXz = Get-FileSha256Lower $xz
    if ($actualXz -ne $expectedXz) {
        Remove-Item -LiteralPath $xz -Force -ErrorAction SilentlyContinue
        throw "SHA-256 mismatch for $name.xz (expected $expectedXz, got $actualXz)."
    }

    $py = @('python', 'py', 'python3') | Where-Object { Get-Command $_ -ErrorAction SilentlyContinue } | Select-Object -First 1
    if (-not $py) { throw "Need Python to unpack the .xz. Install Python or unpack '$xz' manually and pass -FridaServerPath." }
    $code = 'import lzma,shutil,sys; shutil.copyfileobj(lzma.open(sys.argv[1]), open(sys.argv[2], ''wb''))'
    $r = Invoke-Native $py @('-c', $code, $xz, $bin)
    if ($r.Code -ne 0 -or -not (Test-Path -LiteralPath $bin)) { throw "Unpacking failed: $($r.Text)" }
    Set-Content -LiteralPath $sidecar -Value (Get-FileSha256Lower $bin) -NoNewline
    Remove-Item -LiteralPath $xz -Force
    return $bin
}

function Get-RemotePid([string]$Serial, [string]$ProcName) {
    $q = ConvertTo-ShSingleQuoted $ProcName
    $r = Invoke-Root $Serial "pidof $q" -AllowFail
    $m = [regex]::Match($r.Text, '\d+')
    if ($m.Success) { return [int]$m.Value }
    return $null
}

function Start-FridaServer([string]$Serial, [string]$Abi) {
    foreach ($p in @('frida', 'frida-ps')) {
        if (-not (Get-Command $p -ErrorAction SilentlyContinue)) { throw "Missing command in PATH: $p" }
    }
    Ensure-Root $Serial
    $clientVer = (Invoke-Native 'frida' @('--version')).Text
    $deviceVer = (Invoke-Root $Serial "$RemoteServer --version" -AllowFail).Text
    $running = Get-RemotePid $Serial 'frida-server'

    if ($deviceVer -ne $clientVer) {
        if ($running) { Write-Log "Stopping frida-server $deviceVer (client is $clientVer)" 'WARN'; $null = Invoke-Root $Serial 'pkill frida-server' -AllowFail; Start-Sleep -Seconds 1; $running = $null }
        $bin = Get-FridaServerBinary $clientVer (Get-FridaArch $Abi)
        $null = Invoke-Adb $Serial @('push', $bin, $RemoteServer)
        $null = Invoke-Root $Serial "chmod 755 $RemoteServer"
        $deviceVer = (Invoke-Root $Serial "$RemoteServer --version" -AllowFail).Text
        if ($deviceVer -ne $clientVer) { Write-Log "frida-server is $deviceVer but client is $clientVer; attaching may fail." 'WARN' }
    }
    if (-not $running) {
        $null = Invoke-Root $Serial "nohup $RemoteServer >$RemoteDir/frida-server.log 2>&1 </dev/null &"
        for ($i = 0; $i -lt 10 -and -not $running; $i++) { Start-Sleep -Milliseconds 500; $running = Get-RemotePid $Serial 'frida-server' }
    }
    if (-not $running) {
        throw "frida-server failed to start: $((Invoke-Root $Serial "cat $RemoteDir/frida-server.log" -AllowFail).Text)"
    }
    Write-Log "frida-server $deviceVer running (PID $running)." 'OK'
    $null = Invoke-Adb $Serial @('forward', 'tcp:27042', 'tcp:27042') -AllowFail
    $script:FridaTargetArgs = @('-D', $Serial)
    $ps = $null
    for ($try = 0; $try -lt 2; $try++) {
        $ps = Invoke-Native 'frida-ps' @('-D', $Serial)
        if ($ps.Code -eq 0) { break }
        Start-Sleep -Seconds 1
    }
    if ($ps.Code -ne 0) {
        $ps = Invoke-Native 'frida-ps' @('-H', '127.0.0.1:27042')
        if ($ps.Code -eq 0) {
            $script:FridaTargetArgs = @('-H', '127.0.0.1:27042')
            Write-Log 'Frida USB transport unavailable; using ADB forward 127.0.0.1:27042.' 'OK'
        }
    }
    if ($ps.Code -eq 0) { $ps.Lines | Select-Object -First 5 | ForEach-Object { Write-Host "  $_" } }
    else { Write-Log "Frida connectivity check failed: $($ps.Text)" 'WARN' }
}

function Start-App([string]$Serial, [string]$Pkg) {
    Test-ValidPackageName $Pkg
    $procId = Get-AppPid $Serial $Pkg
    if ($procId) { return $procId }
    $null = Invoke-Adb $Serial @('shell', "monkey -p $Pkg -c android.intent.category.LAUNCHER 1") -AllowFail
    for ($i = 0; $i -lt 20 -and -not $procId; $i++) { Start-Sleep -Milliseconds 750; $procId = Get-AppPid $Serial $Pkg }
    return $procId
}
function Get-AppPid([string]$Serial, [string]$Pkg) {
    Test-ValidPackageName $Pkg
    $r = Invoke-Adb $Serial @('shell', "pidof $Pkg") -AllowFail
    $m = [regex]::Match($r.Text, '\d+')
    if ($m.Success) { return [int]$m.Value }
    return $null
}

function Resolve-AnalyzerExecutable {
    $candidates = @()
    if ($AnalyzerPath) { $candidates += $AnalyzerPath }
    $candidates += @(
        (Join-Path $PSScriptRoot 'target\release\android-dynamic-analyzer.exe'),
        (Join-Path $PSScriptRoot 'dist\android-dynamic-analyzer.exe'),
        (Join-Path $PSScriptRoot 'android-dynamic-analyzer.exe'),
        (Join-Path $PSScriptRoot 'target\debug\android-dynamic-analyzer.exe')
    )
    foreach ($c in $candidates) {
        if ($c -and (Test-Path -LiteralPath $c)) { return (Resolve-Path -LiteralPath $c).Path }
    }
    $inPath = Get-Command 'android-dynamic-analyzer.exe' -ErrorAction SilentlyContinue
    if ($inPath) { return $inPath.Source }
    return $null
}

# ----------------------------------------------------------------------------- main
try {
    foreach ($d in @($script:CacheDir, $script:BackupDir, $script:LogDir)) { New-Item -ItemType Directory -Force -Path $d | Out-Null }
    $script:LogFile = Join-Path $script:LogDir ('session-{0}.log' -f (Get-Date -Format 'yyyyMMdd-HHmmss'))
    if (-not (Get-Command 'adb' -ErrorAction SilentlyContinue)) { throw 'Missing command in PATH: adb' }
    $null = Invoke-Adb -Arguments @('start-server')
    $defaultObserve = Join-Path $PSScriptRoot 'observe.js'
    if ($ObserveScript.Count -eq 0 -and (Test-Path -LiteralPath $defaultObserve)) { $ObserveScript = @((Resolve-Path -LiteralPath $defaultObserve).Path) }

    # --- list all connected devices and choose target (install & test)
    $devices = @(Get-Devices)
    if ($devices.Count -eq 0) { throw 'No authorized Android devices or emulators connected via adb.' }

    $formatDevice = {
        param($d)
        $kind = if ($d.Emulator) { 'Emulator' } else { 'Physical' }
        "[$kind] $($d.Serial) | $($d.Model) | $($d.ABI)"
    }

    Write-Host "`nConnected Android devices ($($devices.Count)):" -ForegroundColor Cyan
    for ($i = 0; $i -lt $devices.Count; $i++) {
        Write-Host ('{0,4}. {1}' -f ($i + 1), (& $formatDevice $devices[$i]))
    }

    if ($Serial) {
        $target = $devices | Where-Object { $_.Serial -eq $Serial } | Select-Object -First 1
        if (-not $target) { throw "Device '$Serial' is not connected/authorized." }
    } elseif ($NonInteractive) {
        $candidates = if ($AllowPhysical) { $devices } else { @($devices | Where-Object Emulator) }
        if ($candidates.Count -eq 0) { throw 'No target devices found (use -AllowPhysical for non-emulator targets).' }
        $target = Choose-Item $candidates 'Target device (install & test)' $formatDevice
    } else {
        $target = Choose-Item $devices 'Select TARGET device (install & test)' $formatDevice
    }
    $serial = $target.Serial
    Write-Log "Target device: $serial ($($target.Model), $($target.ABI))" 'OK'

    # --- choose source device (optional fetch & install) + package
    $apks = @()
    $workingDir = $null
    $source = $null
    $others = @($devices | Where-Object { $_.Serial -ne $serial })

    if ($SourceSerial) {
        $source = $others | Where-Object { $_.Serial -eq $SourceSerial } | Select-Object -First 1
        if (-not $source) { throw "Source device '$SourceSerial' is not connected/authorized." }
    } elseif (-not $Package -and -not $NonInteractive -and $others.Count -gt 0) {
        $sourceChoices = @([pscustomobject]@{ IsTarget = $true; Device = $target; Label = "Use target device directly (app already installed on $serial)" })
        foreach ($o in $others) {
            $sourceChoices += [pscustomobject]@{ IsTarget = $false; Device = $o; Label = "Fetch APK from $(& $formatDevice $o) and install on $serial" }
        }
        $pickedSource = Choose-Item $sourceChoices 'Select SOURCE device (fetch app from)' { param($x) $x.Label }
        if (-not $pickedSource.IsTarget) { $source = $pickedSource.Device }
    }

    if ($source) {
        if (-not $Package) {
            $Package = Choose-Package $source.Serial
        }
        $srcInfo = Get-PackageInfo $source.Serial $Package
        $srcPaths = @(Get-ApkPaths $source.Serial $Package)
        if ($srcPaths.Count -eq 0) { throw "$Package is not installed on $($source.Serial)." }
        Write-Log "`nPackage: $Package | Version: $($srcInfo.Version) | ABI: $($srcInfo.Primary) | APK files: $($srcPaths.Count)"
        if (-not (Ask-YesNo "Pull ALL APK splits from $($source.Serial) and install on $($serial)?" $true)) { throw 'Transfer cancelled.' }
        $workingDir = Join-Path $script:BackupDir ('{0}-{1}' -f $Package, (Get-Date -Format 'yyyyMMdd-HHmmss'))
        $apks = @(Save-Apks $source.Serial $Package $workingDir)
        $apkAbis = @(Get-NativeAbis $apks)
        Write-Log "APK native ABIs: $($apkAbis -join ', ')"
        if ($apkAbis.Count -gt 0 -and $target.AbiList.Count -gt 0 -and -not ($apkAbis | Where-Object { $_ -in $target.AbiList })) {
            Write-Log "None of the APK ABIs match the target ($($target.AbiList -join ', ')); install will likely fail." 'WARN'
        }
        Write-Log 'Installing complete APK set...' 'STEP'
        Install-ApkSet $serial $Package $apks
        Write-Log 'Installation succeeded.' 'OK'
    } elseif (-not $Package) {
        $Package = Choose-Package $serial
    }

    if ($Package) { Test-ValidPackageName $Package }
    # --- inspect
    $paths = @(Get-ApkPaths $serial $Package)
    if ($paths.Count -eq 0) { throw "$Package is not installed on $serial." }
    $info = Get-PackageInfo $serial $Package
    if (-not $workingDir) { $workingDir = Join-Path $script:BackupDir ('{0}-{1}' -f $Package, (Get-Date -Format 'yyyyMMdd-HHmmss')) }
    Write-Log "`n=== Selected app ===" 'STEP'
    Write-Log ("Package: {0}`nVersion: {1}`nTarget ABI: {2}`nInstalled ABI: {3} / {4}`nNative lib dir: {5}`nAPK files: {6}" -f `
        $Package, $info.Version, $target.ABI, $info.Primary, $info.Secondary, $info.NativeDir, $paths.Count)

    if ($apks.Count -eq 0 -and (Ask-YesNo 'Pull installed APKs to this PC for inspection?')) {
        $apks = @(Save-Apks $serial $Package $workingDir)
    }
    if ($apks.Count -gt 0) {
        Write-Log "Native ABIs in APKs: $((Get-NativeAbis $apks) -join ', ')"
        if ("$($info.Primary)" -match '^arm' -and $target.ABI -match '^x86') {
            Write-Log 'ARM app on x86 target: native-bridge translation may be needed.' 'WARN'
            if (Ask-YesNo 'Offer optional native-library repair?') { Repair-NativeLibraries $serial $Package $apks $workingDir }
        }
    }

    # --- launch app & choose Frida binding mode
    if ($Mode -eq 'Menu') {
        if ($NonInteractive) { $Mode = 'Attach' }
        else {
            $choice = Choose-Item @(
                "Launch '$Package' on $serial & analyze dynamically (Attach - Manual Interaction)",
                "Spawn '$Package' from startup & analyze dynamically (Spawn - Manual Interaction)",
                'Start legacy frida-server only (for manual Frida CLI use)'
            ) 'Application launch & Frida binding' { param($x) $x }
            $Mode = switch -Wildcard ($choice) { 'Launch*' { 'Attach' } 'Spawn*' { 'Spawn' } default { 'ServerOnly' } }
        }
    }

    if ($Mode -eq 'ServerOnly' -or $LegacyFridaCli) {
        Start-FridaServer $serial $target.ABI
    }

    if ($Mode -ne 'ServerOnly') {
        $analyzerExe = if ($LegacyFridaCli) { $null } else { Resolve-AnalyzerExecutable }

        if ($analyzerExe) {
            $analyzerArgs = @(
                'analyze',
                '--serial', $serial,
                '--package', $Package,
                '--mode', $Mode.ToLowerInvariant(),
                '--output-dir', $OutputDir,
                '--cache-dir', (Join-Path $PSScriptRoot 'databases')
            )
            if ($Mode -eq 'Attach') {
                $appPid = Start-App $serial $Package
                if (-not $appPid) { throw 'App process not running; cannot attach (try -Mode Spawn).' }
                Write-Log "App PID: $appPid"
                $analyzerArgs += @('--pid', "$appPid")
            }
            if ($Offline) { $analyzerArgs += '--offline' }

            Write-Log "Launching Rust dynamic analyzer: $analyzerExe $($analyzerArgs -join ' ')" 'STEP'
            & $analyzerExe @analyzerArgs
            if ($LASTEXITCODE -ne 0) { throw "android-dynamic-analyzer.exe exited with code $LASTEXITCODE" }
        } else {
            if (-not $LegacyFridaCli) {
                throw "android-dynamic-analyzer.exe not found. Run .\build.ps1 first (or pass -LegacyFridaCli to use bare Frida CLI)."
            }
            if ($ObserveScript.Count -eq 0) { Write-Log 'No -ObserveScript given; opening a bare Frida REPL.' 'WARN' }
            $targetFlags = if ($script:FridaTargetArgs) { $script:FridaTargetArgs } else { @('-D', $serial) }
            $fridaArgs = @() + $targetFlags
            foreach ($s in $ObserveScript) { $fridaArgs += @('-l', (Resolve-Path -LiteralPath $s).Path) }
            $fridaArgs += @('-o', (Join-Path $script:LogDir ('frida-{0}-{1}.log' -f $Package, (Get-Date -Format 'yyyyMMdd-HHmmss'))))
            if ($Mode -eq 'Spawn') {
                $null = Invoke-Adb $serial @('shell', "am force-stop $Package") -AllowFail
                $fridaArgs += @('-f', $Package)
            } else {
                $appPid = Start-App $serial $Package
                if (-not $appPid) { throw 'App process not running; cannot attach (try -Mode Spawn).' }
                Write-Log "App PID: $appPid"
                $fridaArgs += @('-p', "$appPid")
            }
            Write-Log "frida $($fridaArgs -join ' ')" 'STEP'
            & frida @fridaArgs
        }
    }
    Write-Log "Finished. Session log: $script:LogFile" 'OK'
} catch {
    Write-Log "ERROR: $($_.Exception.Message)" 'ERROR'
    exit 1
}
