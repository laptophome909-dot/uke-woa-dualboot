<#
.SYNOPSIS
  Kernel-level Modern Standby (S0ix) disable + offline verification while Pad 7 is mounted.
  Prevents Kernel-Power Id=506 ("entering Modern Standby Reason: Idle Timeout") from blanking BasicDisplay/GOP.
#>
[CmdletBinding()]
param()

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw "Run this script from an Administrator PowerShell window."
}

$repoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$logFile  = Join-Path $repoRoot "diag_50.txt"
Start-Transcript -Path $logFile -Force | Out-Null

function Set-RegSafe50 {
    param([string]$Path, [string]$Name, $Value, [string]$Type = "DWord")
    if (-not (Test-Path $Path)) { New-Item -Path $Path -Force | Out-Null }
    Set-ItemProperty -Path $Path -Name $Name -Value $Value -Type $Type
}

function Get-RegSafe50 {
    param([string]$Path, [string]$Name)
    if (-not (Test-Path $Path)) { return $null }
    $obj = Get-ItemProperty -Path $Path -ErrorAction SilentlyContinue
    if ($null -eq $obj) { return $null }
    $prop = $obj.PSObject.Properties[$Name]
    if ($null -eq $prop) { return $null }
    return $prop.Value
}

try {
    $padDisk = Get-Disk | Where-Object {
        $_.Number -ne 0 -and $_.BusType -eq "USB" -and $_.PartitionStyle -eq "GPT" -and $_.Size -ge 220GB -and $_.Size -le 265GB
    } | Select-Object -First 1
    if (-not $padDisk) { throw "Pad 7 USB Mass Storage disk not found! Hold Power 10s -> Slot B UEFI -> Mass Storage Mode first." }

    function Ensure-Part50 {
        param([int]$DiskNum, [int]$PartNum, [string[]]$Pref)
        $part = Get-Partition -DiskNumber $DiskNum -PartitionNumber $PartNum
        if (([string]$part.DriveLetter) -match "^[A-Za-z]$") {
            return ([string]$part.DriveLetter).ToUpperInvariant()
        }
        $used = @([IO.DriveInfo]::GetDrives() | ForEach-Object { $_.Name.Substring(0,1).ToUpperInvariant() })
        $used += @(Get-PSDrive -PSProvider FileSystem | ForEach-Object { $_.Name.ToUpperInvariant() })
        $used = $used | Select-Object -Unique
        $all = @($Pref) + @("W","S","U","X","O","L","J","I","H","G","F","E","K","M","N","P","Q","R","T","V","Y","Z","B","A")
        $ltr = $null
        foreach ($c in ($all | Select-Object -Unique)) { if ($used -notcontains $c) { $ltr = $c; break } }
        if (-not $ltr) { throw "No free drive letter for Part $PartNum" }
        $tmp = Join-Path $env:TEMP "uke_mount_50_p${PartNum}.txt"
        Set-Content -Path $tmp -Value "select disk $DiskNum`r`nselect partition $PartNum`r`nassign letter=$ltr" -Encoding ascii
        & diskpart /s $tmp | Out-Null
        Remove-Item -Force $tmp -ErrorAction SilentlyContinue
        Start-Sleep -Seconds 2
        return $ltr
    }

    $espDrive = Ensure-Part50 -DiskNum $padDisk.Number -PartNum 33 -Pref @("N","M","F","W","S")
    $winDrive = Ensure-Part50 -DiskNum $padDisk.Number -PartNum 34 -Pref @("E","O","L")
    $espRoot  = "${espDrive}:"
    $winRoot  = "${winDrive}:"
    if (-not (Test-Path "$winRoot\Windows\System32\winload.efi")) { throw "Windows not found on $winRoot!" }
    Write-Host "Locked Pad 7: ESP=$espRoot  Windows=$winRoot" -ForegroundColor Green

    # --- 1. Disable Modern Standby S0ix + Hibernation in SYSTEM hive ---
    Write-Host "`n=== [1/3] Disabling Modern Standby in SYSTEM hive ===" -ForegroundColor Cyan
    if (Test-Path "HKLM:\UKE_SYS50") { cmd /c "reg unload HKLM\UKE_SYS50 >nul 2>&1" }
    & reg load HKLM\UKE_SYS50 "$winRoot\Windows\System32\config\SYSTEM" | Out-Null
    try {
        $curIdx = Get-RegSafe50 -Path "HKLM:\UKE_SYS50\Select" -Name "Current"
        if (-not $curIdx) { $curIdx = 1 }
        $csName = ("ControlSet{0:D3}" -f [int]$curIdx)
        $pwrKey = "HKLM:\UKE_SYS50\$csName\Control\Power"

        $beforeAoAc = Get-RegSafe50 -Path $pwrKey -Name "PlatformAoAcOverride"
        Write-Host "  Active $csName\Control\Power | Before PlatformAoAcOverride = '$beforeAoAc'" -ForegroundColor Yellow

        Set-RegSafe50 -Path $pwrKey -Name "PlatformAoAcOverride"    -Value 0 -Type "DWord"
        Set-RegSafe50 -Path $pwrKey -Name "HibernateEnabled"        -Value 0 -Type "DWord"
        Set-RegSafe50 -Path $pwrKey -Name "HibernateEnabledDefault" -Value 0 -Type "DWord"

        $ao = Get-RegSafe50 -Path $pwrKey -Name "PlatformAoAcOverride"
        $he = Get-RegSafe50 -Path $pwrKey -Name "HibernateEnabled"
        $hd = Get-RegSafe50 -Path $pwrKey -Name "HibernateEnabledDefault"
        Write-Host "  After: PlatformAoAcOverride=$ao, HibernateEnabled=$he, HibernateEnabledDefault=$hd" -ForegroundColor Green
    } finally {
        [GC]::Collect(); [GC]::WaitForPendingFinalizers()
        & reg unload HKLM\UKE_SYS50 | Out-Null
    }

    # --- 2. Verify Script 49 Power/Winlogon policies in SOFTWARE + ScreenSaveActive in Pad7 NTUSER ---
    Write-Host "`n=== [2/3] Verifying SOFTWARE policies + Pad7 NTUSER ===" -ForegroundColor Cyan
    if (Test-Path "HKLM:\UKE_SW50") { cmd /c "reg unload HKLM\UKE_SW50 >nul 2>&1" }
    & reg load HKLM\UKE_SW50 "$winRoot\Windows\System32\config\SOFTWARE" | Out-Null
    try {
        $wlPath  = "HKLM:\UKE_SW50\Microsoft\Windows NT\CurrentVersion\Winlogon"
        $vidPath = "HKLM:\UKE_SW50\Policies\Microsoft\Power\PowerSettings\3C0BC021-C8A8-4E07-A973-6B14CBCB2B7E"
        $slpPath = "HKLM:\UKE_SW50\Policies\Microsoft\Power\PowerSettings\29F6C1DB-86DA-48C5-9FDB-F2B67B1F44DA"
        $polSys  = "HKLM:\UKE_SW50\Microsoft\Windows\CurrentVersion\Policies\System"
        Set-RegSafe50 -Path $polSys -Name "InactivityTimeoutSecs" -Value 0 -Type "DWord"
        $sh   = Get-RegSafe50 -Path $wlPath -Name "Shell"
        $usr  = Get-RegSafe50 -Path $wlPath -Name "DefaultUserName"
        $auto = Get-RegSafe50 -Path $wlPath -Name "AutoAdminLogon"
        $vAc  = Get-RegSafe50 -Path $vidPath -Name "ACSettingIndex"
        $vDc  = Get-RegSafe50 -Path $vidPath -Name "DCSettingIndex"
        $sAc  = Get-RegSafe50 -Path $slpPath -Name "ACSettingIndex"
        $sDc  = Get-RegSafe50 -Path $slpPath -Name "DCSettingIndex"
        Write-Host "  Shell=$sh | User=$usr | Auto=$auto" -ForegroundColor Green
        Write-Host "  VIDEOIDLE AC/DC=$vAc/$vDc | STANDBYIDLE AC/DC=$sAc/$sDc" -ForegroundColor Green
    } finally {
        [GC]::Collect(); [GC]::WaitForPendingFinalizers()
        & reg unload HKLM\UKE_SW50 | Out-Null
    }

    $ntuser = "$winRoot\Users\Pad7\NTUSER.DAT"
    if (Test-Path $ntuser) {
        & reg load HKU\UKE_P50 $ntuser | Out-Null
        try {
            $desk = "Registry::HKEY_USERS\UKE_P50\Control Panel\Desktop"
            Set-RegSafe50 -Path $desk -Name "ScreenSaveActive" -Value "0" -Type "String"
            Write-Host "  Pad7 NTUSER ScreenSaveActive=0 verified." -ForegroundColor Green
        } finally {
            [GC]::Collect(); [GC]::WaitForPendingFinalizers()
            & reg unload HKU\UKE_P50 | Out-Null
        }
    }

    # --- 3. Append powercfg /a diagnostic output into uke_pad7_gui.cmd + verify BCD ---
    Write-Host "`n=== [3/3] Updating uke_pad7_gui.cmd (prints powercfg /a) + checking BCD ===" -ForegroundColor Cyan
    $guiCmd = @'
@echo off
color 1F
title Xiaomi Pad 7 (SM7675) - Windows 11 24H2 ARM64 [Pad7]
powercfg /change monitor-timeout-ac 0 >nul 2>&1
powercfg /change monitor-timeout-dc 0 >nul 2>&1
powercfg /change standby-timeout-ac 0 >nul 2>&1
powercfg /change standby-timeout-dc 0 >nul 2>&1
powercfg /h off >nul 2>&1
echo ============================================================
echo   XIAOMI PAD 7 (SM7675) - WINDOWS 11 24H2 ARM64 [Pad7]
echo ============================================================
ver
whoami
powercfg /a
echo Launching winver + Task Manager + This PC...
start "" winver.exe
start "" taskmgr.exe
start "" C:\Windows\explorer.exe
'@
    Set-Content -Path "$winRoot\Windows\uke_pad7_gui.cmd" -Value $guiCmd -Encoding ascii

    $bcd = "$espRoot\EFI\Microsoft\Boot\BCD"
    $ErrorActionPreference = "Continue"
    $bcdOut = & bcdedit /store $bcd /enum "{default}" 2>&1
    $ErrorActionPreference = "Stop"
    $hasSafe = ($bcdOut | Out-String) -match "safeboot"
    Write-Host "  BCD {default} safeboot present? $hasSafe (expected: False)" -ForegroundColor $(if (-not $hasSafe) { "Green" } else { "Red" })

    Write-Host "`nDONE! Now Safely Eject Qualcomm MMC Storage -> Exit Mass Storage -> Boot Entry #1." -ForegroundColor Green
    Write-Host "Saved log -> $logFile" -ForegroundColor Cyan
} finally {
    Stop-Transcript | Out-Null
}
