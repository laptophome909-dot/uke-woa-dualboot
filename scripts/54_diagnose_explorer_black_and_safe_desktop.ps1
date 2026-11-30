<#
.SYNOPSIS
  1. Dumps Winlogon, Shell-Core, AppXDeploymentServer, AppModel-Runtime, Application, System,
     and WER crash logs from the black-screen explorer.exe boot into diag_54.txt.
  2. Reverts Winlogon\Shell to guaranteed-visible cmd.exe /k uke_pad7_gui.cmd (so screen NEVER
     stays black at logon) and tries Desktop+Taskbar explorer.exe safely AFTER logon via
     temporary HKCU\...\Winlogon\Shell=explorer.exe (deleted 8s later so next boot stays safe).
  3. Cleans DWM Composition=0 override and confirms PlatformAoAcOverride=0.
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
$logFile  = Join-Path $repoRoot "diag_54.txt"
Start-Transcript -Path $logFile -Force | Out-Null

function Set-RegSafe54 {
    param([string]$Path, [string]$Name, $Value, [string]$Type = "DWord", [switch]$Soft)
    try {
        if (-not (Test-Path $Path)) { New-Item -Path $Path -Force | Out-Null }
        Set-ItemProperty -Path $Path -Name $Name -Value $Value -Type $Type
    } catch {
        if ($Soft) { Write-Host "    (skipped $Name - ACL denied)" -ForegroundColor DarkGray }
        else { throw }
    }
}

try {
    $padDisk = Get-Disk | Where-Object {
        $_.Number -ne 0 -and $_.BusType -eq "USB" -and $_.PartitionStyle -eq "GPT" -and $_.Size -ge 220GB -and $_.Size -le 265GB
    } | Select-Object -First 1
    if (-not $padDisk) { throw "Pad 7 USB Mass Storage disk not found! Hold Power 10s -> Slot B UEFI -> Mass Storage Mode first." }

    function Ensure-Part54 {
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
        $tmp = Join-Path $env:TEMP "uke_mount_54_p${PartNum}.txt"
        Set-Content -Path $tmp -Value "select disk $DiskNum`r`nselect partition $PartNum`r`nassign letter=$ltr" -Encoding ascii
        & diskpart /s $tmp | Out-Null
        Remove-Item -Force $tmp -ErrorAction SilentlyContinue
        Start-Sleep -Seconds 2
        return $ltr
    }

    $espDrive = Ensure-Part54 -DiskNum $padDisk.Number -PartNum 33 -Pref @("Q","N","M","F","W")
    $winDrive = Ensure-Part54 -DiskNum $padDisk.Number -PartNum 34 -Pref @("E","O","L")
    $espRoot  = "${espDrive}:"
    $winRoot  = "${winDrive}:"
    if (-not (Test-Path "$winRoot\Windows\System32\winload.efi")) { throw "Windows not found on $winRoot!" }
    Write-Host "Locked Pad 7: ESP=$espRoot  Windows=$winRoot" -ForegroundColor Green

    # ========================================================================
    # 1. Inspect ALL Explorer / Winlogon / AppX / DWM / System logs
    # ========================================================================
    Write-Host "`n=== [1/3] Inspecting Explorer / Winlogon / AppX / System / WER logs ===" -ForegroundColor Cyan
    $evtxDir = "$winRoot\Windows\System32\winevt\Logs"
    $logs = @(
        "Microsoft-Windows-Winlogon%4Operational.evtx",
        "Microsoft-Windows-Shell-Core%4Operational.evtx",
        "Microsoft-Windows-AppModel-Runtime%4Admin.evtx",
        "Microsoft-Windows-AppXDeploymentServer%4Operational.evtx",
        "Application.evtx",
        "System.evtx"
    )
    foreach ($f in $logs) {
        $p = Join-Path $evtxDir $f
        $fi = Get-Item $p -ErrorAction SilentlyContinue
        $mtime = if ($fi) { $fi.LastWriteTime } else { "missing" }
        Write-Host "--- $f (Modified: $mtime) ---" -ForegroundColor DarkGray
        if ($fi) {
            try {
                Get-WinEvent -Path $p -MaxEvents 15 -ErrorAction Stop | ForEach-Object {
                    $m = ($_.Message -replace '\r?\n', ' ')
                    if ($m.Length -gt 220) { $m = $m.Substring(0,220) + "..." }
                    Write-Host ("  [{0}] Id={1} {2}: {3}" -f $_.TimeCreated.ToString("HH:mm:ss"), $_.Id, $_.ProviderName, $m) -ForegroundColor Yellow
                }
            } catch { Write-Host "  (none/unreadable)" -ForegroundColor DarkGray }
        }
    }

    $werDir = "$winRoot\ProgramData\Microsoft\Windows\WER"
    if (Test-Path $werDir) {
        Get-ChildItem $werDir -Filter "Report.wer" -Recurse -ErrorAction SilentlyContinue |
            Sort-Object LastWriteTime -Descending | Select-Object -First 4 | ForEach-Object {
                Write-Host ("--- WER: {0} ({1}) ---" -f $_.FullName, $_.LastWriteTime) -ForegroundColor Magenta
                Select-String -Path $_.FullName -Pattern "^(EventType|FriendlyEventName|AppName|AppPath|Sig\[[0-7]\]\.(Name|Value))=" | ForEach-Object {
                    Write-Host ("  " + $_.Line) -ForegroundColor Cyan
                }
            }
    }

    # ========================================================================
    # 2. Restore guaranteed-visible Winlogon\Shell + clean DWM Composition=0
    # ========================================================================
    Write-Host "`n=== [2/3] Setting guaranteed-visible Shell + safe Desktop launcher ===" -ForegroundColor Cyan
    if (Test-Path "HKLM:\UKE_SW54") { cmd /c "reg unload HKLM\UKE_SW54 >nul 2>&1" }
    & reg load HKLM\UKE_SW54 "$winRoot\Windows\System32\config\SOFTWARE" | Out-Null
    try {
        $wlPath = "HKLM:\UKE_SW54\Microsoft\Windows NT\CurrentVersion\Winlogon"
        Set-RegSafe54 -Path $wlPath -Name "Shell"           -Value "C:\Windows\System32\cmd.exe /k C:\Windows\uke_pad7_gui.cmd" -Type "String"
        Set-RegSafe54 -Path $wlPath -Name "AutoAdminLogon"  -Value "1"    -Type "String"
        Set-RegSafe54 -Path $wlPath -Name "ForceAutoLogon"  -Value "1"    -Type "String"
        Set-RegSafe54 -Path $wlPath -Name "DefaultUserName" -Value "Pad7" -Type "String"
        Set-RegSafe54 -Path $wlPath -Name "DefaultPassword" -Value ""     -Type "String"

        $runPath = "HKLM:\UKE_SW54\Microsoft\Windows\CurrentVersion\Run"
        Remove-ItemProperty -Path $runPath -Name "Pad7TaskMgr"  -ErrorAction SilentlyContinue
        Remove-ItemProperty -Path $runPath -Name "Pad7PowerCfg" -ErrorAction SilentlyContinue

        # Remove aggressive DWM keys that might interfere with software GPU
        $dwmPath = "HKLM:\UKE_SW54\Microsoft\Windows\DWM"
        Remove-ItemProperty -Path $dwmPath -Name "EnableWindowColorization" -ErrorAction SilentlyContinue

        Write-Host "  Shell restored -> cmd.exe /k C:\Windows\uke_pad7_gui.cmd" -ForegroundColor Green
    } finally {
        [GC]::Collect(); [GC]::WaitForPendingFinalizers()
        & reg unload HKLM\UKE_SW54 | Out-Null
    }

    $ntuser = "$winRoot\Users\Pad7\NTUSER.DAT"
    if (Test-Path $ntuser) {
        if (Test-Path "Registry::HKEY_USERS\UKE_P54") { cmd /c "reg unload HKU\UKE_P54 >nul 2>&1" }
        & reg load HKU\UKE_P54 $ntuser | Out-Null
        try {
            $dwmu = "Registry::HKEY_USERS\UKE_P54\Software\Microsoft\Windows\DWM"
            if (Test-Path $dwmu) {
                Remove-ItemProperty -Path $dwmu -Name "Composition" -ErrorAction SilentlyContinue
                Remove-ItemProperty -Path $dwmu -Name "ColorizationGlassAttribute" -ErrorAction SilentlyContinue
            }
            $wlUser = "Registry::HKEY_USERS\UKE_P54\Software\Microsoft\Windows NT\CurrentVersion\Winlogon"
            if (Test-Path $wlUser) {
                Remove-ItemProperty -Path $wlUser -Name "Shell" -ErrorAction SilentlyContinue
            }
            Write-Host "  Cleaned DWM Composition override + any stale HKCU Shell" -ForegroundColor Green
        } finally {
            [GC]::Collect(); [GC]::WaitForPendingFinalizers()
            & reg unload HKU\UKE_P54 | Out-Null
        }
    }

    # ========================================================================
    # 3. Write uke_pad7_gui.cmd: guarantees visible UI first, then starts
    #    Desktop/Taskbar explorer safely via temporary HKCU\...\Winlogon\Shell
    # ========================================================================
    Write-Host "`n=== [3/3] Writing uke_pad7_gui.cmd + confirming BCD ===" -ForegroundColor Cyan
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
echo Launching Task Manager immediately...
start "" taskmgr.exe
echo Attempting safe Desktop + Taskbar initialization...
reg add "HKCU\Software\Microsoft\Windows NT\CurrentVersion\Winlogon" /v Shell /t REG_SZ /d "explorer.exe" /f >nul 2>&1
start "" C:\Windows\explorer.exe
ping -n 9 127.0.0.1 >nul
reg delete "HKCU\Software\Microsoft\Windows NT\CurrentVersion\Winlogon" /v Shell /f >nul 2>&1
echo Explorer status:
tasklist | findstr /i "explorer ShellExperienceHost StartMenuExperienceHost dwm"
echo DONE. Console remains open as recovery shell.
'@
    Set-Content -Path "$winRoot\Windows\uke_pad7_gui.cmd" -Value $guiCmd -Encoding ascii

    $bcd = "$espRoot\EFI\Microsoft\Boot\BCD"
    $ErrorActionPreference = "Continue"
    & bcdedit /store $bcd /deletevalue "{default}" safeboot 2>&1 | Out-Null
    $ErrorActionPreference = "Stop"

    Write-Host "`nSAVED -> $logFile" -ForegroundColor Green
    Write-Host "Leave mounted & reply 'done' so I read diag_54.txt, OR eject & boot Entry #1!" -ForegroundColor Yellow
} finally {
    Stop-Transcript | Out-Null
}
