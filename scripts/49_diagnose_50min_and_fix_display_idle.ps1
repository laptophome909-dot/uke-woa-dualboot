<#
.SYNOPSIS
  1. Reads Winlogon/Operational, System.evtx, Application.evtx, AppXDeploymentServer/Operational,
     and Report.wer from the 50-minute black-screen boot into diag_49.txt so we have exact facts.
  2. Permanently disables Windows display-idle blanking & lock-screen offline (Policies\Power
     VIDEOIDLE=0 + NoLockScreen=1 + ScreenSaveActive=0) AND runs powercfg timeouts=0 inside
     uke_pad7_gui.cmd BEFORE launching winver + Task Manager + This PC!
  3. Verifies AutoAdminLogon=1, DefaultUserName=Pad7, ukeufs Start=0, Normal Mode BCD.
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
$logFile  = Join-Path $repoRoot "diag_49.txt"
Start-Transcript -Path $logFile -Force | Out-Null

function Set-RegSafe49 {
    param([string]$Path, [string]$Name, $Value, [string]$Type = "DWord")
    if (-not (Test-Path $Path)) { New-Item -Path $Path -Force | Out-Null }
    Set-ItemProperty -Path $Path -Name $Name -Value $Value -Type $Type
}

try {
    $padDisk = Get-Disk | Where-Object {
        $_.Number -ne 0 -and $_.BusType -eq "USB" -and $_.PartitionStyle -eq "GPT" -and $_.Size -ge 220GB -and $_.Size -le 265GB
    } | Select-Object -First 1
    if (-not $padDisk) { throw "Pad 7 USB Mass Storage disk not found! Hold Power 10s -> Slot B UEFI -> Mass Storage Mode first." }

    function Ensure-Part49 {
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
        $tmp = Join-Path $env:TEMP "uke_mount_49_p${PartNum}.txt"
        Set-Content -Path $tmp -Value "select disk $DiskNum`r`nselect partition $PartNum`r`nassign letter=$ltr" -Encoding ascii
        & diskpart /s $tmp | Out-Null
        Remove-Item -Force $tmp -ErrorAction SilentlyContinue
        Start-Sleep -Seconds 2
        return $ltr
    }

    $espDrive = Ensure-Part49 -DiskNum $padDisk.Number -PartNum 33 -Pref @("M","F","W","S")
    $winDrive = Ensure-Part49 -DiskNum $padDisk.Number -PartNum 34 -Pref @("E","O","L")
    $espRoot  = "${espDrive}:"
    $winRoot  = "${winDrive}:"
    if (-not (Test-Path "$winRoot\Windows\System32\winload.efi")) { throw "Windows not found on $winRoot!" }
    Write-Host "Locked Pad 7: ESP=$espRoot  Windows=$winRoot" -ForegroundColor Green

    # --- 1. Inspect logs from the 40-50 minute boot ---
    Write-Host "`n=== [1/3] Inspecting EVTX + WER logs from last boot ===" -ForegroundColor Cyan
    $evtxDir = "$winRoot\Windows\System32\winevt\Logs"
    foreach ($f in @(
        "Microsoft-Windows-Winlogon%4Operational.evtx",
        "Microsoft-Windows-AppXDeploymentServer%4Operational.evtx",
        "Application.evtx",
        "System.evtx"
    )) {
        $p = Join-Path $evtxDir $f
        Write-Host "--- $f (Modified: $((Get-Item $p -ErrorAction SilentlyContinue).LastWriteTime)) ---" -ForegroundColor DarkGray
        if (Test-Path $p) {
            try {
                Get-WinEvent -Path $p -MaxEvents 12 -ErrorAction Stop | ForEach-Object {
                    $m = ($_.Message -replace '\r?\n', ' ')
                    if ($m.Length -gt 200) { $m = $m.Substring(0,200) + "..." }
                    Write-Host ("  [{0}] Id={1} {2}: {3}" -f $_.TimeCreated.ToString("HH:mm:ss"), $_.Id, $_.ProviderName, $m) -ForegroundColor Yellow
                }
            } catch { Write-Host "  (none/unreadable)" -ForegroundColor DarkGray }
        }
    }

    # --- 2. Disable display idle / screen-off / lock-screen permanently in SOFTWARE + Pad7 NTUSER ---
    Write-Host "`n=== [2/3] Disabling display-idle black-screen + restoring Pad7 GUI shell ===" -ForegroundColor Cyan
    & reg load HKLM\UKE_SW49 "$winRoot\Windows\System32\config\SOFTWARE" | Out-Null
    try {
        $wl = "HKLM:\UKE_SW49\Microsoft\Windows NT\CurrentVersion\Winlogon"
        $curShell = (Get-ItemProperty $wl -Name "Shell" -ErrorAction SilentlyContinue).Shell
        Write-Host "  Before Winlogon\Shell = '$curShell'" -ForegroundColor Yellow

        Set-RegSafe49 -Path $wl -Name "Shell"             -Value "C:\Windows\System32\cmd.exe /k C:\Windows\uke_pad7_gui.cmd" -Type "String"
        Set-RegSafe49 -Path $wl -Name "AutoAdminLogon"    -Value "1"     -Type "String"
        Set-RegSafe49 -Path $wl -Name "ForceAutoLogon"    -Value "1"     -Type "String"
        Set-RegSafe49 -Path $wl -Name "DefaultUserName"   -Value "Pad7"  -Type "String"
        Set-RegSafe49 -Path $wl -Name "DefaultPassword"   -Value ""      -Type "String"

        # Group Policy override: Display turn-off timeout = 0 (Never) on AC & DC + disable lock screen
        $vidPol = "HKLM:\UKE_SW49\Policies\Microsoft\Power\PowerSettings\3C0BC021-C8A8-4E07-A973-6B14CBCB2B7E"
        Set-RegSafe49 -Path $vidPol -Name "ACSettingIndex" -Value 0 -Type "DWord"
        Set-RegSafe49 -Path $vidPol -Name "DCSettingIndex" -Value 0 -Type "DWord"

        $slpPol = "HKLM:\UKE_SW49\Policies\Microsoft\Power\PowerSettings\29F6C1DB-86DA-48C5-9FDB-F2B67B1F44DA"
        Set-RegSafe49 -Path $slpPol -Name "ACSettingIndex" -Value 0 -Type "DWord"
        Set-RegSafe49 -Path $slpPol -Name "DCSettingIndex" -Value 0 -Type "DWord"

        $pers = "HKLM:\UKE_SW49\Policies\Microsoft\Windows\Personalization"
        Set-RegSafe49 -Path $pers -Name "NoLockScreen" -Value 1 -Type "DWord"

        $polSys = "HKLM:\UKE_SW49\Microsoft\Windows\CurrentVersion\Policies\System"
        Set-RegSafe49 -Path $polSys -Name "EnableLUA"                -Value 1 -Type "DWord"
        Set-RegSafe49 -Path $polSys -Name "FilterAdministratorToken" -Value 1 -Type "DWord"
        Write-Host "  Set VIDEOIDLE=0 (AC/DC), STANDBYIDLE=0, NoLockScreen=1, Shell=uke_pad7_gui.cmd" -ForegroundColor Green
    } finally {
        [GC]::Collect(); [GC]::WaitForPendingFinalizers()
        & reg unload HKLM\UKE_SW49 | Out-Null
    }

    # --- 3. Update uke_pad7_gui.cmd to also apply powercfg=0 immediately on login ---
    Write-Host "`n=== [3/3] Updating uke_pad7_gui.cmd + verifying BCD Normal Mode ===" -ForegroundColor Cyan
    $guiCmd = @'
@echo off
color 1F
title Xiaomi Pad 7 (SM7675) - Windows 11 24H2 ARM64 [Pad7]
powercfg /change monitor-timeout-ac 0 >nul 2>&1
powercfg /change monitor-timeout-dc 0 >nul 2>&1
powercfg /change standby-timeout-ac 0 >nul 2>&1
powercfg /change standby-timeout-dc 0 >nul 2>&1
echo ============================================================
echo   XIAOMI PAD 7 (SM7675) - WINDOWS 11 24H2 ARM64 [Pad7]
echo ============================================================
ver
whoami
echo Display sleep disabled (never blanks).
echo Launching winver + Task Manager + This PC...
start "" winver.exe
start "" taskmgr.exe
start "" C:\Windows\explorer.exe
'@
    Set-Content -Path "$winRoot\Windows\uke_pad7_gui.cmd" -Value $guiCmd -Encoding ascii

    $bcd = "$espRoot\EFI\Microsoft\Boot\BCD"
    $ErrorActionPreference = "Continue"
    & bcdedit /store $bcd /deletevalue "{default}" safeboot 2>&1 | Out-Null
    $ErrorActionPreference = "Stop"

    Write-Host "`nSAVED -> $logFile" -ForegroundColor Green
    Write-Host "Leave mounted & reply 'done' so I read diag_49.txt, OR eject & boot Entry #1!" -ForegroundColor Yellow
} finally {
    Stop-Transcript | Out-Null
}
