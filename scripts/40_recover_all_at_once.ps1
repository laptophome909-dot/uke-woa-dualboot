<#
.SYNOPSIS
  All-in-One Recovery & Deployment for Xiaomi Pad 7 (uke / SM7675) Windows 11 24H2 ARM64 Dual-Boot.
  Safely recovers after an accidental format of Partition 34 (Windows), Partition 33 (ESP), or boot_b
  while keeping Android boot_a and Partition 32 (userdata) 100% untouched!

  Handles:
    0. Cleans phantom Windows DOS drive symlinks on host PC (G:, H:, I:, J:, etc.) & stops stale DISM.
    1. Auto-detects Pad 7 in ADB, Fastboot (flashes dist-v5-ufs to boot_b if -FlashBootB, switches
       active slot -> b, and waits for UEFI Mass Storage Mode), or UEFI Mass Storage Mode directly.
    2. Verifies GPT layout safely (refuses Disk 0, protects Part 32 userdata). Formats ESP FAT32 ONLY
       if its filesystem is missing/non-FAT32; quick-formats ONLY Part 34 NTFS.
    3. Applies clean Win11 24H2 ARM64 (Index 1), injects ONLY signed ukeufs v9 + uke-test.cer +
       Start=0 + SafeBoot\Minimal\ukeufs, stages complete specialize + oobeSystem unattend.xml,
       and bakes in ALL verified registry/service fixes before first boot.
    4. Builds/syncs clean dual-entry UEFI BCD (Entry #1 = Windows 11, Entry #2 = WinPE RAMDISK with
       ukeufs v9 pre-injected) and displays final verification summary.
#>
[CmdletBinding()]
param(
    [switch]$FlashBootB,
    [ValidateSet("UFS-MSD-KEP5-DEBUG", "UFS-MSD-KEP5-RELEASE")]
    [string]$UefiVariant = "UFS-MSD-KEP5-DEBUG",
    [switch]$RebuildEsp,
    [string]$IsoPath    = "C:\Users\Deepa\Downloads\Win11_24H2_English_Arm64.iso",
    [string]$DriversDir = "C:\Users\Deepa\.gemini\antigravity\scratch\uke-woa-dualboot\dist-drivers",
    [string]$UserName   = "Pad7"
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw "Run this script from an Administrator PowerShell window."
}

$repoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$logFile  = Join-Path $repoRoot "recovery_40_log.txt"
Start-Transcript -Path $logFile -Force | Out-Null

function Set-RegValueSafe {
    param([string]$Path, [string]$Name, $Value, [string]$Type = "DWord")
    if (-not (Test-Path $Path)) { New-Item -Path $Path -Force | Out-Null }
    Set-ItemProperty -Path $Path -Name $Name -Value $Value -Type $Type
}

function Remove-PhantomDriveLetters {
    if (-not ("UkeDosClean40" -as [type])) {
        Add-Type -TypeDefinition @"
using System;
using System.Runtime.InteropServices;
using System.Text;
public static class UkeDosClean40 {
    [DllImport("kernel32.dll", CharSet = CharSet.Auto, SetLastError = true)]
    public static extern bool DefineDosDevice(uint dwFlags, string lpDeviceName, string lpTargetPath);
    [DllImport("kernel32.dll", CharSet = CharSet.Auto)]
    public static extern uint QueryDosDevice(string lpDeviceName, StringBuilder lpTargetPath, int ucchMax);
    [DllImport("shell32.dll")]
    public static extern void SHChangeNotify(int wEventId, uint uFlags, IntPtr dwItem1, IntPtr dwItem2);
}
"@
    }
    $removed = @()
    foreach ($drv in [IO.DriveInfo]::GetDrives()) {
        $ltr = $drv.Name.Substring(0, 1).ToUpperInvariant()
        if ($ltr -in @("C", "D")) { continue }
        if ($drv.IsReady) { continue }
        $sb = New-Object System.Text.StringBuilder 512
        $ret = [UkeDosClean40]::QueryDosDevice("${ltr}:", $sb, 512)
        $tgt = $sb.ToString()
        if ($ret -gt 0 -and $tgt -match "^\\Device\\HarddiskVolume\d+$") {
            $ok = [UkeDosClean40]::DefineDosDevice(14, "${ltr}:", $tgt)
            if (-not $ok) { $ok = [UkeDosClean40]::DefineDosDevice(6, "${ltr}:", $tgt) }
            if ($ok) { $removed += $ltr }
        }
    }
    if ($removed.Count -gt 0) {
        & mountvol /R | Out-Null
        [UkeDosClean40]::SHChangeNotify(0x08000000, 0, [IntPtr]::Zero, [IntPtr]::Zero)
        Write-Host ("Cleaned {0} phantom drive letters: {1}" -f $removed.Count, ($removed -join ", ")) -ForegroundColor Green
    }
}

function Find-PadDisk {
    return (Get-Disk | Where-Object {
        $_.Number -ne 0 -and $_.BusType -eq "USB" -and $_.PartitionStyle -eq "GPT" -and $_.Size -ge 220GB -and $_.Size -le 265GB
    } | Select-Object -First 1)
}

function Get-FreeDriveLetter {
    param([string[]]$Preferred)
    $used = @([IO.DriveInfo]::GetDrives() | ForEach-Object { $_.Name.Substring(0,1).ToUpperInvariant() })
    $used += @(Get-PSDrive -PSProvider FileSystem | ForEach-Object { $_.Name.ToUpperInvariant() })
    $used = $used | Select-Object -Unique
    foreach ($c in $Preferred) { if ($used -notcontains $c) { return $c } }
    foreach ($c in @("E","W","S","U","X","O","L","J","I","H","G","F","K","M","N","P","Q","R","T","V","Y","Z")) {
        if ($used -notcontains $c) { return $c }
    }
    throw "No free drive letter available on host Windows."
}

function Ensure-PartitionMounted {
    param([int]$DiskNum, [int]$PartNum, [string[]]$Preferred)
    $part = Get-Partition -DiskNumber $DiskNum -PartitionNumber $PartNum
    if (([string]$part.DriveLetter) -match "^[A-Za-z]$") {
        return ([string]$part.DriveLetter).ToUpperInvariant()
    }
    $ltr = Get-FreeDriveLetter -Preferred $Preferred
    $tmp = Join-Path $env:TEMP "uke_mount_40_p${PartNum}.txt"
    Set-Content -Path $tmp -Value "select disk $DiskNum`r`nselect partition $PartNum`r`nassign letter=$ltr" -Encoding ascii
    & diskpart /s $tmp | Out-Null
    Remove-Item -Force $tmp -ErrorAction SilentlyContinue
    Start-Sleep -Seconds 2
    return $ltr
}

function Install-UkeUfsOffline {
    param(
        [string]$TargetRoot,
        [string]$CertPath,
        [string]$SysPath,
        [string]$HivePrefix,
        [bool]$IsFullWindows
    )
    $x509  = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2($CertPath)
    $thumb = $x509.Thumbprint.ToUpperInvariant()
    $der   = $x509.RawData
    $ms    = New-Object IO.MemoryStream
    $bw    = New-Object IO.BinaryWriter($ms)
    $bw.Write([uint32]0x00000020)
    $bw.Write([uint32]0x00000001)
    $bw.Write([uint32]$der.Length)
    $bw.Write($der)
    $bw.Flush()
    $certBlob = $ms.ToArray()
    $bw.Dispose(); $ms.Dispose()

    $swHive  = Join-Path $TargetRoot "Windows\System32\config\SOFTWARE"
    $sysHive = Join-Path $TargetRoot "Windows\System32\config\SYSTEM"

    & reg load "HKLM\${HivePrefix}_SW" $swHive | Out-Null
    try {
        foreach ($store in @("Root", "TrustedPublisher")) {
            Set-RegValueSafe -Path "HKLM:\${HivePrefix}_SW\Microsoft\SystemCertificates\$store\Certificates\$thumb" -Name "Blob" -Value ([byte[]]$certBlob) -Type "Binary"
        }
        if ($IsFullWindows) {
            Set-RegValueSafe -Path "HKLM:\${HivePrefix}_SW\Microsoft\Windows\CurrentVersion\OOBE" -Name "BypassNRO" -Value 1 -Type "DWord"
            Set-RegValueSafe -Path "HKLM:\${HivePrefix}_SW\Microsoft\Windows\CurrentVersion\Policies\System" -Name "VerboseStatus" -Value 1 -Type "DWord"
            Set-RegValueSafe -Path "HKLM:\${HivePrefix}_SW\Microsoft\Windows\CurrentVersion\Policies\System" -Name "EnableFirstLogonAnimation" -Value 0 -Type "DWord"
            Set-RegValueSafe -Path "HKLM:\${HivePrefix}_SW\Microsoft\Windows\CurrentVersion\Policies\System" -Name "FilterAdministratorToken" -Value 1 -Type "DWord"
            Set-RegValueSafe -Path "HKLM:\${HivePrefix}_SW\Policies\Microsoft\Windows\System" -Name "SyncForegroundPolicy" -Value 0 -Type "DWord"
            Set-RegValueSafe -Path "HKLM:\${HivePrefix}_SW\Policies\Microsoft\Windows\System" -Name "WaitForNetwork" -Value 0 -Type "DWord"
            Set-RegValueSafe -Path "HKLM:\${HivePrefix}_SW\Policies\Microsoft\Windows\System" -Name "GpNetworkStartTimeoutPolicyValue" -Value 1 -Type "DWord"
            Set-RegValueSafe -Path "HKLM:\${HivePrefix}_SW\Policies\Microsoft\Windows\System" -Name "DisableBkGndGroupPolicy" -Value 1 -Type "DWord"
            Set-RegValueSafe -Path "HKLM:\${HivePrefix}_SW\Policies\Microsoft\Windows\CloudContent" -Name "DisableWindowsConsumerFeatures" -Value 1 -Type "DWord"
            Set-RegValueSafe -Path "HKLM:\${HivePrefix}_SW\Policies\Microsoft\Windows\CloudContent" -Name "DisableSoftLanding" -Value 1 -Type "DWord"
            Set-RegValueSafe -Path "HKLM:\${HivePrefix}_SW\Microsoft\Windows\CurrentVersion\Explorer" -Name "AppReadinessPreShellTimeoutMs" -Value 5000 -Type "DWord"
            Set-RegValueSafe -Path "HKLM:\${HivePrefix}_SW\Microsoft\Windows\CurrentVersion\Explorer" -Name "AppReadinessGlobalTimeoutMs" -Value 5000 -Type "DWord"
        }
    } finally {
        [GC]::Collect(); [GC]::WaitForPendingFinalizers()
        & reg unload "HKLM\${HivePrefix}_SW" | Out-Null
    }

    $dstSys = Join-Path $TargetRoot "Windows\System32\drivers\ukeufs.sys"
    if (Test-Path $dstSys) {
        & takeown /f $dstSys 2>&1 | Out-Null
        & icacls $dstSys /grant "Administrators:F" 2>&1 | Out-Null
    }
    Copy-Item -Path $SysPath -Destination $dstSys -Force

    & reg load "HKLM\${HivePrefix}_SYS" $sysHive | Out-Null
    try {
        $cs  = "HKLM:\${HivePrefix}_SYS\ControlSet001"
        $svc = "$cs\Services\ukeufs"
        Set-RegValueSafe -Path $svc -Name "Type" -Value 1 -Type "DWord"
        Set-RegValueSafe -Path $svc -Name "Start" -Value 0 -Type "DWord"
        Set-RegValueSafe -Path $svc -Name "ErrorControl" -Value 1 -Type "DWord"
        Set-RegValueSafe -Path $svc -Name "Group" -Value "SCSI miniport" -Type "String"
        Set-RegValueSafe -Path $svc -Name "ImagePath" -Value "\SystemRoot\System32\drivers\ukeufs.sys" -Type "ExpandString"
        Set-RegValueSafe -Path $svc -Name "BootFlags" -Value 1 -Type "DWord"
        Set-RegValueSafe -Path "$svc\Parameters" -Name "BusType" -Value 0x13 -Type "DWord"
        Set-RegValueSafe -Path "$svc\Parameters" -Name "IoTimeoutValue" -Value 30 -Type "DWord"
        foreach ($bus in @("0","1","5","15","17")) {
            Set-RegValueSafe -Path "$svc\Parameters\PnpInterface" -Name $bus -Value 1 -Type "DWord"
        }
        Set-RegValueSafe -Path "$cs\Control\SafeBoot\Minimal\ukeufs" -Name "(Default)" -Value "Driver" -Type "String"

        if ($IsFullWindows) {
            Set-RegValueSafe -Path "$cs\Control" -Name "ServicesPipeTimeout" -Value 60000 -Type "DWord"
            $lsa = "$cs\Control\Lsa"
            if (Test-Path $lsa) {
                Set-ItemProperty -Path $lsa -Name "LimitBlankPasswordUse" -Value 0 -Type DWord
            }
            $disableHwless = @(
                "WlanSvc", "dot3svc", "WwanSvc", "icssvc", "wcncsvc",
                "BthServ", "BthAvctpSvc",
                "SensorService", "SensrSvc", "SensorDataService",
                "WbioSrvc", "lfsvc", "MapsBroker", "PhoneSvc"
            )
            foreach ($s in $disableHwless) {
                $sp = "$cs\Services\$s"
                if (Test-Path $sp) { Set-ItemProperty -Path $sp -Name "Start" -Value 4 -Type DWord }
            }
        }
    } finally {
        [GC]::Collect(); [GC]::WaitForPendingFinalizers()
        & reg unload "HKLM\${HivePrefix}_SYS" | Out-Null
    }
}

try {
    Write-Host "=== [0/6] Pre-flight Verification & Host Cleanup ===" -ForegroundColor Cyan
    Get-Process dism -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
    Remove-PhantomDriveLetters

    if (-not (Test-Path $IsoPath)) { throw "Windows 11 ARM64 ISO missing: $IsoPath" }
    foreach ($f in @("ukeufs.sys", "ukeufs.inf", "ukeufs.cat", "uke-test.cer")) {
        $fp = Join-Path $DriversDir $f
        if (-not (Test-Path $fp)) { throw "Missing required driver file: $fp" }
    }
    $uefiImg = Join-Path $repoRoot "dist-v5-ufs\Mu-uke-$UefiVariant.img"
    if (-not (Test-Path $uefiImg)) { throw "UEFI image missing: $uefiImg" }
    Write-Host "Verified ISO, ukeufs v9 ($((Get-FileHash (Join-Path $DriversDir 'ukeufs.sys') -Algorithm SHA256).Hash.Substring(0,12))...), and $UefiVariant" -ForegroundColor Green

    # --- 1. Detect Pad 7 mode: Mass Storage -> Fastboot -> ADB ---
    Write-Host "`n=== [1/6] Detecting Xiaomi Pad 7 ===" -ForegroundColor Cyan
    $padDisk = Find-PadDisk
    if (-not $padDisk) {
        $adb = "C:\Users\Deepa\platform-tools\adb.exe"
        $fb  = "C:\Users\Deepa\platform-tools\fastboot.exe"
        $adbOut = if (Test-Path $adb) { (& $adb devices 2>&1) -join "`n" } else { "" }
        $fbOut  = if (Test-Path $fb)  { (& $fb devices 2>&1)  -join "`n" } else { "" }

        if ($adbOut -match "443cd26e\s+device") {
            Write-Host "Detected Pad 7 in Android ADB -> rebooting to Fastboot..." -ForegroundColor Yellow
            & $adb -s 443cd26e reboot bootloader
            for ($i = 0; $i -lt 30; $i++) {
                $fbOut = (& $fb devices 2>&1) -join "`n"
                if ($fbOut -match "443cd26e") { break }
                Start-Sleep -Seconds 1
            }
        }
        if ($fbOut -match "443cd26e\s+fastboot") {
            $ErrorActionPreference = "Continue"
            $prodLine = (& $fb getvar product 2>&1 | Select-String -Pattern "^product:").Line
            $ErrorActionPreference = "Stop"
            if ($prodLine -notmatch "uke") { throw "Safety abort: fastboot device is not uke ($prodLine)" }
            if ($FlashBootB) {
                Write-Host "Flashing ONLY boot_b with $uefiImg (boot_a untouched)..." -ForegroundColor Yellow
                & $fb flash boot_b $uefiImg
                if ($LASTEXITCODE -ne 0) { throw "fastboot flash boot_b failed" }
            }
            & $fb set_active b
            if ($LASTEXITCODE -ne 0) { throw "fastboot set_active b failed" }
            & $fb reboot
            Write-Host "Pad 7 rebooted to Slot B UEFI! Select 'Mass Storage Mode' on the Pad 7 screen now (waiting up to 120s)..." -ForegroundColor Yellow
            for ($w = 0; $w -lt 60; $w++) {
                $padDisk = Find-PadDisk
                if ($padDisk) { break }
                Start-Sleep -Seconds 2
            }
        }
    }

    if (-not $padDisk) {
        throw "Pad 7 not detected! Connect USB cable in Fastboot (Vol- + Power) or UEFI Mass Storage Mode and re-run."
    }
    Write-Host ("Locked Pad 7 Disk {0}: {1} ({2:N1} GB GPT)" -f $padDisk.Number, $padDisk.FriendlyName, ($padDisk.Size / 1GB)) -ForegroundColor Green

    # Verify Partitions 32, 33, 34 exist cleanly
    $parts = Get-Partition -DiskNumber $padDisk.Number
    $p32 = $parts | Where-Object { $_.PartitionNumber -eq 32 }
    $p33 = $parts | Where-Object { $_.PartitionNumber -eq 33 }
    $p34 = $parts | Where-Object { $_.PartitionNumber -eq 34 }
    if (-not $p32 -or -not $p33 -or -not $p34) {
        throw "Expected partitions 32/33/34 not found on Disk $($padDisk.Number)! Aborting safely without modifying partitions."
    }
    if ($p32.Size -lt 100GB) { throw "Safety abort: Partition 32 size unexpected ($($p32.Size / 1GB) GB)." }
    Write-Host ("Partition guard OK: Part 32 Android ({0:N2} GB, untouched), Part 33 ESP ({1:N2} GB), Part 34 Windows ({2:N2} GB)" -f ($p32.Size/1GB), ($p33.Size/1GB), ($p34.Size/1GB)) -ForegroundColor Green

    $espDrive = Ensure-PartitionMounted -DiskNum $padDisk.Number -PartNum 33 -Preferred @("S","U","X","O","L","J","I","H","G")
    $winDrive = Ensure-PartitionMounted -DiskNum $padDisk.Number -PartNum 34 -Preferred @("W","E","O","L","J","I","H","G")
    $espRoot  = "${espDrive}:"
    $winRoot  = "${winDrive}:"

    # Check ESP filesystem (ONLY format Part 33 FAT32 if damaged or -RebuildEsp specified)
    $espFormat = ""
    try { $espFormat = ([IO.DriveInfo]::new($espRoot)).DriveFormat } catch { $espFormat = "" }
    if ($RebuildEsp -or ($espFormat -notmatch "^FAT32$")) {
        Write-Host "`n=== [2/6] Repairing ESP Partition 33 ($espRoot) as FAT32 (was '$espFormat') ===" -ForegroundColor Yellow
        $tmpEsp = Join-Path $env:TEMP "uke_fmt_esp_40.txt"
        Set-Content -Path $tmpEsp -Value "select disk $($padDisk.Number)`r`nselect partition 33`r`nformat fs=fat32 quick label=UKEESP`r`nassign letter=$espDrive" -Encoding ascii
        & diskpart /s $tmpEsp | Out-Null
        Remove-Item -Force $tmpEsp -ErrorAction SilentlyContinue
        Start-Sleep -Seconds 2
    } else {
        Write-Host "`n=== [2/6] ESP Partition 33 ($espRoot) is valid FAT32 ===" -ForegroundColor Green
    }

    Write-Host "Quick-formatting ONLY Partition 34 ($winRoot) NTFS (Android/ESP untouched)..." -ForegroundColor Cyan
    Format-Volume -DriveLetter $winDrive -FileSystem NTFS -NewFileSystemLabel "Windows" -Confirm:$false | Out-Null

    # --- 3. Mount ISO cleanly & Apply Windows 11 24H2 ARM64 ---
    Write-Host "`n=== [3/6] Applying Clean Windows 11 24H2 ARM64 -> $winRoot\ ===" -ForegroundColor Cyan
    $imgInfo = Get-DiskImage -ImagePath $IsoPath
    $mounted = if ($imgInfo.Attached) { $imgInfo } else { Mount-DiskImage -ImagePath $IsoPath -PassThru }
    try {
        $isoDrive = ($mounted | Get-Volume).DriveLetter
        $isoRoot  = "${isoDrive}:"
        $installWim = Join-Path $isoRoot "sources\install.wim"
        if (-not (Test-Path $installWim)) { $installWim = Join-Path $isoRoot "sources\install.esd" }
        $bootWim = Join-Path $isoRoot "sources\boot.wim"
        $bootSdi = Join-Path $isoRoot "boot\boot.sdi"

        & dism /Apply-Image "/ImageFile:$installWim" /Index:1 "/ApplyDir:$winRoot\"
        if ($LASTEXITCODE -ne 0) { throw "DISM /Apply-Image failed ($LASTEXITCODE)" }

        # --- 4. Inject ONLY ukeufs v9 + cert + full offline tuning BEFORE first boot ---
        Write-Host "`n=== [4/6] Injecting ukeufs v9 + Test Cert + Boot-Unblock Settings ===" -ForegroundColor Cyan
        $ufsStage = Join-Path $env:TEMP "uke_ufs_only_40"
        if (Test-Path $ufsStage) { Remove-Item $ufsStage -Recurse -Force }
        New-Item -ItemType Directory -Force -Path $ufsStage | Out-Null
        foreach ($f in @("ukeufs.sys", "ukeufs.inf", "ukeufs.cat")) {
            Copy-Item (Join-Path $DriversDir $f) (Join-Path $ufsStage $f) -Force
        }
        try {
            & dism "/Image:$winRoot\" /Add-Driver "/Driver:$ufsStage\ukeufs.inf" /ForceUnsigned
            if ($LASTEXITCODE -ne 0) { throw "DISM /Add-Driver failed ($LASTEXITCODE)" }
        } finally {
            Remove-Item $ufsStage -Recurse -Force -ErrorAction SilentlyContinue
        }

        Install-UkeUfsOffline -TargetRoot $winRoot -CertPath (Join-Path $DriversDir "uke-test.cer") -SysPath (Join-Path $DriversDir "ukeufs.sys") -HivePrefix "UKE40W" -IsFullWindows $true
        Write-Host "  Injected ukeufs v9 (Start=0 + SafeBoot) + test cert + GP/Explorer/service tuning!" -ForegroundColor Green

        # --- 5. Stage complete specialize + oobeSystem unattend.xml ---
        Write-Host "`n=== [5/6] Staging ARM64 unattend.xml (specialize + oobeSystem -> '$UserName') ===" -ForegroundColor Cyan
        $pantherDir = "$winRoot\Windows\Panther"
        if (-not (Test-Path $pantherDir)) { New-Item -ItemType Directory -Force -Path $pantherDir | Out-Null }
        $unattendXml = @"
<?xml version="1.0" encoding="utf-8"?>
<unattend xmlns="urn:schemas-microsoft-com:unattend">
  <settings pass="specialize">
    <component name="Microsoft-Windows-Shell-Setup" processorArchitecture="arm64" publicKeyToken="31bf3856ad364e35" language="neutral" versionScope="nonSxS" xmlns:wcm="http://schemas.microsoft.com/WMIConfig/2002/State" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance">
      <ComputerName>PAD7-WOA</ComputerName>
      <TimeZone>India Standard Time</TimeZone>
    </component>
    <component name="Microsoft-Windows-Deployment" processorArchitecture="arm64" publicKeyToken="31bf3856ad364e35" language="neutral" versionScope="nonSxS" xmlns:wcm="http://schemas.microsoft.com/WMIConfig/2002/State" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance">
      <RunSynchronous>
        <RunSynchronousCommand wcm:action="add">
          <Order>1</Order>
          <Path>reg add HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\OOBE /v BypassNRO /t REG_DWORD /d 1 /f</Path>
        </RunSynchronousCommand>
      </RunSynchronous>
    </component>
  </settings>
  <settings pass="oobeSystem">
    <component name="Microsoft-Windows-International-Core" processorArchitecture="arm64" publicKeyToken="31bf3856ad364e35" language="neutral" versionScope="nonSxS" xmlns:wcm="http://schemas.microsoft.com/WMIConfig/2002/State" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance">
      <InputLocale>0409:00000409</InputLocale>
      <SystemLocale>en-US</SystemLocale>
      <UILanguage>en-US</UILanguage>
      <UILanguageFallback>en-US</UILanguageFallback>
      <UserLocale>en-US</UserLocale>
    </component>
    <component name="Microsoft-Windows-Shell-Setup" processorArchitecture="arm64" publicKeyToken="31bf3856ad364e35" language="neutral" versionScope="nonSxS" xmlns:wcm="http://schemas.microsoft.com/WMIConfig/2002/State" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance">
      <TimeZone>India Standard Time</TimeZone>
      <OOBE>
        <HideEULAPage>true</HideEULAPage>
        <HideOEMRegistrationScreen>true</HideOEMRegistrationScreen>
        <HideOnlineAccountScreens>true</HideOnlineAccountScreens>
        <HideWirelessSetupInOOBE>true</HideWirelessSetupInOOBE>
        <ProtectYourPC>3</ProtectYourPC>
      </OOBE>
      <UserAccounts>
        <LocalAccounts>
          <LocalAccount wcm:action="add">
            <Password>
              <Value></Value>
              <PlainText>true</PlainText>
            </Password>
            <Description>Pad 7 Local Admin</Description>
            <DisplayName>$UserName</DisplayName>
            <Group>Administrators</Group>
            <Name>$UserName</Name>
          </LocalAccount>
        </LocalAccounts>
      </UserAccounts>
      <AutoLogon>
        <Password>
          <Value></Value>
          <PlainText>true</PlainText>
        </Password>
        <Enabled>true</Enabled>
        <LogonCount>999</LogonCount>
        <Username>$UserName</Username>
      </AutoLogon>
      <FirstLogonCommands>
        <SynchronousCommand wcm:action="add">
          <Order>1</Order>
          <CommandLine>cmd /c powercfg /change monitor-timeout-ac 0 &amp; powercfg /change monitor-timeout-dc 0 &amp; powercfg /change standby-timeout-ac 0 &amp; powercfg /change standby-timeout-dc 0</CommandLine>
          <Description>Disable display and standby timeouts</Description>
        </SynchronousCommand>
      </FirstLogonCommands>
    </component>
  </settings>
</unattend>
"@
        [void][xml]$unattendXml
        [IO.File]::WriteAllText((Join-Path $pantherDir "unattend.xml"), $unattendXml, [Text.UTF8Encoding]::new($false))
        Write-Host "  Staged unattend.xml cleanly." -ForegroundColor Green

        # --- 6. Rebuild / Sync Dual-Entry UEFI BCD + WinPE Recovery ---
        Write-Host "`n=== [6/6] Syncing UEFI Boot Manager & Dual-Entry BCD on $espRoot ===" -ForegroundColor Cyan
        $bcd = "$espRoot\EFI\Microsoft\Boot\BCD"
        $hasDefault = $false
        if (Test-Path $bcd) {
            $ErrorActionPreference = "Continue"
            & bcdedit /store $bcd /enum "{default}" 2>&1 | Out-Null
            if ($LASTEXITCODE -eq 0) { $hasDefault = $true }
            $ErrorActionPreference = "Stop"
        }
        if ($RebuildEsp -or (-not (Test-Path $bcd)) -or (-not $hasDefault)) {
            & bcdboot "$winRoot\Windows" /s $espRoot /f UEFI
            if ($LASTEXITCODE -ne 0) { throw "bcdboot failed ($LASTEXITCODE)" }
        }
        $bootmgfw = "$espRoot\EFI\Microsoft\Boot\bootmgfw.efi"
        $fbDir    = "$espRoot\EFI\BOOT"
        $fbEfi    = "$fbDir\BOOTAA64.EFI"
        if ((Test-Path $bootmgfw) -and (-not (Test-Path $fbEfi))) {
            New-Item -ItemType Directory -Force -Path $fbDir | Out-Null
            Copy-Item $bootmgfw $fbEfi -Force
        }

        $ErrorActionPreference = "Continue"
        & bcdedit /store $bcd /deletevalue "{default}" safeboot 2>&1 | Out-Null
        & bcdedit /store $bcd /set "{default}" device "partition=$winRoot" | Out-Null
        & bcdedit /store $bcd /set "{default}" osdevice "partition=$winRoot" | Out-Null
        & bcdedit /store $bcd /set "{default}" description "Windows 11 ARM64 (Pad 7 SM7675)" | Out-Null
        & bcdedit /store $bcd /set "{default}" hypervisorlaunchtype off | Out-Null
        & bcdedit /store $bcd /set "{default}" testsigning on | Out-Null
        & bcdedit /store $bcd /set "{default}" nointegritychecks on | Out-Null
        & bcdedit /store $bcd /set "{default}" bootstatuspolicy IgnoreAllFailures | Out-Null
        & bcdedit /store $bcd /set "{default}" recoveryenabled no | Out-Null
        & bcdedit /store $bcd /set "{default}" bootlog yes | Out-Null
        & bcdedit /store $bcd /set "{default}" sos off | Out-Null
        & bcdedit /store $bcd /set "{bootmgr}" displaybootmenu yes | Out-Null
        & bcdedit /store $bcd /set "{bootmgr}" timeout 8 | Out-Null

        # Stage Entry #2 WinPE if missing or -RebuildEsp
        $espBootWim = "$espRoot\sources\boot.wim"
        if ((Test-Path $bootWim) -and ($RebuildEsp -or -not (Test-Path $espBootWim))) {
            Write-Host "  Staging WinPE RAMDISK + injecting ukeufs v9 into $espBootWim (Entry #2)..." -ForegroundColor Cyan
            New-Item -ItemType Directory -Force -Path "$espRoot\sources" | Out-Null
            Copy-Item $bootWim $espBootWim -Force
            if (Test-Path $bootSdi) {
                New-Item -ItemType Directory -Force -Path "$espRoot\boot" | Out-Null
                Copy-Item $bootSdi "$espRoot\boot\boot.sdi" -Force
            }
            $peMnt = Join-Path $repoRoot "winpe-work\mnt-40"
            if (Test-Path $peMnt) { & dism /Unmount-Image "/MountDir:$peMnt" /Discard 2>&1 | Out-Null; Remove-Item $peMnt -Recurse -Force }
            New-Item -ItemType Directory -Force -Path $peMnt | Out-Null
            $peStage = Join-Path $env:TEMP "uke_ufs_pe_40"
            New-Item -ItemType Directory -Force -Path $peStage | Out-Null
            foreach ($f in @("ukeufs.sys", "ukeufs.inf", "ukeufs.cat")) { Copy-Item (Join-Path $DriversDir $f) (Join-Path $peStage $f) -Force }
            try {
                & dism /Mount-Image "/ImageFile:$espBootWim" /Index:2 "/MountDir:$peMnt"
                if ($LASTEXITCODE -eq 0) {
                    & dism "/Image:$peMnt" /Add-Driver "/Driver:$peStage\ukeufs.inf" /ForceUnsigned | Out-Null
                    Install-UkeUfsOffline -TargetRoot $peMnt -CertPath (Join-Path $DriversDir "uke-test.cer") -SysPath (Join-Path $DriversDir "ukeufs.sys") -HivePrefix "UKE40PE" -IsFullWindows $false
                    & dism /Unmount-Image "/MountDir:$peMnt" /Commit | Out-Null
                }
            } catch {
                & dism /Unmount-Image "/MountDir:$peMnt" /Discard 2>&1 | Out-Null
            } finally {
                Remove-Item $peStage -Recurse -Force -ErrorAction SilentlyContinue
                Remove-Item $peMnt -Recurse -Force -ErrorAction SilentlyContinue
            }

            & bcdedit /store $bcd /create "{ramdiskoptions}" /d "Ramdisk options" 2>&1 | Out-Null
            & bcdedit /store $bcd /set "{ramdiskoptions}" ramdisksdidevice "partition=$espRoot" | Out-Null
            & bcdedit /store $bcd /set "{ramdiskoptions}" ramdisksdipath "\boot\boot.sdi" | Out-Null
            $co = (& bcdedit /store $bcd /create /d "WinPE ARM64 Recovery (ukeufs v9)" /application osloader) -join "`n"
            $gm = [regex]::Match($co, "\{[0-9a-fA-F\-]+\}")
            if ($gm.Success) {
                $peGuid = $gm.Value
                & bcdedit /store $bcd /set $peGuid device "ramdisk=[$espRoot]\sources\boot.wim,{ramdiskoptions}" | Out-Null
                & bcdedit /store $bcd /set $peGuid osdevice "ramdisk=[$espRoot]\sources\boot.wim,{ramdiskoptions}" | Out-Null
                & bcdedit /store $bcd /set $peGuid path "\Windows\system32\boot\winload.efi" | Out-Null
                & bcdedit /store $bcd /set $peGuid systemroot "\Windows" | Out-Null
                & bcdedit /store $bcd /set $peGuid winpe yes | Out-Null
                & bcdedit /store $bcd /set $peGuid testsigning on | Out-Null
                & bcdedit /store $bcd /set $peGuid nointegritychecks on | Out-Null
                & bcdedit /store $bcd /set $peGuid detecthal yes | Out-Null
                & bcdedit /store $bcd /displayorder $peGuid /addlast | Out-Null
            }
        }
        $ErrorActionPreference = "Stop"

        Write-Host "`n=== Final BCD Verification ===" -ForegroundColor Green
        & bcdedit /store $bcd /enum all
        Write-Host "`nFULL RECOVERY COMPLETE! Safely eject Qualcomm MMC Storage, exit Mass Storage Mode, and boot Entry #1!" -ForegroundColor Green
        Write-Host "Allow 4-6 min uninterrupted on first boot (specialize -> auto-reboot -> oobeSystem -> Pad7 Desktop)." -ForegroundColor Yellow
    } finally {
        Dismount-DiskImage -ImagePath $IsoPath -ErrorAction SilentlyContinue | Out-Null
    }
} finally {
    Stop-Transcript | Out-Null
}
