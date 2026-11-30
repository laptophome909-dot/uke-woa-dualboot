<#
.SYNOPSIS
  Finds the Run #33 UKE0001 + USB-Host UEFI artifact zip (SHA256 verified: 52897A2C...),
  extracts Mu-uke-UFS-MSD-KEP5-RELEASE.img, flashes ONLY boot_b (leaving Android boot_a
  100% untouched), activates slot b, and reboots into Pad 7 UEFI -> Windows 11 with
  UFS0 (ACPI\UKE0001 -> ukeufs.sys) + USB0 (PNP0D10 -> USBXHCI.SYS) + USB-Ethernet / Phone Tethering!
#>
[CmdletBinding()]
param(
    [string]$DownloadsDir = "C:\Users\Deepa\Downloads",
    [ValidateSet("UFS-MSD-KEP5-RELEASE", "UFS-MSD-KEP5-DEBUG")]
    [string]$Variant = "UFS-MSD-KEP5-RELEASE",
    [string]$ExpectedSha256 = "52897A2C4FC81046C37E77C587C7554B5C2E0F729F4121EE8A58297E64CBC8A5"
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$root = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$exp  = $ExpectedSha256.ToUpperInvariant()

$zips = @(Get-ChildItem -Path $DownloadsDir -Filter "uke-uefi-v5-kep-caller-verified*.zip" -File -ErrorAction SilentlyContinue |
    Sort-Object LastWriteTime -Descending)

$zipPath = $null
foreach ($z in $zips) {
    $h = (Get-FileHash -Path $z.FullName -Algorithm SHA256).Hash.ToUpperInvariant()
    Write-Host "Checking $($z.Name): SHA256=$h" -ForegroundColor DarkGray
    if ($h -eq $exp) {
        $zipPath = $z.FullName
        break
    }
}

if (-not $zipPath) {
    throw "Run #33 artifact zip (SHA256 $exp) not found in $DownloadsDir! Download it from Run #33 (#artifacts) first."
}

Write-Host "Verified Run #33 artifact: $zipPath" -ForegroundColor Green

$dist = Join-Path $root "dist-v5-usbhost"
if (Test-Path $dist) { Remove-Item -Recurse -Force $dist }
New-Item -ItemType Directory -Force -Path $dist | Out-Null
Expand-Archive -Path $zipPath -DestinationPath $dist -Force

$imgName = "Mu-uke-$Variant.img"
$imgPath = Join-Path $dist $imgName
if (-not (Test-Path $imgPath)) { throw "$imgName not found in $dist" }

$fastbootExe = "fastboot"
if (-not (Get-Command fastboot -ErrorAction SilentlyContinue)) {
    if (Test-Path "C:\Users\Deepa\platform-tools\fastboot.exe") {
        $fastbootExe = "C:\Users\Deepa\platform-tools\fastboot.exe"
    } else {
        throw "fastboot.exe not found in PATH or C:\Users\Deepa\platform-tools!"
    }
}

$ErrorActionPreference = "Continue"
$fb = @(& $fastbootExe devices 2>&1 | ForEach-Object { "$_" } | Where-Object { $_ -match "\sfastboot$" })
if ($fb.Count -eq 0) {
    throw "Pad 7 not detected in Fastboot! Hold Volume Down + Power to enter Fastboot Mode, then re-run."
}

$prodMatch = (& $fastbootExe getvar product 2>&1 | Select-String -Pattern "^product:" | Select-Object -First 1)
$prodLine = if ($prodMatch) { $prodMatch.Line } else { "" }
if ($prodLine -notmatch "uke") {
    throw "Safety abort: device is not Xiaomi Pad 7 uke ($prodLine)"
}

Write-Host "`nFlashing $imgName ONLY to boot_b (stock Android boot_a untouched)..." -ForegroundColor Green
& $fastbootExe flash boot_b $imgPath
if ($LASTEXITCODE -ne 0) { throw "fastboot flash boot_b failed ($LASTEXITCODE)" }

& $fastbootExe set_active b
if ($LASTEXITCODE -ne 0) { throw "fastboot set_active b failed ($LASTEXITCODE)" }

& $fastbootExe reboot
Write-Host "`nRebooting Slot B into USB-Host UEFI! Boot Entry #1 -> plug USB-C hub + mouse/keyboard + USB-Ethernet or Android USB Tethering!" -ForegroundColor Green
