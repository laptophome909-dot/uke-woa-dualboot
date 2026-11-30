# Xiaomi Pad 7 / POCO Pad X1 (`uke` / Snapdragon 7+ Gen 3 SM7675) — Windows 11 ARM64 + Android HyperOS Dual-Boot

[![Build Xiaomi Pad 7 UEFI](https://github.com/VitalityUser/uke-woa-dualboot/actions/workflows/build-uke-uefi.yml/badge.svg)](https://github.com/VitalityUser/uke-woa-dualboot/actions/workflows/build-uke-uefi.yml)
[![Build Xiaomi Pad 7 Windows Drivers](https://github.com/VitalityUser/uke-woa-dualboot/actions/workflows/build-uke-drivers.yml/badge.svg)](https://github.com/VitalityUser/uke-woa-dualboot/actions/workflows/build-uke-drivers.yml)

Bare-metal **Windows 11 `24H2` ARM64** (`Build 26100+`) dual-boot kit for **Xiaomi Pad 7 / POCO Pad X1 (`uke`, Qualcomm Snapdragon 7+ Gen 3 / `SM7675` / `Cliffs7P`)**, running alongside untouched stock **Android HyperOS** (`slot a` / `boot_a` / `userdata`) using **Project-Silicium `Mu-Silicium` UEFI**, custom **ARM64 `ukeufs.sys` UFS boot driver (`ACPI\UKE0001`)**, and automated GitHub Actions cloud builds.

> **Search Keywords / Project Scope:** Xiaomi Pad 7 Windows on ARM (WoA), POCO Pad X1 Windows 11 ARM64, `uke` dual boot, Snapdragon 7+ Gen 3 (`SM7675`) UEFI EDK2, `Mu-Silicium` `PalawanPkg`, `ukeufs.sys` polling UFS StorPort miniport, `KernelErrataPatcher` CallerWalk v5, HyperOS A/B dual boot.

---

## Verified Progress & Device Screenshots

> Live **Windows 11 `24H2` ARM64 (`Build 26100`)** running natively on **Xiaomi Pad 7 (`uke`)** via `ukeufs.sys` (`ACPI\UKE0001`), alongside automated **GitHub Actions `Mu-Silicium` UEFI** cloud builds (`Unicorn` AArch64 CPU-simulated):

| Live Windows 11 24H2 on Xiaomi Pad 7 (`T=48A5`) | Task Manager & `ukeufs v9` HUD Close-Up |
| :---: | :---: |
| ![Xiaomi Pad 7 full screen Windows 11 24H2](assets/pad7-full-screen-taskmgr-thispc.jpg) | ![Task Manager 1% CPU and ukeufs v9 HUD](assets/pad7-closeup-taskmanager-hud.jpg) |
| *Live Pad 7 running `Task Manager`, `This PC`, & `ukeufs v9` (`T=48A5`)* | *`1% CPU`, `14% Memory`, `Xiaomi Pad 7 (SM7675) - Windows 11 24H2 ARM64 [Pad7]`* |

| `This PC` Storage (`C:` NTFS + `D:` ESP) | `winver` Build `26100` Verification | Automated UEFI CI Build (`Run #33`) |
| :---: | :---: | :---: |
| ![This PC showing C: Windows and D: ESP](assets/pad7-closeup-thispc-drives.jpg) | ![Xiaomi Pad 7 running Windows 11 winver](assets/pad7-win11-arm64-proof.jpg) | ![GitHub Actions UEFI CI Run #33 Verified](assets/uefi-ci-build33-proof.png) |
| *`Windows (C:)` `62.4 GB` & `Local Disk (D:)` `201 MB` mounted live* | *`winver` Build `26100.1742` + `Task Manager` + `This PC`* | *`build-uke-uefi.yml` (`UKE0001` + USB Host `PNP0D10`) verified* |

---

## Hardware Bring-Up Status (Verified on Real Device)

| Subsystem | UEFI (`Mu-Silicium` Slot B) | Windows 11 24H2 ARM64 | Notes & Technical Details |
| :--- | :---: | :---: | :--- |
| **CPU (8-core SM7675)** | Working | **Working** | `PalawanPkg` (`SOC_TYPE=1`) + `BootShim` (`msr SPSel, #1` fix) + `UkeGunyahWdtDxe` (disables Gunyah EL2 virtual WDT) |
| **Display (`3200x2136@32bpp`)** | Working (`SimpleFbDxe`) | **Basic GOP (`BasicDisplay.sys`)** | Framebuffer `0xE3940000` (`0x2B00000` bytes). Disable Modern Standby (`PlatformAoAcOverride=0`) to prevent 5-min idle black-screen. |
| **Internal UFS Storage (`0x01D84000`)** | Working (`UFSDxe`) | **Working (`ukeufs.sys`)** | Custom WDK ARM64 StorPort miniport (`ACPI\UKE0001`, GSI `0x129`) booting full Windows 11 NTFS (`Partition 34`). |
| **USB Mass Storage Mode (UEFI)** | **Working (`UsbMsdDxe`)** | N/A | Exposes Pad 7 UFS LUN0 over USB-C to host PC for offline recovery, BCD, and Windows deployment. |
| **USB-C Host (`0x0A600000`)** | `UsbConfigDxe` (`InitHost`) | **Experimental (`PNP0D10`)** | `DSDT_Ufs.asl` exposes `PNP0D10` (`GSI 0xA5`) for inbox `USBXHCI.SYS` (USB mouse/keyboard, USB-Ethernet, Phone RNDIS/NCM USB tethering). |
| **Adreno GPU / Internal Wi-Fi (`WCN6750`) / Goodix SPI Touch** | N/A | **Not Supported Yet** | No public Qualcomm SM7675 Adreno, WCN6750 Wi-Fi, or `goodix-berlin` QUPv3 SPI Windows ARM64 drivers exist yet. Use USB-C peripherals + USB-Ethernet / Phone USB Tethering. |

> **Important Note on Windows 11 `24H2` Shell without Adreno GPU:**
> On `BasicDisplay.sys` (software-only GOP framebuffer), `Explorer.EXE` crashes during tray/taskbar init (`pcshell\shell\explorer\tray.cpp` line 593, `0xC0000409` `BEX64`) while `Winlogon` waits on `Shell=explorer.exe`. Using `cmd.exe` as `Winlogon\Shell` cleanly launches `Task Manager`, `winver`, and `File Explorer` (`This PC`) with zero black-screen hang.

---

## Key Engineering Solutions Implemented

1. **ABL `SPSel=0` BootShim & Gunyah EL2 Watchdog Fix:**
   - Patches `ModuleEntryPoint.S` with `msr SPSel, #1; isb` because Xiaomi Pad 7 ABL enters `BootShim` with `SPSel=0`.
   - `UkeGunyahWdtDxe` issues the Gunyah SMC calls (`0x86000008`, `0x86000005`, `0x86000007`) to prevent Gunyah hypervisor resets ~30s into UEFI boot.
2. **CallerWalk `KernelErrataPatcher` v5 (`Winload` 24H2 Build `26100`):**
   - Uses `__builtin_return_address(0)` + automatic offset scan (`0x0..0x1800`) to locate `OslArm64TransferToKernel` cleanly across shifted Windows 11 24H2/25H2 `winload.efi` builds.
3. **Custom Polling UFS Boot Driver (`drivers/ukeufs`):**
   - Stock Windows inbox `storufs.sys` hangs trying to reset/re-train the SM7675 UFS QMP PHY without Qualcomm `qcpep`.
   - `ukeufs.sys` (`ACPI\UKE0001`, `Start=0`) drives the already-initialized SM7675 UFS host controller (`0x01D84000`) cleanly and includes an optional GOP debug HUD (`0xE3940000`).
4. **Pure `PNP0D10` USB Host + `BeforeExitBootServices` Switch:**
   - Avoids `URS0/PNP0CA1` (`urssynopsys.sys`) `DPC_WATCHDOG_VIOLATION` conflicts with UEFI `UsbMsdDxe`, switching `dwc3@0x0A600000` via `UsbConfigDxe` (`StartController(0, 1)`) at `gEfiEventBeforeExitBootServicesGuid` when booting Windows.
5. **Dual-Boot Safety (`Slot A` Android vs `Slot B` Windows UEFI):**
   - Stock Android HyperOS (`boot_a` + `Partition 32 userdata`) stays untouched; Windows UEFI flashes **only `boot_b`**, with `Partition 33` (`UKEESP`, FAT32) and `Partition 34` (`Windows11ARM`, NTFS).

---

## Repository Structure

```text
uke-woa-dualboot/
├── .github/workflows/
│   ├── build-uke-uefi.yml            # Cloud build: Mu-Silicium UEFI + DSDT + Unicorn AArch64 CPU sim
│   └── build-uke-drivers.yml         # Cloud build: ARM64 WDK clang-cl ukeufs.sys + ukenet.sys + test-sign
├── drivers/
│   ├── ukeufs/                       # Custom ARM64 StorPort UFS miniport (ACPI\UKE0001)
│   └── ukenet/                       # Minimal ARM64 NDIS 6.80 miniport template
├── overlay/
│   ├── BootShim/BootShim.S           # AArch64 cache-maintenance + ABL handoff shim
│   ├── Binaries/uke/                 # Extracted Xiaomi Pad 7 (uke) XBL DXE binaries & raw configs
│   ├── Platforms/Xiaomi/ukePkg/      # EDK2 DSC, FDF, MemoryMapLib (12 GB), UkeGunyahWdtDxe
│   ├── Resources/DTBs/               # Cleaned SM7675 Cliffs7P base DTB
│   └── Silicium-ACPI/Platforms/Xiaomi/uke/
│       ├── DSDT_Ufs.asl              # Boot DSDT: CPU0..7 + UFS0 (UKE0001) + USB0 (PNP0D10)
│       ├── DSDT_Minimal.asl          # CPU-only WinPE bring-up DSDT
│       └── DSDT.asl                  # Full reference SM7675 DSDT
├── scripts/                          # Partitioning, backup, DISM deploy, driver injection, recovery & flash
├── sim/sm7675_uefi_sim.py            # Unicorn Engine AArch64 UEFI boot & framebuffer verification
└── tests/verify_workspace.py         # Fast local validation for MemoryMap, DSC/FDF, ASL, and scripts
```

---

## Quick Start Overview

### 1. Local Workspace Validation
```powershell
powershell -ExecutionPolicy Bypass -File .\tests\verify_workspace.ps1
```

### 2. Cloud Build (GitHub Actions)
- **UEFI (`boot_b`):** Trigger **Build Xiaomi Pad 7 (uke) Windows UEFI** (`.github/workflows/build-uke-uefi.yml`, `dsdt_mode: ufs`). It compiles EDK2 `SILICIUM_UEFI.fd`, runs the `Unicorn` AArch64 CPU simulation (`sim/sm7675_uefi_sim.py`), and uploads `uke-uefi-v5-kep-caller-verified`.
- **Drivers (`ukeufs.sys`, `ukenet.sys`):** Trigger **Build UKE Windows ARM64 Drivers** (`.github/workflows/build-uke-drivers.yml`) to compile, `inf2cat`, and test-sign native ARM64 drivers with WDK `10.0.26100.6584`.

### 3. Backup, Partition & Deploy
1. **Back up stock Android first** (unlocked bootloader + OrangeFox): `scripts/03_backup_and_probe_device.ps1`
2. **Shrink `userdata` safely** for `ESP` (Part 33) + `Windows11ARM` (Part 34): `scripts/04_partition_dualboot.sh`
3. **Deploy Windows 11 `24H2` ARM64 (`Build >= 26100`):** `scripts/05_deploy_windows_arm64.ps1` / `scripts/40_recover_all_at_once.ps1`
4. **Flash `boot_b` only (keeps HyperOS `boot_a` untouched):** `scripts/55_flash_usb_host_slot_b.ps1`

---

## Troubleshooting Reference

- **`INACCESSIBLE_BOOT_DEVICE` (`0x7B`):** Verify `DSDT_Ufs.asl` sets `UFS0` `_HID` to `"UKE0001"` (no `_CID "CC_010901"`) and `ukeufs.sys` is injected with `Start=0` + test-signing certificate in offline `SOFTWARE` store.
- **Black Screen After ~5 Minutes While HUD `T=` Counts:** Windows entered Modern Standby (`Kernel-Power Id=506`). Set `PlatformAoAcOverride = 0` and `CsEnabled = 0` in `SYSTEM\ControlSet001\Control\Power`.
- **Black Screen on Logon with `Shell = explorer.exe`:** Known Win11 `24H2` `BasicDisplay.sys` tray crash (`tray.cpp:593`, `0xC0000409`). Keep `Winlogon\Shell` on a non-Explorer launcher (`cmd.exe`) launching `taskmgr.exe` and File Explorer.
- **Networking Without Internal Wi-Fi:** Connect a USB-C hub with a **USB-to-Ethernet adapter** (`Realtek RTL8153` `rtux64w10.inf`, `ASIX AX88179` `netax88179_178a.inf`) or an **Android phone with USB Tethering enabled** (`netrndis.inf` / `usbncm.inf` inbox).

---

## Attribution, Watermarking & License

- **License:** [BSD-2-Clause-Patent](LICENSE) (see [NOTICE](NOTICE) for full project & upstream attributions).
- **How to Mark Forks, Builds & Media:**
  - **Code / Forks:** Retain `LICENSE`, `NOTICE`, SPDX headers, and credit `Based on VitalityUser/uke-woa-dualboot (https://github.com/VitalityUser/uke-woa-dualboot)`.
  - **Screenshots & Videos:** Keep the bottom repository watermark intact or include a visible credit link:
    `Xiaomi Pad 7 (uke) Windows 11 ARM64 by VitalityUser — https://github.com/VitalityUser/uke-woa-dualboot`

## Credits & Disclaimer
Built on [Project-Silicium/Mu-Silicium](https://github.com/Project-Silicium/Mu-Silicium) and [Silicium-ACPI](https://github.com/Project-Silicium/Silicium-ACPI).
**Disclaimer:** Flashing partitions and modifying GPT layouts can erase data or soft-brick devices if performed incorrectly. Always keep a verified stock backup of `boot_a`, `xbl_a`, and GPT before starting.
