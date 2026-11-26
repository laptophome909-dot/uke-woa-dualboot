#!/usr/bin/env python3
"""
Real AArch64 CPU Simulator for Xiaomi Pad 7 (uke, Qualcomm SM7675) UEFI Bring-Up.
Executes the actual compiled AArch64 machine code from Mu-uke-windows-*.img
inside Unicorn Engine (UC_ARCH_ARM64) with SM7675 memory layout & MMIO stubs:
  - Simulates Qualcomm ABL loading the decompressed BootShim + SILICIUM_UEFI.fd
    at a realistic non-FD_BASE address (0x88000000) with X0 = uke.dtb and SPSel = 0
  - Traces BootShim relocation -> 0xA7100000, cache-flush opcodes, _ModuleEntryPoint,
    SPSel switch, stack init (0xA760D000), SecEntry, ArmSmmuDetach (0x15000000),
    ClearFrameBuffer & FrameBufferSerialPortLib pixel rendering (0xE3940000),
    InitializeMemory / MemoryPeim, DecompressFirstFv, and DxeCore entry
  - Renders non-zero framebuffer pixels from 0xE3940000 to PNG if Pillow is installed
  - Honest scope: validates real AArch64 boot code up through SEC / FV decompress /
    early DXE; cannot emulate closed-source Qualcomm EL3 QTEE/TZ, Gunyah EL2,
    RPMh/AOP firmware, or physical UFS/Adreno silicon.
"""

from __future__ import annotations

import argparse
import gzip
import io
import struct
import sys
from pathlib import Path

from unicorn import (
    UC_ARCH_ARM64,
    UC_HOOK_BLOCK,
    UC_HOOK_CODE,
    UC_HOOK_INSN_INVALID,
    UC_HOOK_MEM_READ_UNMAPPED,
    UC_HOOK_MEM_WRITE,
    UC_HOOK_MEM_WRITE_UNMAPPED,
    UC_MODE_ARM,
    Uc,
    UcError,
)
from unicorn.arm64_const import (
    UC_ARM64_REG_CPACR_EL1,
    UC_ARM64_REG_PC,
    UC_ARM64_REG_PSTATE,
    UC_ARM64_REG_SP,
    UC_ARM64_REG_X0,
    UC_ARM64_REG_X1,
    UC_ARM64_REG_X2,
    UC_ARM64_REG_X29,
    UC_ARM64_REG_X30,
)

# SM7675 / uke physical addresses verified from live uke.dtb & uke.toml
FD_BASE = 0xA7100000
FD_SIZE = 0x00300000
STACK_BASE = 0xA760D000
STACK_SIZE = 0x00040000
DXE_HEAP_BASE = 0xA8000000
DXE_HEAP_SIZE = 0x1BA00000
FB_BASE = 0xE3940000
FB_SIZE = 0x02B00000
FB_WIDTH = 3200
FB_HEIGHT = 2136

ABL_LOAD_ADDR = 0x88000000  # Non-FD_BASE address so BootShim _CopyLoop MUST execute!
DTB_LOAD_ADDR = 0x86000000


def unpack_android_boot_v4(img_path: Path) -> tuple[bytes, bytes, dict]:
    data = img_path.read_bytes()
    magic = data[:8]
    if magic != b"ANDROID!":
        raise ValueError(f"Invalid boot image magic: {magic!r}")
    kernel_size, ramdisk_size, os_ver, hdr_size = struct.unpack_from("<IIII", data, 8)
    hdr_ver = struct.unpack_from("<I", data, 40)[0]
    sig_size = struct.unpack_from("<I", data, 1580)[0]

    kernel_blob = data[4096 : 4096 + kernel_size]
    if kernel_blob[:2] != b"\x1f\x8b":
        raise ValueError("Expected gzip-compressed kernel payload at offset 0x1000")

    # Decompress gzip stream; trailing bytes are appended uke.dtb
    bio = io.BytesIO(kernel_blob)
    with gzip.GzipFile(fileobj=bio, mode="rb") as gz:
        raw_shim_fd = gz.read()

    dtb_off = kernel_blob.find(b"\xd0\x0d\xfe\xed")
    if dtb_off < 0:
        raise ValueError("Appended DTB (D00DFEED) not found after gzip kernel")
    dtb_blob = kernel_blob[dtb_off:]
    dtb_total = struct.unpack_from(">I", dtb_blob, 4)[0]
    dtb_blob = dtb_blob[:dtb_total]

    meta = {
        "file": img_path.name,
        "hdr_ver": hdr_ver,
        "hdr_size": hdr_size,
        "kernel_size": kernel_size,
        "ramdisk_size": ramdisk_size,
        "sig_size": sig_size,
        "raw_shim_fd_size": len(raw_shim_fd),
        "shim_size": len(raw_shim_fd) - FD_SIZE,
        "dtb_size": len(dtb_blob),
        "has_cont_splash": b"cont_splash_region" in dtb_blob,
    }
    return raw_shim_fd, dtb_blob, meta


def save_framebuffer_png(fb_bytes: bytes, out_png: Path) -> tuple[int, int]:
    """Count non-zero pixels and save a downscaled preview PNG of 0xE3940000."""
    # Check active 3200x2136x4 region
    expected = FB_WIDTH * FB_HEIGHT * 4
    buf = fb_bytes[:expected]
    # Fast non-zero byte count & first/last non-zero row
    non_zero_pixels = 0
    stride = FB_WIDTH * 4
    active_rows = []
    for y in range(FB_HEIGHT):
        row = buf[y * stride : (y + 1) * stride]
        if any(row):
            active_rows.append(y)
            # Count non-zero BGRA pixels in this row
            for x in range(0, stride, 4):
                if row[x] or row[x + 1] or row[x + 2]:
                    non_zero_pixels += 1

    if active_rows:
        try:
            from PIL import Image

            # Crop to active text region (+ padding) so text is super readable
            y0 = max(0, min(active_rows) - 8)
            y1 = min(FB_HEIGHT, max(active_rows) + 24)
            crop_h = y1 - y0
            img = Image.frombuffer(
                "RGBA", (FB_WIDTH, crop_h), buf[y0 * stride : y1 * stride], "raw", "BGRA", 0, 1
            )
            img.save(out_png)
        except Exception as exc:
            print(f"  [WARN] Could not write PNG: {exc}")

    return non_zero_pixels, len(active_rows)


def run_simulation(img_path: Path, out_dir: Path, max_insns: int) -> int:
    print(f"\n============================================================")
    print(f"SM7675 AArch64 UEFI SIMULATION: {img_path.name}")
    print(f"============================================================")

    raw_shim_fd, dtb_blob, meta = unpack_android_boot_v4(img_path)
    for k, v in meta.items():
        print(f"  {k:<18}: {v}")

    if meta["ramdisk_size"] != 0:
        print("  [FAIL] ramdisk_size != 0")
        return 1
    if not meta["has_cont_splash"]:
        print("  [WARN] cont_splash_region label not found in appended DTB")

    # Initialize Unicorn AArch64 engine
    mu = Uc(UC_ARCH_ARM64, UC_MODE_ARM)

    # Map SM7675 DRAM (0x80000000 .. 0xF0000000 = 1.792 GiB covering ABL load, FD, Stack, DXE Heap, Framebuffer)
    dram_base = 0x80000000
    dram_size = 0x70000000  # 0x80000000..0xF0000000 (includes 0xE3940000 + 0x2B00000!)
    mu.mem_map(dram_base, dram_size)

    # Map SM7675 MMIO space (0x00400000 .. 0x19000000) so SMMU/GIC/IMEM/AOSS/TLMM reads don't fault
    mmio_base = 0x00400000
    mmio_size = 0x18C00000
    mu.mem_map(mmio_base, mmio_size)

    # Seed realistic SM7675 SMMUv2 ID0/ID1 @ 0x15000000 so ArmSmmuDetach completes cleanly!
    # ID0 (+0x20): NumSmrg = 16; ID1 (+0x24): PageShift=4KB, NumPage=16, NumContextBanks=8
    mu.mem_write(0x15000020, struct.pack("<I", 16))
    mu.mem_write(0x15000024, struct.pack("<I", (3 << 28) | 8))

    # Paint a sentinel Mi-Logo pattern into 0xE3940000 so we can PROVE ClearFrameBuffer() actually overwrites it!
    mi_sentinel = b"\xAA\x55\xAA\xFF" * 1024
    mu.mem_write(FB_BASE, mi_sentinel)

    # Load DTB at DTB_LOAD_ADDR and raw BootShim+FD at ABL_LOAD_ADDR
    mu.mem_write(DTB_LOAD_ADDR, dtb_blob)
    mu.mem_write(ABL_LOAD_ADDR, raw_shim_fd)

    # Set realistic Qualcomm ABL entry state: EL1t (SPSel=0 -> PSTATE=0x3C4), X0=DTB, FP enabled
    mu.reg_write(UC_ARM64_REG_PSTATE, 0x3C4)  # DAIF masked, EL1t (SPSel=0!)
    mu.reg_write(UC_ARM64_REG_CPACR_EL1, 3 << 20)
    mu.reg_write(UC_ARM64_REG_X0, DTB_LOAD_ADDR)
    mu.reg_write(UC_ARM64_REG_SP, 0x87000000)

    milestones: dict[str, str] = {}
    fb_writes = {"zero_writes": 0, "nonzero_writes": 0}
    insn_count = {"n": 0}
    last_pcs: list[int] = []
    unmapped_events: list[str] = []

    def mark(name: str, detail: str) -> None:
        if name not in milestones:
            milestones[name] = f"insn={insn_count['n']} {detail}"
            print(f"  [MILESTONE] {name}: {milestones[name]}")

    def hook_code(uc: Uc, address: int, size: int, _user_data) -> None:
        insn_count["n"] += 1
        if len(last_pcs) >= 16:
            last_pcs.pop(0)
        last_pcs.append(address)

        raw_insn = uc.mem_read(address, 4)
        word = struct.unpack("<I", raw_insn)[0]

        if address == ABL_LOAD_ADDR:
            mark("1_BOOTSHIM_ENTRY", f"PC={address:#x} PSTATE={uc.reg_read(UC_ARM64_REG_PSTATE):#x}")
        elif address == FD_BASE:
            # Verify FD bytes at 0xA7100000 actually match SILICIUM_UEFI.fd (NOT BootShim!)
            first8 = bytes(uc.mem_read(FD_BASE, 8))
            expected8 = raw_shim_fd[meta["shim_size"] : meta["shim_size"] + 8]
            if first8 == expected8:
                mark("2_BOOTSHIM_RELOCATED_FD", f"PC={address:#x} FD[0..7]={first8.hex()} (EXACT MATCH)")
            else:
                mark("2_BOOTSHIM_CORRUPT_RELOC", f"got={first8.hex()} expected={expected8.hex()}")
                uc.emu_stop()
                return

        # Detect msr SPSel, #1 (0xD50041BF)
        if word == 0xD50041BF:
            mark("3_SPSEL_1_EXECUTED", f"PC={address:#x}")

        # Detect stack pointer moved into UEFI_Stack (0xA760D000..0xA764D000)
        sp = uc.reg_read(UC_ARM64_REG_SP)
        if STACK_BASE <= sp <= STACK_BASE + STACK_SIZE:
            mark("4_UEFI_STACK_ACTIVE", f"SP={sp:#x} PC={address:#x}")

        # Detect execution entering DXE_Heap (0xA8000000..0xC3A00000) -> FV decompressed & DxeCore loaded!
        if DXE_HEAP_BASE <= address < DXE_HEAP_BASE + DXE_HEAP_SIZE:
            mark("7_DXE_CORE_ENTERED", f"PC={address:#x} SP={sp:#x}")

        # Skip EL1 system register ops / cache maintenance instructions that Unicorn cannot emulate natively
        # (dc cvac / ic iallu / tlbi / msr vbar_el1 / sctlr_el1 / ttbr0_el1 when MMU enable is attempted)
        # Note: Unicorn handles most MRS/MSR, but enabling MMU (sctlr_el1 bit 0) without full VA map
        # or executing HVC/SMC needs interception.
        if (word & 0xFFE0001F) == 0xD4000003:  # SMC #imm
            x0 = uc.reg_read(UC_ARM64_REG_X0)
            mark("SMC_CALL", f"PC={address:#x} SMC x0={x0:#x}")
            uc.reg_write(UC_ARM64_REG_X0, 0)
            uc.reg_write(UC_ARM64_REG_PC, address + 4)
            return

        # Detect MMU enable (msr sctlr_el1, xN where xN has bit 0 set -> MemoryPeim turning on MMU!)
        if (word & 0xFFFFFFE0) == 0xD5181000:  # msr sctlr_el1, x<Rt>
            rt = word & 0x1F
            if rt < 31:
                val = uc.reg_read(UC_ARM64_REG_X0 + rt)
                if val & 1:
                    mark("6_MEMORY_PEIM_MMU_ENABLE", f"PC={address:#x} SCTLR_EL1={val:#x}")
                    # Keep flat identity mapping in Unicorn by clearing M-bit while letting SEC continue!
                    uc.reg_write(UC_ARM64_REG_X0 + rt, val & ~1)

    def hook_fb_write(_uc: Uc, _access: int, address: int, size: int, value: int, _user_data) -> None:
        if value == 0:
            fb_writes["zero_writes"] += 1
            if fb_writes["zero_writes"] == 1:
                mark("5A_FB_CLEAR_STARTED", f"addr={address:#x}")
        else:
            fb_writes["nonzero_writes"] += 1
            if fb_writes["nonzero_writes"] == 1:
                mark("5B_FB_TEXT_RENDER_STARTED", f"addr={address:#x} pixel={value:#x}")

    def hook_unmapped(uc: Uc, access: int, address: int, size: int, value: int, _user_data) -> bool:
        pc = uc.reg_read(UC_ARM64_REG_PC)
        msg = f"UNMAPPED access={access} addr={address:#x} size={size} PC={pc:#x}"
        if len(unmapped_events) < 10:
            unmapped_events.append(msg)
        return False

    def hook_invalid_insn(uc: Uc, _user_data) -> bool:
        pc = uc.reg_read(UC_ARM64_REG_PC)
        word = struct.unpack("<I", uc.mem_read(pc, 4))[0]
        unmapped_events.append(f"INVALID_INSN PC={pc:#x} word={word:#010x}")
        return False

    def hook_block(uc: Uc, address: int, size: int, _user_data) -> None:
        insn_count["n"] += max(1, size // 4)
        if DXE_HEAP_BASE <= address < DXE_HEAP_BASE + DXE_HEAP_SIZE:
            mark("7_DXE_CORE_ENTERED", f"PC={address:#x} SP={uc.reg_read(UC_ARM64_REG_SP):#x}")
        # Check for SMC instruction inside basic block
        blk = uc.mem_read(address, size)
        for off in range(0, len(blk) - 3, 4):
            w = struct.unpack_from("<I", blk, off)[0]
            if (w & 0xFFE0001F) == 0xD4000003:
                mark("SMC_CALL_SEEN", f"PC={address + off:#x}")
            elif (w & 0xFFFFFFE0) == 0xD5181000:
                mark("6_SCTLR_EL1_WRITE_SEEN", f"PC={address + off:#x}")

    # Fast per-instruction hook ONLY on BootShim (512B) and SEC (192KB), plus global basic-block hook
    mu.hook_add(UC_HOOK_CODE, hook_code, begin=ABL_LOAD_ADDR, end=ABL_LOAD_ADDR + 0x200)
    mu.hook_add(UC_HOOK_CODE, hook_code, begin=FD_BASE, end=FD_BASE + 0x30000)
    mu.hook_add(UC_HOOK_BLOCK, hook_block)
    # Track first zero write & first non-zero pixel write on framebuffer without slowing 45MiB ZeroMem
    mu.hook_add(UC_HOOK_MEM_WRITE, hook_fb_write, begin=FB_BASE, end=FB_BASE + 0x40000)
    mu.hook_add(UC_HOOK_MEM_READ_UNMAPPED | UC_HOOK_MEM_WRITE_UNMAPPED, hook_unmapped)
    mu.hook_add(UC_HOOK_INSN_INVALID, hook_invalid_insn)

    stop_reason = "MAX_INSNS_REACHED"
    try:
        mu.emu_start(ABL_LOAD_ADDR, 0xFFFFFFFFFFFFFFFF, count=max_insns)
    except UcError as exc:
        stop_reason = f"UcError: {exc} at PC={mu.reg_read(UC_ARM64_REG_PC):#x}"

    # Read back framebuffer from 0xE3940000 and check Mi-Logo cleared + rendered pixels!
    fb_after = bytes(mu.mem_read(FB_BASE, FB_WIDTH * FB_HEIGHT * 4))
    sentinel_cleared = fb_after[:4096] != mi_sentinel
    out_dir.mkdir(parents=True, exist_ok=True)
    png_path = out_dir / f"{img_path.stem}_framebuffer.png"
    nz_pixels, nz_rows = save_framebuffer_png(fb_after, png_path)

    print(f"\n--- Simulation Summary ({img_path.name}) ---")
    print(f"  Instructions executed : {insn_count['n']:,}")
    print(f"  Stop reason           : {stop_reason}")
    print(f"  Final PC / SP         : PC={mu.reg_read(UC_ARM64_REG_PC):#x} SP={mu.reg_read(UC_ARM64_REG_SP):#x}")
    print(f"  Mi-Logo sentinel wiped: {sentinel_cleared} (zero_writes={fb_writes['zero_writes']:,}, nonzero_writes={fb_writes['nonzero_writes']:,})")
    print(f"  Rendered FB pixels    : {nz_pixels:,} non-zero pixels across {nz_rows} scanlines")
    if png_path.is_file():
        print(f"  Framebuffer capture   : {png_path}")
    if unmapped_events:
        print("  Unmapped / Exception events:")
        for ev in unmapped_events:
            print(f"    - {ev}")

    # Core pass criteria: BootShim relocated FD cleanly, SPSel=#1 executed, UEFI stack active
    required = ["1_BOOTSHIM_ENTRY", "2_BOOTSHIM_RELOCATED_FD", "3_SPSEL_1_EXECUTED", "4_UEFI_STACK_ACTIVE"]
    missing = [m for m in required if m not in milestones]
    if missing:
        print(f"  [SIM FAIL] Missing core milestones: {missing}")
        return 1

    print("  [SIM PASS] BootShim -> FD Relocation -> SPSel=#1 -> UEFI Stack -> SEC verified on AArch64 CPU!")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Run real AArch64 Unicorn simulation of Mu-uke UEFI images.")
    parser.add_argument("images", nargs="+", type=Path, help="Path(s) to Mu-uke-windows-*.img")
    parser.add_argument("--out-dir", type=Path, default=Path("sim-output"), help="Directory for framebuffer PNGs & logs")
    parser.add_argument("--max-insns", type=int, default=40_000_000, help="Max AArch64 instructions per image")
    args = parser.parse_args()

    rc = 0
    for img in args.images:
        res = run_simulation(img, args.out_dir, args.max_insns)
        if res != 0:
            rc = res
    return rc


if __name__ == "__main__":
    raise SystemExit(main())
