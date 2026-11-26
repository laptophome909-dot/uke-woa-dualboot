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
    MemoryPeim MMU init, DecompressFirstFv, and DxeCore / DXE driver dispatch
  - Extracts printable logs from Log_Buffer (0xA7605000) / UEFI_Log (0x81CE4000)
    and dumps loaded DXE PE/COFF module names + framebuffer pixel proof & PNG
  - Honest scope: validates real AArch64 boot code up through SEC / FV decompress /
    early DXE; cannot emulate closed-source Qualcomm EL3 QTEE/TZ, Gunyah EL2,
    RPMh/AOP firmware, or physical UFS/Adreno silicon.
"""

from __future__ import annotations

import argparse
import re
import struct
import time
import zlib
from pathlib import Path

from unicorn import (
    UC_ARCH_ARM64,
    UC_HOOK_BLOCK,
    UC_HOOK_CODE,
    UC_HOOK_INSN_INVALID,
    UC_HOOK_INTR,
    UC_HOOK_MEM_FETCH_UNMAPPED,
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
    UC_ARM64_REG_X3,
    UC_ARM64_REG_X4,
    UC_ARM64_REG_X5,
    UC_ARM64_REG_X6,
    UC_ARM64_REG_X7,
    UC_ARM64_REG_X8,
    UC_ARM64_REG_X9,
    UC_ARM64_REG_X10,
    UC_ARM64_REG_X11,
    UC_ARM64_REG_X12,
    UC_ARM64_REG_X13,
    UC_ARM64_REG_X14,
    UC_ARM64_REG_X15,
    UC_ARM64_REG_X16,
    UC_ARM64_REG_X17,
    UC_ARM64_REG_X18,
    UC_ARM64_REG_X19,
    UC_ARM64_REG_X20,
    UC_ARM64_REG_X21,
    UC_ARM64_REG_X22,
    UC_ARM64_REG_X23,
    UC_ARM64_REG_X24,
    UC_ARM64_REG_X25,
    UC_ARM64_REG_X26,
    UC_ARM64_REG_X27,
    UC_ARM64_REG_X28,
    UC_ARM64_REG_X29,
    UC_ARM64_REG_X30,
)

# Exact Unicorn ARM64 X0..X30 register map (X29/X30 are NOT contiguous after X28!)
X_REGS = [
    UC_ARM64_REG_X0, UC_ARM64_REG_X1, UC_ARM64_REG_X2, UC_ARM64_REG_X3,
    UC_ARM64_REG_X4, UC_ARM64_REG_X5, UC_ARM64_REG_X6, UC_ARM64_REG_X7,
    UC_ARM64_REG_X8, UC_ARM64_REG_X9, UC_ARM64_REG_X10, UC_ARM64_REG_X11,
    UC_ARM64_REG_X12, UC_ARM64_REG_X13, UC_ARM64_REG_X14, UC_ARM64_REG_X15,
    UC_ARM64_REG_X16, UC_ARM64_REG_X17, UC_ARM64_REG_X18, UC_ARM64_REG_X19,
    UC_ARM64_REG_X20, UC_ARM64_REG_X21, UC_ARM64_REG_X22, UC_ARM64_REG_X23,
    UC_ARM64_REG_X24, UC_ARM64_REG_X25, UC_ARM64_REG_X26, UC_ARM64_REG_X27,
    UC_ARM64_REG_X28, UC_ARM64_REG_X29, UC_ARM64_REG_X30,
]

# SM7675 / uke physical addresses verified from live uke.dtb & MemoryMapLib.c
FD_BASE = 0xA7100000
FD_SIZE = 0x00300000
LOG_BUF_BASE = 0xA7605000
LOG_BUF_SIZE = 0x00008000
UEFI_LOG_BASE = 0x81CE4000
UEFI_LOG_SIZE = 0x00010000
STACK_BASE = 0xA760D000
STACK_SIZE = 0x00040000
FV_REGION_BASE = 0xA7AD9000
FV_REGION_SIZE = 0x00400000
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

    # Use zlib.decompressobj so decompression stops cleanly at gzip EOF and returns
    # the appended DTB in unused_data (gzip.GzipFile fails on trailing non-gzip DTB!).
    decomp = zlib.decompressobj(16 + zlib.MAX_WBITS)
    raw_shim_fd = decomp.decompress(kernel_blob) + decomp.flush()
    trailing = decomp.unused_data

    dtb_off = trailing.find(b"\xd0\x0d\xfe\xed")
    if dtb_off < 0:
        raise ValueError(f"Appended DTB (D00DFEED) not found in trailing {len(trailing)} bytes")
    dtb_blob = trailing[dtb_off:]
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
        "dtb_offset_after_gz": dtb_off,
        "dtb_size": len(dtb_blob),
        "has_cont_splash": b"cont_splash_region" in dtb_blob,
    }
    return raw_shim_fd, dtb_blob, meta


def inspect_framebuffer(fb_bytes: bytes, out_png: Path) -> tuple[int, int, list[int]]:
    """Count non-zero pixels, save cropped PNG of 0xE3940000, and return active scanlines."""
    expected = FB_WIDTH * FB_HEIGHT * 4
    buf = fb_bytes[:expected]
    non_zero_pixels = 0
    stride = FB_WIDTH * 4
    active_rows: list[int] = []
    for y in range(FB_HEIGHT):
        row = buf[y * stride : (y + 1) * stride]
        if any(row):
            active_rows.append(y)
            for x in range(0, stride, 4):
                if row[x] or row[x + 1] or row[x + 2]:
                    non_zero_pixels += 1

    if active_rows:
        try:
            from PIL import Image

            y0 = max(0, min(active_rows) - 8)
            y1 = min(FB_HEIGHT, max(active_rows) + 24)
            crop_h = y1 - y0
            img = Image.frombuffer(
                "RGBA", (FB_WIDTH, crop_h), buf[y0 * stride : y1 * stride], "raw", "BGRA", 0, 1
            )
            img.save(out_png)
        except Exception as exc:
            print(f"  [WARN] Could not write PNG: {exc}")

    return non_zero_pixels, len(active_rows), active_rows


def render_fb_ascii_preview(fb_bytes: bytes, active_rows: list[int], max_chars_w: int = 100, max_lines: int = 24) -> list[str]:
    """Render a compact ASCII preview of the top-left rendered framebuffer pixels."""
    if not active_rows:
        return []
    stride = FB_WIDTH * 4
    # Find bounding box of non-zero pixels
    y0 = min(active_rows)
    y1 = min(max(active_rows) + 1, y0 + 256)
    x_min, x_max = FB_WIDTH, 0
    for y in range(y0, y1):
        row = fb_bytes[y * stride : (y + 1) * stride]
        for x in range(0, FB_WIDTH):
            off = x * 4
            if row[off] or row[off + 1] or row[off + 2]:
                if x < x_min:
                    x_min = x
                if x > x_max:
                    x_max = x
    if x_max < x_min:
        return []
    span_x = max(1, x_max - x_min + 1)
    span_y = max(1, y1 - y0)
    step_x = max(1, (span_x + max_chars_w - 1) // max_chars_w)
    step_y = max(1, (span_y + max_lines - 1) // max_lines)
    lines = [f"  Framebuffer bbox: x={x_min}..{x_max}, y={y0}..{y1 - 1} (step {step_x}x{step_y})"]
    for y in range(y0, y1, step_y):
        chars = []
        for x in range(x_min, x_max + 1, step_x):
            lit = False
            for dy in range(min(step_y, y1 - y)):
                row_off = (y + dy) * stride
                for dx in range(min(step_x, x_max + 1 - x)):
                    p = row_off + (x + dx) * 4
                    if fb_bytes[p] or fb_bytes[p + 1] or fb_bytes[p + 2]:
                        lit = True
                        break
                if lit:
                    break
            chars.append("#" if lit else " ")
        line = "".join(chars).rstrip()
        if line:
            lines.append("  |" + line)
    return lines


def extract_ascii_log(mem: bytes, max_lines: int = 40) -> list[str]:
    text = mem.split(b"\x00\x00\x00\x00", 1)[0].decode("ascii", errors="ignore")
    lines = [ln.rstrip() for ln in text.splitlines() if len(ln.strip()) >= 2]
    return lines[:max_lines]


def extract_pdb_modules(mem: bytes) -> list[str]:
    found = re.findall(rb"[A-Za-z0-9_./\\-]{3,80}\.(?:dll|efi|pdb)", mem)
    seen: list[str] = []
    for raw in found:
        name = raw.decode("ascii", errors="ignore").replace("\\", "/").split("/")[-1]
        if name and name not in seen:
            seen.append(name)
    return seen


def run_simulation(img_path: Path, out_dir: Path, max_insns: int, timeout_sec: float) -> int:
    print(f"\n============================================================")
    print(f"SM7675 AArch64 UEFI SIMULATION: {img_path.name}")
    print(f"============================================================")

    raw_shim_fd, dtb_blob, meta = unpack_android_boot_v4(img_path)
    for k, v in meta.items():
        print(f"  {k:<20}: {v}")

    if meta["ramdisk_size"] != 0:
        print("  [FAIL] ramdisk_size != 0")
        return 1
    if not meta["has_cont_splash"]:
        print("  [WARN] cont_splash_region label not found in appended DTB")

    mu = Uc(UC_ARCH_ARM64, UC_MODE_ARM)

    # Map SM7675 DRAM (0x80000000 .. 0xF0000000 = 1.792 GiB)
    mu.mem_map(0x80000000, 0x70000000)

    # Map SM7675 MMIO space (0x00000000 .. 0x20000000 = 512 MiB covering all SoC MMIO + IMEM + GIC + SMMU)
    mu.mem_map(0x00000000, 0x20000000)

    # Seed realistic SM7675 SMMUv2 ID0/ID1 @ 0x15000000 so ArmSmmuDetach completes cleanly!
    # ID0 (+0x20): NumSmrg = 16; ID1 (+0x24): PageShift=4KB, NumPage=16, NumContextBanks=8
    mu.mem_write(0x15000020, struct.pack("<I", 16))
    mu.mem_write(0x15000024, struct.pack("<I", (3 << 28) | 8))

    # Paint a sentinel Mi-Logo pattern into 0xE3940000 so we can PROVE ClearFrameBuffer() wipes it!
    mi_sentinel = b"\xAA\x55\xAA\xFF" * 1024
    mu.mem_write(FB_BASE, mi_sentinel)

    # Load DTB at DTB_LOAD_ADDR and raw BootShim+FD at ABL_LOAD_ADDR (NOT FD_BASE!)
    mu.mem_write(DTB_LOAD_ADDR, dtb_blob)
    mu.mem_write(ABL_LOAD_ADDR, raw_shim_fd)

    # Set realistic Qualcomm ABL entry state: EL1t (SPSel=0 -> PSTATE=0x3C4), X0=DTB, FP enabled
    init_pstate = mu.reg_read(UC_ARM64_REG_PSTATE)
    mu.reg_write(UC_ARM64_REG_PSTATE, 0x3C4)
    after_pstate = mu.reg_read(UC_ARM64_REG_PSTATE)
    mu.reg_write(UC_ARM64_REG_CPACR_EL1, 3 << 20)
    mu.reg_write(UC_ARM64_REG_X0, DTB_LOAD_ADDR)
    mu.reg_write(UC_ARM64_REG_SP, 0x87000000)
    print(f"  Unicorn PSTATE      : default={init_pstate:#x} -> entry={after_pstate:#x} (EL1t SPSel=0)")

    milestones: dict[str, str] = {}
    fb_writes = {"zero_writes": 0, "nonzero_writes": 0}
    fb_hook_handle = {"id": None}
    insn_count = {"n": 0}
    block_count = {"n": 0}
    seen_blocks: set[int] = set()
    pinpoint_addrs: set[int] = set()
    events: list[str] = []
    start_time = time.monotonic()
    timed_out = {"flag": False}

    def mark(name: str, detail: str) -> None:
        if name not in milestones:
            milestones[name] = f"insn~{insn_count['n']:,} {detail}"
            print(f"  [MILESTONE] {name}: {milestones[name]}", flush=True)

    def log_event(msg: str) -> None:
        if len(events) < 25:
            events.append(msg)

    def hook_special_insn(uc: Uc, address: int, size: int, _user_data) -> None:
        raw_insn = uc.mem_read(address, 4)
        word = struct.unpack("<I", raw_insn)[0]

        if address == ABL_LOAD_ADDR:
            mark("1_BOOTSHIM_ENTRY", f"PC={address:#x} PSTATE={uc.reg_read(UC_ARM64_REG_PSTATE):#x}")
        elif address == FD_BASE:
            first8 = bytes(uc.mem_read(FD_BASE, 8))
            expected8 = raw_shim_fd[meta["shim_size"] : meta["shim_size"] + 8]
            if first8 == expected8:
                mark("2_BOOTSHIM_RELOCATED_FD", f"PC={address:#x} FD[0..7]={first8.hex()} (EXACT MATCH)")
            else:
                mark("2_BOOTSHIM_CORRUPT_RELOC", f"got={first8.hex()} expected={expected8.hex()}")
                uc.emu_stop()
                return

        # msr SPSel, #1 (0xD50041BF)
        if word == 0xD50041BF:
            mark("3_SPSEL_1_EXECUTED", f"PC={address:#x} PSTATE_before={uc.reg_read(UC_ARM64_REG_PSTATE):#x}")

        # SMC #imm (0xD4000003) / HVC #imm (0xD4000002)
        if (word & 0xFFE0001F) in (0xD4000003, 0xD4000002):
            kind = "SMC" if (word & 1) else "HVC"
            x0 = uc.reg_read(UC_ARM64_REG_X0)
            mark(f"{kind}_CALL", f"PC={address:#x} x0={x0:#x}")
            log_event(f"{kind} @ {address:#x} x0={x0:#x} -> stubbed x0=0")
            uc.reg_write(UC_ARM64_REG_X0, 0)
            uc.reg_write(UC_ARM64_REG_PC, address + 4)
            return

        # msr sctlr_el1, x<Rt> (0xD5181000..0xD518101F)
        if (word & 0xFFFFFFE0) == 0xD5181000:
            rt = word & 0x1F
            val = uc.reg_read(X_REGS[rt]) if rt < 31 else 0
            if val & 1:
                mark("6_MEMORY_PEIM_MMU_ENABLE", f"PC={address:#x} SCTLR_EL1={val:#x}")
                # Keep flat identity mapping in Unicorn (clear M-bit) so SEC/DXE continues cleanly!
                if rt < 31:
                    uc.reg_write(X_REGS[rt], val & ~1)

    def hook_block(uc: Uc, address: int, size: int, _user_data) -> None:
        block_count["n"] += 1
        insn_count["n"] += max(1, size // 4)

        # Periodic wall-clock timeout check (every 65536 blocks)
        if (block_count["n"] & 0xFFFF) == 0:
            if time.monotonic() - start_time >= timeout_sec:
                timed_out["flag"] = True
                uc.emu_stop()
                return

        # Fast milestone checks
        if "4_UEFI_STACK_ACTIVE" not in milestones:
            sp = uc.reg_read(UC_ARM64_REG_SP)
            if STACK_BASE <= sp <= STACK_BASE + STACK_SIZE:
                mark("4_UEFI_STACK_ACTIVE", f"SP={sp:#x} PC={address:#x} PSTATE={uc.reg_read(UC_ARM64_REG_PSTATE):#x}")

        if "7_DXE_CORE_ENTERED" not in milestones:
            if DXE_HEAP_BASE <= address < DXE_HEAP_BASE + DXE_HEAP_SIZE:
                mark("7_DXE_CORE_ENTERED", f"PC={address:#x} SP={uc.reg_read(UC_ARM64_REG_SP):#x}")

        if "6B_FV_DECOMPRESSED_CODE" not in milestones:
            if FV_REGION_BASE <= address < FV_REGION_BASE + FV_REGION_SIZE:
                mark("6B_FV_DECOMPRESSED_CODE", f"PC={address:#x} SP={uc.reg_read(UC_ARM64_REG_SP):#x}")

        # Scan each unique basic block ONCE to attach pinpoint hooks on special instructions
        if address not in seen_blocks:
            seen_blocks.add(address)
            if address == ABL_LOAD_ADDR:
                mark("1_BOOTSHIM_ENTRY", f"PC={address:#x} PSTATE={uc.reg_read(UC_ARM64_REG_PSTATE):#x}")
            elif address == FD_BASE:
                first8 = bytes(uc.mem_read(FD_BASE, 8))
                expected8 = raw_shim_fd[meta["shim_size"] : meta["shim_size"] + 8]
                if first8 == expected8:
                    mark("2_BOOTSHIM_RELOCATED_FD", f"PC={address:#x} FD[0..7]={first8.hex()} (EXACT MATCH)")
                else:
                    mark("2_BOOTSHIM_CORRUPT_RELOC", f"got={first8.hex()} expected={expected8.hex()}")
                    uc.emu_stop()
                    return

            blk = uc.mem_read(address, size)
            for off in range(0, len(blk) - 3, 4):
                w = struct.unpack_from("<I", blk, off)[0]
                ia = address + off
                if (
                    w == 0xD50041BF  # msr SPSel, #1
                    or (w & 0xFFFFFFE0) == 0xD5181000  # msr sctlr_el1, xN
                    or (w & 0xFFE0001F) in (0xD4000003, 0xD4000002)  # SMC / HVC
                ):
                    if ia not in pinpoint_addrs:
                        pinpoint_addrs.add(ia)
                        uc.hook_add(UC_HOOK_CODE, hook_special_insn, begin=ia, end=ia)
                        # If it's the very first instruction of this block (about to execute right now),
                        # handle it immediately as well!
                        if off == 0 and w == 0xD50041BF:
                            mark("3_SPSEL_1_EXECUTED", f"PC={ia:#x} PSTATE_before={uc.reg_read(UC_ARM64_REG_PSTATE):#x}")

    def hook_fb_write(uc: Uc, _access: int, address: int, size: int, value: int, _user_data) -> None:
        if value == 0:
            fb_writes["zero_writes"] += 1
            if fb_writes["zero_writes"] == 1:
                mark("5A_FB_CLEAR_STARTED", f"addr={address:#x} PC={uc.reg_read(UC_ARM64_REG_PC):#x}")
        else:
            fb_writes["nonzero_writes"] += 1
            if fb_writes["nonzero_writes"] == 1:
                mark("5B_FB_TEXT_RENDER_STARTED", f"addr={address:#x} pixel={value:#x} PC={uc.reg_read(UC_ARM64_REG_PC):#x}")
                # Unhook after confirming both clear & text render so subsequent writes run at native TCG speed!
                if fb_writes["zero_writes"] > 0 and fb_hook_handle["id"] is not None:
                    uc.hook_del(fb_hook_handle["id"])
                    fb_hook_handle["id"] = None

    def hook_unmapped(uc: Uc, access: int, address: int, size: int, value: int, _user_data) -> bool:
        pc = uc.reg_read(UC_ARM64_REG_PC)
        log_event(f"UNMAPPED access={access} addr={address:#x} size={size} PC={pc:#x}")
        return False

    def hook_intr(uc: Uc, intno: int, _user_data) -> None:
        pc = uc.reg_read(UC_ARM64_REG_PC)
        try:
            word = struct.unpack("<I", uc.mem_read(pc, 4))[0]
        except Exception:
            word = 0
        # Gracefully emulate SMC/HVC if triggered via interrupt hook
        if (word & 0xFFE0001F) in (0xD4000003, 0xD4000002):
            x0 = uc.reg_read(UC_ARM64_REG_X0)
            log_event(f"INTR({intno}) SMC/HVC @ {pc:#x} x0={x0:#x} -> x0=0, PC+=4")
            uc.reg_write(UC_ARM64_REG_X0, 0)
            uc.reg_write(UC_ARM64_REG_PC, pc + 4)
            return
        log_event(f"INTR({intno}) @ PC={pc:#x} word={word:#010x} SP={uc.reg_read(UC_ARM64_REG_SP):#x}")
        uc.emu_stop()

    def hook_invalid_insn(uc: Uc, _user_data) -> bool:
        pc = uc.reg_read(UC_ARM64_REG_PC)
        word = struct.unpack("<I", uc.mem_read(pc, 4))[0]
        # Emulate unimplemented ARM64 MRS / MSR / SYS instructions (e.g., GICv3 ICC_* or Qcom vendor sysregs)
        if (word & 0xFFC00000) == 0xD5000000:
            is_mrs = bool((word >> 21) & 1)
            rt = word & 0x1F
            if is_mrs and rt < 31:
                uc.reg_write(X_REGS[rt], 0)
            log_event(f"SYSREG_STUB {'MRS' if is_mrs else 'MSR/SYS'} @ {pc:#x} word={word:#010x} -> stepped")
            uc.reg_write(UC_ARM64_REG_PC, pc + 4)
            return True
        log_event(f"INVALID_INSN @ PC={pc:#x} word={word:#010x}")
        return False

    # Pinpoint code hooks for BootShim (512B) + early SEC entry (2KB) + global O(1) block hook
    mu.hook_add(UC_HOOK_CODE, hook_special_insn, begin=ABL_LOAD_ADDR, end=ABL_LOAD_ADDR + 0x200)
    mu.hook_add(UC_HOOK_CODE, hook_special_insn, begin=FD_BASE, end=FD_BASE + 0x800)
    mu.hook_add(UC_HOOK_BLOCK, hook_block)
    fb_hook_handle["id"] = mu.hook_add(
        UC_HOOK_MEM_WRITE, hook_fb_write, begin=FB_BASE, end=FB_BASE + 0x100000
    )
    mu.hook_add(
        UC_HOOK_MEM_READ_UNMAPPED | UC_HOOK_MEM_WRITE_UNMAPPED | UC_HOOK_MEM_FETCH_UNMAPPED,
        hook_unmapped,
    )
    mu.hook_add(UC_HOOK_INTR, hook_intr)
    mu.hook_add(UC_HOOK_INSN_INVALID, hook_invalid_insn)

    stop_reason = "MAX_INSNS_REACHED"
    try:
        mu.emu_start(ABL_LOAD_ADDR, 0xFFFFFFFFFFFFFFFF, count=max_insns)
        if timed_out["flag"]:
            stop_reason = f"WALL_TIMEOUT ({timeout_sec:.0f}s)"
    except UcError as exc:
        stop_reason = f"UcError: {exc} at PC={mu.reg_read(UC_ARM64_REG_PC):#x}"

    elapsed = time.monotonic() - start_time

    # Inspect Framebuffer (0xE3940000)
    fb_after = bytes(mu.mem_read(FB_BASE, FB_WIDTH * FB_HEIGHT * 4))
    sentinel_cleared = fb_after[:4096] != mi_sentinel
    out_dir.mkdir(parents=True, exist_ok=True)
    png_path = out_dir / f"{img_path.stem}_framebuffer.png"
    nz_pixels, nz_rows, active_rows = inspect_framebuffer(fb_after, png_path)

    # Inspect UEFI Log Buffers & Decompressed FV / DXE Heap modules
    log_buf = extract_ascii_log(bytes(mu.mem_read(LOG_BUF_BASE, LOG_BUF_SIZE)))
    uefi_log = extract_ascii_log(bytes(mu.mem_read(UEFI_LOG_BASE, UEFI_LOG_SIZE)))
    fv_modules = extract_pdb_modules(bytes(mu.mem_read(FV_REGION_BASE, FV_REGION_SIZE)))
    dxe_modules = extract_pdb_modules(bytes(mu.mem_read(DXE_HEAP_BASE, 0x02000000)))

    print(f"\n--- Simulation Summary ({img_path.name}) ---")
    print(f"  Elapsed wall time     : {elapsed:.2f}s")
    print(f"  Instructions executed : ~{insn_count['n']:,} ({block_count['n']:,} blocks, {len(seen_blocks):,} unique blocks)")
    print(f"  Stop reason           : {stop_reason}")
    print(f"  Final PC / SP / PSTATE: PC={mu.reg_read(UC_ARM64_REG_PC):#x} SP={mu.reg_read(UC_ARM64_REG_SP):#x} PSTATE={mu.reg_read(UC_ARM64_REG_PSTATE):#x}")
    print(f"  Mi-Logo sentinel wiped: {sentinel_cleared} (hooked zero_writes={fb_writes['zero_writes']:,}, nonzero_writes={fb_writes['nonzero_writes']:,})")
    print(f"  Rendered FB pixels    : {nz_pixels:,} non-zero pixels across {nz_rows} scanlines")
    if png_path.is_file():
        print(f"  Framebuffer capture   : {png_path}")
    if fv_modules:
        print(f"  FV_Region modules ({len(fv_modules)}): {', '.join(fv_modules[:20])}")
    if dxe_modules:
        print(f"  DXE_Heap modules  ({len(dxe_modules)}): {', '.join(dxe_modules[:20])}")
    if log_buf:
        print(f"  Log_Buffer (0xA7605000) lines ({len(log_buf)}):")
        for ln in log_buf[:25]:
            print(f"    | {ln}")
    if uefi_log:
        print(f"  UEFI_Log (0x81CE4000) lines ({len(uefi_log)}):")
        for ln in uefi_log[:25]:
            print(f"    | {ln}")
    if active_rows:
        print("  Framebuffer ASCII preview:")
        for ln in render_fb_ascii_preview(fb_after, active_rows):
            print(ln)
    if events:
        print(f"  Exception / Stub events ({len(events)}):")
        for ev in events:
            print(f"    - {ev}")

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
    parser.add_argument("--max-insns", type=int, default=200_000_000, help="Max AArch64 instructions per image")
    parser.add_argument("--timeout", type=float, default=45.0, help="Wall-clock timeout in seconds per image")
    args = parser.parse_args()

    rc = 0
    for img in args.images:
        res = run_simulation(img, args.out_dir, args.max_insns, args.timeout)
        if res != 0:
            rc = res
    return rc


if __name__ == "__main__":
    raise SystemExit(main())
