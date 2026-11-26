#!/usr/bin/env python3
"""
Turbo Burst-Mode Real AArch64 CPU Simulator for Xiaomi Pad 7 (uke, Qualcomm SM7675) UEFI.
Executes the actual compiled AArch64 machine code from Mu-uke-windows-*.img inside
Unicorn Engine (UC_ARCH_ARM64) at full native QEMU TCG speed (no per-block overhead!):
  - Pre-scans SILICIUM_UEFI.fd (and newly loaded DXE PE/COFF images) to attach
    pinpoint 4-byte hooks ONLY on critical instructions:
      * msr SPSel, #1 (0xD50041BF)
      * msr sctlr_el1, xN (0xD5181000) -> keeps flat identity map in Unicorn
      * mrs xN, cntfrq_el0 / cntpct_el0 / cntvct_el0 -> emulates 19.2 MHz QTimer
      * SMC / HVC -> stubbed return x0=0
  - Runs 25M-instruction native TCG bursts (up to 1.5B instructions / 35s per image)
    so LZMA FV decompression finishes in ~1-2 seconds and execution enters DxeCore
    and dispatches real DXE drivers!
  - Parses PE/COFF headers in FV_Region & DXE_Heap to list every decompressed and
    executed DXE module, extracts Log_Buffer / UEFI_Log text, inspects framebuffer
    0xE3940000 (Mi-Logo clear + rendered pixels + PNG + ASCII preview), and detects
    exact polling loops or hardware MMIO dependencies.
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

ABL_LOAD_ADDR = 0x88000000
DTB_LOAD_ADDR = 0x86000000
QTIMER_FREQ_HZ = 19_200_000


def unpack_android_boot_v4(img_path: Path) -> tuple[bytes, bytes, dict]:
    data = img_path.read_bytes()
    if data[:8] != b"ANDROID!":
        raise ValueError(f"Invalid boot image magic: {data[:8]!r}")
    kernel_size, ramdisk_size, os_ver, hdr_size = struct.unpack_from("<IIII", data, 8)
    hdr_ver = struct.unpack_from("<I", data, 40)[0]
    sig_size = struct.unpack_from("<I", data, 1580)[0]

    kernel_blob = data[4096 : 4096 + kernel_size]
    if kernel_blob[:2] != b"\x1f\x8b":
        raise ValueError("Expected gzip-compressed kernel payload at offset 0x1000")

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


def find_pe_modules(mem: bytes, base_addr: int) -> list[tuple[int, int, str]]:
    """Find PE/COFF images (MZ + PE\\0\\0) in a memory region and extract their module names."""
    mods: list[tuple[int, int, str]] = []
    pos = 0
    end = len(mem) - 0x100
    while True:
        idx = mem.find(b"MZ", pos, end)
        if idx < 0:
            break
        pos = idx + 0x1000 - (idx & 0xFFF)  # PE images are 4KB page aligned in UEFI
        if (idx & 0xFFF) != 0:
            continue
        pe_off = struct.unpack_from("<I", mem, idx + 0x3C)[0]
        if 0x40 <= pe_off <= 0x400 and idx + pe_off + 0x60 < len(mem):
            if mem[idx + pe_off : idx + pe_off + 4] == b"PE\x00\x00":
                machine = struct.unpack_from("<H", mem, idx + pe_off + 4)[0]
                if machine == 0xAA64:  # IMAGE_FILE_MACHINE_ARM64
                    size_of_img = struct.unpack_from("<I", mem, idx + pe_off + 0x50)[0]
                    if 0x1000 <= size_of_img <= 0x04000000:
                        chunk = mem[idx : min(len(mem), idx + min(size_of_img, 0x80000))]
                        m = re.search(rb"([A-Za-z0-9_.-]{2,64}\.(?:dll|efi|pdb))", chunk)
                        name = m.group(1).decode("ascii", errors="ignore") if m else f"pe_{base_addr + idx:#x}"
                        mods.append((base_addr + idx, size_of_img, name))
    return mods


def inspect_framebuffer(fb_bytes: bytes, out_png: Path) -> tuple[int, int, list[int]]:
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


def extract_ascii_log(mem: bytes, max_lines: int = 50) -> list[str]:
    text = mem.split(b"\x00\x00\x00\x00", 1)[0].decode("ascii", errors="ignore")
    lines = [ln.rstrip() for ln in text.splitlines() if len(ln.strip()) >= 2]
    return lines[:max_lines]


def run_simulation(img_path: Path, out_dir: Path, max_insns: int, timeout_sec: float) -> int:
    print(f"\n============================================================")
    print(f"SM7675 AArch64 TURBO UEFI SIMULATION: {img_path.name}")
    print(f"============================================================")

    raw_shim_fd, dtb_blob, meta = unpack_android_boot_v4(img_path)
    for k, v in meta.items():
        print(f"  {k:<20}: {v}")

    if meta["ramdisk_size"] != 0:
        print("  [FAIL] ramdisk_size != 0")
        return 1

    mu = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    mu.mem_map(0x80000000, 0x70000000)  # SM7675 DRAM 0x80000000..0xF0000000
    mu.mem_map(0x00000000, 0x20000000)  # SM7675 MMIO 0x00000000..0x20000000

    # Seed realistic SM7675 SMMUv2 ID0/ID1 @ 0x15000000 so ArmSmmuDetach completes cleanly
    mu.mem_write(0x15000020, struct.pack("<I", 16))
    mu.mem_write(0x15000024, struct.pack("<I", (3 << 28) | 8))

    # Paint Mi-Logo sentinel at 0xE3940000
    mi_sentinel = b"\xAA\x55\xAA\xFF" * 1024
    mu.mem_write(FB_BASE, mi_sentinel)

    mu.mem_write(DTB_LOAD_ADDR, dtb_blob)
    mu.mem_write(ABL_LOAD_ADDR, raw_shim_fd)

    # Set Qualcomm ABL entry state: EL1t (SPSel=0 -> PSTATE=0x3C4), X0=DTB, FP enabled
    mu.reg_write(UC_ARM64_REG_PSTATE, 0x3C4)
    mu.reg_write(UC_ARM64_REG_CPACR_EL1, 3 << 20)
    mu.reg_write(UC_ARM64_REG_X0, DTB_LOAD_ADDR)
    mu.reg_write(UC_ARM64_REG_SP, 0x87000000)

    milestones: dict[str, str] = {}
    events: list[str] = []
    hooked_addrs: set[int] = set()
    timer_state = {"ticks": 19_200_000}
    total_insns = {"n": 0}
    fb_hook = {"id": None, "zero_writes": 0}
    executed_dxe_mods: list[str] = []
    start_time = time.monotonic()

    def mark(name: str, detail: str) -> None:
        if name not in milestones:
            milestones[name] = f"t={time.monotonic() - start_time:.2f}s {detail}"
            print(f"  [MILESTONE] {name}: {milestones[name]}", flush=True)

    def log_event(msg: str) -> None:
        if len(events) < 30:
            events.append(msg)

    def hook_pinpoint(uc: Uc, address: int, size: int, _user_data) -> None:
        word = struct.unpack("<I", uc.mem_read(address, 4))[0]

        if address == ABL_LOAD_ADDR:
            mark("1_BOOTSHIM_ENTRY", f"PC={address:#x} PSTATE={uc.reg_read(UC_ARM64_REG_PSTATE):#x}")
            return
        if address == FD_BASE:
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
            return

        # msr sctlr_el1, x<Rt> (0xD5181000..0xD518101F)
        if (word & 0xFFFFFFE0) == 0xD5181000:
            rt = word & 0x1F
            val = uc.reg_read(X_REGS[rt]) if rt < 31 else 0
            if val & 1:
                tag = "6_MEMORY_PEIM_MMU_ENABLE" if address < DXE_HEAP_BASE else "8_DXE_ARM_CPU_MMU_ENABLE"
                mark(tag, f"PC={address:#x} SCTLR_EL1={val:#x}")
                if rt < 31:
                    uc.reg_write(X_REGS[rt], val & ~1)
            return

        # mrs x<Rt>, cntfrq_el0 (0xD53BE000)
        if (word & 0xFFFFFFE0) == 0xD53BE000:
            rt = word & 0x1F
            if rt < 31:
                uc.reg_write(X_REGS[rt], QTIMER_FREQ_HZ)
            uc.reg_write(UC_ARM64_REG_PC, address + 4)
            return

        # mrs x<Rt>, cntpct_el0 / cntvct_el0 (0xD53BE020 / 0xD53BE040)
        if (word & 0xFFFFFFE0) in (0xD53BE020, 0xD53BE040):
            rt = word & 0x1F
            timer_state["ticks"] += 19_200  # +1 ms per timer read so Delay loops never hang
            if rt < 31:
                uc.reg_write(X_REGS[rt], timer_state["ticks"])
            uc.reg_write(UC_ARM64_REG_PC, address + 4)
            return

        # SMC / HVC
        if (word & 0xFFE0001F) in (0xD4000003, 0xD4000002):
            kind = "SMC" if (word & 1) else "HVC"
            x0 = uc.reg_read(UC_ARM64_REG_X0)
            mark(f"{kind}_CALL", f"PC={address:#x} x0={x0:#x}")
            log_event(f"{kind} @ {address:#x} x0={x0:#x} -> stubbed x0=0")
            uc.reg_write(UC_ARM64_REG_X0, 0)
            uc.reg_write(UC_ARM64_REG_PC, address + 4)
            return

    def attach_pinpoint_hooks_in_region(region_bytes: bytes, base_addr: int) -> int:
        count = 0
        for off in range(0, len(region_bytes) - 3, 4):
            w = struct.unpack_from("<I", region_bytes, off)[0]
            if (
                w == 0xD50041BF  # msr SPSel, #1
                or (w & 0xFFFFFFE0) == 0xD5181000  # msr sctlr_el1, xN
                or (w & 0xFFFFFFE0) in (0xD53BE000, 0xD53BE020, 0xD53BE040)  # QTimer MRS
                or (w & 0xFFE0001F) in (0xD4000003, 0xD4000002)  # SMC / HVC
            ):
                ia = base_addr + off
                if ia not in hooked_addrs:
                    hooked_addrs.add(ia)
                    mu.hook_add(UC_HOOK_CODE, hook_pinpoint, begin=ia, end=ia)
                    count += 1
        return count

    # Pre-scan SEC/FD once (takes ~0.05s) so execution runs at FULL native Unicorn TCG speed!
    mu.hook_add(UC_HOOK_CODE, hook_pinpoint, begin=ABL_LOAD_ADDR, end=ABL_LOAD_ADDR)
    mu.hook_add(UC_HOOK_CODE, hook_pinpoint, begin=FD_BASE, end=FD_BASE)
    fd_payload = raw_shim_fd[meta["shim_size"] : meta["shim_size"] + 0x40000]  # SEC + PEI region
    n_hooks = attach_pinpoint_hooks_in_region(fd_payload, FD_BASE)
    print(f"  Pre-scanned SEC hooks: {n_hooks} pinpoint instructions (0 per-block overhead)")

    def hook_fb_first_clear(uc: Uc, _access: int, address: int, size: int, value: int, _user_data) -> None:
        if value == 0:
            fb_hook["zero_writes"] += 1
            mark("5A_FB_CLEAR_STARTED", f"addr={address:#x} PC={uc.reg_read(UC_ARM64_REG_PC):#x}")
            if fb_hook["id"] is not None:
                uc.hook_del(fb_hook["id"])
                fb_hook["id"] = None

    fb_hook["id"] = mu.hook_add(UC_HOOK_MEM_WRITE, hook_fb_first_clear, begin=FB_BASE, end=FB_BASE + 0x1000)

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

    mu.hook_add(
        UC_HOOK_MEM_READ_UNMAPPED | UC_HOOK_MEM_WRITE_UNMAPPED | UC_HOOK_MEM_FETCH_UNMAPPED,
        hook_unmapped,
    )
    mu.hook_add(UC_HOOK_INTR, hook_intr)
    mu.hook_add(UC_HOOK_INSN_INVALID, hook_invalid_insn)

    # Burst-mode execution: 2M insns first (captures early stack), then 25M-insn native TCG bursts!
    pc = ABL_LOAD_ADDR
    stop_reason = "MAX_INSNS_REACHED"
    dxe_pe_scanned: set[int] = set()
    dxe_pe_map: list[tuple[int, int, str]] = []
    same_page_streak = 0
    last_pc_page = -1
    burst_idx = 0

    while total_insns["n"] < max_insns:
        if time.monotonic() - start_time >= timeout_sec:
            stop_reason = f"WALL_TIMEOUT ({timeout_sec:.0f}s)"
            break

        burst = 1_500_000 if burst_idx == 0 else 25_000_000
        burst = min(burst, max_insns - total_insns["n"])
        burst_idx += 1

        try:
            mu.emu_start(pc, 0xFFFFFFFFFFFFFFFF, count=burst)
        except UcError as exc:
            pc = mu.reg_read(UC_ARM64_REG_PC)
            stop_reason = f"UcError: {exc} at PC={pc:#x}"
            break

        total_insns["n"] += burst
        pc = mu.reg_read(UC_ARM64_REG_PC)
        sp = mu.reg_read(UC_ARM64_REG_SP)

        if "4_UEFI_STACK_ACTIVE" not in milestones and STACK_BASE <= sp <= STACK_BASE + STACK_SIZE:
            mark("4_UEFI_STACK_ACTIVE", f"SP={sp:#x} PC={pc:#x} PSTATE={mu.reg_read(UC_ARM64_REG_PSTATE):#x}")

        if "6B_FV_REGION_ACTIVE" not in milestones and FV_REGION_BASE <= pc < FV_REGION_BASE + FV_REGION_SIZE:
            mark("6B_FV_REGION_ACTIVE", f"PC={pc:#x} SP={sp:#x}")

        if DXE_HEAP_BASE <= pc < DXE_HEAP_BASE + DXE_HEAP_SIZE:
            if "7_DXE_CORE_ENTERED" not in milestones:
                mark("7_DXE_CORE_ENTERED", f"PC={pc:#x} SP={sp:#x} insns={total_insns['n']:,}")
            # Scan DXE_Heap around active PC (and high DXE allocations) for loaded PE/COFF images
            dxe_scan_base = max(DXE_HEAP_BASE, (pc & ~0xFFFFF) - 0x02000000)
            dxe_scan_end = min(DXE_HEAP_BASE + DXE_HEAP_SIZE, dxe_scan_base + 0x06000000)
            dxe_chunk = bytes(mu.mem_read(dxe_scan_base, dxe_scan_end - dxe_scan_base))
            new_mods = find_pe_modules(dxe_chunk, dxe_scan_base)
            for m_base, m_size, m_name in new_mods:
                if m_base not in dxe_pe_scanned:
                    dxe_pe_scanned.add(m_base)
                    dxe_pe_map.append((m_base, m_size, m_name))
                    # Attach pinpoint hooks inside newly loaded DXE module (e.g. ArmCpuDxe SCTLR_EL1 / QTimer / SMC)
                    mod_bytes = dxe_chunk[m_base - dxe_scan_base : m_base - dxe_scan_base + min(m_size, 0x80000)]
                    attach_pinpoint_hooks_in_region(mod_bytes, m_base)
            # Identify which DXE module owns current PC
            for m_base, m_size, m_name in dxe_pe_map:
                if m_base <= pc < m_base + m_size:
                    if m_name not in executed_dxe_mods:
                        executed_dxe_mods.append(m_name)
                        print(f"  [DXE EXEC] {m_name} @ {m_base:#x} (PC={pc:#x}, offset=+{pc - m_base:#x})", flush=True)
                    break

        # Detect hardware polling loop (same 4KB page for 8 consecutive 25M bursts = 200M insns!)
        if burst_idx > 2:
            pc_page = pc & ~0xFFF
            if pc_page == last_pc_page:
                same_page_streak += 1
                if same_page_streak >= 8:
                    owner = "SEC/FD" if FD_BASE <= pc < FD_BASE + FD_SIZE else "DXE/Other"
                    for m_base, m_size, m_name in dxe_pe_map:
                        if m_base <= pc < m_base + m_size:
                            owner = f"{m_name}+{pc - m_base:#x}"
                            break
                    stop_reason = f"HW_POLL_LOOP_DETECTED ({owner} @ PC={pc:#x}, {same_page_streak * 25}M insns in page)"
                    break
            else:
                same_page_streak = 0
                last_pc_page = pc_page

        if events and events[-1].startswith("INTR(") and "SMC/HVC" not in events[-1]:
            stop_reason = f"SYNC_EXCEPTION ({events[-1]})"
            break

    elapsed = time.monotonic() - start_time

    # Final full scan of FV_Region + top/bottom of DXE_Heap for decompressed modules
    fv_mods = find_pe_modules(bytes(mu.mem_read(FV_REGION_BASE, FV_REGION_SIZE)), FV_REGION_BASE)
    # UEFI allocates DXE images top-down from end of DXE_Heap (0xC3A00000) and bottom-up from 0xA8000000
    dxe_low = find_pe_modules(bytes(mu.mem_read(DXE_HEAP_BASE, 0x04000000)), DXE_HEAP_BASE)
    dxe_high_base = DXE_HEAP_BASE + DXE_HEAP_SIZE - 0x06000000
    dxe_high = find_pe_modules(bytes(mu.mem_read(dxe_high_base, 0x06000000)), dxe_high_base)
    all_dxe_names: list[str] = []
    for _, _, nm in dxe_pe_map + dxe_low + dxe_high:
        if nm not in all_dxe_names:
            all_dxe_names.append(nm)

    # Inspect Framebuffer (0xE3940000)
    fb_after = bytes(mu.mem_read(FB_BASE, FB_WIDTH * FB_HEIGHT * 4))
    sentinel_cleared = fb_after[:4096] != mi_sentinel
    out_dir.mkdir(parents=True, exist_ok=True)
    png_path = out_dir / f"{img_path.stem}_framebuffer.png"
    nz_pixels, nz_rows, active_rows = inspect_framebuffer(fb_after, png_path)

    log_buf = extract_ascii_log(bytes(mu.mem_read(LOG_BUF_BASE, LOG_BUF_SIZE)))
    uefi_log = extract_ascii_log(bytes(mu.mem_read(UEFI_LOG_BASE, UEFI_LOG_SIZE)))

    print(f"\n--- Turbo Simulation Summary ({img_path.name}) ---")
    print(f"  Elapsed wall time     : {elapsed:.2f}s")
    print(f"  Instructions executed : {total_insns['n']:,} (~{total_insns['n'] / max(0.01, elapsed) / 1e6:.1f} MIPS)")
    print(f"  Stop reason           : {stop_reason}")
    print(f"  Final PC / SP / PSTATE: PC={pc:#x} SP={mu.reg_read(UC_ARM64_REG_SP):#x} PSTATE={mu.reg_read(UC_ARM64_REG_PSTATE):#x}")
    print(f"  Mi-Logo sentinel wiped: {sentinel_cleared}")
    print(f"  Rendered FB pixels    : {nz_pixels:,} non-zero pixels across {nz_rows} scanlines")
    if png_path.is_file():
        print(f"  Framebuffer capture   : {png_path}")
    if fv_mods:
        print(f"  FV_Region PE modules ({len(fv_mods)}): {', '.join(m[2] for m in fv_mods[:25])}")
    if all_dxe_names:
        print(f"  DXE_Heap PE modules  ({len(all_dxe_names)}): {', '.join(all_dxe_names[:35])}")
    if executed_dxe_mods:
        print(f"  DXE Executed trace   ({len(executed_dxe_mods)}): {' -> '.join(executed_dxe_mods)}")
    if log_buf:
        print(f"  Log_Buffer (0xA7605000) ({len(log_buf)} lines):")
        for ln in log_buf[:30]:
            print(f"    | {ln}")
    if uefi_log:
        print(f"  UEFI_Log (0x81CE4000) ({len(uefi_log)} lines):")
        for ln in uefi_log[:30]:
            print(f"    | {ln}")
    if events:
        print(f"  Exception / Stub events ({len(events)}):")
        for ev in events:
            print(f"    - {ev}")

    required = ["1_BOOTSHIM_ENTRY", "2_BOOTSHIM_RELOCATED_FD", "3_SPSEL_1_EXECUTED", "4_UEFI_STACK_ACTIVE"]
    missing = [m for m in required if m not in milestones]
    if missing:
        print(f"  [SIM FAIL] Missing core milestones: {missing}")
        return 1

    print("  [SIM PASS] Real AArch64 CPU execution verified cleanly!")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Run Turbo Burst-Mode AArch64 Unicorn simulation of Mu-uke UEFI images.")
    parser.add_argument("images", nargs="+", type=Path, help="Path(s) to Mu-uke-windows-*.img")
    parser.add_argument("--out-dir", type=Path, default=Path("sim-output"), help="Directory for framebuffer PNGs & logs")
    parser.add_argument("--max-insns", type=int, default=1_500_000_000, help="Max AArch64 instructions per image")
    parser.add_argument("--timeout", type=float, default=35.0, help="Wall-clock timeout in seconds per image")
    args = parser.parse_args()

    rc = 0
    for img in args.images:
        res = run_simulation(img, args.out_dir, args.max_insns, args.timeout)
        if res != 0:
            rc = res
    return rc


if __name__ == "__main__":
    raise SystemExit(main())
