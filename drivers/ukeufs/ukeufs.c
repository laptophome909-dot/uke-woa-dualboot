/*
 * ukeufs.c (v4) - Warm-Takeover JEDEC UFSHCI ARM64 Storport Miniport Driver
 * Target: Xiaomi Pad 7 (uke) / Qualcomm SM7675 (Snapdragon 7+ Gen 3)
 * Hardware: ufshc@0x01D84000 (size 0x3000), GIC SPI 265 (ACPI GSI 0x129)
 * ACPI _HID: UKE0001
 *
 * v4 Enhancements:
 *   1. Direct MmMapIoSpace(0xE3940000) GOP HUD with built-in 5x7 bitmap font (3x scale)
 *      printing live DriverEntry / FindAdapter / Pre-init & Post-init UFS registers / DMA / IO.
 *   2. Registers BOTH Internal (0) and PNPBus (15) with StorPortInitialize cleanly.
 *   3. Safe 32-bit DMA with automatic 64-bit fallback if <4GB uncached allocation fails.
 *   4. Gentle warm takeover (only issues DME_HIBERNATE_EXIT / DME_LINKSTARTUP if HCS.DP == 0).
 *   5. Unified 1ms I/O poll + 100ms HUD refresh timer so telemetry survives WinPE screen redraws.
 */

#include <miniport.h>
#include <storport.h>

#ifndef SCSISTAT_GOOD
#define SCSISTAT_GOOD 0x00
#endif

#ifdef __clang__
#define UKE_MB() __sync_synchronize()
#else
#define UKE_MB() MemoryBarrier()
#endif

/* Direct ntoskrnl helpers for diagnostic GOP framebuffer HUD & PnP tracing */
__declspec(dllimport) PVOID MmMapIoSpace(PHYSICAL_ADDRESS PhysicalAddress, SIZE_T NumberOfBytes, ULONG CacheType);
__declspec(dllimport) LONG IoGetDeviceProperty(PVOID DeviceObject, ULONG DeviceProperty, ULONG BufferLength, PVOID PropertyBuffer, PULONG ResultLength);

#define UKE_IRP_MJ_PNP 0x1B

typedef LONG (*PFN_ADD_DEVICE)(PVOID DriverObject, PVOID PhysicalDeviceObject);
typedef LONG (*PFN_DISPATCH)(PVOID DeviceObject, PVOID Irp);

/* JEDEC UFSHCI Register Offsets (JESD223D / UFSHCI 4.0) */
#define REG_CAP                 0x00
#define REG_MCQCAP              0x04
#define REG_VER                 0x08
#define REG_AHIT                0x18
#define REG_IS                  0x20
#define REG_IE                  0x24
#define REG_HCS                 0x30
#define REG_HCE                 0x34
#define REG_UTRLBA              0x50
#define REG_UTRLBAU             0x54
#define REG_UTRLDBR             0x58
#define REG_UTRLCLR             0x5C
#define REG_UTRLRSR             0x60
#define REG_UTMRLBA             0x70
#define REG_UTMRLBAU            0x74
#define REG_UTMRLDBR            0x78
#define REG_UTMRLCLR            0x7C
#define REG_UTMRLRSR            0x80
#define REG_UICCMD              0x90
#define REG_UICCMDARG1          0x94
#define REG_UICCMDARG2          0x98
#define REG_UICCMDARG3          0x9C
#define REG_MCQCFG              0x380

/* Register Bitmasks */
#define IS_UTRCS                (1UL << 0)
#define IS_UCCS                 (1UL << 10)
#define HCS_DP                  (1UL << 0)
#define HCS_UTRLRDY             (1UL << 1)
#define HCS_UTMRLRDY            (1UL << 2)
#define HCS_UCRDY               (1UL << 3)
#define HCE_ENABLE              (1UL << 0)
#define UTRLRSR_RUN             (1UL << 0)
#define UTMRLRSR_RUN            (1UL << 0)
#define UIC_DME_LINKSTARTUP     0x16UL
#define UIC_DME_HIBERNATE_EXIT  0x17UL

/* UTP Transfer Request Descriptor (UTRD) fields */
#define UTRD_CT_SCSI            (0x1UL << 28)
#define UTRD_DD_NONE            (0x0UL << 25)
#define UTRD_DD_HOST_TO_DEV     (0x1UL << 25)
#define UTRD_DD_DEV_TO_HOST     (0x2UL << 25)
#define UTRD_OCS_SUCCESS        0x00
#define UTRD_OCS_INVALID        0x0F

/* UPIU Transaction Types & Flags */
#define UPIU_TX_COMMAND         0x01
#define UPIU_CMD_FLAG_READ      0x40
#define UPIU_CMD_FLAG_WRITE     0x20
#define UPIU_RESP_SUCCESS       0x00

/* Queue & DMA Geometry (8 slots = 34 KB contiguous DMA) */
#define UKE_MAX_SLOTS           8
#define UKE_MAX_TM_SLOTS        8
#define UKE_MAX_LUNS            8
#define UKE_MAX_PRDT            128
#define UKE_MAX_XFER_BYTES      (128 * 1024)
#define UKE_UCD_SIZE            4096
#define UKE_RESP_UPIU_OFF_BYTES 32
#define UKE_RESP_UPIU_LEN_BYTES 480
#define UKE_PRDT_OFF_BYTES      512
#define UKE_GOP_PHYS_BASE       0xE3940000ULL
#define UKE_GOP_STRIDE_PX       3200UL
#define UKE_GOP_HUD_ROWS        240UL

#pragma pack(push, 1)

typedef struct _UTP_TRANSFER_REQ_DESC {
    ULONG HeaderDw0;
    ULONG Reserved1;
    ULONG Ocs;
    ULONG Reserved2;
    ULONG UcdBaseAddrLow;
    ULONG UcdBaseAddrHigh;
    USHORT RespUpiuLength;
    USHORT RespUpiuOffset;
    USHORT PrdtLength;
    USHORT PrdtOffset;
} UTP_TRANSFER_REQ_DESC;

typedef struct _UTP_TASK_REQ_DESC {
    ULONG HeaderDw0;
    ULONG Reserved1;
    ULONG Ocs;
    ULONG Reserved2;
    ULONG ReqUpiu[8];
    ULONG RespUpiu[8];
} UTP_TASK_REQ_DESC;

typedef struct _UFSHCI_PRDT_ENTRY {
    ULONG BaseAddrLow;
    ULONG BaseAddrHigh;
    ULONG Reserved;
    ULONG DataByteCount;
} UFSHCI_PRDT_ENTRY;

typedef struct _UPIU_COMMAND {
    UCHAR TransactionType;
    UCHAR Flags;
    UCHAR Lun;
    UCHAR TaskTag;
    UCHAR CmdSetType;
    UCHAR Reserved1;
    UCHAR Reserved2;
    UCHAR Reserved3;
    UCHAR Ehsl;
    UCHAR Reserved4;
    USHORT DataSegLenBe;
    ULONG ExpDataXferLenBe;
    UCHAR Cdb[16];
} UPIU_COMMAND;

typedef struct _UPIU_RESPONSE {
    UCHAR TransactionType;
    UCHAR Flags;
    UCHAR Lun;
    UCHAR TaskTag;
    UCHAR CmdSetType;
    UCHAR Reserved1;
    UCHAR Response;
    UCHAR Status;
    UCHAR Ehsl;
    UCHAR DeviceInfo;
    USHORT DataSegLenBe;
    ULONG ResidualCountBe;
    ULONG Reserved2[4];
    USHORT SenseDataLenBe;
    UCHAR SenseData[256];
} UPIU_RESPONSE;

#pragma pack(pop)

typedef struct _UKE_DMA_BLOCK {
    UTP_TRANSFER_REQ_DESC Utrl[32];
    UTP_TASK_REQ_DESC     Utmrl[UKE_MAX_TM_SLOTS];
    UCHAR                 Pad[1024 - (UKE_MAX_TM_SLOTS * sizeof(UTP_TASK_REQ_DESC))];
    UCHAR                 Ucd[UKE_MAX_SLOTS][UKE_UCD_SIZE];
} UKE_DMA_BLOCK;

typedef struct _UKE_DEV_EXT {
    PUCHAR                 MmioBase;
    ULONG                  MmioLen;
    ULONG                  NumSlots;
    ULONG                  ActiveMask;
    UKE_DMA_BLOCK         *Dma;
    STOR_PHYSICAL_ADDRESS  DmaPhys;
    PSCSI_REQUEST_BLOCK    SlotSrb[UKE_MAX_SLOTS];
    BOOLEAN                LinkReady;

    /* Live HUD telemetry */
    ULONG                  FindCount;
    ULONG                  InitCount;
    ULONG                  FindStatus;
    ULONG                  NumRanges;
    ULONG                  BusIface;
    ULONGLONG              RangeStart0;
    ULONG                  RangeLen0;
    ULONG                  Used64Dma;
    ULONG                  PreCap;
    ULONG                  PreVer;
    ULONG                  PreHce;
    ULONG                  PreHcs;
    ULONG                  PreUtrlRsr;
    ULONG                  PreUtrlBa;
    ULONG                  PreMcqCfg;
    ULONG                  PostHce;
    ULONG                  PostHcs;
    ULONG                  PostUtrlRsr;
    ULONG                  UicRes;
    ULONG                  SsuRes;
    ULONG                  TurRes;
    ULONG                  SubCount;
    ULONG                  CmpCount;
    ULONG                  ErrCount;
    ULONG                  LastCdb0;
    ULONG                  LastOcs;
    ULONG                  LastResp;
    ULONG                  LastScsi;
    ULONG                  LastTx;
    ULONG                  LastSegLen;
    ULONG                  LastLun;
    ULONG                  LastXferLen;
    ULONG                  LastSk;
    ULONG                  LastAsc;
    ULONG                  LastAscq;
    ULONG                  LastIs;
    ULONG                  LastDbr;
    ULONG                  HudTicks;
} UKE_DEV_EXT;

typedef struct _UKE_SLOT_CTX {
    ULONG Slot;
    PSCSI_REQUEST_BLOCK Srb;
} UKE_SLOT_CTX;

/* Global telemetry shared with DriverEntry / AddDevice / PnP hooks */
static volatile ULONG *gFb = NULL;
static ULONG gDrvInit5  = 0xFFFFFFFFUL;
static ULONG gDrvInit0  = 0xFFFFFFFFUL;
static ULONG gDrvInit15 = 0xFFFFFFFFUL;
static ULONG gDrvInit17 = 0xFFFFFFFFUL;
static ULONG gAddCount  = 0;
static ULONG gAddStatus = 0xFFFFFFFFUL;
static ULONG gPdoBusType = 0xFFFFFFFFUL;
static ULONG gPdoBusGuid0 = 0xFFFFFFFFUL;
static ULONG gPnpCount  = 0;
static ULONG gLastMn    = 0xFFFFFFFFUL;
static ULONG gPnpStatus = 0xFFFFFFFFUL;
static CHAR  gPdoHid[24] = "NONE";
static PFN_ADD_DEVICE gOrigAddDevice = NULL;
static PFN_DISPATCH   gOrigPnp       = NULL;

/* Minimal 5x7 uppercase + hex bitmap font (5 columns, 7 rows LSB=top) */
static VOID UkeGlyph5x7(CHAR ch, UCHAR cols[5]) {
    cols[0] = cols[1] = cols[2] = cols[3] = cols[4] = 0;
    if (ch >= 'a' && ch <= 'z') ch = (CHAR)(ch - 'a' + 'A');
    switch (ch) {
    case '0': cols[0]=0x3E; cols[1]=0x51; cols[2]=0x49; cols[3]=0x45; cols[4]=0x3E; break;
    case '1': cols[0]=0x00; cols[1]=0x42; cols[2]=0x7F; cols[3]=0x40; cols[4]=0x00; break;
    case '2': cols[0]=0x42; cols[1]=0x61; cols[2]=0x51; cols[3]=0x49; cols[4]=0x46; break;
    case '3': cols[0]=0x21; cols[1]=0x41; cols[2]=0x45; cols[3]=0x4B; cols[4]=0x31; break;
    case '4': cols[0]=0x18; cols[1]=0x14; cols[2]=0x12; cols[3]=0x7F; cols[4]=0x10; break;
    case '5': cols[0]=0x27; cols[1]=0x45; cols[2]=0x45; cols[3]=0x45; cols[4]=0x39; break;
    case '6': cols[0]=0x3C; cols[1]=0x4A; cols[2]=0x49; cols[3]=0x49; cols[4]=0x30; break;
    case '7': cols[0]=0x01; cols[1]=0x71; cols[2]=0x09; cols[3]=0x05; cols[4]=0x03; break;
    case '8': cols[0]=0x36; cols[1]=0x49; cols[2]=0x49; cols[3]=0x49; cols[4]=0x36; break;
    case '9': cols[0]=0x06; cols[1]=0x49; cols[2]=0x49; cols[3]=0x29; cols[4]=0x1E; break;
    case 'A': cols[0]=0x7E; cols[1]=0x11; cols[2]=0x11; cols[3]=0x11; cols[4]=0x7E; break;
    case 'B': cols[0]=0x7F; cols[1]=0x49; cols[2]=0x49; cols[3]=0x49; cols[4]=0x36; break;
    case 'C': cols[0]=0x3E; cols[1]=0x41; cols[2]=0x41; cols[3]=0x41; cols[4]=0x22; break;
    case 'D': cols[0]=0x7F; cols[1]=0x41; cols[2]=0x41; cols[3]=0x22; cols[4]=0x1C; break;
    case 'E': cols[0]=0x7F; cols[1]=0x49; cols[2]=0x49; cols[3]=0x49; cols[4]=0x41; break;
    case 'F': cols[0]=0x7F; cols[1]=0x09; cols[2]=0x09; cols[3]=0x09; cols[4]=0x01; break;
    case 'G': cols[0]=0x3E; cols[1]=0x41; cols[2]=0x49; cols[3]=0x49; cols[4]=0x7A; break;
    case 'H': cols[0]=0x7F; cols[1]=0x08; cols[2]=0x08; cols[3]=0x08; cols[4]=0x7F; break;
    case 'I': cols[0]=0x00; cols[1]=0x41; cols[2]=0x7F; cols[3]=0x41; cols[4]=0x00; break;
    case 'K': cols[0]=0x7F; cols[1]=0x08; cols[2]=0x14; cols[3]=0x22; cols[4]=0x41; break;
    case 'L': cols[0]=0x7F; cols[1]=0x40; cols[2]=0x40; cols[3]=0x40; cols[4]=0x40; break;
    case 'M': cols[0]=0x7F; cols[1]=0x02; cols[2]=0x0C; cols[3]=0x02; cols[4]=0x7F; break;
    case 'N': cols[0]=0x7F; cols[1]=0x04; cols[2]=0x08; cols[3]=0x10; cols[4]=0x7F; break;
    case 'O': cols[0]=0x3E; cols[1]=0x41; cols[2]=0x41; cols[3]=0x41; cols[4]=0x3E; break;
    case 'P': cols[0]=0x7F; cols[1]=0x09; cols[2]=0x09; cols[3]=0x09; cols[4]=0x06; break;
    case 'Q': cols[0]=0x3E; cols[1]=0x41; cols[2]=0x51; cols[3]=0x21; cols[4]=0x5E; break;
    case 'R': cols[0]=0x7F; cols[1]=0x09; cols[2]=0x19; cols[3]=0x29; cols[4]=0x46; break;
    case 'S': cols[0]=0x46; cols[1]=0x49; cols[2]=0x49; cols[3]=0x49; cols[4]=0x31; break;
    case 'T': cols[0]=0x01; cols[1]=0x01; cols[2]=0x7F; cols[3]=0x01; cols[4]=0x01; break;
    case 'U': cols[0]=0x3F; cols[1]=0x40; cols[2]=0x40; cols[3]=0x40; cols[4]=0x3F; break;
    case 'V': cols[0]=0x1F; cols[1]=0x20; cols[2]=0x40; cols[3]=0x20; cols[4]=0x1F; break;
    case 'W': cols[0]=0x3F; cols[1]=0x40; cols[2]=0x38; cols[3]=0x40; cols[4]=0x3F; break;
    case 'X': cols[0]=0x63; cols[1]=0x14; cols[2]=0x08; cols[3]=0x14; cols[4]=0x63; break;
    case 'Y': cols[0]=0x07; cols[1]=0x08; cols[2]=0x70; cols[3]=0x08; cols[4]=0x07; break;
    case 'Z': cols[0]=0x61; cols[1]=0x51; cols[2]=0x49; cols[3]=0x45; cols[4]=0x43; break;
    case ':': cols[0]=0x00; cols[1]=0x36; cols[2]=0x36; cols[3]=0x00; cols[4]=0x00; break;
    case '=': cols[0]=0x14; cols[1]=0x14; cols[2]=0x14; cols[3]=0x14; cols[4]=0x14; break;
    case '.': cols[0]=0x00; cols[1]=0x60; cols[2]=0x60; cols[3]=0x00; cols[4]=0x00; break;
    case '-': cols[0]=0x08; cols[1]=0x08; cols[2]=0x08; cols[3]=0x08; cols[4]=0x08; break;
    case '[': cols[0]=0x00; cols[1]=0x7F; cols[2]=0x41; cols[3]=0x41; cols[4]=0x00; break;
    case ']': cols[0]=0x00; cols[1]=0x41; cols[2]=0x41; cols[3]=0x7F; cols[4]=0x00; break;
    default: break;
    }
}

static VOID UkeDrawChar3x(ULONG px, ULONG py, CHAR ch, ULONG fg, ULONG bg) {
    UCHAR cols[5];
    ULONG c, r, sy, sx;
    if (!gFb) return;
    UkeGlyph5x7(ch, cols);
    for (r = 0; r < 7; r++) {
        for (sy = 0; sy < 3; sy++) {
            ULONG y = py + r * 3 + sy;
            if (y >= UKE_GOP_HUD_ROWS) continue;
            for (c = 0; c < 6; c++) {
                ULONG pix = (c < 5 && (cols[c] & (1U << r))) ? fg : bg;
                for (sx = 0; sx < 3; sx++) {
                    ULONG x = px + c * 3 + sx;
                    if (x < UKE_GOP_STRIDE_PX) {
                        gFb[y * UKE_GOP_STRIDE_PX + x] = pix;
                    }
                }
            }
        }
    }
}

static VOID UkeDrawLine(ULONG lineIdx, const CHAR *s, ULONG fg) {
    ULONG py = 12 + lineIdx * 28;
    ULONG px = 16;
    ULONG i = 0;
    if (!gFb) return;
    while (s[i] && px + 18 < 1800) {
        UkeDrawChar3x(px, py, s[i], fg, 0xFF101018UL);
        px += 18;
        i++;
    }
    while (px + 18 < 1380) {
        UkeDrawChar3x(px, py, ' ', fg, 0xFF101018UL);
        px += 18;
    }
}

static VOID UkeAppendStr(CHAR *buf, ULONG *pos, ULONG max, const CHAR *s) {
    while (*s && *pos + 1 < max) {
        buf[(*pos)++] = *s++;
    }
    buf[*pos] = 0;
}

static VOID UkeAppendHex(CHAR *buf, ULONG *pos, ULONG max, ULONGLONG val, ULONG digits) {
    static const CHAR hex[] = "0123456789ABCDEF";
    LONG i;
    for (i = (LONG)digits - 1; i >= 0; i--) {
        if (*pos + 1 < max) {
            buf[(*pos)++] = hex[(val >> (i * 4)) & 0xFULL];
        }
    }
    buf[*pos] = 0;
}

static VOID UkeHudRenderDrvOnly(void) {
    CHAR line[100];
    ULONG p = 0;
    if (!gFb) return;
    UkeAppendStr(line, &p, sizeof(line), "V9 D5=");
    UkeAppendHex(line, &p, sizeof(line), gDrvInit5, 2);
    UkeAppendStr(line, &p, sizeof(line), " D17=");
    UkeAppendHex(line, &p, sizeof(line), gDrvInit17, 2);
    UkeAppendStr(line, &p, sizeof(line), " ADD=");
    UkeAppendHex(line, &p, sizeof(line), gAddCount, 2);
    UkeAppendStr(line, &p, sizeof(line), " ST=");
    UkeAppendHex(line, &p, sizeof(line), gAddStatus, 8);
    UkeAppendStr(line, &p, sizeof(line), " LB=");
    UkeAppendHex(line, &p, sizeof(line), gPdoBusType, 2);
    UkeDrawLine(0, line, 0xFF00FFFFUL);
    UKE_MB();
}

static VOID UkeZero(PVOID Buf, ULONG Len);

static LONG UkePnpHook(PVOID DeviceObject, PVOID Irp) {
    LONG status;
    /* Read IO_STACK_LOCATION->MinorFunction safely by forwarding first? We don't depend on IRP struct offsets! */
    gPnpCount++;
    status = gOrigPnp ? gOrigPnp(DeviceObject, Irp) : 0;
    gPnpStatus = (ULONG)status;
    UkeHudRenderDrvOnly();
    return status;
}

static LONG UkeAddDeviceHook(PVOID DriverObject, PVOID PhysicalDeviceObject) {
    WCHAR hwId[256];
    ULONG resLen = 0, i;
    ULONG busType = 0xEEEEEEEEUL;
    ULONG guidWords[4];
    LONG status;

    gAddCount++;
    UkeZero(hwId, sizeof(hwId));
    if (IoGetDeviceProperty(PhysicalDeviceObject, 1 /* DevicePropertyHardwareID */, sizeof(hwId), hwId, &resLen) == 0) {
        for (i = 0; i < 22 && hwId[i]; i++) {
            WCHAR w = hwId[i];
            gPdoHid[i] = (w >= 0x20 && w <= 0x7E) ? (CHAR)w : '?';
        }
        gPdoHid[i] = 0;
    }
    if (IoGetDeviceProperty(PhysicalDeviceObject, 13 /* DevicePropertyLegacyBusType */, sizeof(busType), &busType, &resLen) == 0) {
        gPdoBusType = busType;
    }
    if (IoGetDeviceProperty(PhysicalDeviceObject, 12 /* DevicePropertyBusTypeGuid */, sizeof(guidWords), guidWords, &resLen) == 0) {
        gPdoBusGuid0 = guidWords[0];
    }
    UkeHudRenderDrvOnly();

    status = gOrigAddDevice ? gOrigAddDevice(DriverObject, PhysicalDeviceObject) : 0;
    gAddStatus = (ULONG)status;
    UkeHudRenderDrvOnly();
    return status;
}

static VOID UkeHudRender(UKE_DEV_EXT *Dev) {
    CHAR line[100];
    ULONG p;
    if (!gFb || !Dev) return;

    UkeHudRenderDrvOnly();

    p = 0;
    UkeAppendStr(line, &p, sizeof(line), "FND=");
    UkeAppendHex(line, &p, sizeof(line), Dev->FindCount, 2);
    UkeAppendStr(line, &p, sizeof(line), " INI=");
    UkeAppendHex(line, &p, sizeof(line), Dev->InitCount, 2);
    UkeAppendStr(line, &p, sizeof(line), " ST=");
    UkeAppendHex(line, &p, sizeof(line), Dev->FindStatus, 2);
    UkeAppendStr(line, &p, sizeof(line), " BUS=");
    UkeAppendHex(line, &p, sizeof(line), Dev->BusIface, 2);
    UkeAppendStr(line, &p, sizeof(line), " R0=");
    UkeAppendHex(line, &p, sizeof(line), Dev->RangeStart0, 8);
    UkeAppendStr(line, &p, sizeof(line), " L=");
    UkeAppendHex(line, &p, sizeof(line), Dev->RangeLen0, 5);
    UkeAppendStr(line, &p, sizeof(line), " DMA=");
    UkeAppendHex(line, &p, sizeof(line), (ULONGLONG)Dev->DmaPhys.QuadPart, 9);
    UkeDrawLine(1, line, 0xFFFFFF00UL);

    p = 0;
    UkeAppendStr(line, &p, sizeof(line), "PRE CAP=");
    UkeAppendHex(line, &p, sizeof(line), Dev->PreCap, 8);
    UkeAppendStr(line, &p, sizeof(line), " VER=");
    UkeAppendHex(line, &p, sizeof(line), Dev->PreVer, 8);
    UkeAppendStr(line, &p, sizeof(line), " HCE=");
    UkeAppendHex(line, &p, sizeof(line), Dev->PreHce, 2);
    UkeAppendStr(line, &p, sizeof(line), " HCS=");
    UkeAppendHex(line, &p, sizeof(line), Dev->PreHcs, 4);
    UkeAppendStr(line, &p, sizeof(line), " RSR=");
    UkeAppendHex(line, &p, sizeof(line), Dev->PreUtrlRsr, 2);
    UkeAppendStr(line, &p, sizeof(line), " MCQ=");
    UkeAppendHex(line, &p, sizeof(line), Dev->PreMcqCfg, 8);
    UkeDrawLine(2, line, 0xFFFFFFFFUL);

    p = 0;
    UkeAppendStr(line, &p, sizeof(line), "WRM LINK=");
    UkeAppendHex(line, &p, sizeof(line), Dev->LinkReady ? 1 : 0, 1);
    UkeAppendStr(line, &p, sizeof(line), " HCS=");
    UkeAppendHex(line, &p, sizeof(line), Dev->PostHcs, 4);
    UkeAppendStr(line, &p, sizeof(line), " SSU=");
    UkeAppendHex(line, &p, sizeof(line), Dev->SsuRes, 6);
    UkeAppendStr(line, &p, sizeof(line), " TUR=");
    UkeAppendHex(line, &p, sizeof(line), Dev->TurRes, 6);
    UkeAppendStr(line, &p, sizeof(line), " D64=");
    UkeAppendHex(line, &p, sizeof(line), Dev->Used64Dma, 1);
    UkeDrawLine(3, line, Dev->LinkReady ? 0xFF00FF00UL : 0xFFFF4444UL);

    p = 0;
    UkeAppendStr(line, &p, sizeof(line), "IO SUB=");
    UkeAppendHex(line, &p, sizeof(line), Dev->SubCount, 4);
    UkeAppendStr(line, &p, sizeof(line), " CMP=");
    UkeAppendHex(line, &p, sizeof(line), Dev->CmpCount, 4);
    UkeAppendStr(line, &p, sizeof(line), " DBR=");
    UkeAppendHex(line, &p, sizeof(line), Dev->LastDbr, 8);
    UkeAppendStr(line, &p, sizeof(line), " IS=");
    UkeAppendHex(line, &p, sizeof(line), Dev->LastIs, 8);
    UkeAppendStr(line, &p, sizeof(line), " CDB=");
    UkeAppendHex(line, &p, sizeof(line), Dev->LastCdb0, 2);
    UkeDrawLine(4, line, 0xFF00FF88UL);

    p = 0;
    UkeAppendStr(line, &p, sizeof(line), "OCS=");
    UkeAppendHex(line, &p, sizeof(line), Dev->LastOcs, 2);
    UkeAppendStr(line, &p, sizeof(line), " TX=");
    UkeAppendHex(line, &p, sizeof(line), Dev->LastTx, 2);
    UkeAppendStr(line, &p, sizeof(line), " RSP=");
    UkeAppendHex(line, &p, sizeof(line), Dev->LastResp, 2);
    UkeAppendStr(line, &p, sizeof(line), " SCSI=");
    UkeAppendHex(line, &p, sizeof(line), Dev->LastScsi, 2);
    UkeAppendStr(line, &p, sizeof(line), " LUN=");
    UkeAppendHex(line, &p, sizeof(line), Dev->LastLun, 2);
    UkeAppendStr(line, &p, sizeof(line), " LEN=");
    UkeAppendHex(line, &p, sizeof(line), Dev->LastXferLen, 4);
    UkeDrawLine(5, line, 0xFFFFAA00UL);

    p = 0;
    UkeAppendStr(line, &p, sizeof(line), "SK=");
    UkeAppendHex(line, &p, sizeof(line), Dev->LastSk, 2);
    UkeAppendStr(line, &p, sizeof(line), " ASC=");
    UkeAppendHex(line, &p, sizeof(line), Dev->LastAsc, 2);
    UkeAppendStr(line, &p, sizeof(line), " ASCQ=");
    UkeAppendHex(line, &p, sizeof(line), Dev->LastAscq, 2);
    UkeAppendStr(line, &p, sizeof(line), " ERR=");
    UkeAppendHex(line, &p, sizeof(line), Dev->ErrCount, 4);
    UkeAppendStr(line, &p, sizeof(line), " ACT=");
    UkeAppendHex(line, &p, sizeof(line), Dev->ActiveMask, 2);
    UkeAppendStr(line, &p, sizeof(line), " T=");
    UkeAppendHex(line, &p, sizeof(line), Dev->HudTicks, 4);
    UkeDrawLine(6, line, 0xFFFF88FFUL);

    UKE_MB();
}

static __inline ULONG Swap32(ULONG v) {
    return ((v & 0x000000FFUL) << 24) |
           ((v & 0x0000FF00UL) << 8)  |
           ((v & 0x00FF0000UL) >> 8)  |
           ((v & 0xFF000000UL) >> 24);
}

static __inline USHORT Swap16(USHORT v) {
    return (USHORT)((v << 8) | (v >> 8));
}

static __inline ULONG UfsRead(UKE_DEV_EXT *Dev, ULONG Offset) {
    return StorPortReadRegisterUlong(Dev, (PULONG)(Dev->MmioBase + Offset));
}

static __inline VOID UfsWrite(UKE_DEV_EXT *Dev, ULONG Offset, ULONG Value) {
    StorPortWriteRegisterUlong(Dev, (PULONG)(Dev->MmioBase + Offset), Value);
}

static VOID UkeZero(PVOID Buf, ULONG Len) {
    volatile UCHAR *p = (volatile UCHAR *)Buf;
    while (Len--) {
        *p++ = 0;
    }
}

static VOID UkeCopy(PVOID Dst, const VOID *Src, ULONG Len) {
    volatile UCHAR *d = (volatile UCHAR *)Dst;
    const volatile UCHAR *s = (const volatile UCHAR *)Src;
    while (Len--) {
        *d++ = *s++;
    }
}

static BOOLEAN UkeWaitRegMask(UKE_DEV_EXT *Dev, ULONG Offset, ULONG Mask, ULONG Expected, ULONG TimeoutMs) {
    ULONG i;
    for (i = 0; i < TimeoutMs * 10; i++) {
        if ((UfsRead(Dev, Offset) & Mask) == Expected) {
            return TRUE;
        }
        StorPortStallExecution(100);
    }
    return FALSE;
}

static BOOLEAN UkeSendUicCmd(UKE_DEV_EXT *Dev, ULONG Cmd, ULONG Arg1, ULONG Arg2, ULONG Arg3) {
    if (!UkeWaitRegMask(Dev, REG_HCS, HCS_UCRDY, HCS_UCRDY, 100)) {
        Dev->UicRes = 0xEEEEUL;
        return FALSE;
    }
    UfsWrite(Dev, REG_IS, IS_UCCS);
    UfsWrite(Dev, REG_UICCMDARG1, Arg1);
    UfsWrite(Dev, REG_UICCMDARG2, Arg2);
    UfsWrite(Dev, REG_UICCMDARG3, Arg3);
    UKE_MB();
    UfsWrite(Dev, REG_UICCMD, Cmd);
    if (!UkeWaitRegMask(Dev, REG_IS, IS_UCCS, IS_UCCS, 300)) {
        Dev->UicRes = 0xDDDDUL;
        return FALSE;
    }
    UfsWrite(Dev, REG_IS, IS_UCCS);
    Dev->UicRes = UfsRead(Dev, REG_UICCMDARG2) & 0xFFFFUL;
    return (Dev->UicRes & 0xFFUL) == 0;
}

static ULONG UkeSyncNoDataCmd(UKE_DEV_EXT *Dev, UCHAR Lun, const UCHAR *Cdb, ULONG CdbLen, ULONG TimeoutMs) {
    UTP_TRANSFER_REQ_DESC *utrd = &Dev->Dma->Utrl[0];
    UPIU_COMMAND *cmd = (UPIU_COMMAND *)(Dev->Dma->Ucd[0]);
    UPIU_RESPONSE *resp = (UPIU_RESPONSE *)(Dev->Dma->Ucd[0] + UKE_RESP_UPIU_OFF_BYTES);
    ULONGLONG ucdPhys = (ULONGLONG)Dev->DmaPhys.QuadPart + FIELD_OFFSET(UKE_DMA_BLOCK, Ucd);
    ULONG ocs;

    UkeZero(utrd, sizeof(UTP_TRANSFER_REQ_DESC));
    UkeZero(cmd, UKE_RESP_UPIU_OFF_BYTES + 64);

    cmd->TransactionType  = UPIU_TX_COMMAND;
    cmd->Flags            = 0;
    cmd->Lun              = Lun;
    cmd->TaskTag          = 0;
    cmd->CmdSetType       = 0;
    cmd->ExpDataXferLenBe = 0;
    UkeCopy(cmd->Cdb, Cdb, CdbLen);

    utrd->HeaderDw0       = UTRD_CT_SCSI | UTRD_DD_NONE;
    utrd->Ocs             = UTRD_OCS_INVALID;
    utrd->UcdBaseAddrLow  = (ULONG)(ucdPhys & 0xFFFFFF80ULL);
    utrd->UcdBaseAddrHigh = (ULONG)(ucdPhys >> 32);
    utrd->RespUpiuOffset  = (USHORT)(UKE_RESP_UPIU_OFF_BYTES / 4);
    utrd->RespUpiuLength  = (USHORT)(UKE_RESP_UPIU_LEN_BYTES / 4);
    utrd->PrdtOffset      = (USHORT)(UKE_PRDT_OFF_BYTES / 4);
    utrd->PrdtLength      = 0;

    UfsWrite(Dev, REG_IS, 0xFFFFFFFFUL);
    UKE_MB();
    UfsWrite(Dev, REG_UTRLDBR, 1UL);

    if (!UkeWaitRegMask(Dev, REG_UTRLDBR, 1UL, 0, TimeoutMs)) {
        return 0xFFFFFFUL;
    }
    UKE_MB();
    ocs = utrd->Ocs & 0xFFUL;
    return (ocs << 16) | ((ULONG)resp->Response << 8) | (ULONG)resp->Status;
}

static BOOLEAN UkeUfsWarmProgram(UKE_DEV_EXT *Dev) {
    ULONG cap, hce, hcs;
    ULONGLONG utrlPhys, utmrlPhys;

    Dev->InitCount++;
    Dev->PreCap     = UfsRead(Dev, REG_CAP);
    Dev->PreVer     = UfsRead(Dev, REG_VER);
    Dev->PreHce     = UfsRead(Dev, REG_HCE);
    Dev->PreHcs     = UfsRead(Dev, REG_HCS);
    Dev->PreUtrlRsr = UfsRead(Dev, REG_UTRLRSR);
    Dev->PreUtrlBa  = UfsRead(Dev, REG_UTRLBA);
    if (Dev->MmioLen >= 0x400) {
        Dev->PreMcqCfg = UfsRead(Dev, REG_MCQCFG);
    }

    cap = Dev->PreCap;
    Dev->NumSlots = (cap & 0x1F) + 1;
    if (Dev->NumSlots == 0 || Dev->NumSlots > UKE_MAX_SLOTS) {
        Dev->NumSlots = UKE_MAX_SLOTS;
    }

    hce = Dev->PreHce;
    if ((hce & HCE_ENABLE) == 0) {
        UfsWrite(Dev, REG_HCE, HCE_ENABLE);
        if (!UkeWaitRegMask(Dev, REG_HCE, HCE_ENABLE, HCE_ENABLE, 200)) {
            Dev->PostHce = UfsRead(Dev, REG_HCE);
            Dev->PostHcs = UfsRead(Dev, REG_HCS);
            UkeHudRender(Dev);
            return FALSE;
        }
    }

    UfsWrite(Dev, REG_AHIT, 0);
    UfsWrite(Dev, REG_IE, 0);
    UfsWrite(Dev, REG_IS, 0xFFFFFFFFUL);

    hcs = UfsRead(Dev, REG_HCS);
    if ((hcs & HCS_DP) == 0) {
        UkeSendUicCmd(Dev, UIC_DME_HIBERNATE_EXIT, 0, 0, 0);
        hcs = UfsRead(Dev, REG_HCS);
        if ((hcs & HCS_DP) == 0) {
            UkeSendUicCmd(Dev, UIC_DME_LINKSTARTUP, 0, 0, 0);
            UkeWaitRegMask(Dev, REG_HCS, HCS_DP, HCS_DP, 300);
            hcs = UfsRead(Dev, REG_HCS);
        }
    }

    if ((hcs & HCS_DP) == 0) {
        Dev->LinkReady   = FALSE;
        Dev->PostHce     = UfsRead(Dev, REG_HCE);
        Dev->PostHcs     = hcs;
        UkeHudRender(Dev);
        return FALSE;
    }

    /* Switch off MCQ mode if UFSHCI 4.0 bootloader enabled MCQ */
    if (Dev->MmioLen >= 0x400 && (Dev->PreMcqCfg & 1UL)) {
        UfsWrite(Dev, REG_MCQCFG, Dev->PreMcqCfg & ~1UL);
        UKE_MB();
    }

    if (UfsRead(Dev, REG_UTRLRSR) & UTRLRSR_RUN) {
        UfsWrite(Dev, REG_UTRLCLR, 0);
        UfsWrite(Dev, REG_UTRLRSR, 0);
        UkeWaitRegMask(Dev, REG_UTRLRSR, UTRLRSR_RUN, 0, 100);
    }
    if (UfsRead(Dev, REG_UTMRLRSR) & UTMRLRSR_RUN) {
        UfsWrite(Dev, REG_UTMRLCLR, 0);
        UfsWrite(Dev, REG_UTMRLRSR, 0);
        UkeWaitRegMask(Dev, REG_UTMRLRSR, UTMRLRSR_RUN, 0, 100);
    }

    UkeZero(Dev->Dma, sizeof(UKE_DMA_BLOCK));
    UKE_MB();

    utrlPhys  = (ULONGLONG)Dev->DmaPhys.QuadPart;
    utmrlPhys = utrlPhys + FIELD_OFFSET(UKE_DMA_BLOCK, Utmrl);

    UfsWrite(Dev, REG_UTRLBA,   (ULONG)(utrlPhys & 0xFFFFFFFFULL));
    UfsWrite(Dev, REG_UTRLBAU,  (ULONG)(utrlPhys >> 32));
    UfsWrite(Dev, REG_UTMRLBA,  (ULONG)(utmrlPhys & 0xFFFFFFFFULL));
    UfsWrite(Dev, REG_UTMRLBAU, (ULONG)(utmrlPhys >> 32));
    UKE_MB();

    UfsWrite(Dev, REG_UTRLRSR,  UTRLRSR_RUN);
    UfsWrite(Dev, REG_UTMRLRSR, UTMRLRSR_RUN);
    UkeWaitRegMask(Dev, REG_HCS, HCS_UTRLRDY, HCS_UTRLRDY, 100);

    /* Wake UFS Device W-LUN (0xD0) from UEFI ExitBootServices UFS-Sleep into UFS_ACTIVE_PWR_MODE (0x10) */
    {
        static const UCHAR ssuActiveCdb[6] = { 0x1B, 0x00, 0x00, 0x00, 0x10, 0x00 };
        static const UCHAR turCdb[6]       = { 0x00, 0x00, 0x00, 0x00, 0x00, 0x00 };
        ULONG retry;

        Dev->SsuRes = UkeSyncNoDataCmd(Dev, 0xD0, ssuActiveCdb, 6, 2000);
        if (Dev->SsuRes != 0) {
            StorPortStallExecution(50000);
            Dev->SsuRes = UkeSyncNoDataCmd(Dev, 0xD0, ssuActiveCdb, 6, 2000);
        }

        for (retry = 0; retry < 10; retry++) {
            Dev->TurRes = UkeSyncNoDataCmd(Dev, 0x00, turCdb, 6, 1000);
            if (Dev->TurRes == 0) {
                break;
            }
            StorPortStallExecution(50000);
        }
    }

    UfsWrite(Dev, REG_IS, 0xFFFFFFFFUL);
    UfsWrite(Dev, REG_IE, IS_UTRCS);

    Dev->ActiveMask  = 0;
    Dev->LinkReady   = TRUE;
    Dev->PostHce     = UfsRead(Dev, REG_HCE);
    Dev->PostHcs     = UfsRead(Dev, REG_HCS);
    Dev->PostUtrlRsr = UfsRead(Dev, REG_UTRLRSR);
    UkeHudRender(Dev);
    return TRUE;
}

static VOID UkeCompleteSlot(UKE_DEV_EXT *Dev, ULONG Slot) {
    PSCSI_REQUEST_BLOCK srb = Dev->SlotSrb[Slot];
    UTP_TRANSFER_REQ_DESC *utrd;
    UPIU_RESPONSE *resp;
    ULONG ocs;

    Dev->SlotSrb[Slot] = NULL;
    Dev->ActiveMask &= ~(1UL << Slot);
    Dev->CmpCount++;

    if (!srb) {
        return;
    }

    UKE_MB();
    utrd = &Dev->Dma->Utrl[Slot];
    resp = (UPIU_RESPONSE *)(Dev->Dma->Ucd[Slot] + UKE_RESP_UPIU_OFF_BYTES);
    ocs  = utrd->Ocs & 0xFFUL;

    Dev->LastOcs    = ocs;
    Dev->LastTx     = resp->TransactionType;
    Dev->LastResp   = resp->Response;
    Dev->LastScsi   = resp->Status;
    Dev->LastSegLen = Swap16(resp->DataSegLenBe);

    if (ocs != UTRD_OCS_SUCCESS) {
        Dev->ErrCount++;
        srb->SrbStatus = SRB_STATUS_ERROR;
    } else if (resp->Response != UPIU_RESP_SUCCESS && resp->Status == SCSISTAT_GOOD) {
        Dev->ErrCount++;
        srb->SrbStatus = SRB_STATUS_ERROR;
    } else {
        srb->ScsiStatus = resp->Status;
        if (resp->Response == UPIU_RESP_SUCCESS && resp->Status == SCSISTAT_GOOD) {
            ULONG residual = Swap32(resp->ResidualCountBe);
            if ((resp->Flags & 0x20) && residual <= srb->DataTransferLength) {
                srb->DataTransferLength -= residual;
            }
            srb->SrbStatus = SRB_STATUS_SUCCESS;
        } else {
            USHORT segLen = Swap16(resp->DataSegLenBe);
            srb->SrbStatus = SRB_STATUS_ERROR;
            if (segLen >= 2) {
                USHORT senseLen = Swap16(resp->SenseDataLenBe);
                ULONG copyLen = senseLen;
                if (senseLen >= 14) {
                    Dev->LastSk   = resp->SenseData[2] & 0x0F;
                    Dev->LastAsc  = resp->SenseData[12];
                    Dev->LastAscq = resp->SenseData[13];
                }
                if (srb->SenseInfoBuffer && srb->SenseInfoBufferLength > 0) {
                    if (copyLen > srb->SenseInfoBufferLength) copyLen = srb->SenseInfoBufferLength;
                    if (copyLen > sizeof(resp->SenseData)) copyLen = sizeof(resp->SenseData);
                    if (copyLen > 0) {
                        UkeCopy(srb->SenseInfoBuffer, resp->SenseData, copyLen);
                        srb->SenseInfoBufferLength = (UCHAR)copyLen;
                        srb->SrbStatus |= SRB_STATUS_AUTOSENSE_VALID;
                    }
                }
            }
        }
    }

    StorPortNotification(RequestComplete, Dev, srb);
}

/* Always called with InterruptLock held (from HwStorInterrupt or StorPortSynchronizeAccess) */
static ULONG UkeDrainCompletedLocked(UKE_DEV_EXT *Dev) {
    ULONG dbr, done, slot, count = 0;

    Dev->LastIs  = UfsRead(Dev, REG_IS);
    dbr          = UfsRead(Dev, REG_UTRLDBR);
    Dev->LastDbr = dbr;

    if (Dev->ActiveMask == 0) {
        return 0;
    }

    done = Dev->ActiveMask & ~dbr;
    for (slot = 0; slot < Dev->NumSlots && done != 0; slot++) {
        if (done & (1UL << slot)) {
            UkeCompleteSlot(Dev, slot);
            done &= ~(1UL << slot);
            count++;
        }
    }
    return count;
}

static BOOLEAN UkeSyncDrain(PVOID DeviceExtension, PVOID Context) {
    UKE_DEV_EXT *Dev = (UKE_DEV_EXT *)DeviceExtension;
    UNREFERENCED_PARAMETER(Context);
    UkeDrainCompletedLocked(Dev);
    return TRUE;
}

static BOOLEAN UkeSyncAllocSlot(PVOID DeviceExtension, PVOID Context) {
    UKE_DEV_EXT *Dev = (UKE_DEV_EXT *)DeviceExtension;
    UKE_SLOT_CTX *ctx = (UKE_SLOT_CTX *)Context;
    ULONG slot, freeMask;

    UkeDrainCompletedLocked(Dev);

    freeMask = (~Dev->ActiveMask) & ((Dev->NumSlots >= 32) ? 0xFFFFFFFFUL : ((1UL << Dev->NumSlots) - 1UL));
    if (freeMask == 0) {
        ctx->Slot = 0xFFFFFFFFUL;
        return FALSE;
    }
    for (slot = 0; slot < Dev->NumSlots; slot++) {
        if (freeMask & (1UL << slot)) break;
    }
    Dev->ActiveMask |= (1UL << slot);
    ctx->Slot = slot;
    return TRUE;
}

static BOOLEAN UkeSyncFreeSlot(PVOID DeviceExtension, PVOID Context) {
    UKE_DEV_EXT *Dev = (UKE_DEV_EXT *)DeviceExtension;
    UKE_SLOT_CTX *ctx = (UKE_SLOT_CTX *)Context;
    if (ctx && ctx->Slot < Dev->NumSlots) {
        Dev->ActiveMask &= ~(1UL << ctx->Slot);
    }
    return TRUE;
}

static BOOLEAN UkeSyncRingDoorbell(PVOID DeviceExtension, PVOID Context) {
    UKE_DEV_EXT *Dev = (UKE_DEV_EXT *)DeviceExtension;
    UKE_SLOT_CTX *ctx = (UKE_SLOT_CTX *)Context;

    Dev->SlotSrb[ctx->Slot] = ctx->Srb;
    UKE_MB();
    UfsWrite(Dev, REG_UTRLDBR, (1UL << ctx->Slot));
    Dev->SubCount++;
    Dev->LastCdb0    = ctx->Srb->Cdb[0];
    Dev->LastLun     = ctx->Srb->Lun;
    Dev->LastXferLen = ctx->Srb->DataTransferLength;
    return TRUE;
}

static BOOLEAN UkeSyncResetClear(PVOID DeviceExtension, PVOID Context) {
    UKE_DEV_EXT *Dev = (UKE_DEV_EXT *)DeviceExtension;
    ULONG slot;
    UNREFERENCED_PARAMETER(Context);

    for (slot = 0; slot < UKE_MAX_SLOTS; slot++) {
        if (Dev->SlotSrb[slot]) {
            PSCSI_REQUEST_BLOCK srb = Dev->SlotSrb[slot];
            Dev->SlotSrb[slot] = NULL;
            srb->SrbStatus = SRB_STATUS_BUS_RESET;
            StorPortNotification(RequestComplete, Dev, srb);
        }
    }
    Dev->ActiveMask = 0;
    return UkeUfsWarmProgram(Dev);
}

static VOID UkeHudHeartbeat(UKE_DEV_EXT *Dev) {
    CHAR line[100];
    ULONG p = 0;
    if (!gFb) return;
    UkeAppendStr(line, &p, sizeof(line), "V9 SUB=");
    UkeAppendHex(line, &p, sizeof(line), Dev->SubCount, 4);
    UkeAppendStr(line, &p, sizeof(line), " CMP=");
    UkeAppendHex(line, &p, sizeof(line), Dev->CmpCount, 4);
    UkeAppendStr(line, &p, sizeof(line), " ACT=");
    UkeAppendHex(line, &p, sizeof(line), Dev->ActiveMask, 2);
    UkeAppendStr(line, &p, sizeof(line), " DBR=");
    UkeAppendHex(line, &p, sizeof(line), Dev->LastDbr, 2);
    UkeAppendStr(line, &p, sizeof(line), " ERR=");
    UkeAppendHex(line, &p, sizeof(line), Dev->ErrCount, 4);
    UkeAppendStr(line, &p, sizeof(line), " CDB=");
    UkeAppendHex(line, &p, sizeof(line), Dev->LastCdb0, 2);
    UkeAppendStr(line, &p, sizeof(line), " T=");
    UkeAppendHex(line, &p, sizeof(line), Dev->HudTicks, 4);
    UkeDrawLine(0, line, 0xFF00FF00UL);
    UKE_MB();
}

static VOID UkeTimerTick(PVOID DeviceExtension) {
    UKE_DEV_EXT *Dev = (UKE_DEV_EXT *)DeviceExtension;
    StorPortSynchronizeAccess(Dev, UkeSyncDrain, NULL);
    Dev->HudTicks++;

    if (Dev->ActiveMask != 0) {
        if ((Dev->HudTicks % 200) == 0) {
            UkeHudHeartbeat(Dev);
        }
        StorPortNotification(RequestTimerCall, Dev, UkeTimerTick, 1000);
    } else {
        UkeHudHeartbeat(Dev);
        StorPortNotification(RequestTimerCall, Dev, UkeTimerTick, 250000);
    }
}

static BOOLEAN UkeSubmitScsi(UKE_DEV_EXT *Dev, PSCSI_REQUEST_BLOCK Srb) {
    UKE_SLOT_CTX ctx;
    UTP_TRANSFER_REQ_DESC *utrd;
    UPIU_COMMAND *cmd;
    UFSHCI_PRDT_ENTRY *prdt;
    ULONGLONG ucdPhys;
    ULONG dd = UTRD_DD_NONE;
    UCHAR upiuFlags = 0;
    USHORT prdtCount = 0;

    if (!Dev->LinkReady) {
        Srb->SrbStatus = SRB_STATUS_NO_DEVICE;
        StorPortNotification(RequestComplete, Dev, Srb);
        return TRUE;
    }

    if (Srb->PathId != 0 || Srb->TargetId != 0 || Srb->Lun >= UKE_MAX_LUNS) {
        Srb->SrbStatus = SRB_STATUS_SELECTION_TIMEOUT;
        StorPortNotification(RequestComplete, Dev, Srb);
        return TRUE;
    }

    if (Srb->CdbLength == 0 || Srb->CdbLength > 16) {
        Srb->SrbStatus = SRB_STATUS_INVALID_REQUEST;
        StorPortNotification(RequestComplete, Dev, Srb);
        return TRUE;
    }

    ctx.Slot = 0xFFFFFFFFUL;
    ctx.Srb  = Srb;
    if (!StorPortSynchronizeAccess(Dev, UkeSyncAllocSlot, &ctx) || ctx.Slot >= Dev->NumSlots) {
        Srb->SrbStatus = SRB_STATUS_BUSY;
        StorPortNotification(RequestComplete, Dev, Srb);
        return TRUE;
    }

    utrd = &Dev->Dma->Utrl[ctx.Slot];
    cmd  = (UPIU_COMMAND *)(Dev->Dma->Ucd[ctx.Slot]);
    prdt = (UFSHCI_PRDT_ENTRY *)(Dev->Dma->Ucd[ctx.Slot] + UKE_PRDT_OFF_BYTES);

    UkeZero(utrd, sizeof(UTP_TRANSFER_REQ_DESC));
    UkeZero(cmd, UKE_RESP_UPIU_OFF_BYTES + 64);

    if (Srb->DataTransferLength > 0) {
        PSTOR_SCATTER_GATHER_LIST sg = StorPortGetScatterGatherList(Dev, Srb);
        ULONG i;
        if (!sg || sg->NumberOfElements == 0 || sg->NumberOfElements > UKE_MAX_PRDT) {
            StorPortSynchronizeAccess(Dev, UkeSyncFreeSlot, &ctx);
            Srb->SrbStatus = SRB_STATUS_INVALID_REQUEST;
            StorPortNotification(RequestComplete, Dev, Srb);
            return TRUE;
        }

        if (Srb->SrbFlags & SRB_FLAGS_DATA_OUT) {
            dd = UTRD_DD_HOST_TO_DEV;
            upiuFlags = UPIU_CMD_FLAG_WRITE;
        } else {
            dd = UTRD_DD_DEV_TO_HOST;
            upiuFlags = UPIU_CMD_FLAG_READ;
        }

        for (i = 0; i < sg->NumberOfElements; i++) {
            ULONGLONG addr = (ULONGLONG)sg->List[i].PhysicalAddress.QuadPart;
            ULONG len = sg->List[i].Length;
            ULONG alignedLen = (len + 3UL) & ~3UL;
            if (alignedLen < 4) alignedLen = 4;
            prdt[i].BaseAddrLow   = (ULONG)(addr & 0xFFFFFFFCULL);
            prdt[i].BaseAddrHigh  = (ULONG)(addr >> 32);
            prdt[i].Reserved      = 0;
            prdt[i].DataByteCount = (alignedLen - 1UL) & 0x0003FFFFUL;
        }
        prdtCount = (USHORT)sg->NumberOfElements;
    }

    cmd->TransactionType  = UPIU_TX_COMMAND;
    cmd->Flags            = upiuFlags;
    cmd->Lun              = Srb->Lun;
    cmd->TaskTag          = (UCHAR)ctx.Slot;
    cmd->CmdSetType       = 0;
    cmd->ExpDataXferLenBe = Swap32(Srb->DataTransferLength);
    UkeCopy(cmd->Cdb, Srb->Cdb, Srb->CdbLength);

    ucdPhys = (ULONGLONG)Dev->DmaPhys.QuadPart +
              FIELD_OFFSET(UKE_DMA_BLOCK, Ucd) +
              ((ULONGLONG)ctx.Slot * UKE_UCD_SIZE);

    utrd->HeaderDw0       = UTRD_CT_SCSI | dd;
    utrd->Ocs             = UTRD_OCS_INVALID;
    utrd->UcdBaseAddrLow  = (ULONG)(ucdPhys & 0xFFFFFF80ULL);
    utrd->UcdBaseAddrHigh = (ULONG)(ucdPhys >> 32);
    utrd->RespUpiuOffset  = (USHORT)(UKE_RESP_UPIU_OFF_BYTES / 4);
    utrd->RespUpiuLength  = (USHORT)(UKE_RESP_UPIU_LEN_BYTES / 4);
    utrd->PrdtOffset      = (USHORT)(UKE_PRDT_OFF_BYTES / 4);
    utrd->PrdtLength      = prdtCount;

    StorPortSynchronizeAccess(Dev, UkeSyncRingDoorbell, &ctx);

    if (Dev->SubCount <= 2) {
        UkeHudRender(Dev);
    }

    StorPortNotification(RequestTimerCall, Dev, UkeTimerTick, 1000);
    return TRUE;
}

ULONG HwStorFindAdapter(
    PVOID DeviceExtension,
    PVOID HwContext,
    PVOID BusInformation,
    PCHAR ArgumentString,
    PPORT_CONFIGURATION_INFORMATION ConfigInfo,
    PBOOLEAN Again
) {
    UKE_DEV_EXT *Dev = (UKE_DEV_EXT *)DeviceExtension;
    PACCESS_RANGE range;
    ULONG i, dmaLen = 0;

    UNREFERENCED_PARAMETER(HwContext);
    UNREFERENCED_PARAMETER(BusInformation);
    UNREFERENCED_PARAMETER(ArgumentString);
    *Again = FALSE;

    Dev->FindCount++;
    Dev->BusIface   = (ULONG)ConfigInfo->AdapterInterfaceType;
    Dev->NumRanges  = ConfigInfo->NumberOfAccessRanges;
    Dev->MmioBase   = NULL;
    Dev->MmioLen    = 0;
    Dev->FindStatus = 0x10;

    if (ConfigInfo->NumberOfAccessRanges > 0) {
        Dev->RangeStart0 = (ULONGLONG)(*ConfigInfo->AccessRanges)[0].RangeStart.QuadPart;
        Dev->RangeLen0   = (*ConfigInfo->AccessRanges)[0].RangeLength;
    }

    for (i = 0; i < ConfigInfo->NumberOfAccessRanges; i++) {
        range = &((*ConfigInfo->AccessRanges)[i]);
        if (range->RangeInMemory && range->RangeLength >= 0x100) {
            Dev->MmioBase = (PUCHAR)StorPortGetDeviceBase(
                Dev,
                ConfigInfo->AdapterInterfaceType,
                ConfigInfo->SystemIoBusNumber,
                range->RangeStart,
                range->RangeLength,
                FALSE
            );
            Dev->MmioLen = range->RangeLength;
            break;
        }
    }

    if (!Dev->MmioBase) {
        /* Last-resort fallback: map canonical SM7675 UFSHCI physical base directly */
        PHYSICAL_ADDRESS ufsPhys;
        ufsPhys.QuadPart = 0x01D84000ULL;
        Dev->MmioBase = (PUCHAR)StorPortGetDeviceBase(Dev, Internal, 0, *(PSTOR_PHYSICAL_ADDRESS)&ufsPhys, 0x3000, FALSE);
        if (Dev->MmioBase) {
            Dev->MmioLen = 0x3000;
            Dev->FindStatus = 0x15;
        } else {
            Dev->FindStatus = 0xE1;
            UkeHudRender(Dev);
            return SP_RETURN_NOT_FOUND;
        }
    }

    ConfigInfo->NumberOfBuses                = 1;
    ConfigInfo->MaximumNumberOfTargets       = 1;
    ConfigInfo->MaximumNumberOfLogicalUnits  = UKE_MAX_LUNS;
    ConfigInfo->MaximumTransferLength        = UKE_MAX_XFER_BYTES;
    ConfigInfo->NumberOfPhysicalBreaks       = UKE_MAX_PRDT - 1;
    ConfigInfo->ScatterGather                = TRUE;
    ConfigInfo->Master                       = TRUE;
    ConfigInfo->CachesData                   = FALSE;
    ConfigInfo->AlignmentMask                = 0x3;
    ConfigInfo->Dma64BitAddresses            = 0;
    ConfigInfo->MapBuffers                   = STOR_MAP_NON_READ_WRITE_BUFFERS;
    ConfigInfo->SynchronizationModel         = StorSynchronizeHalfDuplex;
    ConfigInfo->InterruptSynchronizationMode = InterruptSynchronizeAll;

    Dev->Used64Dma = 0;
    Dev->Dma = (UKE_DMA_BLOCK *)StorPortGetUncachedExtension(Dev, ConfigInfo, sizeof(UKE_DMA_BLOCK));
    if (!Dev->Dma) {
        ConfigInfo->Dma64BitAddresses = SCSI_DMA64_MINIPORT_FULL64BIT_SUPPORTED;
        Dev->Used64Dma = 1;
        Dev->Dma = (UKE_DMA_BLOCK *)StorPortGetUncachedExtension(Dev, ConfigInfo, sizeof(UKE_DMA_BLOCK));
    }

    if (!Dev->Dma) {
        Dev->FindStatus = 0xE2;
        UkeHudRender(Dev);
        return SP_RETURN_ERROR;
    }

    Dev->DmaPhys = StorPortGetPhysicalAddress(Dev, NULL, Dev->Dma, &dmaLen);
    if (Dev->DmaPhys.QuadPart == 0) {
        Dev->FindStatus = 0xE3;
        UkeHudRender(Dev);
        return SP_RETURN_ERROR;
    }

    Dev->FindStatus = 0x01;
    UkeHudRender(Dev);
    return SP_RETURN_FOUND;
}

BOOLEAN HwStorInitialize(PVOID DeviceExtension) {
    UKE_DEV_EXT *Dev = (UKE_DEV_EXT *)DeviceExtension;
    BOOLEAN ok = UkeUfsWarmProgram(Dev);
    StorPortNotification(RequestTimerCall, Dev, UkeTimerTick, 100000);
    return ok;
}

BOOLEAN HwStorStartIo(PVOID DeviceExtension, PSCSI_REQUEST_BLOCK Srb) {
    UKE_DEV_EXT *Dev = (UKE_DEV_EXT *)DeviceExtension;

    switch (Srb->Function) {
    case SRB_FUNCTION_EXECUTE_SCSI:
        return UkeSubmitScsi(Dev, Srb);

    case SRB_FUNCTION_FLUSH:
    case SRB_FUNCTION_SHUTDOWN:
    case SRB_FUNCTION_PNP:
    case SRB_FUNCTION_POWER:
    case SRB_FUNCTION_RESET_DEVICE:
    case SRB_FUNCTION_RESET_BUS:
    case SRB_FUNCTION_RESET_LOGICAL_UNIT:
        Srb->SrbStatus = SRB_STATUS_SUCCESS;
        StorPortNotification(RequestComplete, Dev, Srb);
        return TRUE;

    default:
        Srb->SrbStatus = SRB_STATUS_INVALID_REQUEST;
        StorPortNotification(RequestComplete, Dev, Srb);
        return TRUE;
    }
}

BOOLEAN HwStorInterrupt(PVOID DeviceExtension) {
    UKE_DEV_EXT *Dev = (UKE_DEV_EXT *)DeviceExtension;
    ULONG is;

    if (!Dev->MmioBase) {
        return FALSE;
    }

    is = UfsRead(Dev, REG_IS);
    if (is == 0) {
        return FALSE;
    }

    UfsWrite(Dev, REG_IS, is);
    if (is & IS_UTRCS) {
        UkeDrainCompletedLocked(Dev);
    }
    return TRUE;
}

BOOLEAN HwStorResetBus(PVOID DeviceExtension, ULONG PathId) {
    UKE_DEV_EXT *Dev = (UKE_DEV_EXT *)DeviceExtension;
    UNREFERENCED_PARAMETER(PathId);
    return StorPortSynchronizeAccess(Dev, UkeSyncResetClear, NULL);
}

SCSI_ADAPTER_CONTROL_STATUS HwStorAdapterControl(
    PVOID DeviceExtension,
    SCSI_ADAPTER_CONTROL_TYPE ControlType,
    PVOID Parameters
) {
    UKE_DEV_EXT *Dev = (UKE_DEV_EXT *)DeviceExtension;
    PSCSI_SUPPORTED_CONTROL_TYPE_LIST list;

    switch (ControlType) {
    case ScsiQuerySupportedControlTypes:
        list = (PSCSI_SUPPORTED_CONTROL_TYPE_LIST)Parameters;
        if (list->MaxControlType > ScsiQuerySupportedControlTypes)
            list->SupportedTypeList[ScsiQuerySupportedControlTypes] = TRUE;
        if (list->MaxControlType > ScsiStopAdapter)
            list->SupportedTypeList[ScsiStopAdapter] = TRUE;
        if (list->MaxControlType > ScsiRestartAdapter)
            list->SupportedTypeList[ScsiRestartAdapter] = TRUE;
        return ScsiAdapterControlSuccess;

    case ScsiStopAdapter:
        if (Dev->MmioBase) {
            UfsWrite(Dev, REG_IE, 0);
            UfsWrite(Dev, REG_IS, 0xFFFFFFFFUL);
        }
        return ScsiAdapterControlSuccess;

    case ScsiRestartAdapter:
        return UkeUfsWarmProgram(Dev) ? ScsiAdapterControlSuccess : ScsiAdapterControlUnsuccessful;

    default:
        return ScsiAdapterControlUnsuccessful;
    }
}

ULONG DriverEntry(PVOID DriverObject, PVOID RegistryPath) {
    HW_INITIALIZATION_DATA init;
    PHYSICAL_ADDRESS fbPhys;
    PVOID *drvObjPtrs = (PVOID *)DriverObject;

    fbPhys.QuadPart = UKE_GOP_PHYS_BASE;
    gFb = (volatile ULONG *)MmMapIoSpace(fbPhys, UKE_GOP_STRIDE_PX * UKE_GOP_HUD_ROWS * sizeof(ULONG), 2);
    if (!gFb) {
        gFb = (volatile ULONG *)MmMapIoSpace(fbPhys, UKE_GOP_STRIDE_PX * UKE_GOP_HUD_ROWS * sizeof(ULONG), 0);
    }

    UkeZero(&init, sizeof(init));
    init.HwInitializationDataSize = sizeof(HW_INITIALIZATION_DATA);
    init.AdapterInterfaceType     = PCIBus;
    init.HwFindAdapter            = HwStorFindAdapter;
    init.HwInitialize             = HwStorInitialize;
    init.HwStartIo                = HwStorStartIo;
    init.HwInterrupt              = HwStorInterrupt;
    init.HwResetBus               = HwStorResetBus;
    init.HwAdapterControl         = HwStorAdapterControl;
    init.DeviceExtensionSize      = sizeof(UKE_DEV_EXT);
    init.SpecificLuExtensionSize  = 4;
    init.SrbExtensionSize         = 4;
    init.NumberOfAccessRanges     = 4;
    init.MapBuffers               = STOR_MAP_NON_READ_WRITE_BUFFERS;
    init.NeedPhysicalAddresses    = TRUE;
    init.TaggedQueuing            = TRUE;
    init.AutoRequestSense         = TRUE;
    init.MultipleRequestPerLu     = TRUE;
    init.FeatureSupport           = 0x00080000UL; /* Storport wildcard BusType match */

    /* Register ACPIBus(17) + PCIBus(5) + Internal(0) + PNPBus(15) */
    init.AdapterInterfaceType = (INTERFACE_TYPE)17;
    gDrvInit17 = StorPortInitialize(DriverObject, RegistryPath, &init, NULL);

    init.AdapterInterfaceType = PCIBus;
    gDrvInit5 = StorPortInitialize(DriverObject, RegistryPath, &init, NULL);

    init.AdapterInterfaceType = Internal;
    gDrvInit0 = StorPortInitialize(DriverObject, RegistryPath, &init, NULL);

    init.AdapterInterfaceType = PNPBus;
    gDrvInit15 = StorPortInitialize(DriverObject, RegistryPath, &init, NULL);

    /* Hook DriverExtension->AddDevice and MajorFunction[IRP_MJ_PNP] to trace PnP binding */
    if (DriverObject) {
        /* DRIVER_OBJECT ARM64 layout: +0x30 DriverExtension, +0x70 MajorFunction[0] */
        PVOID *drvExt = (PVOID *)drvObjPtrs[0x30 / sizeof(PVOID)];
        if (drvExt && drvExt[1]) {
            gOrigAddDevice = (PFN_ADD_DEVICE)drvExt[1];
            drvExt[1] = (PVOID)UkeAddDeviceHook;
        }
        gOrigPnp = (PFN_DISPATCH)drvObjPtrs[(0x70 / sizeof(PVOID)) + UKE_IRP_MJ_PNP];
        if (gOrigPnp) {
            drvObjPtrs[(0x70 / sizeof(PVOID)) + UKE_IRP_MJ_PNP] = (PVOID)UkePnpHook;
        }
    }

    UkeHudRenderDrvOnly();

    return (gDrvInit17 == 0 || gDrvInit5 == 0 || gDrvInit0 == 0 || gDrvInit15 == 0) ? 0 : gDrvInit5;
}
