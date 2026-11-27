/*
 * ukeufs.c - Warm-Takeover JEDEC UFSHCI ARM64 Storport Miniport Driver
 * Target: Xiaomi Pad 7 (uke) / Qualcomm SM7675 (Snapdragon 7+ Gen 3)
 * Hardware: ufshc@0x01D84000 (size 0x3000), GIC SPI 265 (ACPI GSI 0x129)
 * ACPI _HID: UKE0001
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

#define REG_CAP                 0x00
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

#define IS_UTRCS                (1UL << 0)
#define IS_UCCS                 (1UL << 10)
#define HCS_DP                  (1UL << 0)
#define HCS_UTRLRDY             (1UL << 1)
#define HCS_UCRDY               (1UL << 3)
#define HCE_ENABLE              (1UL << 0)
#define UTRLRSR_RUN             (1UL << 0)
#define UTMRLRSR_RUN            (1UL << 0)
#define UIC_DME_LINKSTARTUP     0x16UL
#define UIC_DME_HIBERNATE_EXIT  0x17UL

#define UTRD_CT_SCSI            (0x1UL << 28)
#define UTRD_DD_NONE            (0x0UL << 25)
#define UTRD_DD_HOST_TO_DEV     (0x1UL << 25)
#define UTRD_DD_DEV_TO_HOST     (0x2UL << 25)
#define UTRD_OCS_SUCCESS        0x00
#define UTRD_OCS_INVALID        0x0F

#define UPIU_TX_COMMAND         0x01
#define UPIU_CMD_FLAG_READ      0x40
#define UPIU_CMD_FLAG_WRITE     0x20
#define UPIU_RESP_SUCCESS       0x00

#define UKE_MAX_SLOTS           8
#define UKE_GOP_PHYS_BASE       0xE3940000ULL
#define UKE_GOP_STRIDE_PX       3200UL
#define UKE_MAX_TM_SLOTS        8
#define UKE_MAX_LUNS            8
#define UKE_MAX_PRDT            128
#define UKE_MAX_XFER_BYTES      (128 * 1024)
#define UKE_UCD_SIZE            4096
#define UKE_RESP_UPIU_OFF_BYTES 32
#define UKE_RESP_UPIU_LEN_BYTES 480
#define UKE_PRDT_OFF_BYTES      512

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
    PULONG                 GopBase;
} UKE_DEV_EXT;

static VOID UkeHudBox(UKE_DEV_EXT *Dev, ULONG Index, ULONG BgraColor) {
    ULONG x, y, x0;
    if (!Dev->GopBase || Index > 12) return;
    x0 = 40 + Index * 80;
    for (y = 40; y < 100; y++)
        for (x = x0; x < x0 + 60; x++)
            Dev->GopBase[y * UKE_GOP_STRIDE_PX + x] = BgraColor;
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
        return FALSE;
    }
    UfsWrite(Dev, REG_IS, IS_UCCS);
    UfsWrite(Dev, REG_UICCMDARG1, Arg1);
    UfsWrite(Dev, REG_UICCMDARG2, Arg2);
    UfsWrite(Dev, REG_UICCMDARG3, Arg3);
    UKE_MB();
    UfsWrite(Dev, REG_UICCMD, Cmd);
    if (!UkeWaitRegMask(Dev, REG_IS, IS_UCCS, IS_UCCS, 200)) {
        return FALSE;
    }
    UfsWrite(Dev, REG_IS, IS_UCCS);
    return ((UfsRead(Dev, REG_UICCMDARG2) & 0xFFUL) == 0);
}

static BOOLEAN UkeUfsWarmProgram(UKE_DEV_EXT *Dev) {
    ULONG cap, hce, hcs;
    ULONGLONG utrlPhys, utmrlPhys;

    cap = UfsRead(Dev, REG_CAP);
    Dev->NumSlots = (cap & 0x1F) + 1;
    if (Dev->NumSlots == 0 || Dev->NumSlots > UKE_MAX_SLOTS) {
        Dev->NumSlots = UKE_MAX_SLOTS;
    }

    hce = UfsRead(Dev, REG_HCE);

    if ((hce & HCE_ENABLE) == 0) {
        UfsWrite(Dev, REG_HCE, HCE_ENABLE);
        if (!UkeWaitRegMask(Dev, REG_HCE, HCE_ENABLE, HCE_ENABLE, 200)) {
            return FALSE;
        }
    }

    UfsWrite(Dev, REG_AHIT, 0);
    (VOID)UkeSendUicCmd(Dev, UIC_DME_HIBERNATE_EXIT, 0, 0, 0);

    hcs = UfsRead(Dev, REG_HCS);
    if ((hcs & HCS_DP) == 0) {
        (VOID)UkeSendUicCmd(Dev, UIC_DME_LINKSTARTUP, 0, 0, 0);
        UkeWaitRegMask(Dev, REG_HCS, HCS_DP, HCS_DP, 200);
        hcs = UfsRead(Dev, REG_HCS);
    }

    if ((hcs & HCS_DP) == 0) {
        Dev->LinkReady = FALSE;
        return FALSE;
    }

    UfsWrite(Dev, REG_IE, 0);
    UfsWrite(Dev, REG_IS, 0xFFFFFFFFUL);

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

    UfsWrite(Dev, REG_IS, 0xFFFFFFFFUL);
    UfsWrite(Dev, REG_IE, IS_UTRCS);

    Dev->ActiveMask = 0;
    Dev->LinkReady  = TRUE;
    return TRUE;
}

static VOID UkeCompleteSlot(UKE_DEV_EXT *Dev, ULONG Slot) {
    PSCSI_REQUEST_BLOCK srb = Dev->SlotSrb[Slot];
    UTP_TRANSFER_REQ_DESC *utrd;
    UPIU_RESPONSE *resp;
    ULONG ocs;

    Dev->SlotSrb[Slot] = NULL;
    Dev->ActiveMask &= ~(1UL << Slot);

    if (!srb) {
        return;
    }

    UKE_MB();
    utrd = &Dev->Dma->Utrl[Slot];
    resp = (UPIU_RESPONSE *)(Dev->Dma->Ucd[Slot] + UKE_RESP_UPIU_OFF_BYTES);
    ocs  = utrd->Ocs & 0xFFUL;

    if (ocs != UTRD_OCS_SUCCESS) {
        UkeHudBox(Dev, 5, 0xFFFF0000UL);
        srb->SrbStatus = SRB_STATUS_ERROR;
    } else if (resp->Response != UPIU_RESP_SUCCESS) {
        UkeHudBox(Dev, 5, 0xFFFF8000UL);
        srb->SrbStatus = SRB_STATUS_ERROR;
    } else {
        UkeHudBox(Dev, 4, 0xFF00FFFFUL);
        if (srb->Cdb[0] == 0x28 || srb->Cdb[0] == 0x88) UkeHudBox(Dev, 5, 0xFFFFFFFFUL);
        srb->ScsiStatus = resp->Status;
        if (resp->Status == SCSISTAT_GOOD) {
            ULONG residual = Swap32(resp->ResidualCountBe);
            if ((resp->Flags & 0x20) && residual <= srb->DataTransferLength) {
                srb->DataTransferLength -= residual;
            }
            srb->SrbStatus = SRB_STATUS_SUCCESS;
        } else {
            USHORT segLen = Swap16(resp->DataSegLenBe);
            srb->SrbStatus = SRB_STATUS_ERROR;
            if (segLen >= 2 && srb->SenseInfoBuffer && srb->SenseInfoBufferLength > 0) {
                USHORT senseLen = Swap16(resp->SenseDataLenBe);
                ULONG copyLen = senseLen;
                if (copyLen > srb->SenseInfoBufferLength) {
                    copyLen = srb->SenseInfoBufferLength;
                }
                if (copyLen > sizeof(resp->SenseData)) {
                    copyLen = sizeof(resp->SenseData);
                }
                if (copyLen > 0) {
                    UkeCopy(srb->SenseInfoBuffer, resp->SenseData, copyLen);
                    srb->SenseInfoBufferLength = (UCHAR)copyLen;
                    srb->SrbStatus |= SRB_STATUS_AUTOSENSE_VALID;
                }
            }
        }
    }

    StorPortNotification(RequestComplete, Dev, srb);
}

static ULONG UkeDrainCompleted(UKE_DEV_EXT *Dev) {
    ULONG dbr, done, slot, count = 0;

    if (Dev->ActiveMask == 0) {
        return 0;
    }

    dbr  = UfsRead(Dev, REG_UTRLDBR);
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

static BOOLEAN UkeSubmitScsi(UKE_DEV_EXT *Dev, PSCSI_REQUEST_BLOCK Srb) {
    ULONG slot, freeMask;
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

    UkeDrainCompleted(Dev);

    freeMask = (~Dev->ActiveMask) & ((Dev->NumSlots >= 32) ? 0xFFFFFFFFUL : ((1UL << Dev->NumSlots) - 1UL));
    if (freeMask == 0) {
        Srb->SrbStatus = SRB_STATUS_BUSY;
        StorPortNotification(RequestComplete, Dev, Srb);
        return TRUE;
    }

    for (slot = 0; slot < Dev->NumSlots; slot++) {
        if (freeMask & (1UL << slot)) {
            break;
        }
    }

    utrd = &Dev->Dma->Utrl[slot];
    cmd  = (UPIU_COMMAND *)(Dev->Dma->Ucd[slot]);
    prdt = (UFSHCI_PRDT_ENTRY *)(Dev->Dma->Ucd[slot] + UKE_PRDT_OFF_BYTES);

    UkeZero(utrd, sizeof(UTP_TRANSFER_REQ_DESC));
    UkeZero(cmd, UKE_RESP_UPIU_OFF_BYTES + 64);

    if (Srb->DataTransferLength > 0) {
        PSTOR_SCATTER_GATHER_LIST sg = StorPortGetScatterGatherList(Dev, Srb);
        ULONG i;
        if (!sg || sg->NumberOfElements == 0 || sg->NumberOfElements > UKE_MAX_PRDT) {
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
            if (alignedLen < 4) {
                alignedLen = 4;
            }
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
    cmd->TaskTag          = (UCHAR)slot;
    cmd->CmdSetType       = 0;
    cmd->ExpDataXferLenBe = Swap32(Srb->DataTransferLength);
    UkeCopy(cmd->Cdb, Srb->Cdb, Srb->CdbLength);

    ucdPhys = (ULONGLONG)Dev->DmaPhys.QuadPart +
              FIELD_OFFSET(UKE_DMA_BLOCK, Ucd) +
              ((ULONGLONG)slot * UKE_UCD_SIZE);

    utrd->HeaderDw0       = UTRD_CT_SCSI | dd;
    utrd->Ocs             = UTRD_OCS_INVALID;
    utrd->UcdBaseAddrLow  = (ULONG)(ucdPhys & 0xFFFFFF80ULL);
    utrd->UcdBaseAddrHigh = (ULONG)(ucdPhys >> 32);
    utrd->RespUpiuOffset  = (USHORT)(UKE_RESP_UPIU_OFF_BYTES / 4);
    utrd->RespUpiuLength  = (USHORT)(UKE_RESP_UPIU_LEN_BYTES / 4);
    utrd->PrdtOffset      = (USHORT)(UKE_PRDT_OFF_BYTES / 4);
    utrd->PrdtLength      = prdtCount;

    Dev->SlotSrb[slot] = Srb;
    Dev->ActiveMask   |= (1UL << slot);

    UKE_MB();
    UfsWrite(Dev, REG_UTRLDBR, (1UL << slot));
    UkeHudBox(Dev, 3, 0xFF00FF00UL);
    return TRUE;
}

static VOID UkeTimerPoll(PVOID DeviceExtension) {
    UKE_DEV_EXT *Dev = (UKE_DEV_EXT *)DeviceExtension;
    if (Dev->ActiveMask != 0) {
        UkeDrainCompleted(Dev);
        if (Dev->ActiveMask != 0) {
            StorPortNotification(RequestTimerCall, Dev, UkeTimerPoll, 2000);
        }
    }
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
    STOR_PHYSICAL_ADDRESS gopPhys;

    UNREFERENCED_PARAMETER(HwContext);
    UNREFERENCED_PARAMETER(BusInformation);
    UNREFERENCED_PARAMETER(ArgumentString);
    *Again = FALSE;

    Dev->MmioBase = NULL;
    Dev->MmioLen  = 0;

    gopPhys.QuadPart = (LONGLONG)UKE_GOP_PHYS_BASE;
    Dev->GopBase = (PULONG)StorPortGetDeviceBase(Dev, Internal, 0, gopPhys, 3200UL * 120UL * 4UL, FALSE);
    UkeHudBox(Dev, 0, 0xFFFF0000UL);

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
        return SP_RETURN_NOT_FOUND;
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

    Dev->Dma = (UKE_DMA_BLOCK *)StorPortGetUncachedExtension(Dev, ConfigInfo, sizeof(UKE_DMA_BLOCK));
    if (!Dev->Dma) {
        return SP_RETURN_ERROR;
    }

    Dev->DmaPhys = StorPortGetPhysicalAddress(Dev, NULL, Dev->Dma, &dmaLen);
    if (Dev->DmaPhys.QuadPart == 0) {
        return SP_RETURN_ERROR;
    }

    UkeHudBox(Dev, 1, 0xFFFF8800UL);
    return SP_RETURN_FOUND;
}

BOOLEAN HwStorInitialize(PVOID DeviceExtension) {
    UKE_DEV_EXT *Dev = (UKE_DEV_EXT *)DeviceExtension;
    BOOLEAN ok = UkeUfsWarmProgram(Dev);
    UkeHudBox(Dev, 2, ok ? 0xFFFFFF00UL : 0xFF0000FFUL);
    return ok;
}

BOOLEAN HwStorStartIo(PVOID DeviceExtension, PSCSI_REQUEST_BLOCK Srb) {
    UKE_DEV_EXT *Dev = (UKE_DEV_EXT *)DeviceExtension;

    switch (Srb->Function) {
    case SRB_FUNCTION_EXECUTE_SCSI: {
        BOOLEAN ok = UkeSubmitScsi(Dev, Srb);
        if (Dev->ActiveMask != 0) {
            StorPortNotification(RequestTimerCall, Dev, UkeTimerPoll, 2000);
        }
        return ok;
    }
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
        UkeDrainCompleted(Dev);
    }
    return TRUE;
}

BOOLEAN HwStorResetBus(PVOID DeviceExtension, ULONG PathId) {
    UKE_DEV_EXT *Dev = (UKE_DEV_EXT *)DeviceExtension;
    ULONG slot;
    UNREFERENCED_PARAMETER(PathId);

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
    ULONG status;

    UkeZero(&init, sizeof(init));
    init.HwInitializationDataSize = sizeof(HW_INITIALIZATION_DATA);
    init.AdapterInterfaceType     = Internal;
    init.HwFindAdapter            = HwStorFindAdapter;
    init.HwInitialize             = HwStorInitialize;
    init.HwStartIo                = HwStorStartIo;
    init.HwInterrupt              = HwStorInterrupt;
    init.HwResetBus               = HwStorResetBus;
    init.HwAdapterControl         = HwStorAdapterControl;
    init.DeviceExtensionSize      = sizeof(UKE_DEV_EXT);
    init.SpecificLuExtensionSize  = 0;
    init.SrbExtensionSize         = 0;
    init.NumberOfAccessRanges     = 2;
    init.MapBuffers               = STOR_MAP_NON_READ_WRITE_BUFFERS;
    init.NeedPhysicalAddresses    = TRUE;
    init.TaggedQueuing            = TRUE;
    init.AutoRequestSense         = TRUE;
    init.MultipleRequestPerLu     = TRUE;

    status = StorPortInitialize(DriverObject, RegistryPath, &init, NULL);
    if (status != 0) {
        init.AdapterInterfaceType = PNPBus;
        status = StorPortInitialize(DriverObject, RegistryPath, &init, NULL);
    }
    return status;
}
