/** @file
  Gunyah hypervisor virtual watchdog (gh_virt_wdt) disable/pet DXE driver +
  BeforeExitBootServices USB Host (DWC3 xHCI + 5V VBUS) switcher for Xiaomi Pad 7 (uke).

  SPDX-License-Identifier: BSD-2-Clause-Patent
**/

#include <PiDxe.h>
#include <Guid/EventGroup.h>
#include <Library/DebugLib.h>
#include <Library/UefiBootServicesTableLib.h>
#include <Library/UefiDriverEntryPoint.h>

// Verified from UsbInitDxe.depex & UsbConfigDxe.patched.efi:
// Revision = 0x20001; StartController @ +0x50, StopController @ +0x58
typedef
EFI_STATUS
(EFIAPI *UKE_USB_CTRL_FN)(
  IN VOID    *This,
  IN UINT32  CoreNum,
  IN UINT32  ModeType
  );

#pragma pack(push, 8)
typedef struct {
  UINT64            Revision;
  VOID              *Slot1[9];
  UKE_USB_CTRL_FN   StartController;
  UKE_USB_CTRL_FN   StopController;
} UKE_QCOM_USB_CONFIG_PROTOCOL;
#pragma pack(pop)

STATIC EFI_GUID mQcomUsbConfigGuid1 = {
  0xe722b03f, 0xb250, 0x42ce, { 0x8e, 0xbd, 0x5b, 0xd5, 0x18, 0x12, 0xd0, 0x37 }
};

STATIC EFI_GUID mQcomUsbConfigGuid2 = {
  0xc8591faf, 0xdbcc, 0x479e, { 0x9e, 0xf2, 0xfd, 0x08, 0x5b, 0xc3, 0x7b, 0xc7 }
};

#define DWC3_GCTL_ADDR  0x0A60C110ULL

STATIC
VOID
EFIAPI
UkeBeforeExitBootServices (
  IN EFI_EVENT  Event,
  IN VOID       *Context
  )
{
  UKE_QCOM_USB_CONFIG_PROTOCOL  *UsbCfg = NULL;
  EFI_STATUS                    Status;

  (VOID)Event;
  (VOID)Context;

  Status = gBS->LocateProtocol (&mQcomUsbConfigGuid1, NULL, (VOID **)&UsbCfg);
  if (EFI_ERROR (Status) || UsbCfg == NULL || UsbCfg->Revision != 0x20001) {
    UsbCfg = NULL;
    Status = gBS->LocateProtocol (&mQcomUsbConfigGuid2, NULL, (VOID **)&UsbCfg);
  }

  if (!EFI_ERROR (Status) && UsbCfg != NULL && UsbCfg->Revision == 0x20001 && UsbCfg->StartController != NULL) {
    if (UsbCfg->StopController != NULL) {
      // Stop Device mode (ModeType = 4) cleanly if active from UEFI menu/MSD
      (VOID)UsbCfg->StopController (UsbCfg, 0, 4);
    }
    // Start Host xHCI mode (CoreNum = 0, ModeType = 1 -> InitHost + SetVbusEn)
    Status = UsbCfg->StartController (UsbCfg, 0, 1);
    DEBUG ((DEBUG_ERROR, "UKEUSB: StartController(0, HOST) -> %r\n", Status));
    if (!EFI_ERROR (Status)) {
      volatile UINT32 *Gctl = (volatile UINT32 *)(UINTN)DWC3_GCTL_ADDR;
      UINT32 Val = *Gctl;
      if (Val != 0xFFFFFFFFU) {
        Val = (Val & ~(3U << 12)) | (1U << 12);
        *Gctl = Val;
        __asm__ volatile ("dsb sy" ::: "memory");
      }
    }
  } else {
    DEBUG ((DEBUG_ERROR, "UKEUSB: QcomUsbConfigProtocol unavailable (%r)\n", Status));
  }
}

STATIC
VOID
UkeGunyahSmc (
  IN  UINT64  A0,
  IN  UINT64  A1,
  IN  UINT64  A2,
  OUT UINT64  *R0,
  OUT UINT64  *R1
  )
{
  register UINT64  X0 __asm ("x0") = A0;
  register UINT64  X1 __asm ("x1") = A1;
  register UINT64  X2 __asm ("x2") = A2;
  register UINT64  X3 __asm ("x3") = 0;
  register UINT64  X4 __asm ("x4") = 0;
  register UINT64  X5 __asm ("x5") = 0;
  register UINT64  X6 __asm ("x6") = 0;
  register UINT64  X7 __asm ("x7") = 0;

  __asm__ volatile (
    "smc #0"
    : "+r" (X0), "+r" (X1)
    : "r" (X2), "r" (X3), "r" (X4), "r" (X5), "r" (X6), "r" (X7)
    : "memory"
    );

  *R0 = X0;
  *R1 = X1;
}

EFI_STATUS
EFIAPI
UkeGunyahWdtDxeEntry (
  IN EFI_HANDLE        ImageHandle,
  IN EFI_SYSTEM_TABLE  *SystemTable
  )
{
  UINT64     Scm0;
  UINT64     Scm1;
  EFI_EVENT  ExitEvt = NULL;

  (VOID)ImageHandle;
  (VOID)SystemTable;

  UkeGunyahSmc (0x86000008, 0xffff, 30000, &Scm0, &Scm1);
  DEBUG ((DEBUG_ERROR, "UKEWDT: gunyah wdt time    0x%lx/0x%lx\n", Scm0, Scm1));
  UkeGunyahSmc (0x86000005, 2, 0, &Scm0, &Scm1);
  DEBUG ((DEBUG_ERROR, "UKEWDT: gunyah wdt disable 0x%lx/0x%lx\n", Scm0, Scm1));
  UkeGunyahSmc (0x86000007, 0, 0, &Scm0, &Scm1);
  DEBUG ((DEBUG_ERROR, "UKEWDT: gunyah wdt pet     0x%lx/0x%lx\n", Scm0, Scm1));

  (VOID)Scm0;
  (VOID)Scm1;

  (VOID)gBS->CreateEventEx (
               EVT_NOTIFY_SIGNAL,
               TPL_CALLBACK,
               UkeBeforeExitBootServices,
               NULL,
               &gEfiEventBeforeExitBootServicesGuid,
               &ExitEvt
               );

  return EFI_SUCCESS;
}
