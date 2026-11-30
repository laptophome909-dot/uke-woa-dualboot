// SPDX-License-Identifier: BSD-2-Clause-Patent
// Stage-2C UFS+USB-Host DSDT for Xiaomi Pad 7 (uke, SM7675).
// CPU0..CPU7 + UFS0 (QCOM24A5 @ 0x01D84000) + USB0 (PNP0D10 @ 0x0A600000, GSI 0xA5).
// Direct PNP0D10 avoids URS0/PNP0CA1 urssynopsys DPC_WATCHDOG_VIOLATION and loads
// inbox USBXHCI.SYS for USB-C mouse, keyboard, USB-Ethernet, and phone RNDIS/NCM.

DefinitionBlock ("DSDT.aml", "DSDT", 2, "QCOMM ", "SM7675 ", 3)
{
    Scope (\_SB)
    {
        Name (PSUB, "MTP07675")
        Name (EMUL, 0xFFFFFFFF)

        Device (CPU0) { Name (_HID, "ACPI0007") Name (_UID, 0) Method (_STA, 0, NotSerialized) { Return (0x0F) } }
        Device (CPU1) { Name (_HID, "ACPI0007") Name (_UID, 1) Method (_STA, 0, NotSerialized) { Return (0x0F) } }
        Device (CPU2) { Name (_HID, "ACPI0007") Name (_UID, 2) Method (_STA, 0, NotSerialized) { Return (0x0F) } }
        Device (CPU3) { Name (_HID, "ACPI0007") Name (_UID, 3) Method (_STA, 0, NotSerialized) { Return (0x0F) } }
        Device (CPU4) { Name (_HID, "ACPI0007") Name (_UID, 4) Method (_STA, 0, NotSerialized) { Return (0x0F) } }
        Device (CPU5) { Name (_HID, "ACPI0007") Name (_UID, 5) Method (_STA, 0, NotSerialized) { Return (0x0F) } }
        Device (CPU6) { Name (_HID, "ACPI0007") Name (_UID, 6) Method (_STA, 0, NotSerialized) { Return (0x0F) } }
        Device (CPU7) { Name (_HID, "ACPI0007") Name (_UID, 7) Method (_STA, 0, NotSerialized) { Return (0x0F) } }

        Device (UFS0)
        {
            Alias (\_SB.EMUL, EMUL)

            Name (_HID, "QCOM24A5")
            Name (_CID, "CC_010901")
            Name (_UID, 0)
            Name (_CCA, 1)

            Name (_CRS, ResourceTemplate ()
            {
                Memory32Fixed (ReadWrite, 0x01D84000, 0x0001C000)
                Interrupt (ResourceConsumer, Level, ActiveHigh, Exclusive, ,, ) { 0x129 }
            })

            Method (_SUB, 0, NotSerialized) { Return (\_SB.PSUB) }
            Method (_STA, 0, NotSerialized) { Return (0x0F) }

            Device (DEV0)
            {
                Name (_ADR, 8)
                Name (_RMV, 0)
            }
        }

        // ============================================================
        // USB xHCI Host Controller (dwc3 @ 0x0A600000, SPI 0x85 -> GSI 0xA5)
        // Loads Microsoft inbox USBXHCI.SYS -> USBHUB3.SYS -> HID + USB Net
        // (external USB-C mouse, keyboard, RTL8153/AX88179 Ethernet, RNDIS/NCM).
        // ============================================================
        Device (USB0)
        {
            Name (_HID, "PNP0D10")
            Name (_UID, 0)
            Name (_CCA, 0)

            Name (_CRS, ResourceTemplate ()
            {
                Memory32Fixed (ReadWrite, 0x0A600000, 0x00100000)
                Interrupt (ResourceConsumer, Level, ActiveHigh, Exclusive, ,, ) { 0xA5 }
            })

            Method (_STA, 0, NotSerialized) { Return (0x0F) }
        }
    }
}
