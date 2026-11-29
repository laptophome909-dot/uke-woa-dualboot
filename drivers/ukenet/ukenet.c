/*
 * ukenet.c - Null NDIS 6.80 Virtual Ethernet Miniport for Xiaomi Pad 7
 *
 * Root-enumerated virtual NIC that satisfies NlaSvc/netprofm service
 * dependencies during Windows 11 ARM64 first-boot without real network hardware.
 * Reports MediaConnectState=Disconnected, never sends/receives packets.
 *
 * Build: clang-cl --target=arm64-pc-windows-msvc -DNDIS680_MINIPORT=1
 *        -DNDIS_MINIPORT_DRIVER=1 -DNDIS_WDM=1 ... -c ukenet.c
 * Link:  lld-link /SUBSYSTEM:NATIVE /DRIVER /ENTRY:DriverEntry ndis.lib ...
 */

#pragma warning(disable: 4201 4214 4115 4100)
#include <ndis.h>

#define UKE_NET_TAG 'teNU'

/* ---- Adapter context --------------------------------------------------- */

typedef struct _UKE_NET_ADAPTER {
    NDIS_HANDLE     AdapterHandle;
    UCHAR           MacAddress[6];
    ULONG           PacketFilter;
    ULONG           LookaheadSize;
} UKE_NET_ADAPTER;

static NDIS_HANDLE gDriverHandle = NULL;

/* ---- Supported OID list ------------------------------------------------ */

static const NDIS_OID gSupportedOids[] = {
    OID_GEN_SUPPORTED_LIST,
    OID_GEN_HARDWARE_STATUS,
    OID_GEN_MEDIA_SUPPORTED,
    OID_GEN_MEDIA_IN_USE,
    OID_GEN_MEDIA_CONNECT_STATUS,
    OID_GEN_MAXIMUM_LOOKAHEAD,
    OID_GEN_CURRENT_LOOKAHEAD,
    OID_GEN_MAXIMUM_FRAME_SIZE,
    OID_GEN_MAXIMUM_TOTAL_SIZE,
    OID_GEN_LINK_SPEED,
    OID_GEN_TRANSMIT_BUFFER_SPACE,
    OID_GEN_RECEIVE_BUFFER_SPACE,
    OID_GEN_TRANSMIT_BLOCK_SIZE,
    OID_GEN_RECEIVE_BLOCK_SIZE,
    OID_GEN_VENDOR_ID,
    OID_GEN_VENDOR_DESCRIPTION,
    OID_GEN_VENDOR_DRIVER_VERSION,
    OID_GEN_CURRENT_PACKET_FILTER,
    OID_GEN_MAC_OPTIONS,
    OID_GEN_MAXIMUM_SEND_PACKETS,
    OID_GEN_XMIT_OK,
    OID_GEN_RCV_OK,
    OID_GEN_STATISTICS,
    OID_802_3_PERMANENT_ADDRESS,
    OID_802_3_CURRENT_ADDRESS,
    OID_802_3_MULTICAST_LIST,
    OID_802_3_MAXIMUM_LIST_SIZE,
    OID_PNP_CAPABILITIES,
    OID_PNP_SET_POWER,
    OID_PNP_QUERY_POWER,
};

/* ---- Helpers ----------------------------------------------------------- */

static NDIS_STATUS UkeNetCopyOid(
    PNDIS_OID_REQUEST   OidReq,
    PVOID               Src,
    ULONG               SrcLen
) {
    ULONG bufLen = OidReq->DATA.QUERY_INFORMATION.InformationBufferLength;
    if (bufLen < SrcLen) {
        OidReq->DATA.QUERY_INFORMATION.BytesNeeded = SrcLen;
        return NDIS_STATUS_BUFFER_TOO_SHORT;
    }
    NdisMoveMemory(OidReq->DATA.QUERY_INFORMATION.InformationBuffer, Src, SrcLen);
    OidReq->DATA.QUERY_INFORMATION.BytesWritten = SrcLen;
    return NDIS_STATUS_SUCCESS;
}

/* ---- Miniport handlers ------------------------------------------------- */

NDIS_STATUS
MiniportInitializeEx(
    _In_ NDIS_HANDLE                    MiniportAdapterHandle,
    _In_ NDIS_HANDLE                    MiniportDriverContext,
    _In_ PNDIS_MINIPORT_INIT_PARAMETERS MiniportInitParameters
)
{
    UKE_NET_ADAPTER *a;
    NDIS_MINIPORT_ADAPTER_REGISTRATION_ATTRIBUTES   regAttrs;
    NDIS_MINIPORT_ADAPTER_GENERAL_ATTRIBUTES        genAttrs;
    NDIS_STATUS status;

    UNREFERENCED_PARAMETER(MiniportDriverContext);
    UNREFERENCED_PARAMETER(MiniportInitParameters);

    a = (UKE_NET_ADAPTER *)NdisAllocateMemoryWithTagPriority(
        MiniportAdapterHandle, sizeof(UKE_NET_ADAPTER), UKE_NET_TAG, NormalPoolPriority);
    if (!a) return NDIS_STATUS_RESOURCES;

    NdisZeroMemory(a, sizeof(*a));
    a->AdapterHandle = MiniportAdapterHandle;
    /* Locally-administered MAC: 02:55:4B:45:4E:01 ("UKE N 01") */
    a->MacAddress[0] = 0x02;
    a->MacAddress[1] = 0x55;
    a->MacAddress[2] = 0x4B;
    a->MacAddress[3] = 0x45;
    a->MacAddress[4] = 0x4E;
    a->MacAddress[5] = 0x01;
    a->LookaheadSize = 1500;

    /* Registration attributes */
    NdisZeroMemory(&regAttrs, sizeof(regAttrs));
    regAttrs.Header.Type     = NDIS_OBJECT_TYPE_MINIPORT_ADAPTER_REGISTRATION_ATTRIBUTES;
    regAttrs.Header.Revision = NDIS_MINIPORT_ADAPTER_REGISTRATION_ATTRIBUTES_REVISION_2;
    regAttrs.Header.Size     = NDIS_SIZEOF_MINIPORT_ADAPTER_REGISTRATION_ATTRIBUTES_REVISION_2;
    regAttrs.MiniportAdapterContext = a;
    regAttrs.AttributeFlags         = NDIS_MINIPORT_ATTRIBUTES_NO_HALT_ON_SUSPEND |
                                      NDIS_MINIPORT_ATTRIBUTES_SURPRISE_REMOVE_OK;
    regAttrs.InterfaceType          = NdisInterfaceInternal;

    status = NdisMSetMiniportAttributes(MiniportAdapterHandle,
        (PNDIS_MINIPORT_ADAPTER_ATTRIBUTES)&regAttrs);
    if (status != NDIS_STATUS_SUCCESS) {
        NdisFreeMemory(a, 0, 0);
        return status;
    }

    /* General attributes */
    NdisZeroMemory(&genAttrs, sizeof(genAttrs));
    genAttrs.Header.Type     = NDIS_OBJECT_TYPE_MINIPORT_ADAPTER_GENERAL_ATTRIBUTES;
    genAttrs.Header.Revision = NDIS_MINIPORT_ADAPTER_GENERAL_ATTRIBUTES_REVISION_2;
    genAttrs.Header.Size     = NDIS_SIZEOF_MINIPORT_ADAPTER_GENERAL_ATTRIBUTES_REVISION_2;
    genAttrs.MediaType               = NdisMedium802_3;
    genAttrs.PhysicalMediumType      = NdisPhysicalMediumUnspecified;
    genAttrs.MtuSize                 = 1500;
    genAttrs.MaxXmitLinkSpeed        = 1000000000ULL;  /* 1 Gbps */
    genAttrs.MaxRcvLinkSpeed         = 1000000000ULL;
    genAttrs.XmitLinkSpeed           = NDIS_LINK_SPEED_UNKNOWN;
    genAttrs.RcvLinkSpeed            = NDIS_LINK_SPEED_UNKNOWN;
    genAttrs.MediaConnectState       = MediaConnectStateDisconnected;
    genAttrs.MediaDuplexState        = MediaDuplexStateFull;
    genAttrs.LookaheadSize           = 1500;
    genAttrs.MacOptions              = NDIS_MAC_OPTION_NO_LOOPBACK |
                                       NDIS_MAC_OPTION_TRANSFERS_NOT_PEND;
    genAttrs.SupportedPacketFilters  = NDIS_PACKET_TYPE_DIRECTED |
                                       NDIS_PACKET_TYPE_MULTICAST |
                                       NDIS_PACKET_TYPE_ALL_MULTICAST |
                                       NDIS_PACKET_TYPE_BROADCAST;
    genAttrs.MaxMulticastListSize    = 32;
    genAttrs.MacAddressLength        = 6;
    NdisMoveMemory(genAttrs.PermanentMacAddress, a->MacAddress, 6);
    NdisMoveMemory(genAttrs.CurrentMacAddress,   a->MacAddress, 6);
    genAttrs.AccessType              = NET_IF_ACCESS_BROADCAST;
    genAttrs.DirectionType           = NET_IF_DIRECTION_SENDRECEIVE;
    genAttrs.ConnectionType          = NET_IF_CONNECTION_DEDICATED;
    genAttrs.IfType                  = IF_TYPE_ETHERNET_CSMACD;
    genAttrs.IfConnectorPresent      = FALSE;
    genAttrs.SupportedOidList        = (PNDIS_OID)gSupportedOids;
    genAttrs.SupportedOidListLength  = sizeof(gSupportedOids);

    status = NdisMSetMiniportAttributes(MiniportAdapterHandle,
        (PNDIS_MINIPORT_ADAPTER_ATTRIBUTES)&genAttrs);
    if (status != NDIS_STATUS_SUCCESS) {
        NdisFreeMemory(a, 0, 0);
        return status;
    }

    return NDIS_STATUS_SUCCESS;
}

VOID MiniportHaltEx(
    _In_ NDIS_HANDLE MiniportAdapterContext,
    _In_ NDIS_HALT_ACTION HaltAction
)
{
    UNREFERENCED_PARAMETER(HaltAction);
    if (MiniportAdapterContext) {
        NdisFreeMemory(MiniportAdapterContext, 0, 0);
    }
}

NDIS_STATUS MiniportPauseEx(
    _In_ NDIS_HANDLE                          MiniportAdapterContext,
    _In_ PNDIS_MINIPORT_PAUSE_PARAMETERS      PauseParameters
)
{
    UNREFERENCED_PARAMETER(MiniportAdapterContext);
    UNREFERENCED_PARAMETER(PauseParameters);
    return NDIS_STATUS_SUCCESS;
}

NDIS_STATUS MiniportRestartEx(
    _In_ NDIS_HANDLE                            MiniportAdapterContext,
    _In_ PNDIS_MINIPORT_RESTART_PARAMETERS      RestartParameters
)
{
    UNREFERENCED_PARAMETER(MiniportAdapterContext);
    UNREFERENCED_PARAMETER(RestartParameters);
    return NDIS_STATUS_SUCCESS;
}

NDIS_STATUS MiniportOidRequest(
    _In_ NDIS_HANDLE        MiniportAdapterContext,
    _In_ PNDIS_OID_REQUEST  OidRequest
)
{
    UKE_NET_ADAPTER *a = (UKE_NET_ADAPTER *)MiniportAdapterContext;
    NDIS_STATUS status = NDIS_STATUS_SUCCESS;

    switch (OidRequest->RequestType) {

    case NdisRequestQueryInformation:
    case NdisRequestQueryStatistics:
    {
        NDIS_OID oid = OidRequest->DATA.QUERY_INFORMATION.Oid;
        switch (oid) {
        case OID_GEN_SUPPORTED_LIST:
            status = UkeNetCopyOid(OidRequest, (PVOID)gSupportedOids, sizeof(gSupportedOids));
            break;
        case OID_GEN_HARDWARE_STATUS: {
            NDIS_HARDWARE_STATUS hw = NdisHardwareStatusReady;
            status = UkeNetCopyOid(OidRequest, &hw, sizeof(hw));
            break;
        }
        case OID_GEN_MEDIA_SUPPORTED:
        case OID_GEN_MEDIA_IN_USE: {
            NDIS_MEDIUM med = NdisMedium802_3;
            status = UkeNetCopyOid(OidRequest, &med, sizeof(med));
            break;
        }
        case OID_GEN_MEDIA_CONNECT_STATUS: {
            NDIS_MEDIA_STATE ms = NdisMediaStateDisconnected;
            status = UkeNetCopyOid(OidRequest, &ms, sizeof(ms));
            break;
        }
        case OID_GEN_MAXIMUM_LOOKAHEAD:
        case OID_GEN_CURRENT_LOOKAHEAD:
        case OID_GEN_MAXIMUM_FRAME_SIZE: {
            ULONG val = 1500;
            status = UkeNetCopyOid(OidRequest, &val, sizeof(val));
            break;
        }
        case OID_GEN_MAXIMUM_TOTAL_SIZE:
        case OID_GEN_TRANSMIT_BLOCK_SIZE:
        case OID_GEN_RECEIVE_BLOCK_SIZE: {
            ULONG val = 1514;
            status = UkeNetCopyOid(OidRequest, &val, sizeof(val));
            break;
        }
        case OID_GEN_LINK_SPEED: {
            ULONG val = 10000000; /* 1 Gbps in 100bps units */
            status = UkeNetCopyOid(OidRequest, &val, sizeof(val));
            break;
        }
        case OID_GEN_TRANSMIT_BUFFER_SPACE:
        case OID_GEN_RECEIVE_BUFFER_SPACE: {
            ULONG val = 65536;
            status = UkeNetCopyOid(OidRequest, &val, sizeof(val));
            break;
        }
        case OID_GEN_VENDOR_ID: {
            ULONG val = 0x00554B45; /* "UKE" */
            status = UkeNetCopyOid(OidRequest, &val, sizeof(val));
            break;
        }
        case OID_GEN_VENDOR_DESCRIPTION: {
            static const CHAR desc[] = "UKE Virtual Ethernet Adapter";
            status = UkeNetCopyOid(OidRequest, (PVOID)desc, sizeof(desc));
            break;
        }
        case OID_GEN_VENDOR_DRIVER_VERSION: {
            ULONG val = 0x00010000;
            status = UkeNetCopyOid(OidRequest, &val, sizeof(val));
            break;
        }
        case OID_GEN_CURRENT_PACKET_FILTER: {
            status = UkeNetCopyOid(OidRequest, &a->PacketFilter, sizeof(a->PacketFilter));
            break;
        }
        case OID_GEN_MAC_OPTIONS: {
            ULONG val = NDIS_MAC_OPTION_NO_LOOPBACK | NDIS_MAC_OPTION_TRANSFERS_NOT_PEND;
            status = UkeNetCopyOid(OidRequest, &val, sizeof(val));
            break;
        }
        case OID_GEN_MAXIMUM_SEND_PACKETS: {
            ULONG val = 1;
            status = UkeNetCopyOid(OidRequest, &val, sizeof(val));
            break;
        }
        case OID_GEN_XMIT_OK:
        case OID_GEN_RCV_OK: {
            ULONG64 val = 0;
            status = UkeNetCopyOid(OidRequest, &val, sizeof(val));
            break;
        }
        case OID_GEN_STATISTICS: {
            NDIS_STATISTICS_INFO stats;
            NdisZeroMemory(&stats, sizeof(stats));
            stats.Header.Type     = NDIS_OBJECT_TYPE_DEFAULT;
            stats.Header.Revision = NDIS_STATISTICS_INFO_REVISION_1;
            stats.Header.Size     = NDIS_SIZEOF_STATISTICS_INFO_REVISION_1;
            stats.SupportedStatistics =
                NDIS_STATISTICS_DIRECTED_FRAMES_RCV_SUPPORTED |
                NDIS_STATISTICS_DIRECTED_FRAMES_XMIT_SUPPORTED;
            status = UkeNetCopyOid(OidRequest, &stats, sizeof(stats));
            break;
        }
        case OID_802_3_PERMANENT_ADDRESS:
        case OID_802_3_CURRENT_ADDRESS:
            status = UkeNetCopyOid(OidRequest, a->MacAddress, 6);
            break;
        case OID_802_3_MAXIMUM_LIST_SIZE: {
            ULONG val = 32;
            status = UkeNetCopyOid(OidRequest, &val, sizeof(val));
            break;
        }
        case OID_PNP_QUERY_POWER:
            status = NDIS_STATUS_SUCCESS;
            break;
        default:
            status = NDIS_STATUS_NOT_SUPPORTED;
            break;
        }
        break;
    }

    case NdisRequestSetInformation:
    {
        NDIS_OID oid = OidRequest->DATA.SET_INFORMATION.Oid;
        switch (oid) {
        case OID_GEN_CURRENT_PACKET_FILTER:
            if (OidRequest->DATA.SET_INFORMATION.InformationBufferLength >= sizeof(ULONG)) {
                a->PacketFilter = *(PULONG)OidRequest->DATA.SET_INFORMATION.InformationBuffer;
            }
            OidRequest->DATA.SET_INFORMATION.BytesRead = sizeof(ULONG);
            status = NDIS_STATUS_SUCCESS;
            break;
        case OID_GEN_CURRENT_LOOKAHEAD:
            if (OidRequest->DATA.SET_INFORMATION.InformationBufferLength >= sizeof(ULONG)) {
                a->LookaheadSize = *(PULONG)OidRequest->DATA.SET_INFORMATION.InformationBuffer;
            }
            OidRequest->DATA.SET_INFORMATION.BytesRead = sizeof(ULONG);
            status = NDIS_STATUS_SUCCESS;
            break;
        case OID_802_3_MULTICAST_LIST:
            OidRequest->DATA.SET_INFORMATION.BytesRead =
                OidRequest->DATA.SET_INFORMATION.InformationBufferLength;
            status = NDIS_STATUS_SUCCESS;
            break;
        case OID_PNP_SET_POWER:
            status = NDIS_STATUS_SUCCESS;
            break;
        default:
            status = NDIS_STATUS_NOT_SUPPORTED;
            break;
        }
        break;
    }

    default:
        status = NDIS_STATUS_NOT_SUPPORTED;
        break;
    }

    return status;
}

VOID MiniportSendNetBufferLists(
    _In_ NDIS_HANDLE        MiniportAdapterContext,
    _In_ PNET_BUFFER_LIST   NetBufferLists,
    _In_ NDIS_PORT_NUMBER   PortNumber,
    _In_ ULONG              SendFlags
)
{
    PNET_BUFFER_LIST cur = NetBufferLists;
    UNREFERENCED_PARAMETER(PortNumber);
    /* Complete all sends immediately as failed (media disconnected) */
    while (cur) {
        NET_BUFFER_LIST_STATUS(cur) = NDIS_STATUS_FAILURE;
        cur = NET_BUFFER_LIST_NEXT_NBL(cur);
    }
    NdisMSendNetBufferListsComplete(
        ((UKE_NET_ADAPTER *)MiniportAdapterContext)->AdapterHandle,
        NetBufferLists,
        (SendFlags & NDIS_SEND_FLAGS_DISPATCH_LEVEL) ?
            NDIS_SEND_COMPLETE_FLAGS_DISPATCH_LEVEL : 0);
}

VOID MiniportReturnNetBufferLists(
    _In_ NDIS_HANDLE        MiniportAdapterContext,
    _In_ PNET_BUFFER_LIST   NetBufferLists,
    _In_ ULONG              ReturnFlags
)
{
    UNREFERENCED_PARAMETER(MiniportAdapterContext);
    UNREFERENCED_PARAMETER(NetBufferLists);
    UNREFERENCED_PARAMETER(ReturnFlags);
}

VOID MiniportCancelSend(
    _In_ NDIS_HANDLE MiniportAdapterContext,
    _In_ PVOID       CancelId
)
{
    UNREFERENCED_PARAMETER(MiniportAdapterContext);
    UNREFERENCED_PARAMETER(CancelId);
}

BOOLEAN MiniportCheckForHangEx(
    _In_ NDIS_HANDLE MiniportAdapterContext
)
{
    UNREFERENCED_PARAMETER(MiniportAdapterContext);
    return FALSE;
}

NDIS_STATUS MiniportResetEx(
    _In_  NDIS_HANDLE MiniportAdapterContext,
    _Out_ PBOOLEAN    AddressingReset
)
{
    UNREFERENCED_PARAMETER(MiniportAdapterContext);
    *AddressingReset = FALSE;
    return NDIS_STATUS_SUCCESS;
}

VOID MiniportCancelOidRequest(
    _In_ NDIS_HANDLE MiniportAdapterContext,
    _In_ PVOID       RequestId
)
{
    UNREFERENCED_PARAMETER(MiniportAdapterContext);
    UNREFERENCED_PARAMETER(RequestId);
}

VOID MiniportDevicePnPEventNotify(
    _In_ NDIS_HANDLE            MiniportAdapterContext,
    _In_ PNET_DEVICE_PNP_EVENT  NetDevicePnPEvent
)
{
    UNREFERENCED_PARAMETER(MiniportAdapterContext);
    UNREFERENCED_PARAMETER(NetDevicePnPEvent);
}

VOID MiniportShutdownEx(
    _In_ NDIS_HANDLE          MiniportAdapterContext,
    _In_ NDIS_SHUTDOWN_ACTION ShutdownAction
)
{
    UNREFERENCED_PARAMETER(MiniportAdapterContext);
    UNREFERENCED_PARAMETER(ShutdownAction);
}

VOID MiniportUnload(_In_ PDRIVER_OBJECT DriverObject)
{
    UNREFERENCED_PARAMETER(DriverObject);
    if (gDriverHandle) {
        NdisMDeregisterMiniportDriver(gDriverHandle);
        gDriverHandle = NULL;
    }
}

/* ---- DriverEntry ------------------------------------------------------- */

NTSTATUS DriverEntry(
    _In_ PDRIVER_OBJECT  DriverObject,
    _In_ PUNICODE_STRING RegistryPath
)
{
    NDIS_STATUS                         status;
    NDIS_MINIPORT_DRIVER_CHARACTERISTICS chars;

    NdisZeroMemory(&chars, sizeof(chars));
    chars.Header.Type      = NDIS_OBJECT_TYPE_MINIPORT_DRIVER_CHARACTERISTICS;
    chars.Header.Revision  = NDIS_MINIPORT_DRIVER_CHARACTERISTICS_REVISION_3;
    chars.Header.Size      = NDIS_SIZEOF_MINIPORT_DRIVER_CHARACTERISTICS_REVISION_3;
    chars.MajorNdisVersion = 6;
    chars.MinorNdisVersion = 80;
    chars.MajorDriverVersion = 1;
    chars.MinorDriverVersion = 0;

    chars.InitializeHandlerEx           = MiniportInitializeEx;
    chars.HaltHandlerEx                 = MiniportHaltEx;
    chars.PauseHandler                  = MiniportPauseEx;
    chars.RestartHandler                = MiniportRestartEx;
    chars.OidRequestHandler             = MiniportOidRequest;
    chars.SendNetBufferListsHandler     = MiniportSendNetBufferLists;
    chars.ReturnNetBufferListsHandler   = MiniportReturnNetBufferLists;
    chars.CancelSendHandler             = MiniportCancelSend;
    chars.CheckForHangHandlerEx         = MiniportCheckForHangEx;
    chars.ResetHandlerEx                = MiniportResetEx;
    chars.CancelOidRequestHandler       = MiniportCancelOidRequest;
    chars.DevicePnPEventNotifyHandler   = MiniportDevicePnPEventNotify;
    chars.ShutdownHandlerEx             = MiniportShutdownEx;
    chars.UnloadHandler                 = MiniportUnload;

    status = NdisMRegisterMiniportDriver(
        DriverObject, RegistryPath, NULL, &chars, &gDriverHandle);

    return (NTSTATUS)status;
}
