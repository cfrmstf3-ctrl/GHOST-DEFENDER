// GHOST DEFENDER — Windows Filtering Platform (WFP) Kernel Network Shield
// Intercepts outbound IPv4 connections at FWPM_LAYER_ALE_AUTH_CONNECT_V4.

#include <ntddk.h>
#include <fwpsk.h>
#include <fwpmk.h>
#include "GhostDriver.h"

// {9B4F2C81-4E53-4A77-B3A2-1E7C9F6D0123}
DEFINE_GUID(
    GHOST_WFP_CALLOUT_V4_GUID,
    0x9b4f2c81, 0x4e53, 0x4a77,
    0xb3, 0xa2, 0x1e, 0x7c, 0x9f, 0x6d, 0x01, 0x23
);

static UINT32  g_WfpCalloutId = 0;
static BOOLEAN g_HostIsolated = FALSE;

VOID GhostSetHostIsolation(_In_ BOOLEAN Isolated) {
    g_HostIsolated = Isolated;
}

static VOID NTAPI GhostWfpClassifyFn(
    _In_ const FWPS_INCOMING_VALUES0* InFixedValues,
    _In_ const FWPS_INCOMING_METADATA_VALUES0* InMetaValues,
    _Inout_opt_ VOID* LayerData,
    _In_opt_ const VOID* ClassifyContext,
    _In_ const FWPS_FILTER1* Filter,
    _In_ UINT64 FlowContext,
    _Inout_ FWPS_CLASSIFY_OUT0* ClassifyOut
) {
    UNREFERENCED_PARAMETER(LayerData);
    UNREFERENCED_PARAMETER(ClassifyContext);
    UNREFERENCED_PARAMETER(Filter);
    UNREFERENCED_PARAMETER(FlowContext);

    if (!(ClassifyOut->rights & FWPS_RIGHT_ACTION_WRITE)) {
        return;
    }

    UINT32 remoteIp = InFixedValues->incomingValue[FWPS_FIELD_ALE_AUTH_CONNECT_V4_IP_REMOTE_ADDRESS].value.uint32;
    UINT16 remotePort = InFixedValues->incomingValue[FWPS_FIELD_ALE_AUTH_CONNECT_V4_IP_REMOTE_PORT].value.uint16;
    UINT32 pid = FWPS_IS_METADATA_FIELD_PRESENT(InMetaValues, FWPS_METADATA_FIELD_PROCESS_ID)
        ? (UINT32)InMetaValues->processId
        : 0;

    // Emergency host network isolation: block all non-daemon outbound traffic
    if (g_HostIsolated && pid != g_GhostState.ProtectedDaemonPid && pid != 4) {
        ClassifyOut->actionType = FWP_ACTION_BLOCK;
        ClassifyOut->rights &= ~FWPS_RIGHT_ACTION_WRITE;
        return;
    }

    // Forward connection telemetry to Rust EDR daemon for C2/port evaluation
    GHOST_EVENT_PACKET pkt = { 0 };
    pkt.version = GHOST_PROTOCOL_VERSION;
    pkt.event_type = GHOST_EVENT_NETWORK_CONNECT;
    pkt.pid = pid;
    pkt.remote_ipv4 = remoteIp;
    pkt.remote_port = remotePort;

    GHOST_KERNEL_VERDICT verdict = GhostSendEventToDaemon(&pkt);
    if (verdict == GHOST_VERDICT_BLOCK || verdict == GHOST_VERDICT_KILL) {
        ClassifyOut->actionType = FWP_ACTION_BLOCK;
        ClassifyOut->rights &= ~FWPS_RIGHT_ACTION_WRITE;
    } else {
        ClassifyOut->actionType = FWP_ACTION_PERMIT;
    }
}

static NTSTATUS NTAPI GhostWfpNotifyFn(
    _In_ FWPS_CALLOUT_NOTIFY_TYPE NotifyType,
    _In_ const GUID* FilterKey,
    _Inout_ FWPS_FILTER1* Filter
) {
    UNREFERENCED_PARAMETER(NotifyType);
    UNREFERENCED_PARAMETER(FilterKey);
    UNREFERENCED_PARAMETER(Filter);
    return STATUS_SUCCESS;
}

NTSTATUS GhostRegisterWfpCallout(_In_ PDEVICE_OBJECT DeviceObject) {
    FWPS_CALLOUT1 callout = { 0 };
    callout.calloutKey = GHOST_WFP_CALLOUT_V4_GUID;
    callout.classifyFn = GhostWfpClassifyFn;
    callout.notifyFn   = GhostWfpNotifyFn;

    return FwpsCalloutRegister1(DeviceObject, &callout, &g_WfpCalloutId);
}

VOID GhostUnregisterWfpCallout() {
    if (g_WfpCalloutId != 0) {
        FwpsCalloutUnregisterById0(g_WfpCalloutId);
        g_WfpCalloutId = 0;
    }
}
