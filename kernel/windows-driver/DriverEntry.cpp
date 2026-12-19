#include "GhostDriver.h"

GHOST_GLOBAL_STATE g_GhostState = { 0 };

static NTSTATUS GhostPortConnect(
    _In_ PFLT_PORT ClientPort,
    _In_opt_ PVOID ServerPortCookie,
    _In_reads_bytes_opt_(SizeOfContext) PVOID ConnectionContext,
    _In_ ULONG SizeOfContext,
    _Outptr_result_maybenull_ PVOID* ConnectionPortCookie
) {
    UNREFERENCED_PARAMETER(ServerPortCookie);
    UNREFERENCED_PARAMETER(ConnectionContext);
    UNREFERENCED_PARAMETER(SizeOfContext);
    *ConnectionPortCookie = nullptr;

    g_GhostState.ClientPort = ClientPort;
    g_GhostState.ProtectedDaemonPid = HandleToULong(PsGetCurrentProcessId());

    DbgPrintEx(DPFLTR_IHVDRIVER_ID, DPFLTR_INFO_LEVEL,
        "[GhostDefender] User-mode daemon connected (Protected PID=%lu)\n",
        g_GhostState.ProtectedDaemonPid);

    return STATUS_SUCCESS;
}

static VOID GhostPortDisconnect(_In_opt_ PVOID ConnectionCookie) {
    UNREFERENCED_PARAMETER(ConnectionCookie);
    if (g_GhostState.ClientPort != nullptr) {
        FltCloseClientPort(g_GhostState.FilterHandle, &g_GhostState.ClientPort);
        g_GhostState.ClientPort = nullptr;
    }
    g_GhostState.ProtectedDaemonPid = 0;
    DbgPrintEx(DPFLTR_IHVDRIVER_ID, DPFLTR_INFO_LEVEL,
        "[GhostDefender] User-mode daemon disconnected.\n");
}

GHOST_KERNEL_VERDICT GhostSendEventToDaemon(_In_ const GHOST_EVENT_PACKET* Packet) {
    if (g_GhostState.FilterHandle == nullptr || g_GhostState.ClientPort == nullptr) {
        return GHOST_VERDICT_ALLOW;
    }

    GHOST_VERDICT_REPLY reply = { 0 };
    ULONG replyLength = sizeof(reply);
    LARGE_INTEGER timeout;
    timeout.QuadPart = -5000000LL; // 500ms timeout to avoid hanging I/O

    NTSTATUS status = FltSendMessage(
        g_GhostState.FilterHandle,
        &g_GhostState.ClientPort,
        (PVOID)Packet,
        sizeof(GHOST_EVENT_PACKET),
        &reply,
        &replyLength,
        &timeout
    );

    if (NT_SUCCESS(status) && replyLength >= sizeof(GHOST_VERDICT_REPLY)) {
        return (GHOST_KERNEL_VERDICT)reply.verdict;
    }
    return GHOST_VERDICT_ALLOW;
}

static NTSTATUS GhostUnload(_In_ FLT_FILTER_UNLOAD_FLAGS Flags) {
    UNREFERENCED_PARAMETER(Flags);

    GhostStopKernelPatrol();

    if (g_GhostState.ProcessCallbackRegistered) {
        PsSetCreateProcessNotifyRoutineEx(GhostProcessNotifyCallback, TRUE);
        g_GhostState.ProcessCallbackRegistered = FALSE;
    }

    GhostUnregisterProcessProtection();

    if (g_GhostState.ServerPort != nullptr) {
        FltCloseCommunicationPort(g_GhostState.ServerPort);
        g_GhostState.ServerPort = nullptr;
    }

    if (g_GhostState.FilterHandle != nullptr) {
        FltUnregisterFilter(g_GhostState.FilterHandle);
        g_GhostState.FilterHandle = nullptr;
    }

    DbgPrintEx(DPFLTR_IHVDRIVER_ID, DPFLTR_INFO_LEVEL,
        "[GhostDefender] Kernel driver unloaded cleanly.\n");
    return STATUS_SUCCESS;
}

static const FLT_OPERATION_REGISTRATION g_Callbacks[] = {
    { IRP_MJ_CREATE,          0, GhostPreCreate,         nullptr },
    { IRP_MJ_WRITE,           0, GhostPreWrite,          nullptr },
    { IRP_MJ_SET_INFORMATION, 0, GhostPreSetInformation, nullptr },
    { IRP_MJ_OPERATION_END }
};

static const FLT_REGISTRATION g_FilterRegistration = {
    sizeof(FLT_REGISTRATION),
    FLT_REGISTRATION_VERSION,
    0,
    nullptr,
    g_Callbacks,
    GhostUnload,
    nullptr,
    nullptr,
    nullptr,
    nullptr,
    nullptr,
    nullptr,
    nullptr
};

extern "C" NTSTATUS DriverEntry(
    _In_ PDRIVER_OBJECT DriverObject,
    _In_ PUNICODE_STRING RegistryPath
) {
    UNREFERENCED_PARAMETER(RegistryPath);
    NTSTATUS status;

    status = FltRegisterFilter(DriverObject, &g_FilterRegistration, &g_GhostState.FilterHandle);
    if (!NT_SUCCESS(status)) {
        return status;
    }

    // Create Filter Communication Port (\GhostDefenderPort) restricted to Administrators/SYSTEM
    PSECURITY_DESCRIPTOR sd = nullptr;
    status = FltBuildDefaultSecurityDescriptor(&sd, FLT_PORT_ALL_ACCESS);
    if (NT_SUCCESS(status)) {
        UNICODE_STRING portName;
        RtlInitUnicodeString(&portName, GHOST_PORT_NAME);

        OBJECT_ATTRIBUTES oa;
        InitializeObjectAttributes(&oa, &portName, OBJ_KERNEL_HANDLE | OBJ_CASE_INSENSITIVE, nullptr, sd);

        status = FltCreateCommunicationPort(
            g_GhostState.FilterHandle,
            &g_GhostState.ServerPort,
            &oa,
            nullptr,
            GhostPortConnect,
            GhostPortDisconnect,
            nullptr,
            1
        );
        FltFreeSecurityDescriptor(sd);
    }

    if (!NT_SUCCESS(status)) {
        GhostUnload(0);
        return status;
    }

    // Register Process Creation Telemetry Callback
    status = PsSetCreateProcessNotifyRoutineEx(GhostProcessNotifyCallback, FALSE);
    if (NT_SUCCESS(status)) {
        g_GhostState.ProcessCallbackRegistered = TRUE;
    }

    // Register Anti-Tamper Self-Defense (ObRegisterCallbacks)
    GhostRegisterProcessProtection();

    // Deploy continuous Ring-0 Kernel Patrol Sentinel thread
    GhostStartKernelPatrol();

    status = FltStartFiltering(g_GhostState.FilterHandle);
    if (!NT_SUCCESS(status)) {
        GhostUnload(0);
        return status;
    }

    DbgPrintEx(DPFLTR_IHVDRIVER_ID, DPFLTR_INFO_LEVEL,
        "[GhostDefender] Ring-0 Shield initialized successfully.\n");
    return STATUS_SUCCESS;
}
