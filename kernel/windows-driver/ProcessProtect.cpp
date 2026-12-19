#include "GhostDriver.h"

extern "C" PCHAR PsGetProcessImageFileName(_In_ PEPROCESS Process);

static BOOLEAN IsLsassProcess(_In_ PEPROCESS Process) {
    PCHAR imgName = PsGetProcessImageFileName(Process);
    if (imgName == nullptr) {
        return FALSE;
    }
    return (_stricmp(imgName, "lsass.exe") == 0);
}

static OB_PREOP_CALLBACK_STATUS GhostObPreOperation(
    _In_ PVOID RegistrationContext,
    _Inout_ POB_PRE_OPERATION_INFORMATION OperationInformation
) {
    UNREFERENCED_PARAMETER(RegistrationContext);

    if (OperationInformation->ObjectType != *PsProcessType) {
        return OB_PREOP_SUCCESS;
    }

    PEPROCESS targetProcess = (PEPROCESS)OperationInformation->Object;
    ULONG targetPid = HandleToULong(PsGetProcessId(targetProcess));
    ULONG callerPid = HandleToULong(PsGetCurrentProcessId());

    BOOLEAN isSelfProtected = (g_GhostState.ProtectedDaemonPid != 0 && targetPid == g_GhostState.ProtectedDaemonPid);
    BOOLEAN isLsass = IsLsassProcess(targetProcess);

    // Protect BOTH Ghost Defender daemon AND lsass.exe against credential dumping / termination
    if ((isSelfProtected || isLsass) && callerPid != targetPid && callerPid != 4) {
        ACCESS_MASK stripMask = PROCESS_TERMINATE | PROCESS_VM_READ | PROCESS_VM_WRITE | PROCESS_VM_OPERATION;

        if (OperationInformation->Operation == OB_OPERATION_HANDLE_CREATE) {
            OperationInformation->Parameters->CreateHandleInformation.DesiredAccess &= ~stripMask;
        } else if (OperationInformation->Operation == OB_OPERATION_HANDLE_DUPLICATE) {
            OperationInformation->Parameters->DuplicateHandleInformation.DesiredAccess &= ~stripMask;
        }

        GHOST_EVENT_PACKET pkt = { 0 };
        pkt.version = GHOST_PROTOCOL_VERSION;
        pkt.event_type = GHOST_EVENT_SELF_PROTECT_TAMPER;
        pkt.pid = callerPid;
        pkt.ppid = targetPid;
        if (isLsass) {
            RtlCopyMemory(pkt.path, "LSASS_MEMORY_DUMP_BLOCKED", 26);
        }
        GhostSendEventToDaemon(&pkt);
    }

    return OB_PREOP_SUCCESS;
}

NTSTATUS GhostRegisterProcessProtection() {
    OB_OPERATION_REGISTRATION opReg = { 0 };
    opReg.ObjectType = PsProcessType;
    opReg.Operations = OB_OPERATION_HANDLE_CREATE | OB_OPERATION_HANDLE_DUPLICATE;
    opReg.PreOperation = GhostObPreOperation;
    opReg.PostOperation = nullptr;

    OB_CALLBACK_REGISTRATION cbReg = { 0 };
    cbReg.Version = OB_FLT_REGISTRATION_VERSION;
    cbReg.OperationRegistrationCount = 1;
    RtlInitUnicodeString(&cbReg.Altitude, L"328010");
    cbReg.RegistrationContext = nullptr;
    cbReg.OperationRegistration = &opReg;

    return ObRegisterCallbacks(&cbReg, &g_GhostState.ObCallbackHandle);
}

VOID GhostUnregisterProcessProtection() {
    if (g_GhostState.ObCallbackHandle != nullptr) {
        ObUnRegisterCallbacks(g_GhostState.ObCallbackHandle);
        g_GhostState.ObCallbackHandle = nullptr;
    }
}

VOID GhostProcessNotifyCallback(
    _Inout_ PEPROCESS Process,
    _In_ HANDLE ProcessId,
    _Inout_opt_ PPS_CREATE_NOTIFY_INFO CreateInfo
) {
    UNREFERENCED_PARAMETER(Process);

    if (CreateInfo == nullptr) {
        return; // Process exit
    }

    GHOST_EVENT_PACKET pkt = { 0 };
    pkt.version = GHOST_PROTOCOL_VERSION;
    pkt.event_type = GHOST_EVENT_PROCESS_CREATE;
    pkt.pid = HandleToULong(ProcessId);
    pkt.ppid = HandleToULong(CreateInfo->ParentProcessId);

    if (CreateInfo->ImageFileName != nullptr) {
        ANSI_STRING ansi = { 0 };
        ansi.Buffer = pkt.path;
        ansi.MaximumLength = GHOST_MAX_PATH - 1;
        RtlUnicodeStringToAnsiString(&ansi, CreateInfo->ImageFileName, FALSE);
        pkt.path[ansi.Length] = '\0';
    }

    GHOST_KERNEL_VERDICT verdict = GhostSendEventToDaemon(&pkt);
    if (verdict == GHOST_VERDICT_BLOCK || verdict == GHOST_VERDICT_KILL) {
        CreateInfo->CreationStatus = STATUS_ACCESS_DENIED;
    }
}
