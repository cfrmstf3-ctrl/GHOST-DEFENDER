#pragma once

#include <fltKernel.h>
#include <ntddk.h>
#include "SharedProtocol.h"

#define GHOST_POOL_TAG 'tshG'

// Access rights stripped by Anti-Tamper ObRegisterCallbacks
#ifndef PROCESS_TERMINATE
#define PROCESS_TERMINATE    0x0001
#endif
#ifndef PROCESS_VM_OPERATION
#define PROCESS_VM_OPERATION 0x0008
#endif
#ifndef PROCESS_VM_READ
#define PROCESS_VM_READ      0x0010
#endif
#ifndef PROCESS_VM_WRITE
#define PROCESS_VM_WRITE     0x0020
#endif

typedef struct _GHOST_GLOBAL_STATE {
    PFLT_FILTER FilterHandle;
    PFLT_PORT   ServerPort;
    PFLT_PORT   ClientPort;
    PVOID       ObCallbackHandle;
    ULONG       ProtectedDaemonPid;
    BOOLEAN     ProcessCallbackRegistered;
} GHOST_GLOBAL_STATE, *PGHOST_GLOBAL_STATE;

extern GHOST_GLOBAL_STATE g_GhostState;

// Minifilter callbacks (Minifilter.cpp)
FLT_PREOP_CALLBACK_STATUS
GhostPreCreate(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _Flt_CompletionContext_Outptr_ PVOID* CompletionContext
);

FLT_PREOP_CALLBACK_STATUS
GhostPreWrite(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _Flt_CompletionContext_Outptr_ PVOID* CompletionContext
);

FLT_PREOP_CALLBACK_STATUS
GhostPreSetInformation(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _Flt_CompletionContext_Outptr_ PVOID* CompletionContext
);

// Process & Anti-Tamper callbacks (ProcessProtect.cpp)
NTSTATUS GhostRegisterProcessProtection();
VOID     GhostUnregisterProcessProtection();

VOID GhostProcessNotifyCallback(
    _Inout_ PEPROCESS Process,
    _In_ HANDLE ProcessId,
    _Inout_opt_ PPS_CREATE_NOTIFY_INFO CreateInfo
);

// Helper to send telemetry to Rust user-mode daemon and receive verdict
GHOST_KERNEL_VERDICT GhostSendEventToDaemon(
    _In_ const GHOST_EVENT_PACKET* Packet
);

// Ring-0 Continuous Kernel Patrol Sentinels (KernelPatrol.cpp)
NTSTATUS GhostStartKernelPatrol();
VOID     GhostStopKernelPatrol();
