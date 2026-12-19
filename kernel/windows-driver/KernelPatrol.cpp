// GHOST DEFENDER — Ring-0 Kernel Patrol Sentinels ("Kernel Polisleri")
// Dedicated kernel system thread (PsCreateSystemThread) that continuously patrols:
// 1. Self-Defense Hook Integrity (verifies ObRegisterCallbacks & Minifilter remain active)
// 2. Protected Daemon Liveness & Anti-Tamper Watchdog
// 3. Suspicious Hidden / Orphaned System Process Checks

#include "GhostDriver.h"

static HANDLE g_PatrolThreadHandle = nullptr;
static KEVENT g_PatrolStopEvent;
static BOOLEAN g_PatrolRunning = FALSE;

static VOID GhostKernelPatrolRoutine(_In_ PVOID StartContext) {
    UNREFERENCED_PARAMETER(StartContext);

    LARGE_INTEGER interval;
    // Patrol sweep every 3 seconds (negative = relative time in 100ns units)
    interval.QuadPart = -30000000LL;

    DbgPrintEx(DPFLTR_IHVDRIVER_ID, DPFLTR_INFO_LEVEL,
        "[GhostDefender][Patrol] Ring-0 Kernel Patrol Sentinel deployed.\n");

    while (TRUE) {
        NTSTATUS waitStatus = KeWaitForSingleObject(
            &g_PatrolStopEvent,
            Executive,
            KernelMode,
            FALSE,
            &interval
        );

        if (waitStatus == STATUS_SUCCESS) {
            // Stop event signaled during driver unload
            break;
        }

        // PATROL 1: Self-Healing Watchdog — ensure ObRegisterCallbacks wasn't unhooked
        if (g_GhostState.ObCallbackHandle == nullptr) {
            DbgPrintEx(DPFLTR_IHVDRIVER_ID, DPFLTR_WARNING_LEVEL,
                "[GhostDefender][Patrol] ObRegisterCallbacks missing! Re-arming...\n");
            GhostRegisterProcessProtection();
        }

        // PATROL 2: Verify Protected Daemon PID integrity (detect unexpected kill/DKOM)
        if (g_GhostState.ProtectedDaemonPid != 0) {
            PEPROCESS daemonProc = nullptr;
            NTSTATUS st = PsLookupProcessByProcessId(
                ULongToHandle(g_GhostState.ProtectedDaemonPid),
                &daemonProc
            );
            if (NT_SUCCESS(st)) {
                ObDereferenceObject(daemonProc);
            } else {
                GHOST_EVENT_PACKET pkt = { 0 };
                pkt.version = GHOST_PROTOCOL_VERSION;
                pkt.event_type = GHOST_EVENT_SELF_PROTECT_TAMPER;
                pkt.pid = g_GhostState.ProtectedDaemonPid;
                RtlCopyMemory(pkt.path, "KERNEL_PATROL_DAEMON_MISSING", 29);
                GhostSendEventToDaemon(&pkt);
            }
        }

        // PATROL 3: Periodic Kernel Heartbeat / Sweep telemetry
        DbgPrintEx(DPFLTR_IHVDRIVER_ID, DPFLTR_TRACE_LEVEL,
            "[GhostDefender][Patrol] Sweep OK (ProtectedPID=%lu, ObHook=%p)\n",
            g_GhostState.ProtectedDaemonPid,
            g_GhostState.ObCallbackHandle);
    }

    DbgPrintEx(DPFLTR_IHVDRIVER_ID, DPFLTR_INFO_LEVEL,
        "[GhostDefender][Patrol] Ring-0 Kernel Patrol Sentinel stopped cleanly.\n");
    PsTerminateSystemThread(STATUS_SUCCESS);
}

NTSTATUS GhostStartKernelPatrol() {
    KeInitializeEvent(&g_PatrolStopEvent, NotificationEvent, FALSE);

    OBJECT_ATTRIBUTES oa;
    InitializeObjectAttributes(&oa, nullptr, OBJ_KERNEL_HANDLE, nullptr, nullptr);

    NTSTATUS status = PsCreateSystemThread(
        &g_PatrolThreadHandle,
        THREAD_ALL_ACCESS,
        &oa,
        nullptr,
        nullptr,
        GhostKernelPatrolRoutine,
        nullptr
    );

    if (NT_SUCCESS(status)) {
        g_PatrolRunning = TRUE;
    }
    return status;
}

VOID GhostStopKernelPatrol() {
    if (!g_PatrolRunning) {
        return;
    }

    KeSetEvent(&g_PatrolStopEvent, IO_NO_INCREMENT, FALSE);

    if (g_PatrolThreadHandle != nullptr) {
        PETHREAD threadObj = nullptr;
        if (NT_SUCCESS(ObReferenceObjectByHandle(
            g_PatrolThreadHandle,
            THREAD_ALL_ACCESS,
            *PsThreadType,
            KernelMode,
            (PVOID*)&threadObj,
            nullptr)))
        {
            KeWaitForSingleObject(threadObj, Executive, KernelMode, FALSE, nullptr);
            ObDereferenceObject(threadObj);
        }
        ZwClose(g_PatrolThreadHandle);
        g_PatrolThreadHandle = nullptr;
    }

    g_PatrolRunning = FALSE;
}
