#include "GhostDriver.h"

static BOOLEAN IsCanaryFile(_In_ PCUNICODE_STRING FileName) {
    UNICODE_STRING canary;
    RtlInitUnicodeString(&canary, L".ghost_canary_do_not_modify.docx");
    if (FileName->Length < canary.Length) {
        return FALSE;
    }
    UNICODE_STRING tail;
    tail.Buffer = (PWCH)((PUCHAR)FileName->Buffer + (FileName->Length - canary.Length));
    tail.Length = canary.Length;
    tail.MaximumLength = canary.Length;
    return RtlEqualUnicodeString(&tail, &canary, TRUE);
}

static VOID PopulateEventPath(
    _Out_ GHOST_EVENT_PACKET* Packet,
    _In_ PCUNICODE_STRING FileName
) {
    ANSI_STRING ansi = { 0 };
    ansi.Buffer = Packet->path;
    ansi.MaximumLength = GHOST_MAX_PATH - 1;
    RtlUnicodeStringToAnsiString(&ansi, FileName, FALSE);
    Packet->path[ansi.Length] = '\0';
}

FLT_PREOP_CALLBACK_STATUS GhostPreCreate(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _Flt_CompletionContext_Outptr_ PVOID* CompletionContext
) {
    UNREFERENCED_PARAMETER(FltObjects);
    *CompletionContext = nullptr;

    ULONG pid = FltGetRequestorProcessId(Data);
    if (pid == 4 || pid == g_GhostState.ProtectedDaemonPid) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    PFLT_FILE_NAME_INFORMATION nameInfo = nullptr;
    if (NT_SUCCESS(FltGetFileNameInformation(Data, FLT_FILE_NAME_NORMALIZED | FLT_FILE_NAME_QUERY_DEFAULT, &nameInfo))) {
        FltParseFileNameInformation(nameInfo);

        ACCESS_MASK desired = Data->Iopb->Parameters.Create.SecurityContext->DesiredAccess;
        BOOLEAN wantsWriteOrDelete = BooleanFlagOn(desired, FILE_WRITE_DATA | FILE_APPEND_DATA | DELETE);

        if (wantsWriteOrDelete && IsCanaryFile(&nameInfo->Name)) {
            GHOST_EVENT_PACKET pkt = { 0 };
            pkt.version = GHOST_PROTOCOL_VERSION;
            pkt.event_type = GHOST_EVENT_FILE_WRITE;
            pkt.pid = pid;
            PopulateEventPath(&pkt, &nameInfo->Name);
            GhostSendEventToDaemon(&pkt);

            FltReleaseFileNameInformation(nameInfo);
            Data->IoStatus.Status = STATUS_ACCESS_DENIED;
            Data->IoStatus.Information = 0;
            return FLT_PREOP_COMPLETE;
        }
        FltReleaseFileNameInformation(nameInfo);
    }

    return FLT_PREOP_SUCCESS_NO_CALLBACK;
}

FLT_PREOP_CALLBACK_STATUS GhostPreWrite(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _Flt_CompletionContext_Outptr_ PVOID* CompletionContext
) {
    UNREFERENCED_PARAMETER(FltObjects);
    *CompletionContext = nullptr;

    ULONG pid = FltGetRequestorProcessId(Data);
    if (pid == 4 || pid == g_GhostState.ProtectedDaemonPid) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    PFLT_FILE_NAME_INFORMATION nameInfo = nullptr;
    if (NT_SUCCESS(FltGetFileNameInformation(Data, FLT_FILE_NAME_NORMALIZED | FLT_FILE_NAME_QUERY_DEFAULT, &nameInfo))) {
        FltParseFileNameInformation(nameInfo);
        if (IsCanaryFile(&nameInfo->Name)) {
            FltReleaseFileNameInformation(nameInfo);
            Data->IoStatus.Status = STATUS_ACCESS_DENIED;
            Data->IoStatus.Information = 0;
            return FLT_PREOP_COMPLETE;
        }
        FltReleaseFileNameInformation(nameInfo);
    }

    return FLT_PREOP_SUCCESS_NO_CALLBACK;
}

FLT_PREOP_CALLBACK_STATUS GhostPreSetInformation(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _Flt_CompletionContext_Outptr_ PVOID* CompletionContext
) {
    UNREFERENCED_PARAMETER(FltObjects);
    *CompletionContext = nullptr;

    FILE_INFORMATION_CLASS infoClass = Data->Iopb->Parameters.SetFileInformation.FileInformationClass;
    if (infoClass != FileRenameInformation &&
        infoClass != FileDispositionInformation &&
        infoClass != FileDispositionInformationEx) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    ULONG pid = FltGetRequestorProcessId(Data);
    if (pid == 4 || pid == g_GhostState.ProtectedDaemonPid) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    PFLT_FILE_NAME_INFORMATION nameInfo = nullptr;
    if (NT_SUCCESS(FltGetFileNameInformation(Data, FLT_FILE_NAME_NORMALIZED | FLT_FILE_NAME_QUERY_DEFAULT, &nameInfo))) {
        FltParseFileNameInformation(nameInfo);
        if (IsCanaryFile(&nameInfo->Name)) {
            GHOST_EVENT_PACKET pkt = { 0 };
            pkt.version = GHOST_PROTOCOL_VERSION;
            pkt.event_type = (infoClass == FileRenameInformation)
                ? GHOST_EVENT_FILE_RENAME
                : GHOST_EVENT_FILE_DELETE;
            pkt.pid = pid;
            PopulateEventPath(&pkt, &nameInfo->Name);
            GhostSendEventToDaemon(&pkt);

            FltReleaseFileNameInformation(nameInfo);
            Data->IoStatus.Status = STATUS_ACCESS_DENIED;
            Data->IoStatus.Information = 0;
            return FLT_PREOP_COMPLETE;
        }
        FltReleaseFileNameInformation(nameInfo);
    }

    return FLT_PREOP_SUCCESS_NO_CALLBACK;
}
