#include "workspace_io.h"

#define MX_IO_TAG 'iWxM'
#define MX_PATH_BYTES 768u
#define MX_LEAF_BYTES (255u * sizeof(WCHAR))
#define MX_IO_TICKS_PER_MS 10000u
#define MX_OPEN_PARAMETERS_BYTES 17u

enum {
    MxOpenFile = 1,
    MxIoReady = 0,
    MxIoActive = 1,
    MxIoFailed = 2
};

enum {
    MxReadFile = 2,
    MxWriteFile = 3,
    MxResizeFile = 6,
    MxRenameFile = 7,
    MxFlushFile = 9,
    MxWriteFileWithPosition = 10,
    MxCheckRoot = 13,
    MxCheckRenameRoot = 14,
    MxSetDisposition = 15,
    MxInspectFileState = 16,
    MxListRoot = 17,
    MxCheckWriteRange = 18
};

static volatile LONG64 MxNextWorkspaceFileId;

NTSTATUS
MxInitializeWorkspaceIo(
    MX_WORKSPACE_IO *Workspace,
    MX_WORKSPACE_PORT *Port,
    const UCHAR *Session,
    ULONG TimeoutMs
    )
{
    LONG64 id = InterlockedIncrement64(&MxNextWorkspaceFileId);

    if (id <= 0 || id > MAXLONG) {
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    Workspace->Port = Port;
    RtlCopyMemory(Workspace->Session, Session, sizeof(Workspace->Session));
    Workspace->TimeoutMs = TimeoutMs;
    Workspace->RootFileId = id << 32;
    Workspace->State = MxIoReady;
    Workspace->Detaching = 0;
    return STATUS_SUCCESS;
}

static NTSTATUS
MxBeginWorkspaceIo(_Inout_ MX_WORKSPACE_IO *Workspace)
{
    LONG state;

    state = InterlockedCompareExchange(&Workspace->State, MxIoActive, MxIoReady);
    if (state == MxIoReady) {
        return STATUS_SUCCESS;
    }
    return (state == MxIoActive) ? STATUS_DEVICE_BUSY : STATUS_FILE_INVALID;
}

static NTSTATUS
MxBeginFileIo(
    _In_ const MX_WORKSPACE_FILE *File,
    _In_ PFLT_CALLBACK_DATA Data,
    _In_ UCHAR MajorFunction
    )
{
    if (Data->Iopb->MajorFunction != MajorFunction || File->Context == 0) {
        return STATUS_INVALID_PARAMETER;
    }
    return MxBeginWorkspaceIo(File->Workspace);
}

static NTSTATUS
MxFinishFileIo(
    _Inout_ MX_WORKSPACE_IO *Workspace,
    _In_ NTSTATUS Transport,
    _In_ const MX_WORKSPACE_RESULT *Result
    )
{
    LONG state = (Transport != STATUS_SUCCESS && Result->DeliveryAttempted)
        ? MxIoFailed : MxIoReady;
    LONG previous = InterlockedCompareExchange(&Workspace->State, state, MxIoActive);
    if (previous != MxIoActive && Transport == STATUS_SUCCESS &&
        Result->OperationStatus == STATUS_SUCCESS) {
        return STATUS_FILE_INVALID;
    }
    return (Transport == STATUS_SUCCESS) ? Result->OperationStatus : Transport;
}

static NTSTATUS
MxTransferChunk(
    _Inout_ MX_WORKSPACE_IO *Workspace,
    _In_ PFLT_CALLBACK_DATA Data,
    _In_ UCHAR Operation,
    _In_reads_bytes_(BodyBytes) const UCHAR *Body,
    _In_ ULONG BodyBytes,
    _In_ ULONGLONG Deadline,
    _Out_writes_bytes_to_opt_(Capacity, Result->Length) UCHAR *Reply,
    _In_ ULONG Capacity,
    _Out_ MX_WORKSPACE_RESULT *Result
    )
{
    const ULONGLONG now = KeQueryInterruptTime();
    ULONG remaining;

    RtlZeroMemory(Result, sizeof(*Result));
    if (InterlockedCompareExchange(&Workspace->State, MxIoActive, MxIoActive) != MxIoActive) {
        return STATUS_FILE_INVALID;
    }
    if (now >= Deadline) {
        return STATUS_IO_TIMEOUT;
    }
    remaining = (ULONG)((Deadline - now + MX_IO_TICKS_PER_MS - 1) / MX_IO_TICKS_PER_MS);
    return MxExchangeWorkspaceRequest(Workspace->Port, Data, Workspace->Session, Operation,
                                      Body, BodyBytes, remaining, Reply, Capacity, Result);
}

static NTSTATUS
MxEncodeLeaf(
    _In_reads_bytes_(Length) const WCHAR *Name,
    _In_ ULONG Length,
    _Out_writes_bytes_to_(MX_PATH_BYTES, *PathBytes) UCHAR *Path,
    _Out_ ULONG *PathBytes
    )
{
    ULONG index;
    ULONG bytes;
    NTSTATUS status;

    *PathBytes = 0;
    if (Length == 0 || Length > MX_LEAF_BYTES || Length % sizeof(WCHAR) != 0) {
        return STATUS_OBJECT_NAME_INVALID;
    }
    for (index = 0; index < Length / sizeof(WCHAR); ++index) {
        WCHAR unit = Name[index];
        if (unit == L'\\' || unit == L'/' || unit == L':' || unit == L'\0') {
            return STATUS_OBJECT_NAME_INVALID;
        }
    }
    status = RtlUnicodeToUTF8N((PCHAR)(Path + 1), MX_PATH_BYTES - 1, &bytes, Name, Length);
    if (status != STATUS_SUCCESS) {
        return STATUS_OBJECT_NAME_INVALID;
    }
    Path[0] = '\\';
    *PathBytes = 1u + bytes;
    return STATUS_SUCCESS;
}

NTSTATUS
MxOpenWorkspaceFile(
    MX_WORKSPACE_IO *Workspace,
    PFLT_CALLBACK_DATA Data,
    BOOLEAN RootRelative,
    PULONGLONG BrokerContext,
    PULONG OpenInformation
    )
{
    const FLT_PARAMETERS *parameters = &Data->Iopb->Parameters;
    PIO_SECURITY_CONTEXT security;
    PCUNICODE_STRING volumePath;
    PEPROCESS requestor;
    ULONG fields[4];
    ULONG pathBytes;
    const ULONG prefix = RootRelative ? 0 : sizeof(WCHAR);
    UCHAR body[MX_OPEN_PARAMETERS_BYTES + MX_PATH_BYTES];
    UCHAR reply[sizeof(*BrokerContext) + 1u];
    ULONGLONG context = 0;
    ULONG information = 0;
    MX_WORKSPACE_RESULT result;
    NTSTATUS status;

    *BrokerContext = 0;
    *OpenInformation = 0;
    if (Data->Iopb->MajorFunction != IRP_MJ_CREATE) {
        return STATUS_INVALID_DEVICE_REQUEST;
    }
    status = MxGetWorkspaceRequestor(Data, &requestor);
    if (status != STATUS_SUCCESS) {
        return status;
    }
    if (Data->Iopb->TargetFileObject == NULL ||
        (Data->Iopb->TargetFileObject->RelatedFileObject != NULL) != (RootRelative != FALSE) ||
        FlagOn(Data->Iopb->OperationFlags, SL_OPEN_PAGING_FILE | SL_OPEN_TARGET_DIRECTORY) ||
        FlagOn(parameters->Create.Options, FILE_OPEN_BY_FILE_ID) ||
        parameters->Create.EaLength != 0) {
        return STATUS_NOT_SUPPORTED;
    }
    security = parameters->Create.SecurityContext;
    if (security == NULL || security->AccessState == NULL) {
        return STATUS_ACCESS_DENIED;
    }
    volumePath = &Data->Iopb->TargetFileObject->FileName;
    if (volumePath->Buffer == NULL || volumePath->Length <= prefix ||
        volumePath->Length > volumePath->MaximumLength ||
        volumePath->Length % sizeof(WCHAR) != 0 ||
        (!RootRelative && volumePath->Buffer[0] != L'\\')) {
        return STATUS_OBJECT_NAME_INVALID;
    }
    fields[0] = security->DesiredAccess;
    fields[1] = parameters->Create.ShareAccess;
    fields[2] = parameters->Create.Options >> 24;
    fields[3] = parameters->Create.Options & 0x00ffffffu;
    C_ASSERT(sizeof(fields) + 1u == MX_OPEN_PARAMETERS_BYTES);
    RtlCopyMemory(body, fields, sizeof(fields));
    body[sizeof(fields)] = (security->AccessState->SecurityDescriptor != NULL) ? 1 : 0;
    status = MxEncodeLeaf(volumePath->Buffer + prefix / sizeof(WCHAR), volumePath->Length - prefix,
                          body + MX_OPEN_PARAMETERS_BYTES, &pathBytes);
    if (status != STATUS_SUCCESS) {
        return STATUS_OBJECT_NAME_INVALID;
    }

    status = MxBeginWorkspaceIo(Workspace);
    if (status != STATUS_SUCCESS) {
        return status;
    }
    status = MxExchangeWorkspaceRequest(Workspace->Port, Data, Workspace->Session, MxOpenFile,
                                        body, MX_OPEN_PARAMETERS_BYTES + pathBytes,
                                        Workspace->TimeoutMs, reply, sizeof(reply), &result);
    if (status == STATUS_SUCCESS && result.OperationStatus == STATUS_SUCCESS) {
        status = STATUS_DATA_ERROR;
        if (result.Length == sizeof(reply)) {
            RtlCopyMemory(&context, reply, sizeof(context));
            switch (reply[sizeof(context)]) {
            case 1:
                information = FILE_OPENED;
                break;
            case 2:
                information = FILE_CREATED;
                break;
            case 3:
                information = FILE_OVERWRITTEN;
                break;
            }
            if (context != 0 && information != 0) {
                status = STATUS_SUCCESS;
            }
        }
    }
    if (status == STATUS_SUCCESS && result.OperationStatus == STATUS_SUCCESS) {
        *BrokerContext = context;
        *OpenInformation = information;
        return STATUS_SUCCESS;
    }
    return MxFinishFileIo(Workspace, status, &result);
}

NTSTATUS
MxAuthorizeWorkspaceRoot(
    MX_WORKSPACE_IO *Workspace,
    PFLT_CALLBACK_DATA Data,
    BOOLEAN HoldForCreate
    )
{
    MX_WORKSPACE_RESULT result;
    NTSTATUS status = MxBeginWorkspaceIo(Workspace);

    if (status != STATUS_SUCCESS) {
        return status;
    }
    status = MxExchangeWorkspaceRequest(Workspace->Port, Data, Workspace->Session,
                                        MxCheckRoot,
                                        NULL, 0, Workspace->TimeoutMs, NULL, 0, &result);
    if (HoldForCreate && status == STATUS_SUCCESS && result.OperationStatus == STATUS_SUCCESS) {
        return STATUS_SUCCESS;
    }
    return MxFinishFileIo(Workspace, status, &result);
}

NTSTATUS
MxAuthorizeWorkspaceRenameParent(
    MX_WORKSPACE_IO *Workspace,
    PFLT_CALLBACK_DATA Data,
    const WCHAR *Name,
    ULONG Length,
    PBOOLEAN Exists
    )
{
    UCHAR path[MX_PATH_BYTES];
    ULONG pathBytes;
    UCHAR response = 0;
    MX_WORKSPACE_RESULT result;
    NTSTATUS status;

    *Exists = FALSE;
    status = MxEncodeLeaf(Name, Length, path, &pathBytes);
    if (status != STATUS_SUCCESS) {
        return status;
    }
    status = MxBeginWorkspaceIo(Workspace);
    if (status != STATUS_SUCCESS) {
        return status;
    }
    status = MxExchangeWorkspaceRequest(Workspace->Port, Data, Workspace->Session, MxCheckRenameRoot,
                                        path, pathBytes, Workspace->TimeoutMs, &response, 1, &result);
    if (status == STATUS_SUCCESS && result.OperationStatus == STATUS_SUCCESS) {
        if (result.Length == 1 && response <= 1) {
            *Exists = response != 0;
            return STATUS_SUCCESS;
        }
        status = STATUS_DATA_ERROR;
    }
    return MxFinishFileIo(Workspace, status, &result);
}

NTSTATUS
MxListWorkspaceRoot(
    const MX_WORKSPACE_FILE *File,
    PFLT_CALLBACK_DATA Data,
    UCHAR *Reply,
    ULONG Capacity,
    ULONG *Length
    )
{
    MX_WORKSPACE_IO *workspace = File->Workspace;
    MX_WORKSPACE_RESULT result;
    NTSTATUS status;

    *Length = 0;
    if (!File->IsRoot || Data->Iopb->MajorFunction != IRP_MJ_DIRECTORY_CONTROL ||
        Data->Iopb->MinorFunction != IRP_MN_QUERY_DIRECTORY) {
        return STATUS_ACCESS_DENIED;
    }
    status = MxBeginWorkspaceIo(workspace);
    if (status != STATUS_SUCCESS) {
        return status;
    }
    status = MxExchangeWorkspaceRequest(workspace->Port, Data, workspace->Session, MxListRoot,
                                        NULL, 0, workspace->TimeoutMs, Reply, Capacity, &result);
    status = MxFinishFileIo(workspace, status, &result);
    if (status == STATUS_SUCCESS) {
        *Length = result.Length;
    }
    return status;
}

NTSTATUS
MxFinishWorkspaceCreate(MX_WORKSPACE_IO *Workspace, ULONGLONG BrokerContext, BOOLEAN Published)
{
    if (Published || BrokerContext == 0) {
        return (InterlockedCompareExchange(&Workspace->State, MxIoReady, MxIoActive) ==
                MxIoActive) ? STATUS_SUCCESS : STATUS_FILE_INVALID;
    }
    MxFenceWorkspace(Workspace);
    if (KeGetCurrentIrql() == PASSIVE_LEVEL && !KeAreAllApcsDisabled()) {
        MxExchangeWorkspaceCleanup(Workspace->Port, Workspace->Session, BrokerContext,
                                   Workspace->TimeoutMs);
    }
    return STATUS_FILE_INVALID;
}

VOID
MxFenceWorkspace(MX_WORKSPACE_IO *Workspace)
{
    InterlockedExchange(&Workspace->State, MxIoFailed);
}

NTSTATUS
MxReadWorkspaceFile(
    const MX_WORKSPACE_FILE *File,
    PFLT_CALLBACK_DATA Data,
    ULONGLONG Offset,
    UCHAR *Buffer,
    ULONG Count,
    ULONG *Transferred
    )
{
    UCHAR body[sizeof(File->Context) + sizeof(Offset) + sizeof(Count)];
    MX_WORKSPACE_IO *workspace = File->Workspace;
    MX_WORKSPACE_RESULT result;
    UCHAR *capture = NULL;
    ULONG completed = 0;
    ULONGLONG deadline;
    NTSTATUS status;

    *Transferred = 0;
    if (Count > MX_WORKSPACE_MAX_IO_BYTES || (Count != 0 && Buffer == NULL) ||
        Offset > (ULONGLONG)MAXLONGLONG - Count) {
        return STATUS_INVALID_PARAMETER;
    }
    status = MxBeginFileIo(File, Data, IRP_MJ_READ);
    if (status != STATUS_SUCCESS) {
        return status;
    }

    if (Count != 0) {
        capture = ExAllocatePool2(POOL_FLAG_NON_PAGED, Count, MX_IO_TAG);
        if (capture == NULL) {
            InterlockedCompareExchange(&workspace->State, MxIoReady, MxIoActive);
            return STATUS_INSUFFICIENT_RESOURCES;
        }
    }
    deadline = KeQueryInterruptTime() + (ULONGLONG)workspace->TimeoutMs * MX_IO_TICKS_PER_MS;
    RtlCopyMemory(body, &File->Context, sizeof(File->Context));
    do {
        ULONG chunk = min(Count - completed, MX_WORKSPACE_DATA_BYTES);
        ULONGLONG position = Offset + completed;

        RtlCopyMemory(body + sizeof(File->Context), &position, sizeof(position));
        RtlCopyMemory(body + sizeof(File->Context) + sizeof(position), &chunk, sizeof(chunk));
        status = MxTransferChunk(workspace, Data, MxReadFile, body, sizeof(body), deadline,
                                 chunk != 0 ? capture + completed : NULL, chunk, &result);
        if (status != STATUS_SUCCESS || result.OperationStatus != STATUS_SUCCESS) {
            break;
        }
        completed += result.Length;
        if (result.Length < chunk) {
            break;
        }
    } while (completed < Count);
    status = MxFinishFileIo(workspace, status, &result);
    if (status == STATUS_SUCCESS) {
        *Transferred = completed;
        if (completed != 0) {
            RtlCopyMemory(Buffer, capture, completed);
        } else if (Count != 0) {
            status = STATUS_END_OF_FILE;
        }
    }
    if (capture != NULL) {
        RtlSecureZeroMemory(capture, Count);
        ExFreePoolWithTag(capture, MX_IO_TAG);
    }
    return status;
}

NTSTATUS
MxWriteWorkspaceFile(
    const MX_WORKSPACE_FILE *File,
    PFLT_CALLBACK_DATA Data,
    LONGLONG Offset,
    const UCHAR *Buffer,
    ULONG Count,
    ULONG *Transferred,
    LONGLONG *Position
    )
{
    const ULONG prefixBytes = sizeof(File->Context) + sizeof(Offset);
    MX_WORKSPACE_IO *workspace = File->Workspace;
    MX_WORKSPACE_RESULT result;
    const BOOLEAN append = Offset == -1;
    ULONGLONG finalPosition = 0;
    ULONGLONG deadline;
    ULONG bodyBytes;
    ULONG completed = 0;
    UCHAR *body;
    NTSTATUS status;

    *Transferred = 0;
    *Position = 0;
    if (Count > MX_WORKSPACE_MAX_IO_BYTES || (Count != 0 && Buffer == NULL) ||
        Offset < -1 || Offset > MAXLONGLONG - Count) {
        return STATUS_INVALID_PARAMETER;
    }
    status = MxBeginFileIo(File, Data, IRP_MJ_WRITE);
    if (status != STATUS_SUCCESS) {
        return status;
    }

    bodyBytes = prefixBytes + min(Count, MX_WORKSPACE_DATA_BYTES);
    body = ExAllocatePool2(POOL_FLAG_NON_PAGED, bodyBytes, MX_IO_TAG);
    if (body == NULL) {
        InterlockedCompareExchange(&workspace->State, MxIoReady, MxIoActive);
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    deadline = KeQueryInterruptTime() + (ULONGLONG)workspace->TimeoutMs * MX_IO_TICKS_PER_MS;
    RtlCopyMemory(body, &File->Context, sizeof(File->Context));
    if (Count > MX_WORKSPACE_DATA_BYTES) {
        /* Check the complete range before staging even the first chunk. */
        RtlCopyMemory(body + sizeof(File->Context), &Offset, sizeof(Offset));
        RtlCopyMemory(body + prefixBytes, &Count, sizeof(Count));
        status = MxTransferChunk(workspace, Data, MxCheckWriteRange, body,
                                 prefixBytes + (ULONG)sizeof(Count), deadline, NULL, 0, &result);
        if (status != STATUS_SUCCESS || result.OperationStatus != STATUS_SUCCESS) {
            goto Finish;
        }
    }
    do {
        ULONG chunk = min(Count - completed, MX_WORKSPACE_DATA_BYTES);
        LONGLONG position = append ? Offset : Offset + completed;
        ULONGLONG nextPosition = 0;

        RtlCopyMemory(body + sizeof(File->Context), &position, sizeof(position));
        if (chunk != 0) {
            RtlCopyMemory(body + prefixBytes, Buffer + completed, chunk);
        }
        status = MxTransferChunk(workspace, Data, append ? MxWriteFileWithPosition : MxWriteFile,
                                 body, prefixBytes + chunk, deadline,
                                 append ? (UCHAR *)&nextPosition : NULL,
                                 append ? (ULONG)sizeof(nextPosition) : 0, &result);
        if (status != STATUS_SUCCESS || result.OperationStatus != STATUS_SUCCESS) {
            break;
        }
        if (append &&
            (result.Length != sizeof(nextPosition) || nextPosition > (ULONGLONG)MAXLONGLONG ||
             nextPosition < chunk || (completed != 0 && nextPosition != finalPosition + chunk))) {
            status = STATUS_DATA_ERROR;
            break;
        }
        finalPosition = nextPosition;
        completed += chunk;
    } while (completed < Count);

Finish:
    RtlSecureZeroMemory(body, bodyBytes);
    ExFreePoolWithTag(body, MX_IO_TAG);
    if (completed != 0 && completed < Count) {
        MxFenceWorkspace(workspace);
    }
    status = MxFinishFileIo(workspace, status, &result);
    if (status == STATUS_SUCCESS) {
        *Transferred = Count;
        *Position = append ? (LONGLONG)finalPosition : Offset + Count;
    }
    return status;
}

NTSTATUS
MxFlushWorkspaceFile(
    const MX_WORKSPACE_FILE *File,
    PFLT_CALLBACK_DATA Data
    )
{
    UCHAR reply[1 + MX_WORKSPACE_ID_BYTES];
    MX_WORKSPACE_IO *workspace = File->Workspace;
    MX_WORKSPACE_RESULT result;
    NTSTATUS status;

    status = MxBeginFileIo(File, Data, IRP_MJ_FLUSH_BUFFERS);
    if (status != STATUS_SUCCESS) {
        return status;
    }
    status = MxExchangeWorkspaceRequest(workspace->Port, Data, workspace->Session,
                                        MxFlushFile, (const UCHAR *)&File->Context,
                                        sizeof(File->Context), workspace->TimeoutMs,
                                        reply, sizeof(reply), &result);
    if (status == STATUS_SUCCESS && result.OperationStatus == STATUS_SUCCESS &&
        !((result.Length == 1 && reply[0] == 0) ||
          (result.Length == sizeof(reply) && reply[0] == 1))) {
        status = STATUS_DATA_ERROR;
    }
    return MxFinishFileIo(workspace, status, &result);
}

NTSTATUS
MxInspectWorkspaceFile(
    const MX_WORKSPACE_FILE *File,
    PFLT_CALLBACK_DATA Data,
    MX_WORKSPACE_FILE_STATE *State
    )
{
    const ULONG lengthOffset = 1u + sizeof(ULONG);
    const ULONG nameLengthOffset = 1u + 2u * sizeof(ULONG);
    const ULONG prefixBytes = 1u + 2u * sizeof(ULONG) + sizeof(USHORT);
    UCHAR reply[1u + 2u * sizeof(ULONG) + sizeof(USHORT) + MX_PATH_BYTES];
    MX_WORKSPACE_IO *workspace = File->Workspace;
    MX_WORKSPACE_RESULT result;
    USHORT nameBytes;
    NTSTATUS status;

    RtlZeroMemory(State, sizeof(*State));
    if (File->Context == 0 ||
        (Data->Iopb->MajorFunction != IRP_MJ_QUERY_INFORMATION &&
         Data->Iopb->MajorFunction != IRP_MJ_SET_INFORMATION)) {
        return STATUS_INVALID_DEVICE_REQUEST;
    }
    status = MxBeginWorkspaceIo(workspace);
    if (status != STATUS_SUCCESS) {
        return status;
    }
    status = MxExchangeWorkspaceRequest(workspace->Port, Data, workspace->Session,
                                        MxInspectFileState, (const UCHAR *)&File->Context,
                                        sizeof(File->Context), workspace->TimeoutMs,
                                        reply, sizeof(reply), &result);
    if (status == STATUS_SUCCESS && result.OperationStatus == STATUS_SUCCESS) {
        status = STATUS_DATA_ERROR;
        if (result.Length > prefixBytes && reply[0] <= 1) {
            RtlCopyMemory(&State->StreamId, reply + 1u, sizeof(State->StreamId));
            RtlCopyMemory(&nameBytes, reply + nameLengthOffset, sizeof(nameBytes));
            if (State->StreamId != 0 && nameBytes == result.Length - prefixBytes &&
                RtlUTF8ToUnicodeN(State->Name + 1, sizeof(State->Name) - sizeof(WCHAR),
                                  &State->NameBytes, (PCCH)(reply + prefixBytes),
                                  nameBytes) == STATUS_SUCCESS) {
                RtlCopyMemory(&State->Length, reply + lengthOffset, sizeof(State->Length));
                State->DeletePending = (BOOLEAN)reply[0];
                State->Name[0] = L'\\';
                State->NameBytes += sizeof(WCHAR);
                status = STATUS_SUCCESS;
            }
        }
    }
    RtlSecureZeroMemory(reply, sizeof(reply));
    return MxFinishFileIo(workspace, status, &result);
}

static NTSTATUS
MxSetWorkspaceFile(
    _In_ const MX_WORKSPACE_FILE *File,
    _In_ PFLT_CALLBACK_DATA Data,
    _In_ UCHAR Operation,
    _In_reads_bytes_(BodyBytes) const UCHAR *Body,
    _In_ ULONG BodyBytes
    )
{
    MX_WORKSPACE_IO *workspace = File->Workspace;
    MX_WORKSPACE_RESULT result;
    NTSTATUS status;

    status = MxBeginFileIo(File, Data, IRP_MJ_SET_INFORMATION);
    if (status != STATUS_SUCCESS) {
        return status;
    }
    status = MxExchangeWorkspaceRequest(workspace->Port, Data, workspace->Session, Operation,
                                        Body, BodyBytes, workspace->TimeoutMs, NULL, 0, &result);
    return MxFinishFileIo(workspace, status, &result);
}

NTSTATUS
MxResizeWorkspaceFile(const MX_WORKSPACE_FILE *File, PFLT_CALLBACK_DATA Data, ULONG Length)
{
    UCHAR body[sizeof(File->Context) + sizeof(Length)];

    RtlCopyMemory(body, &File->Context, sizeof(File->Context));
    RtlCopyMemory(body + sizeof(File->Context), &Length, sizeof(Length));
    return MxSetWorkspaceFile(File, Data, MxResizeFile, body, sizeof(body));
}

NTSTATUS
MxRenameWorkspaceFile(
    const MX_WORKSPACE_FILE *File,
    PFLT_CALLBACK_DATA Data,
    const WCHAR *Name,
    ULONG Length,
    BOOLEAN Replace
    )
{
    UCHAR body[sizeof(File->Context) + 1u + MX_PATH_BYTES];
    const ULONG prefixBytes = sizeof(File->Context) + 1u;
    ULONG pathBytes;
    NTSTATUS status;

    status = MxEncodeLeaf(Name, Length, body + prefixBytes, &pathBytes);
    if (status != STATUS_SUCCESS) {
        return status;
    }
    RtlCopyMemory(body, &File->Context, sizeof(File->Context));
    body[sizeof(File->Context)] = Replace ? 1 : 0;
    return MxSetWorkspaceFile(File, Data, MxRenameFile, body, prefixBytes + pathBytes);
}

NTSTATUS
MxSetWorkspaceDisposition(const MX_WORKSPACE_FILE *File, PFLT_CALLBACK_DATA Data, BOOLEAN Delete)
{
    UCHAR body[sizeof(File->Context) + 1u];

    RtlCopyMemory(body, &File->Context, sizeof(File->Context));
    body[sizeof(File->Context)] = Delete ? 1 : 0;
    return MxSetWorkspaceFile(File, Data, MxSetDisposition, body, sizeof(body));
}

VOID
MxReleaseWorkspaceFile(const MX_WORKSPACE_FILE *File)
{
    MX_WORKSPACE_IO *workspace = File->Workspace;
    NTSTATUS status;

    if (KeGetCurrentIrql() != PASSIVE_LEVEL || KeAreAllApcsDisabled()) {
        InterlockedExchange(&workspace->State, MxIoFailed);
        return;
    }
    status = MxBeginWorkspaceIo(workspace);
    if (status == STATUS_SUCCESS) {
        status = MxExchangeWorkspaceCleanup(workspace->Port, workspace->Session, File->Context,
                                             workspace->TimeoutMs);
    }
    if (status == STATUS_SUCCESS) {
        InterlockedCompareExchange(&workspace->State, MxIoReady, MxIoActive);
    } else {
        InterlockedExchange(&workspace->State, MxIoFailed);
    }
}
