#include "workspace_driver.h"

#define MX_TAG 'pWxM'
#define MX_VERSION 1u
#define MX_PROVIDER_VERSION 2u
#define MX_MAX_CONNECTIONS 64
#define MX_TICKS_PER_MS 10000u
#define MX_RELEASE_CONTEXT 12u

#ifndef PROCESS_QUERY_LIMITED_INFORMATION
#define PROCESS_QUERY_LIMITED_INFORMATION 0x1000u
#endif

enum {
    MxWaiting = 0,
    MxWriting = 1,
    MxReady = 2,
    MxReading = 3,
    MxConsumed = 4,
    MxCanceled = 5
};

typedef struct _MX_CONNECT_CONTEXT {
    UCHAR Magic[4];
    USHORT Version;
    USHORT Reserved;
    UCHAR Session[MX_WORKSPACE_ID_BYTES];
    UCHAR Request[MX_WORKSPACE_ID_BYTES];
    ULONGLONG Section;
    ULONG SectionSize;
    ULONG ReservedTail;
} MX_CONNECT_CONTEXT;

typedef struct _MX_REPLY_HEADER {
    UCHAR Magic[4];
    USHORT Version;
    USHORT Reserved;
    UCHAR Request[MX_WORKSPACE_ID_BYTES];
    NTSTATUS Status;
    ULONG PayloadBytes;
} MX_REPLY_HEADER;

typedef struct _MX_REQUEST_PREFIX {
    UCHAR ProviderMagic[4];
    USHORT ProviderVersion;
    USHORT ProviderReserved;
    ULONGLONG Process;
    ULONGLONG Token;
    ULONGLONG Deadline;
    UCHAR FrameMagic[4];
    USHORT FrameVersion;
    UCHAR Operation;
    UCHAR FrameReserved;
    UCHAR Session[MX_WORKSPACE_ID_BYTES];
    UCHAR Request[MX_WORKSPACE_ID_BYTES];
} MX_REQUEST_PREFIX;

typedef struct _MX_REPLY_SLOT {
    volatile LONG State;
    ULONG Length;
    UCHAR Request[MX_WORKSPACE_ID_BYTES];
    ULONG Version;
    ULONG Reserved;
    UCHAR Reply[MX_WORKSPACE_REPLY_BYTES];
} MX_REPLY_SLOT;

C_ASSERT(sizeof(MX_CONNECT_CONTEXT) == 56);
C_ASSERT(sizeof(MX_REPLY_HEADER) == 32);
C_ASSERT(FIELD_OFFSET(MX_REQUEST_PREFIX, Deadline) == 24);
C_ASSERT(FIELD_OFFSET(MX_REQUEST_PREFIX, FrameMagic) == 32);
C_ASSERT(sizeof(MX_REQUEST_PREFIX) == 72);
C_ASSERT(FIELD_OFFSET(MX_REPLY_SLOT, Reply) == 32);

typedef struct _MX_CONNECTION {
    LIST_ENTRY Link;
    EX_RUNDOWN_REF Rundown;
    MX_WORKSPACE_PORT *Control;
    PFLT_PORT ClientPort;
    PEPROCESS BrokerProcess;
    HANDLE BrokerProcessHandle;
    HANDLE RequestProcess;
    HANDLE RequestToken;
    volatile LONG RequestSent;
    PMDL Pages;
    MX_REPLY_SLOT *Slot;
    UCHAR Session[MX_WORKSPACE_ID_BYTES];
    UCHAR Request[MX_WORKSPACE_ID_BYTES];
} MX_CONNECTION;

typedef struct _MX_LIFECYCLE_CONNECTION {
    MX_WORKSPACE_PORT *Control;
    PFLT_PORT ClientPort;
    PEPROCESS BrokerProcess;
} MX_LIFECYCLE_CONNECTION;

typedef struct _MX_LIFECYCLE_REQUEST {
    UCHAR Magic[4];
    USHORT Version;
    USHORT Reserved;
    UCHAR Session[MX_WORKSPACE_ID_BYTES];
    ULONGLONG Placeholder;
    ULONG TimeoutMs;
    ULONG ReservedTail;
} MX_LIFECYCLE_REQUEST;

C_ASSERT(sizeof(MX_LIFECYCLE_REQUEST) == 40);

struct _MX_WORKSPACE_PORT {
    PFLT_FILTER Filter;
    PFLT_PORT Server;
    PFLT_PORT Lifecycle;
    EX_PUSH_LOCK Lock;
    LIST_ENTRY Connections;
    PSID BrokerSid;
    volatile LONG Stopping;
    volatile LONG LifecycleBusy;
};

static NTSTATUS
MxCheckBroker(_In_ PSID BrokerSid)
{
    PACCESS_TOKEN token;
    PTOKEN_USER user = NULL;
    NTSTATUS status;

    token = PsReferencePrimaryToken(PsGetCurrentProcess());
    status = SeQueryInformationToken(token, TokenUser, (PVOID *)&user);
    PsDereferencePrimaryToken(token);
    if (!NT_SUCCESS(status)) {
        return status;
    }
    status = RtlEqualSid(user->User.Sid, BrokerSid) ? STATUS_SUCCESS : STATUS_ACCESS_DENIED;
    ExFreePool(user);
    return status;
}

static NTSTATUS
MxLifecycleConnect(
    _In_ PFLT_PORT ClientPort,
    _In_opt_ PVOID ServerPortCookie,
    _In_reads_bytes_opt_(SizeOfContext) PVOID ConnectionContext,
    _In_ ULONG SizeOfContext,
    _Outptr_result_maybenull_ PVOID *ConnectionCookie
    )
{
    MX_WORKSPACE_PORT *port = (MX_WORKSPACE_PORT *)ServerPortCookie;
    MX_LIFECYCLE_CONNECTION *connection;
    NTSTATUS status;

    UNREFERENCED_PARAMETER(ConnectionContext);
    *ConnectionCookie = NULL;
    if (port == NULL || SizeOfContext != 0) {
        return STATUS_INVALID_PARAMETER;
    }
    if (InterlockedCompareExchange(&port->Stopping, 0, 0) != 0) {
        return STATUS_PORT_DISCONNECTED;
    }
    status = MxCheckBroker(port->BrokerSid);
    if (!NT_SUCCESS(status)) {
        return status;
    }
    connection = ExAllocatePool2(POOL_FLAG_NON_PAGED, sizeof(*connection), MX_TAG);
    if (connection == NULL) {
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    connection->Control = port;
    connection->ClientPort = ClientPort;
    connection->BrokerProcess = PsGetCurrentProcess();
    ObReferenceObject(connection->BrokerProcess);
    *ConnectionCookie = connection;
    return STATUS_SUCCESS;
}

static VOID
MxLifecycleDisconnect(_In_opt_ PVOID ConnectionCookie)
{
    MX_LIFECYCLE_CONNECTION *connection = (MX_LIFECYCLE_CONNECTION *)ConnectionCookie;

    if (connection != NULL) {
        FltCloseClientPort(connection->Control->Filter, &connection->ClientPort);
        ObDereferenceObject(connection->BrokerProcess);
        ExFreePoolWithTag(connection, MX_TAG);
    }
}

static NTSTATUS
MxCheckVolumePlaceholder(_In_ HANDLE File)
{
    static const UNICODE_STRING expected = RTL_CONSTANT_STRING(MX_WORKSPACE_PLACEHOLDER);
    struct {
        FILE_NAME_INFORMATION Name;
        WCHAR Tail[sizeof(MX_WORKSPACE_PLACEHOLDER) / sizeof(WCHAR)];
    } name;
    UNICODE_STRING actual;
    IO_STATUS_BLOCK result;
    FILE_STANDARD_INFORMATION standard;
    FILE_ATTRIBUTE_TAG_INFORMATION attributes;
    FILE_FS_DEVICE_INFORMATION device;
    NTSTATUS status;

    status = ZwQueryVolumeInformationFile(File, &result, &device, sizeof(device),
                                          FileFsDeviceInformation);
    if (status != STATUS_SUCCESS) {
        return status;
    }
    if (result.Information != sizeof(device) ||
        !FlagOn(device.Characteristics, FILE_VIRTUAL_VOLUME) ||
        FlagOn(device.Characteristics, FILE_REMOTE_DEVICE | FILE_READ_ONLY_DEVICE)) {
        return STATUS_ACCESS_DENIED;
    }
    status = ZwQueryInformationFile(File, &result, &name, sizeof(name), FileNameInformation);
    if (status != STATUS_SUCCESS) {
        return status;
    }
    if (result.Information < FIELD_OFFSET(FILE_NAME_INFORMATION, FileName) + expected.Length ||
        name.Name.FileNameLength != expected.Length) {
        return STATUS_OBJECT_NAME_INVALID;
    }
    actual.Buffer = name.Name.FileName;
    actual.Length = expected.Length;
    actual.MaximumLength = actual.Length;
    if (!RtlEqualUnicodeString(&actual, &expected, FALSE)) {
        return STATUS_OBJECT_NAME_INVALID;
    }

    status = ZwQueryInformationFile(File, &result, &standard, sizeof(standard), FileStandardInformation);
    if (status != STATUS_SUCCESS) {
        return status;
    }
    if (result.Information != sizeof(standard) || standard.Directory || standard.DeletePending ||
        standard.NumberOfLinks != 1 || standard.EndOfFile.QuadPart != 0) {
        return STATUS_ACCESS_DENIED;
    }
    status = ZwQueryInformationFile(File, &result, &attributes, sizeof(attributes),
                                    FileAttributeTagInformation);
    if (status != STATUS_SUCCESS) {
        return status;
    }
    return (result.Information == sizeof(attributes) &&
            !FlagOn(attributes.FileAttributes, FILE_ATTRIBUTE_REPARSE_POINT))
        ? STATUS_SUCCESS : STATUS_ACCESS_DENIED;
}

static NTSTATUS
MxManageBrokerVolume(
    _In_ PFLT_FILTER Filter,
    _In_ const MX_LIFECYCLE_REQUEST *Request,
    _In_ BOOLEAN Attach
    )
{
    const ACCESS_MASK access = FILE_READ_ATTRIBUTES | SYNCHRONIZE;
    PFILE_OBJECT file;
    HANDLE kernelHandle;
    PFLT_VOLUME volume;
    PFLT_INSTANCE instance;
    NTSTATUS status;

    status = ObReferenceObjectByHandle((HANDLE)(ULONG_PTR)Request->Placeholder, access,
                                       *IoFileObjectType, UserMode, (PVOID *)&file, NULL);
    if (!NT_SUCCESS(status)) {
        return status;
    }
    if (!FlagOn(file->Flags, FO_SYNCHRONOUS_IO) || FlagOn(file->Flags, FO_VOLUME_OPEN)) {
        status = STATUS_INVALID_PARAMETER;
        goto ReleaseFile;
    }
    if (Attach) {
        status = ObOpenObjectByPointer(file, OBJ_KERNEL_HANDLE, NULL, access, *IoFileObjectType,
                                       KernelMode, &kernelHandle);
        if (!NT_SUCCESS(status)) {
            goto ReleaseFile;
        }
        status = MxCheckVolumePlaceholder(kernelHandle);
        ZwClose(kernelHandle);
        if (status != STATUS_SUCCESS) {
            goto ReleaseFile;
        }
    }
    status = FltGetVolumeFromFileObject(Filter, file, &volume);
    if (NT_SUCCESS(status)) {
        if (Attach) {
            status = MxAttachWorkspaceVolume(volume, Request->Session, Request->TimeoutMs, &instance);
            if (NT_SUCCESS(status)) {
                FltObjectDereference(instance);
            }
        } else {
            status = MxDetachWorkspaceVolume(volume, Request->Session);
        }
        FltObjectDereference(volume);
    }

ReleaseFile:
    ObDereferenceObject(file);
    return status;
}

static NTSTATUS
MxLifecycleMessage(
    _In_opt_ PVOID ConnectionCookie,
    _In_reads_bytes_opt_(InputBufferLength) PVOID InputBuffer,
    _In_ ULONG InputBufferLength,
    _Out_writes_bytes_to_opt_(OutputBufferLength, *ReturnOutputBufferLength) PVOID OutputBuffer,
    _In_ ULONG OutputBufferLength,
    _Out_ PULONG ReturnOutputBufferLength
    )
{
    const MX_LIFECYCLE_CONNECTION *connection = (const MX_LIFECYCLE_CONNECTION *)ConnectionCookie;
    const UCHAR zero[MX_WORKSPACE_ID_BYTES] = {0};
    MX_LIFECYCLE_REQUEST request;
    BOOLEAN attach;
    NTSTATUS status;

    UNREFERENCED_PARAMETER(OutputBuffer);
    *ReturnOutputBufferLength = 0;
    if (connection == NULL || connection->BrokerProcess != PsGetCurrentProcess() ||
        ExGetPreviousMode() != UserMode || KeGetCurrentIrql() != PASSIVE_LEVEL ||
        KeAreAllApcsDisabled()) {
        return STATUS_ACCESS_DENIED;
    }
    if (InterlockedCompareExchange(&connection->Control->Stopping, 0, 0) != 0) {
        return STATUS_PORT_DISCONNECTED;
    }
    status = MxCheckBroker(connection->Control->BrokerSid);
    if (!NT_SUCCESS(status)) {
        return status;
    }
    if (InputBuffer == NULL || InputBufferLength != sizeof(request) || OutputBufferLength != 0) {
        return STATUS_INVALID_PARAMETER;
    }
    __try {
        RtlCopyMemory(&request, InputBuffer, sizeof(request));
    }
    __except (EXCEPTION_EXECUTE_HANDLER) {
        return GetExceptionCode();
    }
    attach = RtlCompareMemory(request.Magic, "MXWA", 4) == 4;
    if ((!attach && RtlCompareMemory(request.Magic, "MXWD", 4) != 4) ||
        request.Version != MX_VERSION ||
        request.Reserved != 0 || request.ReservedTail != 0 || request.Placeholder == 0 ||
        request.Placeholder > (ULONGLONG)MAXLONGLONG ||
        (attach ? (request.TimeoutMs == 0 || request.TimeoutMs > 60000)
                : request.TimeoutMs != 0) ||
        RtlCompareMemory(request.Session, zero, sizeof(zero)) == sizeof(zero)) {
        return STATUS_INVALID_PARAMETER;
    }
    if (InterlockedCompareExchange(&connection->Control->LifecycleBusy, 1, 0) != 0) {
        return STATUS_DEVICE_BUSY;
    }
    status = MxManageBrokerVolume(connection->Control->Filter, &request, attach);
    InterlockedExchange(&connection->Control->LifecycleBusy, 0);
    return status;
}

static NTSTATUS
MxMapSlot(
    _In_ HANDLE UserSection,
    _Outptr_ PMDL *Pages,
    _Outptr_ MX_REPLY_SLOT **Slot
    )
{
    const ACCESS_MASK access = SECTION_MAP_READ | SECTION_MAP_WRITE;
    PVOID sectionObject = NULL;
    HANDLE kernelSection = NULL;
    PVOID userView = NULL;
    SIZE_T viewSize = sizeof(MX_REPLY_SLOT);
    PMDL mdl = NULL;
    PVOID systemView;
    NTSTATUS status;

    *Pages = NULL;
    *Slot = NULL;

    /* Check the rights in the user handle table. ZwMapViewOfSection then
       checks the object type using a private kernel handle. */
    status = ObReferenceObjectByHandle(UserSection, access, NULL, UserMode,
                                       &sectionObject, NULL);
    if (!NT_SUCCESS(status)) {
        return status;
    }
    status = ObOpenObjectByPointer(sectionObject, OBJ_KERNEL_HANDLE, NULL,
                                   access, NULL, KernelMode, &kernelSection);
    ObDereferenceObject(sectionObject);
    if (!NT_SUCCESS(status)) {
        return status;
    }

    status = ZwMapViewOfSection(kernelSection, ZwCurrentProcess(), &userView,
                                0, 0, NULL, &viewSize, ViewUnmap, 0, PAGE_READWRITE);
    ZwClose(kernelSection);
    if (!NT_SUCCESS(status)) {
        return status;
    }

    if (viewSize < sizeof(MX_REPLY_SLOT)) {
        status = STATUS_INVALID_VIEW_SIZE;
        goto Finish;
    }
    mdl = IoAllocateMdl(userView, (ULONG)sizeof(MX_REPLY_SLOT), FALSE, FALSE, NULL);
    if (mdl == NULL) {
        status = STATUS_INSUFFICIENT_RESOURCES;
        goto Finish;
    }

    __try {
        MmProbeAndLockPages(mdl, UserMode, IoModifyAccess);
    }
    __except (EXCEPTION_EXECUTE_HANDLER) {
        status = GetExceptionCode();
        IoFreeMdl(mdl);
        goto Finish;
    }

    systemView = MmGetSystemAddressForMdlSafe(mdl, NormalPagePriority | MdlMappingNoExecute);
    if (systemView == NULL) {
        MmUnlockPages(mdl);
        IoFreeMdl(mdl);
        status = STATUS_INSUFFICIENT_RESOURCES;
        goto Finish;
    }

    *Pages = mdl;
    *Slot = (MX_REPLY_SLOT *)systemView;
    status = STATUS_SUCCESS;

Finish:
    ZwUnmapViewOfSection(ZwCurrentProcess(), userView);
    return status;
}

static VOID
MxCancelSlot(_Inout_ MX_REPLY_SLOT *Slot)
{
    LONG state;
    for (;;) {
        state = InterlockedCompareExchange(&Slot->State, MxWaiting, MxWaiting);
        if (state != MxWaiting && state != MxWriting && state != MxReady) {
            return;
        }
        if (InterlockedCompareExchange(&Slot->State, MxCanceled, state) == state) {
            if (state == MxReady) {
                RtlSecureZeroMemory(Slot->Reply, sizeof(Slot->Reply));
                Slot->Length = 0;
            }
            return;
        }
    }
}

static BOOLEAN
MxValidConnect(_In_ const MX_CONNECT_CONTEXT *Context)
{
    const UCHAR zero[MX_WORKSPACE_ID_BYTES] = {0};

    return RtlCompareMemory(Context->Magic, "MXKC", 4) == 4 &&
           Context->Version == MX_VERSION &&
           Context->Reserved == 0 &&
           Context->ReservedTail == 0 &&
           Context->SectionSize == sizeof(MX_REPLY_SLOT) &&
           Context->Section != 0 &&
           Context->Section <= (ULONGLONG)MAXLONGLONG &&
           RtlCompareMemory(Context->Session, zero, sizeof(zero)) != sizeof(zero) &&
           RtlCompareMemory(Context->Request, zero, sizeof(zero)) != sizeof(zero);
}

static NTSTATUS
MxConnect(
    _In_ PFLT_PORT ClientPort,
    _In_opt_ PVOID ServerPortCookie,
    _In_reads_bytes_opt_(SizeOfContext) PVOID ConnectionContext,
    _In_ ULONG SizeOfContext,
    _Outptr_result_maybenull_ PVOID *ConnectionCookie
    )
{
    MX_WORKSPACE_PORT *port = (MX_WORKSPACE_PORT *)ServerPortCookie;
    MX_CONNECT_CONTEXT context;
    MX_CONNECTION *connection;
    NTSTATUS status;
    PLIST_ENTRY link;

    *ConnectionCookie = NULL;
    if (port == NULL || ConnectionContext == NULL || SizeOfContext != sizeof(context)) {
        return STATUS_INVALID_PARAMETER;
    }
    status = MxCheckBroker(port->BrokerSid);
    if (!NT_SUCCESS(status)) {
        return status;
    }

    RtlCopyMemory(&context, ConnectionContext, sizeof(context));
    if (!MxValidConnect(&context)) {
        return STATUS_INVALID_PARAMETER;
    }

    connection = ExAllocatePool2(POOL_FLAG_NON_PAGED, sizeof(*connection), MX_TAG);
    if (connection == NULL) {
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    status = MxMapSlot((HANDLE)(ULONG_PTR)context.Section, &connection->Pages, &connection->Slot);
    if (!NT_SUCCESS(status)) {
        ExFreePoolWithTag(connection, MX_TAG);
        return status;
    }
    if (InterlockedCompareExchange(&connection->Slot->State, MxWaiting, MxWaiting) != MxWaiting ||
        connection->Slot->Length != 0 ||
        connection->Slot->Version != MX_VERSION ||
        connection->Slot->Reserved != 0 ||
        RtlCompareMemory(connection->Slot->Request, context.Request, MX_WORKSPACE_ID_BYTES) !=
            MX_WORKSPACE_ID_BYTES) {
        status = STATUS_INVALID_PARAMETER;
        goto FreeSlot;
    }

    connection->Control = port;
    connection->ClientPort = ClientPort;
    connection->BrokerProcess = PsGetCurrentProcess();
    ObReferenceObject(connection->BrokerProcess);
    RtlCopyMemory(connection->Session, context.Session, MX_WORKSPACE_ID_BYTES);
    RtlCopyMemory(connection->Request, context.Request, MX_WORKSPACE_ID_BYTES);
    ExInitializeRundownProtection(&connection->Rundown);

    KeEnterCriticalRegion();
    ExAcquirePushLockExclusive(&port->Lock);
    for (link = port->Connections.Flink; link != &port->Connections; link = link->Flink) {
        MX_CONNECTION *existing = CONTAINING_RECORD(link, MX_CONNECTION, Link);
        if (RtlCompareMemory(existing->Session, connection->Session, MX_WORKSPACE_ID_BYTES) ==
            MX_WORKSPACE_ID_BYTES) {
            break;
        }
    }
    if (InterlockedCompareExchange(&port->Stopping, 0, 0) != 0) {
        status = STATUS_PORT_DISCONNECTED;
    } else if (link == &port->Connections) {
        InsertTailList(&port->Connections, &connection->Link);
        *ConnectionCookie = connection;
        status = STATUS_SUCCESS;
    } else {
        status = STATUS_DEVICE_BUSY;
    }
    ExReleasePushLockExclusive(&port->Lock);
    KeLeaveCriticalRegion();
    if (NT_SUCCESS(status)) {
        return status;
    }

    ObDereferenceObject(connection->BrokerProcess);
FreeSlot:
    MmUnlockPages(connection->Pages);
    IoFreeMdl(connection->Pages);
    ExFreePoolWithTag(connection, MX_TAG);
    return status;
}

static VOID
MxCloseBrokerHandle(_In_ HANDLE Broker, _In_opt_ HANDLE Remote)
{
    if (Remote != NULL) {
        ZwDuplicateObject(Broker, Remote, NULL, NULL, 0, 0, DUPLICATE_CLOSE_SOURCE);
    }
}

static VOID
MxDisconnect(_In_opt_ PVOID ConnectionCookie)
{
    MX_CONNECTION *connection = (MX_CONNECTION *)ConnectionCookie;
    MX_WORKSPACE_PORT *port;

    if (connection == NULL) {
        return;
    }
    port = connection->Control;
    FltCloseClientPort(port->Filter, &connection->ClientPort);
    KeEnterCriticalRegion();
    ExAcquirePushLockExclusive(&port->Lock);
    RemoveEntryList(&connection->Link);
    ExReleasePushLockExclusive(&port->Lock);
    KeLeaveCriticalRegion();
    MxCancelSlot(connection->Slot);
    ExWaitForRundownProtectionRelease(&connection->Rundown);
    if (connection->BrokerProcessHandle != NULL) {
        MxCloseBrokerHandle(connection->BrokerProcessHandle, connection->RequestToken);
        MxCloseBrokerHandle(connection->BrokerProcessHandle, connection->RequestProcess);
        ZwClose(connection->BrokerProcessHandle);
    }
    ObDereferenceObject(connection->BrokerProcess);
    MmUnlockPages(connection->Pages);
    IoFreeMdl(connection->Pages);
    ExFreePoolWithTag(connection, MX_TAG);
}

static MX_CONNECTION *
MxFindRegistration(
    _Inout_ MX_WORKSPACE_PORT *Port,
    _In_reads_(MX_WORKSPACE_ID_BYTES) const UCHAR *Session
    )
{
    MX_CONNECTION *found = NULL;
    PLIST_ENTRY link;
    KeEnterCriticalRegion();
    ExAcquirePushLockShared(&Port->Lock);
    for (link = Port->Connections.Flink; link != &Port->Connections; link = link->Flink) {
        MX_CONNECTION *connection = CONTAINING_RECORD(link, MX_CONNECTION, Link);
        if (RtlCompareMemory(connection->Session, Session, MX_WORKSPACE_ID_BYTES) ==
                MX_WORKSPACE_ID_BYTES &&
            InterlockedCompareExchange(&connection->RequestSent, 0, 0) == 0 &&
            ExAcquireRundownProtection(&connection->Rundown)) {
            found = connection;
            break;
        }
    }
    ExReleasePushLockShared(&Port->Lock);
    KeLeaveCriticalRegion();
    return found;
}

static NTSTATUS
MxOpenBrokerQueryHandle(
    _In_ PVOID Object,
    _In_ POBJECT_TYPE Type,
    _In_ ACCESS_MASK Access,
    _In_ HANDLE Broker,
    _Out_ PHANDLE Remote
    )
{
    HANDLE local;
    NTSTATUS status;

    *Remote = NULL;
    status = ObOpenObjectByPointer(Object, OBJ_KERNEL_HANDLE, NULL, Access,
                                   Type, KernelMode, &local);
    if (NT_SUCCESS(status)) {
        status = ZwDuplicateObject(ZwCurrentProcess(), local, Broker, Remote,
                                   Access, 0, 0);
        ZwClose(local);
    }
    return status;
}

static NTSTATUS
MxCaptureRequestHandles(
    _Inout_ MX_CONNECTION *Connection,
    _In_ PETHREAD Thread,
    _In_ PEPROCESS Process
    )
{
    PACCESS_TOKEN token;
    BOOLEAN copyOnOpen;
    BOOLEAN effectiveOnly;
    BOOLEAN impersonating;
    SECURITY_IMPERSONATION_LEVEL level;
    NTSTATUS status;

    token = PsReferenceImpersonationToken(Thread, &copyOnOpen, &effectiveOnly, &level);
    impersonating = token != NULL;
    if (!impersonating) {
        token = PsReferencePrimaryToken(Process);
    }

    status = ObOpenObjectByPointer(Connection->BrokerProcess, OBJ_KERNEL_HANDLE,
                                   NULL, PROCESS_DUP_HANDLE, *PsProcessType,
                                   KernelMode, &Connection->BrokerProcessHandle);
    if (NT_SUCCESS(status)) {
        status = MxOpenBrokerQueryHandle(Process, *PsProcessType,
                                        PROCESS_QUERY_LIMITED_INFORMATION,
                                        Connection->BrokerProcessHandle,
                                        &Connection->RequestProcess);
    }
    if (NT_SUCCESS(status)) {
        status = MxOpenBrokerQueryHandle(token, *SeTokenObjectType, TOKEN_QUERY,
                                        Connection->BrokerProcessHandle,
                                        &Connection->RequestToken);
    }

    if (impersonating) {
        PsDereferenceImpersonationToken(token);
    } else {
        PsDereferencePrimaryToken(token);
    }
    return status;
}

static NTSTATUS
MxSendWorkspaceRequest(
    _Inout_ MX_CONNECTION *Connection,
    _In_opt_ PFLT_CALLBACK_DATA Data,
    _In_ UCHAR Operation,
    _In_reads_bytes_opt_(BodyBytes) const UCHAR *Body,
    _In_ ULONG BodyBytes,
    _In_ ULONGLONG Deadline,
    _Out_ PBOOLEAN DeliveryAttempted
    )
{
    MX_REQUEST_PREFIX *packet;
    ULONG length;
    LARGE_INTEGER timeout;
    ULONGLONG now;
    NTSTATUS status;

    *DeliveryAttempted = FALSE;
    length = (ULONG)sizeof(*packet) + BodyBytes;
    packet = ExAllocatePool2(POOL_FLAG_NON_PAGED, length, MX_TAG);
    if (packet == NULL) {
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    RtlCopyMemory(packet->ProviderMagic, "MXKP", 4);
    packet->ProviderVersion = MX_PROVIDER_VERSION;
    packet->Process = (ULONGLONG)(ULONG_PTR)Connection->RequestProcess;
    packet->Token = (ULONGLONG)(ULONG_PTR)Connection->RequestToken;
    packet->Deadline = Deadline;
    RtlCopyMemory(packet->FrameMagic, "MXFS", 4);
    packet->FrameVersion = MX_VERSION;
    packet->Operation = Operation;
    RtlCopyMemory(packet->Session, Connection->Session, MX_WORKSPACE_ID_BYTES);
    RtlCopyMemory(packet->Request, Connection->Request, MX_WORKSPACE_ID_BYTES);
    if (BodyBytes != 0) {
        RtlCopyMemory(packet + 1, Body, BodyBytes);
    }
    now = KeQueryInterruptTime();
    if (Data != NULL && FltIsIoCanceled(Data)) {
        status = STATUS_CANCELLED;
    } else if (now >= Deadline) {
        status = STATUS_IO_TIMEOUT;
    } else {
        timeout.QuadPart = -(LONGLONG)(Deadline - now);
        *DeliveryAttempted = TRUE;
        status = FltSendMessage(Connection->Control->Filter, &Connection->ClientPort,
                                packet, length, NULL, NULL, &timeout);
        if (status == STATUS_TIMEOUT) {
            status = STATUS_IO_TIMEOUT;
        }
    }

    RtlSecureZeroMemory(packet, length);
    ExFreePoolWithTag(packet, MX_TAG);
    return status;
}

static NTSTATUS
MxConsumeWorkspaceReply(
    _Inout_ MX_CONNECTION *Connection,
    _Out_writes_bytes_to_opt_(Capacity, Result->Length) UCHAR *Reply,
    _In_ ULONG Capacity,
    _Inout_ MX_WORKSPACE_RESULT *Result
    )
{
    MX_REPLY_SLOT *slot = Connection->Slot;
    MX_REPLY_HEADER header;
    ULONG bytes;
    LONG state;
    NTSTATUS status;

    state = InterlockedCompareExchange(&slot->State, MxReading, MxReady);
    if (state != MxReady) {
        if (state == MxWaiting || state == MxWriting) {
            return STATUS_PENDING;
        }
        return (state == MxCanceled) ? STATUS_CANCELLED : STATUS_DATA_ERROR;
    }

    bytes = slot->Length;
    status = STATUS_DATA_ERROR;
    if (bytes >= sizeof(header) && bytes <= sizeof(slot->Reply)) {
        RtlCopyMemory(&header, slot->Reply, sizeof(header));
        if (RtlCompareMemory(header.Magic, "MXFR", 4) == 4 &&
            header.Version == MX_VERSION && header.Reserved == 0 &&
            RtlCompareMemory(header.Request, Connection->Request, MX_WORKSPACE_ID_BYTES) ==
                MX_WORKSPACE_ID_BYTES &&
            header.PayloadBytes == bytes - sizeof(header) &&
            (header.Status == STATUS_SUCCESS ||
             (!NT_SUCCESS(header.Status) && header.PayloadBytes == 0))) {
            status = STATUS_BUFFER_TOO_SMALL;
            if (header.PayloadBytes <= Capacity) {
                if (header.PayloadBytes != 0) {
                    RtlCopyMemory(Reply, slot->Reply + sizeof(header), header.PayloadBytes);
                }
                Result->Length = header.PayloadBytes;
                Result->OperationStatus = header.Status;
                status = STATUS_SUCCESS;
            }
        }
    }
    RtlSecureZeroMemory(slot->Reply, sizeof(slot->Reply));
    slot->Length = 0;
    InterlockedExchange(&slot->State, NT_SUCCESS(status) ? MxConsumed : MxCanceled);

    return status;
}

NTSTATUS
MxGetWorkspaceRequestor(PFLT_CALLBACK_DATA Data, PEPROCESS *Process)
{
    PEPROCESS process;

    *Process = NULL;
    if (KeGetCurrentIrql() != PASSIVE_LEVEL || KeAreAllApcsDisabled()) {
        return STATUS_INVALID_DEVICE_STATE;
    }
    if (Data->RequestorMode != UserMode || !FLT_IS_IRP_OPERATION(Data) ||
        FlagOn(Data->Flags, FLTFL_CALLBACK_DATA_GENERATED_IO) ||
        FlagOn(Data->Iopb->IrpFlags, IRP_PAGING_IO) ||
        Data->Thread != PsGetCurrentThread()) {
        return STATUS_ACCESS_DENIED;
    }
    process = FltGetRequestorProcess(Data);
    if (process == NULL || process != PsGetCurrentProcess() ||
        process != IoThreadToProcess(Data->Thread)) {
        return STATUS_ACCESS_DENIED;
    }
    if (FltIsIoCanceled(Data)) {
        return STATUS_CANCELLED;
    }
    *Process = process;
    return STATUS_SUCCESS;
}

static NTSTATUS
MxExchangeWorkspace(
    MX_WORKSPACE_PORT *Port,
    PFLT_CALLBACK_DATA Data,
    const UCHAR *Session,
    UCHAR Operation,
    const UCHAR *Body,
    ULONG BodyBytes,
    ULONG TimeoutMs,
    UCHAR *Reply,
    ULONG Capacity,
    MX_WORKSPACE_RESULT *Result
    )
{
    ULONGLONG deadline;
    ULONGLONG now;
    LARGE_INTEGER delay;
    PEPROCESS process = NULL;
    MX_CONNECTION *connection;
    NTSTATUS status;

    RtlZeroMemory(Result, sizeof(*Result));
    Result->OperationStatus = STATUS_UNSUCCESSFUL;
    if (BodyBytes > MX_WORKSPACE_MAX_BODY_BYTES || (BodyBytes != 0 && Body == NULL) ||
        (Capacity != 0 && Reply == NULL) || TimeoutMs == 0 || TimeoutMs > 60000) {
        return STATUS_INVALID_PARAMETER;
    }
    if (Data != NULL) {
        if (Operation == MX_RELEASE_CONTEXT) {
            return STATUS_INVALID_DEVICE_REQUEST;
        }
        status = MxGetWorkspaceRequestor(Data, &process);
        if (status != STATUS_SUCCESS) {
            return status;
        }
    } else {
        if (Operation != MX_RELEASE_CONTEXT) {
            return STATUS_INVALID_DEVICE_REQUEST;
        }
        if (KeGetCurrentIrql() != PASSIVE_LEVEL || KeAreAllApcsDisabled()) {
            return STATUS_INVALID_DEVICE_STATE;
        }
    }

    deadline = KeQueryInterruptTime() + (ULONGLONG)TimeoutMs * MX_TICKS_PER_MS;
    for (;;) {
        if (InterlockedCompareExchange(&Port->Stopping, 0, 0) != 0) {
            return STATUS_PORT_DISCONNECTED;
        }
        if (Data != NULL && FltIsIoCanceled(Data)) {
            return STATUS_CANCELLED;
        }
        now = KeQueryInterruptTime();
        if (now >= deadline) {
            return STATUS_IO_TIMEOUT;
        }
        connection = MxFindRegistration(Port, Session);
        if (connection != NULL) {
            if (InterlockedCompareExchange(&connection->RequestSent, 1, 0) == 0) {
                break;
            }
            ExReleaseRundownProtection(&connection->Rundown);
        }
        delay.QuadPart = -(LONGLONG)min(deadline - now, MX_TICKS_PER_MS);
        status = KeDelayExecutionThread(KernelMode, FALSE, &delay);
        if (status != STATUS_SUCCESS) {
            return status;
        }
    }

    status = (Data != NULL) ? MxCaptureRequestHandles(connection, Data->Thread, process)
                            : STATUS_SUCCESS;
    if (NT_SUCCESS(status)) {
        status = MxSendWorkspaceRequest(connection, Data, Operation, Body, BodyBytes,
                                        deadline, &Result->DeliveryAttempted);
    }
    if (status == STATUS_SUCCESS) {
        for (;;) {
            if (Data != NULL && FltIsIoCanceled(Data)) {
                status = STATUS_CANCELLED;
                break;
            }
            now = KeQueryInterruptTime();
            if (now >= deadline) {
                status = STATUS_IO_TIMEOUT;
                break;
            }
            status = MxConsumeWorkspaceReply(connection, Reply, Capacity, Result);
            if (status != STATUS_PENDING) {
                break;
            }
            delay.QuadPart = -(LONGLONG)min(deadline - now, MX_TICKS_PER_MS);
            status = KeDelayExecutionThread(KernelMode, FALSE, &delay);
            if (status != STATUS_SUCCESS) {
                break;
            }
        }
    }

    if (status != STATUS_SUCCESS) {
        MxCancelSlot(connection->Slot);
    }
    ExReleaseRundownProtection(&connection->Rundown);
    return status;
}

NTSTATUS
MxExchangeWorkspaceRequest(
    MX_WORKSPACE_PORT *Port,
    PFLT_CALLBACK_DATA Data,
    const UCHAR *Session,
    UCHAR Operation,
    const UCHAR *Body,
    ULONG BodyBytes,
    ULONG TimeoutMs,
    UCHAR *Reply,
    ULONG Capacity,
    MX_WORKSPACE_RESULT *Result
    )
{
    return MxExchangeWorkspace(Port, Data, Session, Operation, Body, BodyBytes,
                               TimeoutMs, Reply, Capacity, Result);
}

NTSTATUS
MxExchangeWorkspaceCleanup(
    MX_WORKSPACE_PORT *Port,
    const UCHAR *Session,
    ULONGLONG BrokerContext,
    ULONG TimeoutMs
    )
{
    MX_WORKSPACE_RESULT result;
    NTSTATUS status;

    if (BrokerContext == 0) {
        return STATUS_INVALID_PARAMETER;
    }
    status = MxExchangeWorkspace(Port, NULL, Session, MX_RELEASE_CONTEXT,
                                 (const UCHAR *)&BrokerContext, sizeof(BrokerContext),
                                 TimeoutMs, NULL, 0, &result);
    return (status == STATUS_SUCCESS) ? result.OperationStatus : status;
}

NTSTATUS
MxStartWorkspacePort(PFLT_FILTER Filter, PSID BrokerSid, MX_WORKSPACE_PORT **Port)
{
    static UNICODE_STRING name = RTL_CONSTANT_STRING(L"\\MexasafeWorkspaceV1");
    static UNICODE_STRING lifecycle = RTL_CONSTANT_STRING(L"\\MexasafeWorkspaceLifecycleV1");
    MX_WORKSPACE_PORT *control;
    SECURITY_DESCRIPTOR security;
    OBJECT_ATTRIBUTES attributes;
    ULONG sidLength;
    ULONG aclSize;
    PACL acl;
    NTSTATUS status;

    *Port = NULL;
    if (Filter == NULL || BrokerSid == NULL || !RtlValidSid(BrokerSid)) {
        return STATUS_INVALID_PARAMETER;
    }
    sidLength = RtlLengthSid(BrokerSid);
    control = ExAllocatePool2(POOL_FLAG_NON_PAGED, sizeof(*control) + sidLength, MX_TAG);
    if (control == NULL) {
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    control->Filter = Filter;
    control->BrokerSid = (PSID)(control + 1);
    RtlCopyMemory(control->BrokerSid, BrokerSid, sidLength);
    ExInitializePushLock(&control->Lock);
    InitializeListHead(&control->Connections);

    aclSize = (ULONG)sizeof(ACL) + (ULONG)FIELD_OFFSET(ACCESS_ALLOWED_ACE, SidStart) + sidLength;
    acl = ExAllocatePool2(POOL_FLAG_NON_PAGED, aclSize, MX_TAG);
    if (acl == NULL) {
        ExFreePoolWithTag(control, MX_TAG);
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    status = RtlCreateAcl(acl, aclSize, ACL_REVISION);
    if (NT_SUCCESS(status)) {
        status = RtlAddAccessAllowedAce(acl, ACL_REVISION, FLT_PORT_CONNECT, control->BrokerSid);
    }
    if (NT_SUCCESS(status)) {
        status = RtlCreateSecurityDescriptor(&security, SECURITY_DESCRIPTOR_REVISION);
    }
    if (NT_SUCCESS(status)) {
        status = RtlSetDaclSecurityDescriptor(&security, TRUE, acl, FALSE);
    }
    if (NT_SUCCESS(status)) {
        InitializeObjectAttributes(&attributes, &name, OBJ_KERNEL_HANDLE | OBJ_CASE_INSENSITIVE,
                                   NULL, &security);
        status = FltCreateCommunicationPort(Filter, &control->Server, &attributes,
                                            control, MxConnect, MxDisconnect, NULL,
                                            MX_MAX_CONNECTIONS);
    }
    if (NT_SUCCESS(status)) {
        InitializeObjectAttributes(&attributes, &lifecycle,
                                   OBJ_KERNEL_HANDLE | OBJ_CASE_INSENSITIVE, NULL, &security);
        status = FltCreateCommunicationPort(Filter, &control->Lifecycle, &attributes,
                                            control, MxLifecycleConnect, MxLifecycleDisconnect,
                                            MxLifecycleMessage, 1);
        if (!NT_SUCCESS(status)) {
            *Port = control;
            MxStopWorkspacePort(control);
        }
    }
    ExFreePoolWithTag(acl, MX_TAG);
    if (!NT_SUCCESS(status)) {
        if (*Port == NULL) {
            ExFreePoolWithTag(control, MX_TAG);
        }
        return status;
    }
    *Port = control;
    return STATUS_SUCCESS;
}

VOID
MxStopWorkspacePort(MX_WORKSPACE_PORT *Port)
{
    InterlockedExchange(&Port->Stopping, 1);
    if (Port->Lifecycle != NULL) {
        FltCloseCommunicationPort(Port->Lifecycle);
        Port->Lifecycle = NULL;
    }
    if (Port->Server != NULL) {
        FltCloseCommunicationPort(Port->Server);
        Port->Server = NULL;
    }
}

NTSTATUS
MxFreeWorkspacePort(MX_WORKSPACE_PORT *Port)
{
    if (Port->Server != NULL || Port->Lifecycle != NULL || !IsListEmpty(&Port->Connections)) {
        return STATUS_DEVICE_BUSY;
    }
    ExFreePoolWithTag(Port, MX_TAG);
    return STATUS_SUCCESS;
}
