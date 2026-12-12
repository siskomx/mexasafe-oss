#include "workspace_driver.h"

static PFLT_FILTER MxFilter;
static MX_WORKSPACE_PORT *MxPort;
static EX_RUNDOWN_REF MxAdmissionRundown;

enum {
    MxAdmissionIdle = 0,
    MxAdmissionPreparing,
    MxAdmissionPending,
    MxAdmissionInspecting,
    MxAdmissionConsumed
};

static struct {
    volatile LONG State;
    PFLT_VOLUME volatile Volume;
    UCHAR Session[MX_WORKSPACE_ID_BYTES];
    ULONG TimeoutMs;
} MxAdmission;

DRIVER_INITIALIZE DriverEntry;

static NTSTATUS
MxCheckInstallationKey(_In_ HANDLE Key)
{
    ULONG buffer[128];
    PSECURITY_DESCRIPTOR descriptor = (PSECURITY_DESCRIPTOR)buffer;
    ULONG bytes;
    PSID owner;
    PACL acl;
    BOOLEAN present;
    BOOLEAN defaulted;
    NTSTATUS status;
    ULONG index;

    status = ZwQuerySecurityObject(Key, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                                   descriptor, sizeof(buffer), &bytes);
    if (!NT_SUCCESS(status)) {
        return status;
    }
    status = RtlGetOwnerSecurityDescriptor(descriptor, &owner, &defaulted);
    if (!NT_SUCCESS(status) || owner == NULL ||
        !RtlEqualSid(owner, SeExports->SeAliasAdminsSid)) {
        return STATUS_ACCESS_DENIED;
    }
    status = RtlGetDaclSecurityDescriptor(descriptor, &present, &acl, &defaulted);
    if (!NT_SUCCESS(status) || !present || acl == NULL ||
        !FlagOn(((PISECURITY_DESCRIPTOR_RELATIVE)descriptor)->Control, SE_DACL_PROTECTED)) {
        return STATUS_ACCESS_DENIED;
    }
    for (index = 0; index < acl->AceCount; ++index) {
        PVOID entry;
        PACCESS_ALLOWED_ACE ace;
        PSID sid;

        status = RtlGetAce(acl, index, &entry);
        if (!NT_SUCCESS(status)) {
            return status;
        }
        ace = (PACCESS_ALLOWED_ACE)entry;
        if (ace->Header.AceType != ACCESS_ALLOWED_ACE_TYPE || ace->Header.AceFlags != 0) {
            return STATUS_ACCESS_DENIED;
        }
        sid = (PSID)&ace->SidStart;
        if (!RtlEqualSid(sid, SeExports->SeAliasAdminsSid) &&
            !RtlEqualSid(sid, SeExports->SeLocalSystemSid) &&
            (ace->Mask & ~KEY_READ) != 0) {
            return STATUS_ACCESS_DENIED;
        }
    }
    return STATUS_SUCCESS;
}

static NTSTATUS
MxReadBrokerSid(_Out_writes_bytes_(SECURITY_MAX_SID_SIZE) UCHAR *Buffer)
{
    UNICODE_STRING path = RTL_CONSTANT_STRING(L"\\Registry\\Machine\\SOFTWARE\\Mexasafe");
    UNICODE_STRING name = RTL_CONSTANT_STRING(L"WorkspaceBrokerSid");
    OBJECT_ATTRIBUTES attributes;
    HANDLE key;
    struct {
        KEY_VALUE_PARTIAL_INFORMATION Value;
        UCHAR Tail[SECURITY_MAX_SID_SIZE];
    } data;
    const ULONG headerBytes = FIELD_OFFSET(KEY_VALUE_PARTIAL_INFORMATION, Data);
    ULONG bytes;
    PSID sid;
    NTSTATUS status;

    InitializeObjectAttributes(&attributes, &path,
                               OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE | OBJ_DONT_REPARSE,
                               NULL, NULL);
    status = ZwOpenKey(&key, KEY_QUERY_VALUE | KEY_WOW64_64KEY | READ_CONTROL, &attributes);
    if (!NT_SUCCESS(status)) {
        return status;
    }
    status = MxCheckInstallationKey(key);
    if (NT_SUCCESS(status)) {
        status = ZwQueryValueKey(key, &name, KeyValuePartialInformation, &data,
                                 sizeof(data), &bytes);
    }
    ZwClose(key);
    if (!NT_SUCCESS(status)) {
        return status;
    }

    if (bytes < headerBytes || data.Value.Type != REG_BINARY ||
        data.Value.DataLength < FIELD_OFFSET(SID, SubAuthority) ||
        data.Value.DataLength > SECURITY_MAX_SID_SIZE ||
        data.Value.DataLength != bytes - headerBytes ||
        data.Value.DataLength != RtlLengthRequiredSid(((SID *)data.Value.Data)->SubAuthorityCount)) {
        return STATUS_INVALID_SID;
    }
    sid = (PSID)data.Value.Data;
    if (!RtlValidSid(sid) || RtlEqualSid(sid, SeExports->SeLocalSystemSid) ||
        RtlEqualSid(sid, SeExports->SeLocalServiceSid) ||
        RtlEqualSid(sid, SeExports->SeNetworkServiceSid) ||
        RtlEqualSid(sid, SeExports->SeAliasAdminsSid)) {
        return STATUS_INVALID_SID;
    }
    RtlCopyMemory(Buffer, sid, data.Value.DataLength);
    return STATUS_SUCCESS;
}

static NTSTATUS
MxInstanceSetup(
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _In_ FLT_INSTANCE_SETUP_FLAGS Flags,
    _In_ DEVICE_TYPE VolumeDeviceType,
    _In_ FLT_FILESYSTEM_TYPE VolumeFilesystemType
    )
{
    NTSTATUS status;

    if (!FlagOn(Flags, FLTFL_INSTANCE_SETUP_MANUAL_ATTACHMENT) ||
        FlagOn(Flags, FLTFL_INSTANCE_SETUP_DETACHED_VOLUME) ||
        VolumeDeviceType != FILE_DEVICE_DISK_FILE_SYSTEM || VolumeFilesystemType != FLT_FSTYPE_NTFS ||
        InterlockedCompareExchangePointer((PVOID volatile *)&MxAdmission.Volume, NULL, NULL) !=
            FltObjects->Volume ||
        InterlockedCompareExchange(&MxAdmission.State, MxAdmissionInspecting,
                                   MxAdmissionPending) != MxAdmissionPending) {
        return STATUS_FLT_DO_NOT_ATTACH;
    }
    if (FltObjects->Volume != MxAdmission.Volume) {
        InterlockedExchange(&MxAdmission.State, MxAdmissionPending);
        return STATUS_FLT_DO_NOT_ATTACH;
    }
    status = MxPublishWorkspaceInstance(FltObjects->Filter, FltObjects->Instance, MxPort,
                                        MxAdmission.Session, MxAdmission.TimeoutMs);
    InterlockedExchange(&MxAdmission.State, MxAdmissionConsumed);
    return status;
}

NTSTATUS
MxAttachWorkspaceVolume(
    PFLT_VOLUME Volume,
    const UCHAR *Session,
    ULONG TimeoutMs,
    PFLT_INSTANCE *Instance
    )
{
    const UCHAR zero[MX_WORKSPACE_ID_BYTES] = {0};
    LARGE_INTEGER delay;
    LONG state;
    NTSTATUS status;

    *Instance = NULL;
    if (Volume == NULL || TimeoutMs == 0 || TimeoutMs > 60000 ||
        RtlCompareMemory(Session, zero, sizeof(zero)) == sizeof(zero)) {
        return STATUS_INVALID_PARAMETER;
    }
    if (!ExAcquireRundownProtection(&MxAdmissionRundown)) {
        return STATUS_FLT_DELETING_OBJECT;
    }
    if (InterlockedCompareExchange(&MxAdmission.State, MxAdmissionPreparing,
                                   MxAdmissionIdle) != MxAdmissionIdle) {
        ExReleaseRundownProtection(&MxAdmissionRundown);
        return STATUS_DEVICE_BUSY;
    }
    MxAdmission.TimeoutMs = TimeoutMs;
    RtlCopyMemory(MxAdmission.Session, Session, sizeof(MxAdmission.Session));
    InterlockedExchangePointer((PVOID volatile *)&MxAdmission.Volume, Volume);
    InterlockedExchange(&MxAdmission.State, MxAdmissionPending);

    status = FltAttachVolume(MxFilter, Volume, NULL, Instance);

    /* Close the handoff only after any inspector has stopped using it. */
    delay.QuadPart = -10000;
    for (;;) {
        state = InterlockedCompareExchange(&MxAdmission.State, MxAdmissionPreparing,
                                           MxAdmissionPending);
        if (state == MxAdmissionPending || state == MxAdmissionConsumed) {
            break;
        }
        KeDelayExecutionThread(KernelMode, FALSE, &delay);
    }
    InterlockedExchangePointer((PVOID volatile *)&MxAdmission.Volume, NULL);
    RtlZeroMemory(MxAdmission.Session, sizeof(MxAdmission.Session));
    InterlockedExchange(&MxAdmission.State, MxAdmissionIdle);
    ExReleaseRundownProtection(&MxAdmissionRundown);
    return status;
}

NTSTATUS
MxDetachWorkspaceVolume(PFLT_VOLUME Volume, const UCHAR *Session)
{
    PFLT_INSTANCE instance;
    PFLT_CONTEXT context;
    MX_WORKSPACE_IO *workspace;
    NTSTATUS status;

    if (!ExAcquireRundownProtection(&MxAdmissionRundown)) {
        return STATUS_FLT_DELETING_OBJECT;
    }
    status = FltGetVolumeInstanceFromName(MxFilter, Volume, NULL, &instance);
    if (!NT_SUCCESS(status)) {
        goto Release;
    }
    status = FltGetInstanceContext(instance, &context);
    if (NT_SUCCESS(status)) {
        workspace = (MX_WORKSPACE_IO *)context;
        if (RtlCompareMemory(workspace->Session, Session, MX_WORKSPACE_ID_BYTES) ==
            MX_WORKSPACE_ID_BYTES) {
            MxFenceWorkspace(workspace);
            InterlockedExchange(&workspace->Detaching, 1);
        } else {
            status = STATUS_ACCESS_DENIED;
        }
        FltReleaseContext(context);
    }
    /* FltDetachVolume may wait for instance rundown. */
    FltObjectDereference(instance);
    if (status == STATUS_SUCCESS) {
        status = FltDetachVolume(MxFilter, Volume, NULL);
    }

Release:
    ExReleaseRundownProtection(&MxAdmissionRundown);
    return status;
}

static NTSTATUS
MxInstanceQueryTeardown(
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _In_ FLT_INSTANCE_QUERY_TEARDOWN_FLAGS Flags
    )
{
    PFLT_CONTEXT context;
    MX_WORKSPACE_IO *workspace;
    NTSTATUS status = STATUS_FLT_DO_NOT_DETACH;

    UNREFERENCED_PARAMETER(Flags);
    if (NT_SUCCESS(FltGetInstanceContext(FltObjects->Instance, &context))) {
        workspace = (MX_WORKSPACE_IO *)context;
        if (InterlockedCompareExchange(&workspace->Detaching, 0, 0) != 0) {
            status = STATUS_SUCCESS;
        }
        FltReleaseContext(context);
    }
    return status;
}

static VOID
MxInstanceTeardownStart(
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _In_ FLT_INSTANCE_TEARDOWN_FLAGS Flags
    )
{
    PFLT_CONTEXT context;

    UNREFERENCED_PARAMETER(Flags);
    if (NT_SUCCESS(FltGetInstanceContext(FltObjects->Instance, &context))) {
        MxFenceWorkspace((MX_WORKSPACE_IO *)context);
        FltReleaseContext(context);
    }
}

static VOID
MxTearDownDriver(VOID)
{
    if (MxPort != NULL) {
        MxStopWorkspacePort(MxPort);
    }
    ExWaitForRundownProtectionRelease(&MxAdmissionRundown);
    FltUnregisterFilter(MxFilter);
    if (MxPort != NULL) {
        NTSTATUS status = MxFreeWorkspacePort(MxPort);
        NT_ASSERT(NT_SUCCESS(status));
        UNREFERENCED_PARAMETER(status);
        MxPort = NULL;
    }
    MxFilter = NULL;
}

static NTSTATUS
MxUnload(_In_ FLT_FILTER_UNLOAD_FLAGS Flags)
{
    UNREFERENCED_PARAMETER(Flags);
    MxTearDownDriver();
    return STATUS_SUCCESS;
}

static const FLT_REGISTRATION MxRegistration = {
    .Size = sizeof(FLT_REGISTRATION),
    .Version = FLT_REGISTRATION_VERSION,
    .ContextRegistration = MxWorkspaceContexts,
    .OperationRegistration = MxWorkspaceDataOperations,
    .FilterUnloadCallback = MxUnload,
    .InstanceSetupCallback = MxInstanceSetup,
    .InstanceQueryTeardownCallback = MxInstanceQueryTeardown,
    .InstanceTeardownStartCallback = MxInstanceTeardownStart
};

NTSTATUS
DriverEntry(PDRIVER_OBJECT DriverObject, PUNICODE_STRING RegistryPath)
{
    ULONG sid[(SECURITY_MAX_SID_SIZE + sizeof(ULONG) - 1) / sizeof(ULONG)];
    RTL_OSVERSIONINFOW version = { .dwOSVersionInfoSize = sizeof(version) };
    NTSTATUS status;

    UNREFERENCED_PARAMETER(RegistryPath);
    status = RtlGetVersion(&version);
    if (!NT_SUCCESS(status)) {
        return status;
    }
    if (version.dwMajorVersion != 10 || version.dwBuildNumber < 26100) {
        return STATUS_NOT_SUPPORTED;
    }
    ExInitializeRundownProtection(&MxAdmissionRundown);
    status = MxReadBrokerSid((UCHAR *)sid);
    if (!NT_SUCCESS(status)) {
        return status;
    }
    status = FltRegisterFilter(DriverObject, &MxRegistration, &MxFilter);
    if (!NT_SUCCESS(status)) {
        return status;
    }
    status = MxStartWorkspacePort(MxFilter, sid, &MxPort);
    if (NT_SUCCESS(status)) {
        status = FltStartFiltering(MxFilter);
    }
    if (!NT_SUCCESS(status)) {
        MxTearDownDriver();
    }
    return status;
}
