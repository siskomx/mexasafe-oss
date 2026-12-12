/* WinFsp transport for the opt-in encrypted workspace pilot. */
#include <winfsp/winfsp.h>
#include <sddl.h>
#include <string.h>
#include "workspace_callback.h"

static struct {
    NTSTATUS (*FspNtStatusFromWin32)(DWORD);
    FSP_FILE_SYSTEM_OPERATION_CONTEXT *(*FspFileSystemGetOperationContext)(VOID);
    BOOLEAN (*FspFileSystemAddDirInfo)(FSP_FSCTL_DIR_INFO *, PVOID, ULONG, PULONG);
    NTSTATUS (*FspFileSystemOpCreate)(FSP_FILE_SYSTEM *, FSP_FSCTL_TRANSACT_REQ *, FSP_FSCTL_TRANSACT_RSP *);
    NTSTATUS (*FspFileSystemPreflight)(PWSTR, PWSTR);
    NTSTATUS (*FspFileSystemCreate)(PWSTR, const FSP_FSCTL_VOLUME_PARAMS *,
        const FSP_FILE_SYSTEM_INTERFACE *, FSP_FILE_SYSTEM **);
    VOID (*FspDebugLogSetHandle)(HANDLE);
    NTSTATUS (*FspFileSystemSetMountPointEx)(FSP_FILE_SYSTEM *, PWSTR, PSECURITY_DESCRIPTOR);
    NTSTATUS (*FspFileSystemStartDispatcher)(FSP_FILE_SYSTEM *, ULONG);
    VOID (*FspFileSystemDelete)(FSP_FILE_SYSTEM *);
    VOID (*FspFileSystemStopDispatcher)(FSP_FILE_SYSTEM *);
} winfsp;

BOOL mx_winfsp_bind_runtime(HMODULE module)
{
    // Rust serializes initialization and keeps this module loaded until service exit.
#define MX_BIND(api) do { \
        FARPROC pointer = GetProcAddress(module, #api); \
        if (!pointer) \
            return FALSE; \
        memcpy(&winfsp.api, &pointer, sizeof winfsp.api); \
    } while (0)
    MX_BIND(FspNtStatusFromWin32);
    MX_BIND(FspFileSystemGetOperationContext);
    MX_BIND(FspFileSystemAddDirInfo);
    MX_BIND(FspFileSystemOpCreate);
    MX_BIND(FspFileSystemPreflight);
    MX_BIND(FspFileSystemCreate);
    MX_BIND(FspDebugLogSetHandle);
    MX_BIND(FspFileSystemSetMountPointEx);
    MX_BIND(FspFileSystemStartDispatcher);
    MX_BIND(FspFileSystemDelete);
    MX_BIND(FspFileSystemStopDispatcher);
#undef MX_BIND
    return TRUE;
}

BOOL mx_winfsp_available(BOOL loopback)
{
    return NT_SUCCESS(winfsp.FspFileSystemPreflight(
        loopback ? L"" FSP_FSCTL_NET_DEVICE_NAME : L"" FSP_FSCTL_DISK_DEVICE_NAME, NULL));
}

typedef struct {
    FSP_FILE_SYSTEM *FileSystem;
    PSECURITY_DESCRIPTOR Security;
    PCWSTR VolumeDirectory;
    MX_CALL Call;
    PVOID State;
    volatile LONG Stopped;
} MX_MOUNT;

static NTSTATUS get_volume_info(FSP_FILE_SYSTEM *fs, FSP_FSCTL_VOLUME_INFO *info)
{
    MX_MOUNT *mount = fs->UserContext;
    ULARGE_INTEGER available, total;
    if (!mount->VolumeDirectory)
        return STATUS_INVALID_DEVICE_REQUEST;
    if (!GetDiskFreeSpaceExW(mount->VolumeDirectory, &available, &total, NULL))
        return winfsp.FspNtStatusFromWin32(GetLastError());
    *info = (FSP_FSCTL_VOLUME_INFO){0};
    info->TotalSize = total.QuadPart;
    info->FreeSize = available.QuadPart;
    info->VolumeLabelLength = sizeof L"Mexasafe" - sizeof(WCHAR);
    memcpy(info->VolumeLabel, L"Mexasafe", sizeof L"Mexasafe");
    return STATUS_SUCCESS;
}

static NTSTATUS call(FSP_FILE_SYSTEM *fs, MX_REQUEST *request, MX_RESULT *result)
{
    MX_MOUNT *mount = fs->UserContext;
    *result = (MX_RESULT){0};
    return mount->Call(mount->State, request, result, NULL, NULL);
}

static void origin(MX_REQUEST *request)
{
    FSP_FSCTL_TRANSACT_REQ *native = winfsp.FspFileSystemGetOperationContext()->Request;
    if (native->Kind == FspFsctlTransactCreateKind && native->Req.Create.UserMode)
    {
        request->Pid = FSP_FSCTL_TRANSACT_REQ_TOKEN_PID(native->Req.Create.AccessToken);
        request->Token = FSP_FSCTL_TRANSACT_REQ_TOKEN_HANDLE(native->Req.Create.AccessToken);
        request->Share = native->Req.Create.ShareAccess;
        if (native->Req.Create.NamedStream || native->Req.Create.Ea.Size ||
            native->Req.Create.SecurityDescriptor.Size)
            request->Token = NULL;
    }
    else if (native->Kind == FspFsctlTransactSetInformationKind &&
        (native->Req.SetInformation.FileInformationClass == 10 ||
            native->Req.SetInformation.FileInformationClass == 65))
    {
        UINT64 token = native->Req.SetInformation.Info.Rename.AccessToken;
        request->Pid = FSP_FSCTL_TRANSACT_REQ_TOKEN_PID(token);
        request->Token = FSP_FSCTL_TRANSACT_REQ_TOKEN_HANDLE(token);
        request->Handle = native->Req.SetInformation.UserContext2;
    }
}

static void info(FSP_FSCTL_FILE_INFO *value, const MX_RESULT *result)
{
    *value = (FSP_FSCTL_FILE_INFO){0};
    value->FileAttributes = result->Handle == 0 || result->Directory ? FILE_ATTRIBUTE_DIRECTORY : FILE_ATTRIBUTE_NORMAL;
    value->FileSize = result->Length;
    value->AllocationSize = (result->Length + 4095ULL) & ~4095ULL;
    value->IndexNumber = result->Id + 1ULL;
}

static NTSTATUS copy_security(FSP_FILE_SYSTEM *fs, PSECURITY_DESCRIPTOR security, SIZE_T *length)
{
    if (length)
    {
        MX_MOUNT *mount = fs->UserContext;
        SIZE_T needed = GetSecurityDescriptorLength(mount->Security);
        if (needed > *length)
        {
            *length = needed;
            return STATUS_BUFFER_OVERFLOW;
        }
        *length = needed;
        if (security)
            memcpy(security, mount->Security, needed);
    }
    return STATUS_SUCCESS;
}

static NTSTATUS security_by_name(FSP_FILE_SYSTEM *fs, PWSTR name, PUINT32 attributes,
    PSECURITY_DESCRIPTOR security, SIZE_T *length)
{
    MX_REQUEST request = {0};
    MX_RESULT result;
    request.Operation = MX_LOOKUP;
    request.Name = name;
    origin(&request);
    NTSTATUS status = call(fs, &request, &result);
    if (!NT_SUCCESS(status))
        return status;
    if (attributes)
        *attributes = result.Directory || !wcscmp(name, L"\\") ? FILE_ATTRIBUTE_DIRECTORY : FILE_ATTRIBUTE_NORMAL;
    return copy_security(fs, security, length);
}

static NTSTATUS open_file(FSP_FILE_SYSTEM *fs, PWSTR name, UINT32 options, UINT32 access,
    PVOID *context, FSP_FSCTL_FILE_INFO *file_info, BOOLEAN create)
{
    MX_REQUEST request = {0};
    MX_RESULT result;
    UINT64 revision_time = 0;
    request.Operation = MX_OPEN;
    request.Buffer = &revision_time;
    request.Length = sizeof revision_time;
    request.Name = name;
    request.Access = access;
    request.Options = (options & 0xFFFFFF) | ((create ? 2U : 1U) << 24);
    origin(&request);
    NTSTATUS status = call(fs, &request, &result);
    if (NT_SUCCESS(status))
    {
        FSP_FSCTL_TRANSACT_FULL_CONTEXT *full = (PVOID)context;
        full->UserContext = result.Id + 1ULL;
        full->UserContext2 = result.Handle;
        info(file_info, &result);
        file_info->LastWriteTime = revision_time;
    }
    return status;
}

static NTSTATUS open_existing(FSP_FILE_SYSTEM *fs, PWSTR name, UINT32 options, UINT32 access,
    PVOID *context, FSP_FSCTL_FILE_INFO *file_info)
{
    return open_file(fs, name, options, access, context, file_info, FALSE);
}

static NTSTATUS create(FSP_FILE_SYSTEM *fs, PWSTR name, UINT32 options, UINT32 access,
    UINT32 attributes, PSECURITY_DESCRIPTOR security, UINT64 allocation,
    PVOID *context, FSP_FSCTL_FILE_INFO *file_info)
{
    (void)attributes; (void)security; (void)allocation;
    return open_file(fs, name, options, access, context, file_info, TRUE);
}

static NTSTATUS with_file(FSP_FILE_SYSTEM *fs, PVOID context, MX_REQUEST *request,
    MX_RESULT *result, FSP_FSCTL_FILE_INFO *file_info)
{
    if (!context)
        return STATUS_ACCESS_DENIED;
    request->Handle = ((FSP_FSCTL_TRANSACT_FULL_CONTEXT *)context)->UserContext2;
    NTSTATUS status = call(fs, request, result);
    if (NT_SUCCESS(status) && file_info)
        info(file_info, result);
    return status;
}

static NTSTATUS stat_file(FSP_FILE_SYSTEM *fs, PVOID context, FSP_FSCTL_FILE_INFO *file_info)
{
    MX_REQUEST request = {MX_INSPECT};
    MX_RESULT result;
    UINT64 revision_time = 0;
    request.Buffer = &revision_time;
    request.Length = sizeof revision_time;
    NTSTATUS status = with_file(fs, context, &request, &result, file_info);
    if (NT_SUCCESS(status))
        file_info->LastWriteTime = revision_time;
    return status;
}

static NTSTATUS get_security(FSP_FILE_SYSTEM *fs, PVOID context,
    PSECURITY_DESCRIPTOR security, SIZE_T *length)
{
    MX_REQUEST request = {MX_GET_SECURITY};
    MX_RESULT result;
    NTSTATUS status = with_file(fs, context, &request, &result, NULL);
    return NT_SUCCESS(status) ? copy_security(fs, security, length) : status;
}

static NTSTATUS keep_security(FSP_FILE_SYSTEM *fs, PVOID context,
    SECURITY_INFORMATION information, PSECURITY_DESCRIPTOR security)
{
    MX_MOUNT *mount = fs->UserContext;
    if (!mx_preserves_security(mount->Security, information, security))
        return STATUS_ACCESS_DENIED;
    MX_REQUEST request = {MX_KEEP_METADATA};
    MX_RESULT result;
    return with_file(fs, context, &request, &result, NULL);
}

static NTSTATUS keep_basic_info(FSP_FILE_SYSTEM *fs, PVOID context, UINT32 attributes,
    UINT64 created, UINT64 accessed, UINT64 written, UINT64 changed, FSP_FSCTL_FILE_INFO *file_info)
{
    /* This workspace exposes an explicit last-write time and fixed attributes. */
    if ((attributes && attributes != FILE_ATTRIBUTE_NORMAL && attributes != INVALID_FILE_ATTRIBUTES) ||
        created || accessed || changed) {
        MX_REQUEST rejected = {MX_SET_BASIC_INFO};
        MX_RESULT result;
        /* Report the unsupported operation without passing timestamp or attribute values. */
        (void)with_file(fs, context, &rejected, &result, NULL);
        return STATUS_NOT_SUPPORTED;
    }
    if (!written)
        return stat_file(fs, context, file_info);
    MX_REQUEST request = {MX_SET_BASIC_INFO};
    MX_RESULT result;
    UINT64 revision_time = 0;
    request.Offset = written;
    request.Buffer = &revision_time;
    request.Length = sizeof revision_time;
    NTSTATUS status = with_file(fs, context, &request, &result, file_info);
    if (NT_SUCCESS(status))
        file_info->LastWriteTime = revision_time;
    return status;
}

static NTSTATUS read(FSP_FILE_SYSTEM *fs, PVOID context, PVOID buffer, UINT64 offset,
    ULONG length, PULONG transferred)
{
    MX_REQUEST request = {MX_READ};
    MX_RESULT result;
    request.Offset = offset;
    request.Length = length;
    request.Buffer = buffer;
    NTSTATUS status = with_file(fs, context, &request, &result, NULL);
    if (NT_SUCCESS(status))
    {
        *transferred = result.Transferred;
        if (!*transferred && length)
            status = STATUS_END_OF_FILE;
    }
    return status;
}

static NTSTATUS write(FSP_FILE_SYSTEM *fs, PVOID context, PVOID buffer, UINT64 offset,
    ULONG length, BOOLEAN append, BOOLEAN constrained, PULONG transferred,
    FSP_FSCTL_FILE_INFO *file_info)
{
    MX_REQUEST request = {MX_WRITE};
    MX_RESULT result;
    request.Offset = append ? UINT64_MAX : offset;
    request.Length = length;
    request.Options = constrained;
    request.Buffer = buffer;
    NTSTATUS status = with_file(fs, context, &request, &result, file_info);
    if (NT_SUCCESS(status))
        *transferred = result.Transferred;
    return status;
}

static NTSTATUS resize(FSP_FILE_SYSTEM *fs, PVOID context, UINT64 size,
    BOOLEAN allocation, FSP_FSCTL_FILE_INFO *file_info)
{
    MX_REQUEST request = {MX_RESIZE};
    MX_RESULT result;
    request.Offset = size;
    request.Options = allocation;
    return with_file(fs, context, &request, &result, file_info);
}

static NTSTATUS overwrite(FSP_FILE_SYSTEM *fs, PVOID context, UINT32 attributes,
    BOOLEAN supersede, UINT64 allocation, FSP_FSCTL_FILE_INFO *file_info)
{
    (void)attributes; (void)allocation;
    return supersede ? STATUS_NOT_SUPPORTED : resize(fs, context, 0, FALSE, file_info);
}

static NTSTATUS flush(FSP_FILE_SYSTEM *fs, PVOID context, FSP_FSCTL_FILE_INFO *file_info)
{
    MX_REQUEST request = {MX_FLUSH};
    MX_RESULT result;
    return with_file(fs, context, &request, &result, file_info);
}

static NTSTATUS rename_file(FSP_FILE_SYSTEM *fs, PVOID context, PWSTR old_name,
    PWSTR new_name, BOOLEAN replace)
{
    MX_REQUEST request = {MX_RENAME};
    MX_RESULT result;
    (void)old_name;
    request.Name = new_name;
    request.Options = replace ? MX_RENAME_REPLACE : 0;
    FSP_FSCTL_TRANSACT_REQ *native = winfsp.FspFileSystemGetOperationContext()->Request;
    /* FileRenameInformationEx passes the original flags in the signed runtime's context. */
    if (replace && native->Kind == FspFsctlTransactSetInformationKind &&
        native->Req.SetInformation.FileInformationClass == 65 &&
        (native->Req.SetInformation.Info.RenameEx.Flags & 0x3) == 0x3)
        request.Options |= MX_RENAME_RETAIN_DESTINATION;
    origin(&request);
    return with_file(fs, context, &request, &result, NULL);
}

static NTSTATUS delete_file(FSP_FILE_SYSTEM *fs, PVOID context, PWSTR name, BOOLEAN remove)
{
    MX_REQUEST request = {MX_DELETE};
    MX_RESULT result;
    (void)name;
    request.Options = remove ? 1 : 0;
    FSP_FSCTL_TRANSACT_REQ *native = winfsp.FspFileSystemGetOperationContext()->Request;
    /* POSIX unlink is independent of rename and requires distinct cleanup semantics. */
    if (remove && native->Kind == FspFsctlTransactSetInformationKind &&
        native->Req.SetInformation.FileInformationClass == 64 &&
        (native->Req.SetInformation.Info.DispositionEx.Flags & 0x2))
        request.Options |= MX_DELETE_POSIX;
    return with_file(fs, context, &request, &result, NULL);
}

static void close_file(FSP_FILE_SYSTEM *fs, PVOID context)
{
    MX_REQUEST request = {MX_CLOSE};
    MX_RESULT result;
    with_file(fs, context, &request, &result, NULL);
}

static void cleanup_file(FSP_FILE_SYSTEM *fs, PVOID context, PWSTR name, ULONG flags)
{
    MX_REQUEST request = {MX_CLEANUP};
    MX_RESULT result;
    (void)name;
    /* Cleanup releases sharing. Paging I/O can still use the context until Close. */
    request.Options = (flags & FspCleanupDelete) ? MX_CLEANUP_UNLINK : 0;
    with_file(fs, context, &request, &result, NULL);
}

static NTSTATUS read_directory(FSP_FILE_SYSTEM *fs, PVOID context, PWSTR pattern,
    PWSTR marker, PVOID buffer, ULONG length, PULONG transferred)
{
    MX_DIRECTORY_ENTRY entries[MX_DIRECTORY_PAGE_ENTRIES] = {0};
    MX_REQUEST request = {MX_LIST};
    MX_RESULT result;
    (void)pattern;
    request.Buffer = entries;
    request.Length = _countof(entries);
    for (;;)
    {
        NTSTATUS status = with_file(fs, context, &request, &result, NULL);
        if (!NT_SUCCESS(status))
            return status;
        if (result.Transferred > _countof(entries))
            return STATUS_INVALID_PARAMETER;
        for (UINT32 i = 0; i < result.Transferred; ++i)
        {
            if (marker)
            {
                if (CompareStringOrdinal(marker, -1, entries[i].Name, -1, TRUE) == CSTR_EQUAL)
                    marker = NULL;
                continue;
            }
            union {
                FSP_FSCTL_DIR_INFO entry;
                BYTE bytes[FIELD_OFFSET(FSP_FSCTL_DIR_INFO, FileNameBuf) + sizeof entries[0].Name];
            } item = {0};
            MX_RESULT metadata = {.Handle = 1, .Id = entries[i].Id, .Directory = entries[i].Directory};
            size_t name_bytes = wcslen(entries[i].Name) * sizeof(WCHAR);
            item.entry.Size = (UINT16)(FIELD_OFFSET(FSP_FSCTL_DIR_INFO, FileNameBuf) + name_bytes);
            info(&item.entry.FileInfo, &metadata);
            item.entry.FileInfo.FileSize = entries[i].Length;
            item.entry.FileInfo.LastWriteTime = entries[i].RevisionTime;
            item.entry.FileInfo.AllocationSize = (entries[i].Length + 4095ULL) & ~4095ULL;
            memcpy(item.entry.FileNameBuf, entries[i].Name, name_bytes);
            if (!winfsp.FspFileSystemAddDirInfo(&item.entry, buffer, length, transferred))
                return STATUS_SUCCESS;
        }
        if (result.Transferred < _countof(entries))
            break;
        request.Offset += result.Transferred;
    }
    winfsp.FspFileSystemAddDirInfo(NULL, buffer, length, transferred);
    return STATUS_SUCCESS;
}

static NTSTATUS uncached_create(FSP_FILE_SYSTEM *fs, FSP_FSCTL_TRANSACT_REQ *request,
    FSP_FSCTL_TRANSACT_RSP *response)
{
    NTSTATUS status = winfsp.FspFileSystemOpCreate(fs, request, response);
    if (status == STATUS_SUCCESS && response->IoStatus.Status == STATUS_SUCCESS)
        response->Rsp.Create.Opened.DisableCache = 1;
    return status;
}

static void dispatcher_stopped(FSP_FILE_SYSTEM *fs, BOOLEAN normally)
{
    MX_MOUNT *mount = fs->UserContext;
    (void)normally;
    InterlockedExchange(&mount->Stopped, 1);
}

BOOL mx_winfsp_alive(MX_MOUNT *mount)
{
    return InterlockedCompareExchange(&mount->Stopped, 0, 0) == 0;
}

NTSTATUS mx_winfsp_start(PCWSTR path, PCWSTR prefix, PCWSTR sddl, PCWSTR mount_sddl, PCWSTR volume_directory,
    UINT32 volume_serial, MX_CALL callback, PVOID state, BOOL debug, MX_MOUNT **out, UINT32 *stage)
{
    static const FSP_FILE_SYSTEM_INTERFACE operations = {
        .GetVolumeInfo = get_volume_info,
        .GetSecurityByName = security_by_name, .Create = create, .Open = open_existing,
        .Overwrite = overwrite, .Cleanup = cleanup_file, .Close = close_file,
        .Read = read, .Write = write,
        .Flush = flush, .GetFileInfo = stat_file, .SetBasicInfo = keep_basic_info, .SetFileSize = resize,
        .GetSecurity = get_security, .SetSecurity = keep_security,
        .Rename = rename_file, .SetDelete = delete_file, .ReadDirectory = read_directory,
        .DispatcherStopped = dispatcher_stopped,
    };
    FSP_FSCTL_VOLUME_PARAMS params = {0};
    PSECURITY_DESCRIPTOR mount_security = NULL;
    // ADR 0776: report the WinFsp operation that returned the startup status.
    *stage = 0;
    MX_MOUNT *mount = HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof *mount);
    if (!mount)
        return STATUS_INSUFFICIENT_RESOURCES;
    NTSTATUS status = STATUS_INVALID_PARAMETER;
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl, SDDL_REVISION_1,
        &mount->Security, NULL))
        goto failed;
    if (mount_sddl && !ConvertStringSecurityDescriptorToSecurityDescriptorW(mount_sddl,
        SDDL_REVISION_1, &mount_security, NULL))
        goto failed;
    mount->Call = callback;
    mount->State = state;
    mount->VolumeDirectory = volume_directory;
    params.Version = sizeof params;
    params.SectorSize = 512;
    params.SectorsPerAllocationUnit = 8;
    params.MaxComponentLength = 255;
    params.VolumeSerialNumber = volume_serial;
    params.CasePreservedNames = 1;
    params.UnicodeOnDisk = 1;
    params.PersistentAcls = 1;
    params.UmFileContextIsFullContext = 1;
    params.SupportsPosixUnlinkRename = 1;
    /* The broker must see the disposition before Cleanup can unlink a stream. */
    params.PostDispositionWhenNecessaryOnly = 0;
    wcscpy_s(params.FileSystemName, _countof(params.FileSystemName), L"Mexasafe");
    if (prefix && wcscpy_s(params.Prefix, _countof(params.Prefix), prefix))
        goto failed;
    *stage = 1;
    status = winfsp.FspFileSystemCreate(prefix ? L"" FSP_FSCTL_NET_DEVICE_NAME :
        L"" FSP_FSCTL_DISK_DEVICE_NAME, &params, &operations,
        &mount->FileSystem);
    if (!NT_SUCCESS(status))
        goto failed;
    mount->FileSystem->UserContext = mount;
    if (debug)
    {
        winfsp.FspDebugLogSetHandle(GetStdHandle(STD_ERROR_HANDLE));
        FspFileSystemSetDebugLog(mount->FileSystem, (UINT32)-1);
    }
    FspFileSystemSetOperation(mount->FileSystem, FspFsctlTransactCreateKind, uncached_create);
    if (path)
    {
        *stage = 2;
        status = winfsp.FspFileSystemSetMountPointEx(mount->FileSystem, (PWSTR)path, mount_security);
        if (!NT_SUCCESS(status))
            goto failed;
    }
    *stage = 3;
    status = winfsp.FspFileSystemStartDispatcher(mount->FileSystem, 0);
    if (!NT_SUCCESS(status))
        goto failed;
    if (mount_security)
        LocalFree(mount_security);
    *out = mount;
    return STATUS_SUCCESS;
failed:
    if (mount_security)
        LocalFree(mount_security);
    if (mount->FileSystem)
        winfsp.FspFileSystemDelete(mount->FileSystem);
    if (mount->Security)
        LocalFree(mount->Security);
    HeapFree(GetProcessHeap(), 0, mount);
    return status;
}

void mx_winfsp_stop(MX_MOUNT *mount)
{
    winfsp.FspFileSystemStopDispatcher(mount->FileSystem);
    winfsp.FspFileSystemDelete(mount->FileSystem);
    LocalFree(mount->Security);
    HeapFree(GetProcessHeap(), 0, mount);
}
