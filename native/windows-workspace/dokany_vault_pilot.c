/* Dokany transport for the opt-in encrypted workspace test. */
#include <dokan/dokan.h>
#include <sddl.h>
#include "workspace_callback.h"

#if DOKAN_VERSION != 231
#error The Dokany pilot requires the 2.3.1 SDK.
#endif

#define MX_ROOT UINT64_MAX
#define NT_SUCCESS(status) ((NTSTATUS)(status) >= 0)
#define MX_READY_PROBE L"\\.mexasafe-mount-ready"

typedef struct {
    VOID (__stdcall *DokanInit)(VOID);
    ULONG (__stdcall *DokanVersion)(VOID);
    ULONG (__stdcall *DokanDriverVersion)(VOID);
    HANDLE (__stdcall *DokanOpenRequestorToken)(PDOKAN_FILE_INFO);
    BOOL (__stdcall *DokanResetTimeout)(ULONG, PDOKAN_FILE_INFO);
    int (__stdcall *DokanCreateFileSystem)(PDOKAN_OPTIONS, PDOKAN_OPERATIONS, DOKAN_HANDLE *);
    BOOL (__stdcall *DokanIsFileSystemRunning)(DOKAN_HANDLE);
    VOID (__stdcall *DokanCloseHandle)(DOKAN_HANDLE);
} MX_DOKANY_RUNTIME;
static MX_DOKANY_RUNTIME dokany;

int mx_dokany_bind_runtime(HMODULE module)
{
    // Rust serializes binding and retains the verified DLL for the process lifetime.
    MX_DOKANY_RUNTIME runtime = {0};
#define MX_BIND(api) do { \
        FARPROC pointer = GetProcAddress(module, #api); \
        if (!pointer) \
            return FALSE; \
        memcpy(&runtime.api, &pointer, sizeof runtime.api); \
    } while (0)
    MX_BIND(DokanVersion);
    if (runtime.DokanVersion() != DOKAN_VERSION)
        return -1;
    MX_BIND(DokanDriverVersion);
    MX_BIND(DokanOpenRequestorToken);
    MX_BIND(DokanResetTimeout);
    MX_BIND(DokanCreateFileSystem);
    MX_BIND(DokanIsFileSystemRunning);
    MX_BIND(DokanCloseHandle);
    MX_BIND(DokanInit);
#undef MX_BIND
    dokany = runtime;
    return TRUE;
}

typedef struct {
    DOKAN_OPTIONS Options;
    DOKAN_OPERATIONS Operations;
    DOKAN_HANDLE Instance;
    PWSTR Path;
    PSECURITY_DESCRIPTOR Security;
    DWORD VolumeSerial;
    LONG ReadyObserved;
    MX_CALL Call;
    PVOID State;
} MX_DOKANY;

static MX_DOKANY *mount_state(PDOKAN_FILE_INFO file)
{
    return (MX_DOKANY *)(ULONG_PTR)file->DokanOptions->GlobalContext;
}

typedef struct {
    PDOKAN_FILE_INFO File;
    ULONGLONG LastProgress;
} MX_REQUEST_PROGRESS;

static BOOL request_progress(PVOID context)
{
    MX_REQUEST_PROGRESS *progress = context;
    ULONGLONG now = GetTickCount64();
    if (now - progress->LastProgress < 5000)
        return TRUE;
    /* Renew only when the broker reaches a live chunk check, not on a timer. */
    if (!dokany.DokanResetTimeout(15000, progress->File))
        return FALSE;
    progress->LastProgress = now;
    return TRUE;
}

static NTSTATUS call(PDOKAN_FILE_INFO file, MX_REQUEST *request, MX_RESULT *result)
{
    MX_DOKANY *mount = mount_state(file);
    *result = (MX_RESULT){0};
    request->Pid = file->ProcessId;
    request->Handle = file->Context == MX_ROOT ? 0 : file->Context;
    MX_REQUEST_PROGRESS progress = {file, GetTickCount64()};
    return mount->Call(mount->State, request, result, request_progress, &progress);
}

static NTSTATUS with_file(PDOKAN_FILE_INFO file, MX_REQUEST *request, MX_RESULT *result)
{
    if (!file->Context || file->Context == MX_ROOT)
        return STATUS_ACCESS_DENIED;
    return call(file, request, result);
}

static NTSTATUS DOKAN_CALLBACK open_file(LPCWSTR name, PDOKAN_IO_SECURITY_CONTEXT security,
    ACCESS_MASK access, ULONG attributes, ULONG share, ULONG disposition, ULONG options,
    PDOKAN_FILE_INFO file)
{
    MX_REQUEST request = {MX_OPEN};
    MX_RESULT result;
    BOOL root = !wcscmp(name, L"\\");
    (void)attributes;
    MX_DOKANY *mount = mount_state(file);
    if (file->ProcessId == GetCurrentProcessId() && !wcscmp(name, MX_READY_PROBE) &&
        !InterlockedCompareExchange(&mount->ReadyObserved, 0, 0)) {
        InterlockedExchange(&mount->ReadyObserved, 1);
        return STATUS_ACCESS_DENIED;
    }
    if (security && security->AccessState.SecurityDescriptor)
        return STATUS_ACCESS_DENIED;
    if (root && ((disposition != FILE_OPEN && disposition != FILE_OPEN_IF) ||
        (options & (FILE_NON_DIRECTORY_FILE | FILE_DELETE_ON_CLOSE))))
        return STATUS_ACCESS_DENIED;
    HANDLE token = dokany.DokanOpenRequestorToken(file);
    if (!token || token == INVALID_HANDLE_VALUE)
        return STATUS_ACCESS_DENIED;
    request.Token = token;
    request.Name = name;
    request.Access = access;
    request.Share = share;
    request.Options = (options & 0xFFFFFF) | ((disposition & 0xFF) << 24);
    NTSTATUS status = call(file, &request, &result);
    CloseHandle(token);
    if (!NT_SUCCESS(status))
        return status;
    if (!root && !result.Handle)
        return STATUS_ACCESS_DENIED;
    file->IsDirectory = (UCHAR)(root || result.Directory);
    file->Context = root ? MX_ROOT : result.Handle;
    if ((disposition == FILE_OPEN_IF || disposition == FILE_OVERWRITE_IF) && !result.Transferred)
        return STATUS_OBJECT_NAME_COLLISION;
    return STATUS_SUCCESS;
}

static void DOKAN_CALLBACK cleanup(LPCWSTR name, PDOKAN_FILE_INFO file)
{
    MX_REQUEST request = {MX_CLEANUP};
    MX_RESULT result;
    (void)name;
    request.Options = file->DeletePending ? MX_CLEANUP_UNLINK : 0;
    with_file(file, &request, &result);
}

static void DOKAN_CALLBACK close_file(LPCWSTR name, PDOKAN_FILE_INFO file)
{
    MX_REQUEST request = {MX_CLOSE};
    MX_RESULT result;
    (void)name;
    with_file(file, &request, &result);
    file->Context = 0;
}

static NTSTATUS DOKAN_CALLBACK find_files(LPCWSTR name, PFillFindData fill, PDOKAN_FILE_INFO file)
{
    MX_DIRECTORY_ENTRY entries[MX_DIRECTORY_PAGE_ENTRIES] = {0};
    MX_REQUEST request = {MX_LIST};
    MX_RESULT result;
    (void)name;
    if (!file->Context || !file->IsDirectory)
        return STATUS_ACCESS_DENIED;
    request.Buffer = entries;
    request.Length = _countof(entries);
    for (;;) {
        NTSTATUS status = call(file, &request, &result);
        if (!NT_SUCCESS(status))
            return status;
        if (result.Transferred > _countof(entries))
            return STATUS_INVALID_PARAMETER;
        for (UINT32 i = 0; i < result.Transferred; ++i) {
            WIN32_FIND_DATAW data = {0};
            data.dwFileAttributes = entries[i].Directory ? FILE_ATTRIBUTE_DIRECTORY : FILE_ATTRIBUTE_NORMAL;
            data.nFileSizeLow = (DWORD)entries[i].Length;
            data.nFileSizeHigh = (DWORD)(entries[i].Length >> 32);
            data.ftLastWriteTime.dwLowDateTime = (DWORD)entries[i].RevisionTime;
            data.ftLastWriteTime.dwHighDateTime = (DWORD)(entries[i].RevisionTime >> 32);
            wcscpy_s(data.cFileName, _countof(data.cFileName), entries[i].Name);
            if (fill(&data, file))
                return STATUS_SUCCESS;
        }
        if (result.Transferred < _countof(entries))
            return STATUS_SUCCESS;
        request.Offset += result.Transferred;
    }
}

static NTSTATUS DOKAN_CALLBACK get_info(LPCWSTR name, LPBY_HANDLE_FILE_INFORMATION data,
    PDOKAN_FILE_INFO file)
{
    MX_REQUEST request = {MX_INSPECT};
    MX_RESULT result = {0};
    UINT64 revision_time = 0;
    (void)name;
    ZeroMemory(data, sizeof(*data));
    data->dwVolumeSerialNumber = mount_state(file)->VolumeSerial;
    if (file->Context == MX_ROOT) {
        request.Operation = MX_CHECK_ROOT;
        NTSTATUS status = call(file, &request, &result);
        if (!NT_SUCCESS(status))
            return status;
        data->dwFileAttributes = FILE_ATTRIBUTE_DIRECTORY;
        data->nNumberOfLinks = 1;
        return STATUS_SUCCESS;
    }
    request.Buffer = &revision_time;
    request.Length = sizeof revision_time;
    NTSTATUS status = with_file(file, &request, &result);
    if (NT_SUCCESS(status)) {
        data->dwFileAttributes = result.Directory ? FILE_ATTRIBUTE_DIRECTORY : FILE_ATTRIBUTE_NORMAL;
        data->nNumberOfLinks = 1;
        data->nFileIndexLow = result.Id + 1;
        data->nFileSizeLow = (DWORD)result.Length;
        data->nFileSizeHigh = (DWORD)(result.Length >> 32);
        data->ftLastWriteTime.dwLowDateTime = (DWORD)revision_time;
        data->ftLastWriteTime.dwHighDateTime = (DWORD)(revision_time >> 32);
    }
    return status;
}

static NTSTATUS DOKAN_CALLBACK read_file(LPCWSTR name, LPVOID buffer, DWORD length,
    LPDWORD transferred, LONGLONG offset, PDOKAN_FILE_INFO file)
{
    MX_REQUEST request = {MX_READ};
    MX_RESULT result = {0};
    (void)name;
    request.Buffer = buffer;
    request.Length = length;
    request.Offset = offset;
    request.Options = file->PagingIo;
    NTSTATUS status = with_file(file, &request, &result);
    *transferred = NT_SUCCESS(status) ? result.Transferred : 0;
    return status;
}

static NTSTATUS DOKAN_CALLBACK write_file(LPCWSTR name, LPCVOID buffer, DWORD length,
    LPDWORD transferred, LONGLONG offset, PDOKAN_FILE_INFO file)
{
    MX_REQUEST request = {MX_WRITE};
    MX_RESULT result = {0};
    (void)name;
    request.Buffer = (PVOID)buffer;
    request.Length = length;
    request.Offset = file->WriteToEndOfFile ? (UINT64)-1 : (UINT64)offset;
    request.Options = file->PagingIo;
    NTSTATUS status = with_file(file, &request, &result);
    *transferred = NT_SUCCESS(status) ? result.Transferred : 0;
    return status;
}

static NTSTATUS DOKAN_CALLBACK flush_file(LPCWSTR name, PDOKAN_FILE_INFO file)
{
    MX_REQUEST request = {MX_FLUSH};
    MX_RESULT result;
    (void)name;
    return with_file(file, &request, &result);
}

static NTSTATUS resize(PDOKAN_FILE_INFO file, LONGLONG length, BOOL allocation_only)
{
    MX_REQUEST request = {MX_RESIZE};
    MX_RESULT result;
    request.Offset = length;
    request.Options = allocation_only;
    return with_file(file, &request, &result);
}

static NTSTATUS DOKAN_CALLBACK set_end(LPCWSTR name, LONGLONG length, PDOKAN_FILE_INFO file)
{
    (void)name;
    return resize(file, length, FALSE);
}

static NTSTATUS DOKAN_CALLBACK set_allocation(LPCWSTR name, LONGLONG length, PDOKAN_FILE_INFO file)
{
    (void)name;
    return resize(file, length, TRUE);
}

static NTSTATUS DOKAN_CALLBACK rename_file(LPCWSTR name, LPCWSTR destination, BOOL replace,
    PDOKAN_FILE_INFO file)
{
    MX_REQUEST request = {MX_RENAME};
    MX_RESULT result;
    (void)name;
    request.Name = destination;
    request.Options = replace;
    return with_file(file, &request, &result);
}

static NTSTATUS DOKAN_CALLBACK delete_file(LPCWSTR name, PDOKAN_FILE_INFO file)
{
    MX_REQUEST request = {MX_DELETE};
    MX_RESULT result;
    (void)name;
    request.Options = file->DeletePending;
    return with_file(file, &request, &result);
}

static NTSTATUS DOKAN_CALLBACK get_security(LPCWSTR name, PSECURITY_INFORMATION info,
    PSECURITY_DESCRIPTOR descriptor, ULONG length, PULONG needed, PDOKAN_FILE_INFO file)
{
    BY_HANDLE_FILE_INFORMATION data;
    (void)info;
    NTSTATUS status = get_info(name, &data, file);
    if (!NT_SUCCESS(status))
        return status;
    PSECURITY_DESCRIPTOR security = mount_state(file)->Security;
    *needed = GetSecurityDescriptorLength(security);
    if (length < *needed)
        return STATUS_BUFFER_OVERFLOW;
    memcpy(descriptor, security, *needed);
    return STATUS_SUCCESS;
}

static NTSTATUS keep_metadata(PDOKAN_FILE_INFO file)
{
    MX_REQUEST request = {MX_KEEP_METADATA};
    MX_RESULT result;
    return with_file(file, &request, &result);
}

static NTSTATUS reject_basic_info(PDOKAN_FILE_INFO file)
{
    MX_REQUEST request = {MX_SET_BASIC_INFO};
    MX_RESULT result;
    (void)with_file(file, &request, &result);
    return STATUS_NOT_SUPPORTED;
}

static NTSTATUS DOKAN_CALLBACK keep_security(LPCWSTR name, PSECURITY_INFORMATION info,
    PSECURITY_DESCRIPTOR descriptor, ULONG length, PDOKAN_FILE_INFO file)
{
    (void)name;
    if (!info || length < SECURITY_DESCRIPTOR_MIN_LENGTH ||
        !mx_preserves_security(mount_state(file)->Security, *info, descriptor))
        return STATUS_ACCESS_DENIED;
    return keep_metadata(file);
}

static NTSTATUS DOKAN_CALLBACK keep_attributes(LPCWSTR name, DWORD attributes,
    PDOKAN_FILE_INFO file)
{
    (void)name;
    if (attributes && attributes != FILE_ATTRIBUTE_NORMAL)
        return reject_basic_info(file);
    return keep_metadata(file);
}

static BOOL neutral_time(const FILETIME *time)
{
    return !time || (!time->dwLowDateTime && !time->dwHighDateTime);
}

static NTSTATUS DOKAN_CALLBACK keep_times(LPCWSTR name, const FILETIME *created,
    const FILETIME *accessed, const FILETIME *written, PDOKAN_FILE_INFO file)
{
    (void)name;
    if (!neutral_time(created) || !neutral_time(accessed))
        return reject_basic_info(file);
    if (neutral_time(written))
        return keep_metadata(file);
    MX_REQUEST request = {MX_SET_BASIC_INFO};
    MX_RESULT result;
    request.Offset = ((UINT64)written->dwHighDateTime << 32) | written->dwLowDateTime;
    return with_file(file, &request, &result);
}

static NTSTATUS DOKAN_CALLBACK get_volume_info(LPWSTR label, DWORD label_length, LPDWORD serial,
    LPDWORD component_length, LPDWORD flags, LPWSTR fs_name, DWORD fs_name_length,
    PDOKAN_FILE_INFO file)
{
    if (wcscpy_s(label, label_length, L"Mexasafe") ||
        wcscpy_s(fs_name, fs_name_length, L"Dokany"))
        return STATUS_BUFFER_OVERFLOW;
    *serial = mount_state(file)->VolumeSerial;
    *component_length = 255;
    *flags = FILE_CASE_PRESERVED_NAMES | FILE_UNICODE_ON_DISK | FILE_PERSISTENT_ACLS;
    return STATUS_SUCCESS;
}

static BOOL CALLBACK init(PINIT_ONCE once, PVOID parameter, PVOID *context)
{
    (void)once; (void)parameter; (void)context;
    dokany.DokanInit();
    return TRUE;
}

static void destroy(MX_DOKANY *mount)
{
    if (mount->Instance)
        dokany.DokanCloseHandle(mount->Instance);
    LocalFree(mount->Security);
    free(mount->Path);
    free(mount);
}

static BOOL wait_for_dispatch(MX_DOKANY *mount)
{
    WCHAR path[MAX_PATH + _countof(MX_READY_PROBE)];
    size_t length = wcslen(mount->Path);
    if (!length || length >= MAX_PATH)
        return FALSE;
    PCWSTR leaf = mount->Path[length - 1] == L'\\' ? MX_READY_PROBE + 1 : MX_READY_PROBE;
    if (wcscpy_s(path, _countof(path), mount->Path) ||
        wcscpy_s(path + length, _countof(path) - length, leaf))
        return FALSE;

    /* A directory mount can be visible before its first create is dispatched. */
    ULONGLONG deadline = GetTickCount64() + 2000;
    do {
        HANDLE probe = CreateFileW(path, FILE_READ_ATTRIBUTES,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL,
            OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
        if (probe != INVALID_HANDLE_VALUE)
            CloseHandle(probe);
        if (InterlockedCompareExchange(&mount->ReadyObserved, 0, 0))
            return TRUE;
        Sleep(20);
    } while (GetTickCount64() < deadline && dokany.DokanIsFileSystemRunning(mount->Instance));
    return FALSE;
}

int mx_dokany_available(void)
{
    static INIT_ONCE once = INIT_ONCE_STATIC_INIT;
    return dokany.DokanInit && InitOnceExecuteOnce(&once, init, NULL, NULL) &&
        dokany.DokanDriverVersion() == DOKAN_DRIVER_VERSION;
}

int mx_dokany_start(PCWSTR path, PCWSTR sddl, UINT32 volume_serial, MX_CALL callback, PVOID state, int debug,
    MX_DOKANY **instance)
{
    if (!mx_dokany_available())
        return DOKAN_VERSION_ERROR;
    MX_DOKANY *mount = calloc(1, sizeof(*mount));
    if (!mount)
        return DOKAN_ERROR;
    mount->Path = _wcsdup(path);
    if (!mount->Path || !ConvertStringSecurityDescriptorToSecurityDescriptorW(
        sddl, SDDL_REVISION_1, &mount->Security, &mount->Options.VolumeSecurityDescriptorLength) ||
        mount->Options.VolumeSecurityDescriptorLength > sizeof(mount->Options.VolumeSecurityDescriptor)) {
        destroy(mount);
        return DOKAN_ERROR;
    }
    memcpy(mount->Options.VolumeSecurityDescriptor, mount->Security,
        mount->Options.VolumeSecurityDescriptorLength);
    mount->Call = callback;
    mount->State = state;
    mount->VolumeSerial = volume_serial;
    mount->Options.Version = DOKAN_VERSION;
    /* Let the mount manager own the directory reparse point through unmount. */
    if (wcslen(path) != 3 || path[1] != L':' || path[2] != L'\\')
        mount->Options.Options |= DOKAN_OPTION_MOUNT_MANAGER;
    if (debug)
        mount->Options.Options |= DOKAN_OPTION_DEBUG | DOKAN_OPTION_STDERR |
            DOKAN_OPTION_DISPATCH_DRIVER_LOGS;
    mount->Options.MountPoint = mount->Path;
    mount->Options.GlobalContext = (ULONG_PTR)mount;
    mount->Operations.ZwCreateFile = open_file;
    mount->Operations.Cleanup = cleanup;
    mount->Operations.CloseFile = close_file;
    mount->Operations.GetFileInformation = get_info;
    mount->Operations.FindFiles = find_files;
    mount->Operations.ReadFile = read_file;
    mount->Operations.WriteFile = write_file;
    mount->Operations.FlushFileBuffers = flush_file;
    mount->Operations.SetEndOfFile = set_end;
    mount->Operations.SetAllocationSize = set_allocation;
    mount->Operations.MoveFile = rename_file;
    mount->Operations.DeleteFile = delete_file;
    /* Both kinds use broker preflight and the kernel-selected cleanup unlink. */
    mount->Operations.DeleteDirectory = delete_file;
    mount->Operations.GetFileSecurity = get_security;
    mount->Operations.SetFileSecurity = keep_security;
    mount->Operations.SetFileAttributes = keep_attributes;
    mount->Operations.SetFileTime = keep_times;
    mount->Operations.GetVolumeInformation = get_volume_info;
    int status = dokany.DokanCreateFileSystem(&mount->Options, &mount->Operations, &mount->Instance);
    if (status == DOKAN_SUCCESS && !wait_for_dispatch(mount))
        status = DOKAN_MOUNT_ERROR;
    if (status == DOKAN_SUCCESS)
        *instance = mount;
    else
        destroy(mount);
    return status;
}

void mx_dokany_stop(MX_DOKANY *mount)
{
    destroy(mount);
}

int mx_dokany_alive(MX_DOKANY *mount)
{
    return dokany.DokanIsFileSystemRunning(mount->Instance);
}
