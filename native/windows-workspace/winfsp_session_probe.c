/* Disposable WinFsp SDK sample harness. It never opens vault storage. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>
#include "memfs.h"
#include <sddl.h>

static HANDLE allowed_process;
static DWORD allowed_pid;
static TOKEN_STATISTICS allowed_token;
static SRWLOCK gate = SRWLOCK_INIT;
static BOOL revoked;
static BOOL disable_cache;
static FSP_FILE_SYSTEM_OPERATION *original[FspFsctlTransactKindCount];
static volatile LONG with_pid[FspFsctlTransactKindCount];
static volatile LONG without_pid[FspFsctlTransactKindCount];
static volatile LONG rejected_open_tokens;

static BOOL marker(const wchar_t *directory, const wchar_t *leaf, const char *value)
{
    wchar_t path[MAX_PATH];
    DWORD written;
    BOOL ok;
    if (swprintf_s(path, MAX_PATH, L"%ls\\%ls", directory, leaf) < 0)
        return FALSE;
    HANDLE file = CreateFileW(path, value ? GENERIC_WRITE : GENERIC_READ,
        FILE_SHARE_READ, NULL, value ? CREATE_NEW : OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (file == INVALID_HANDLE_VALUE)
        return FALSE;
    ok = !value || (WriteFile(file, value, (DWORD)strlen(value), &written, NULL) &&
        written == strlen(value));
    CloseHandle(file);
    return ok;
}

static int hold_file(const wchar_t *mount, const wchar_t *scratch)
{
    wchar_t path[MAX_PATH];
    HANDLE file = INVALID_HANDLE_VALUE, section = NULL;
    HANDLE primary_token = NULL, restricted_token = NULL;
    volatile BYTE *view = NULL;
    const BYTE data[] = {83, 42};
    BYTE mapped_byte = 0;
    DWORD count, flags;
    SIZE_T mapped_count = 0;
    LARGE_INTEGER offset = {0};
    int code = 4;
    if (swprintf_s(path, MAX_PATH, L"%ls\\synthetic.bin", mount) < 0)
        return code;
    file = CreateFileW(path, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ,
        NULL, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, NULL);
    if (file == INVALID_HANDLE_VALUE || !GetHandleInformation(file, &flags) ||
        (flags & HANDLE_FLAG_INHERIT) || !WriteFile(file, data, sizeof data, &count, NULL) ||
        count != sizeof data || !FlushFileBuffers(file))
        goto done;
    /* A second open comes from the same PID with a different effective token. */
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY | TOKEN_DUPLICATE, &primary_token) ||
        !CreateRestrictedToken(primary_token, DISABLE_MAX_PRIVILEGE, 0, NULL, 0, NULL,
            0, NULL, &restricted_token) ||
        !ImpersonateLoggedOnUser(restricted_token))
        goto done;
    HANDLE impersonated = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
        NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    DWORD impersonation_error = GetLastError();
    if (impersonated != INVALID_HANDLE_VALUE)
        CloseHandle(impersonated);
    if (!RevertToSelf() || impersonation_error != ERROR_ACCESS_DENIED ||
        impersonated != INVALID_HANDLE_VALUE)
        goto done;
    section = CreateFileMappingW(file, NULL, PAGE_READONLY, 0, 0, NULL);
    if (!section || !GetHandleInformation(section, &flags) || (flags & HANDLE_FLAG_INHERIT))
        goto done;
    view = MapViewOfFile(section, FILE_MAP_READ, 0, 0, 0);
    if (!view || view[0] != data[0] || !marker(scratch, L"holding", "ready"))
        goto done;
    /* ADR 0776: leave enough time for an attended physical removal. */
    for (int index = 0; index < 2100 && !marker(scratch, L"inspect", NULL); ++index)
        Sleep(100);
    if (!marker(scratch, L"inspect", NULL))
        goto done;
    BOOL mapped = ReadProcessMemory(GetCurrentProcess(), (LPCVOID)view, &mapped_byte,
        sizeof mapped_byte, &mapped_count) && mapped_count == 1 && mapped_byte == data[0];
    if (!SetFilePointerEx(file, offset, NULL, FILE_BEGIN))
        goto done;
    BOOL wrote = WriteFile(file, data, sizeof data, &count, NULL);
    BOOL flushed = FlushFileBuffers(file);
    if (!marker(scratch, L"result", wrote || flushed ? "save-accepted" :
        mapped ? "save-denied;mapping-readable" : "save-denied;mapping-unreadable"))
        goto done;
    /* The supervisor terminates the job while both objects are still live. */
    Sleep(30000);
    code = 0;
done:
    if (restricted_token)
        CloseHandle(restricted_token);
    if (primary_token)
        CloseHandle(primary_token);
    if (view)
        UnmapViewOfFile((LPCVOID)view);
    if (section)
        CloseHandle(section);
    if (file != INVALID_HANDLE_VALUE)
        CloseHandle(file);
    return code;
}

static int supervise_holder(const wchar_t *mount, const wchar_t *scratch)
{
    wchar_t executable[MAX_PATH], command[3 * MAX_PATH];
    PROCESS_INFORMATION child = {0};
    STARTUPINFOW startup = {0};
    PSECURITY_DESCRIPTOR process_security = NULL, thread_security = NULL;
    SECURITY_ATTRIBUTES process_attributes = {sizeof process_attributes, NULL, FALSE};
    SECURITY_ATTRIBUTES thread_attributes = {sizeof thread_attributes, NULL, FALSE};
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION limits = {0};
    JOBOBJECT_BASIC_ACCOUNTING_INFORMATION accounting = {0};
    HANDLE job = NULL;
    int code = 5;

    startup.cb = sizeof startup;
    DWORD length = GetModuleFileNameW(NULL, executable, MAX_PATH);
    if (!length || length >= MAX_PATH ||
        swprintf_s(command, _countof(command), L"\"%ls\" --hold \"%ls\" \"%ls\"",
            executable, mount, scratch) < 0)
        goto done;
    /* Owner Rights suppresses the test account's implicit WRITE_DAC.
       The shipped launcher instead uses the distinct Windows service owner. */
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(
        L"D:P(A;;RC;;;OW)(A;;0x00101000;;;WD)", SDDL_REVISION_1, &process_security, NULL) ||
        !ConvertStringSecurityDescriptorToSecurityDescriptorW(
            L"D:P(A;;RC;;;OW)", SDDL_REVISION_1, &thread_security, NULL))
        goto done;
    process_attributes.lpSecurityDescriptor = process_security;
    thread_attributes.lpSecurityDescriptor = thread_security;
    job = CreateJobObjectW(NULL, NULL);
    limits.BasicLimitInformation.LimitFlags =
        JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE | JOB_OBJECT_LIMIT_ACTIVE_PROCESS;
    limits.BasicLimitInformation.ActiveProcessLimit = 1;
    if (!job || !SetInformationJobObject(job, JobObjectExtendedLimitInformation, &limits, sizeof limits) ||
        !CreateProcessW(executable, command, &process_attributes, &thread_attributes, FALSE,
            CREATE_SUSPENDED | CREATE_NO_WINDOW, NULL, NULL, &startup, &child))
        goto done;
    if (!AssignProcessToJobObject(job, child.hProcess))
        goto done;
    printf("HOLDER %lu %lu\n", child.dwProcessId, child.dwThreadId);
    fflush(stdout);
    if (getchar() != 's' || ResumeThread(child.hThread) != 1)
        goto done;
    int input;
    do { input = getchar(); } while (input == '\n' || input == '\r');
    if (input != 'k' || !TerminateJobObject(job, 1) ||
        WaitForSingleObject(child.hProcess, 10000) != WAIT_OBJECT_0 ||
        !QueryInformationJobObject(job, JobObjectBasicAccountingInformation,
            &accounting, sizeof accounting, NULL) || accounting.ActiveProcesses != 0)
        goto done;
    puts("HOLDER_EXITED");
    fflush(stdout);
    code = 0;
done:
    if (job)
        CloseHandle(job);
    if (child.hProcess)
    {
        if (WaitForSingleObject(child.hProcess, 0) == WAIT_TIMEOUT)
            TerminateProcess(child.hProcess, 1);
        CloseHandle(child.hProcess);
    }
    if (child.hThread)
        CloseHandle(child.hThread);
    if (thread_security)
        LocalFree(thread_security);
    if (process_security)
        LocalFree(process_security);
    return code;
}

static BOOL verified_open(const FSP_FSCTL_TRANSACT_REQ *request, UINT32 pid)
{
    TOKEN_STATISTICS effective;
    DWORD length;
    HANDLE token = FSP_FSCTL_TRANSACT_REQ_TOKEN_HANDLE(request->Req.Create.AccessToken);
    if (pid != allowed_pid)
        return FALSE;
    /* WinFsp supplies an impersonation copy with a distinct token ID. */
    BOOL matched = token &&
        GetTokenInformation(token, TokenStatistics, &effective, sizeof effective, &length) &&
        effective.PrivilegeCount == allowed_token.PrivilegeCount &&
        effective.GroupCount == allowed_token.GroupCount &&
        effective.AuthenticationId.LowPart == allowed_token.AuthenticationId.LowPart &&
        effective.AuthenticationId.HighPart == allowed_token.AuthenticationId.HighPart &&
        effective.ModifiedId.LowPart == allowed_token.ModifiedId.LowPart &&
        effective.ModifiedId.HighPart == allowed_token.ModifiedId.HighPart;
    if (!matched)
        InterlockedIncrement(&rejected_open_tokens);
    return matched;
}

static NTSTATUS gated_operation(FSP_FILE_SYSTEM *file_system,
    FSP_FSCTL_TRANSACT_REQ *request, FSP_FSCTL_TRANSACT_RSP *response)
{
    NTSTATUS result = STATUS_ACCESS_DENIED;
    AcquireSRWLockShared(&gate);
    if (!revoked)
    {
        UINT32 pid = FspFileSystemOperationProcessId();
        InterlockedIncrement(pid ? &with_pid[request->Kind] : &without_pid[request->Kind]);
        if (WAIT_TIMEOUT == WaitForSingleObject(allowed_process, 0) &&
            (request->Kind != FspFsctlTransactCreateKind || verified_open(request, pid)))
        {
            result = original[request->Kind](file_system, request, response);
            if (disable_cache && request->Kind == FspFsctlTransactCreateKind &&
                result == STATUS_SUCCESS && response->IoStatus.Status == STATUS_SUCCESS)
                response->Rsp.Create.Opened.DisableCache = 1;
        }
    }
    ReleaseSRWLockShared(&gate);
    return result;
}

static void print_origins(void)
{
    const ULONG operations[] = {FspFsctlTransactCreateKind, FspFsctlTransactReadKind,
        FspFsctlTransactWriteKind, FspFsctlTransactFlushBuffersKind};
    fputs("ORIGIN", stdout);
    for (unsigned index = 0; index < _countof(operations); ++index)
    {
        ULONG kind = operations[index];
        printf(" %ld %ld", with_pid[kind], without_pid[kind]);
    }
    printf(" %ld\n", rejected_open_tokens);
    fflush(stdout);
}

int wmain(int argc, wchar_t **argv)
{
    wchar_t *end;
    MEMFS *memfs = NULL;
    NTSTATUS result;
    int input;

    if (argc != 4)
        return 2;
    if (!wcscmp(argv[1], L"--hold"))
        return hold_file(argv[2], argv[3]);
    if (!wcscmp(argv[1], L"--supervise"))
        return supervise_holder(argv[2], argv[3]);
    allowed_pid = wcstoul(argv[2], &end, 10);
    if (!allowed_pid || *end ||
        (wcscmp(argv[3], L"cached") && wcscmp(argv[3], L"uncached")))
        return 2;
    disable_cache = !wcscmp(argv[3], L"uncached");
    allowed_process = OpenProcess(SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION,
        FALSE, allowed_pid);
    if (!allowed_process)
        return 3;
    HANDLE primary_token = NULL;
    DWORD length;
    BOOL token_captured = OpenProcessToken(allowed_process, TOKEN_QUERY, &primary_token) &&
        GetTokenInformation(primary_token, TokenStatistics, &allowed_token,
            sizeof allowed_token, &length);
    if (primary_token)
        CloseHandle(primary_token);
    if (!token_captured)
    {
        CloseHandle(allowed_process);
        return 3;
    }

    result = MemfsCreate(MemfsDisk | MemfsCaseInsensitive | MemfsNoSlowio,
        (ULONG)-1, 16, 131072, NULL, NULL, &memfs);
    if (NT_SUCCESS(result))
    {
        FSP_FILE_SYSTEM *file_system = MemfsFileSystem(memfs);
        for (ULONG index = 0; index < FspFsctlTransactKindCount; ++index)
        {
            original[index] = file_system->Operations[index];
            if (original[index] && index != FspFsctlTransactCleanupKind &&
                index != FspFsctlTransactCloseKind)
                FspFileSystemSetOperation(file_system, index, gated_operation);
        }
        result = FspFileSystemSetMountPoint(file_system, argv[1]);
        if (NT_SUCCESS(result))
        {
            result = MemfsStart(memfs);
            if (NT_SUCCESS(result))
            {
                puts("READY");
                fflush(stdout);
                input = getchar();
                if (input == 'r')
                {
                    AcquireSRWLockExclusive(&gate);
                    revoked = TRUE;
                    ReleaseSRWLockExclusive(&gate);
                    puts("REVOKED");
                    print_origins();
                    while ((input = getchar()) != EOF && input != 'q')
                        ;
                }
                MemfsStop(memfs);
            }
        }
        MemfsDelete(memfs);
    }
    CloseHandle(allowed_process);
    if (!NT_SUCCESS(result))
        fprintf(stderr, "WinFsp probe failed: %08lx\n", (ULONG)result);
    return NT_SUCCESS(result) ? 0 : 1;
}
