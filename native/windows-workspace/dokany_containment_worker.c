/* Disposable worker for the Dokany encrypted workspace job test. */
#include <windows.h>
#include <stdio.h>
#include <string.h>

#pragma comment(lib, "user32.lib")

static BOOL marker(PCWSTR directory, PCWSTR leaf, PCSTR value)
{
    WCHAR path[MAX_PATH];
    DWORD written = 0;
    if (swprintf_s(path, _countof(path), L"%ls\\%ls", directory, leaf) < 0)
        return FALSE;
    HANDLE file = CreateFileW(path, value ? GENERIC_WRITE : GENERIC_READ,
        FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, value ? CREATE_NEW : OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL, NULL);
    if (file == INVALID_HANDLE_VALUE)
        return FALSE;
    DWORD length = value ? (DWORD)strlen(value) : 0;
    BOOL ok = !value || (WriteFile(file, value, length, &written, NULL) && written == length);
    CloseHandle(file);
    return ok;
}

static BOOL non_inheritable(HANDLE handle)
{
    DWORD flags;
    return GetHandleInformation(handle, &flags) && !(flags & HANDLE_FLAG_INHERIT);
}

static DWORD try_noop_child(void)
{
    WCHAR directory[MAX_PATH], image[MAX_PATH];
    UINT length = GetSystemDirectoryW(directory, _countof(directory));
    if (!length)
        return GetLastError();
    if (length >= _countof(directory) ||
        swprintf_s(image, _countof(image), L"%ls\\WindowsPowerShell\\v1.0\\powershell.exe", directory) < 0)
        return ERROR_INSUFFICIENT_BUFFER;

    WCHAR command[] = L"powershell.exe -NoProfile -NonInteractive -Command \"exit 0\"";
    STARTUPINFOW startup = {0};
    PROCESS_INFORMATION child = {0};
    startup.cb = sizeof(startup);
    if (!CreateProcessW(image, command, NULL, NULL, FALSE, CREATE_NO_WINDOW, NULL,
        NULL, &startup, &child))
        return GetLastError();

    DWORD status;
    switch (WaitForSingleObject(child.hProcess, 10000)) {
    case WAIT_OBJECT_0:
        if (!GetExitCodeProcess(child.hProcess, &status))
            status = GetLastError();
        break;
    case WAIT_TIMEOUT:
        status = ERROR_TIMEOUT;
        TerminateProcess(child.hProcess, status);
        break;
    default:
        status = GetLastError();
        break;
    }
    CloseHandle(child.hThread);
    CloseHandle(child.hProcess);
    return status;
}

static DWORD try_executable_mapping(HANDLE file)
{
    HANDLE mapping = CreateFileMappingW(file, NULL, PAGE_EXECUTE_READ, 0, 0, NULL);
    if (!mapping)
        return GetLastError();
    CloseHandle(mapping);
    return ERROR_SUCCESS;
}

static DWORD try_execute_open(PCWSTR path, DWORD *mapping_status)
{
    HANDLE file = CreateFileW(path, GENERIC_READ | GENERIC_EXECUTE,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (file == INVALID_HANDLE_VALUE)
        return GetLastError();
    if (mapping_status)
        *mapping_status = try_executable_mapping(file);
    CloseHandle(file);
    return ERROR_SUCCESS;
}

static BOOL report_execution_rights(PCWSTR markers, PCWSTR path, HANDLE data)
{
    WCHAR control[MAX_PATH];
    if (swprintf_s(control, _countof(control), L"%ls\\execute-control.bin", markers) < 0)
        return FALSE;
    DWORD ordinary_mapping = ERROR_INVALID_HANDLE;
    DWORD ordinary_open = try_execute_open(control, &ordinary_mapping);
    DWORD workspace_open = try_execute_open(path, NULL);
    DWORD workspace_mapping = try_executable_mapping(data);
    char status[96];
    sprintf_s(status, sizeof(status), "%lu,%lu,%lu,%lu",
        ordinary_open, ordinary_mapping, workspace_open, workspace_mapping);
    return marker(markers, L"execution-status", status);
}

/* The broker should only observe a data read if the DOS name can be reopened. */
static int open_fixture_reader(PCWSTR path, BOOL resolve_name, HANDLE *opened)
{
    const DWORD share = FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE;
    WCHAR resolved[MAX_PATH];
    if (resolve_name) {
        HANDLE attributes = CreateFileW(path, FILE_READ_ATTRIBUTES, share, NULL,
            OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
        if (attributes == INVALID_HANDLE_VALUE)
            return (int)(0x10000 | GetLastError());
        DWORD length = GetFinalPathNameByHandleW(attributes, resolved, _countof(resolved),
            FILE_NAME_NORMALIZED | VOLUME_NAME_DOS);
        DWORD name_error = length ? ERROR_INSUFFICIENT_BUFFER : GetLastError();
        CloseHandle(attributes);
        if (!length || length >= _countof(resolved))
            return (int)(0x20000 | name_error);
        path = resolved;
    }
    *opened = CreateFileW(path, GENERIC_READ, share, NULL, OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL, NULL);
    return *opened == INVALID_HANDLE_VALUE ? (int)(0x30000 | GetLastError()) : 0;
}

static int read_fixture_file(PCWSTR path, BOOL resolve_name, BOOL map_file)
{
    static const char original[] = "original synthetic content";
    HANDLE file;
    int result = open_fixture_reader(path, resolve_name, &file);
    if (result)
        return result;
    char bytes[sizeof(original) - 1];
    if (map_file) {
        FILE_STANDARD_INFO file_info;
        if (!GetFileInformationByHandleEx(file, FileStandardInfo, &file_info, sizeof(file_info))) {
            result = (int)(0x60000 | GetLastError());
        } else if (file_info.EndOfFile.QuadPart != sizeof(bytes)) {
            result = 14;
        } else {
            HANDLE mapping = CreateFileMappingW(file, NULL, PAGE_READONLY, 0, 0, NULL);
            if (!mapping) {
                result = (int)(0x70000 | GetLastError());
            } else {
                LPCVOID view = MapViewOfFile(mapping, FILE_MAP_READ, 0, 0, sizeof(bytes));
                if (!view) {
                    result = (int)(0x80000 | GetLastError());
                } else {
                    SIZE_T count;
                    BOOL read = ReadProcessMemory(GetCurrentProcess(), view, bytes, sizeof(bytes), &count);
                    result = !read ? (int)(0x90000 | GetLastError()) :
                        count == sizeof(bytes) && !memcmp(bytes, original, sizeof(bytes)) ? 0 : 13;
                    UnmapViewOfFile(view);
                }
                CloseHandle(mapping);
            }
        }
    } else {
        DWORD count;
        BOOL read = ReadFile(file, bytes, sizeof(bytes), &count, NULL);
        result = !read ? (int)(0x40000 | GetLastError()) :
            count != sizeof(bytes) ? (int)(0x50000 | count) :
            memcmp(bytes, original, sizeof(bytes)) ? 13 : 0;
    }
    CloseHandle(file);
    return result;
}

static int read_storage_sample(PCWSTR path, char *bytes, DWORD capacity, DWORD *length)
{
    HANDLE file;
    int result = open_fixture_reader(path, TRUE, &file);
    if (result)
        return result;
    FILE_STANDARD_INFO info;
    if (!GetFileInformationByHandleEx(file, FileStandardInfo, &info, sizeof(info))) {
        result = (int)(0x60000 | GetLastError());
    } else if (info.EndOfFile.QuadPart <= 0 || info.EndOfFile.QuadPart > capacity) {
        result = 14;
    } else if (!ReadFile(file, bytes, (DWORD)info.EndOfFile.QuadPart, length, NULL)) {
        result = (int)(0x40000 | GetLastError());
    } else if (*length != (DWORD)info.EndOfFile.QuadPart) {
        result = (int)(0x50000 | *length);
    }
    CloseHandle(file);
    return result;
}

static int compare_storage_on_protected_desktop(PCWSTR ordinary, PCWSTR markers, PCWSTR protected_path)
{
    static const WCHAR prefix[] = L"Mexasafe-";
    WCHAR desktop[_countof(prefix) + 32];
    HDESK binding = GetThreadDesktop(GetCurrentThreadId());
    if (!binding || !GetUserObjectInformationW(binding, UOI_NAME, desktop, sizeof(desktop), NULL))
        return (int)(0xA0000 | GetLastError());
    PCWSTR ticket = desktop + _countof(prefix) - 1;
    if (wcsncmp(desktop, prefix, _countof(prefix) - 1) ||
        wcslen(ticket) != 32 || wcsspn(ticket, L"0123456789abcdef") != 32)
        return 15;

    char ordinary_bytes[4096], protected_bytes[4096];
    DWORD ordinary_length = 0, protected_length = 0;
    int ordinary_status = read_storage_sample(ordinary, ordinary_bytes, sizeof(ordinary_bytes), &ordinary_length);
    int protected_status = read_storage_sample(protected_path, protected_bytes, sizeof(protected_bytes), &protected_length);
    if (!ordinary_status && !protected_status &&
        (ordinary_length != protected_length || memcmp(ordinary_bytes, protected_bytes, ordinary_length)))
        protected_status = 13;
    char status[64];
    sprintf_s(status, sizeof(status), "%d,%d", ordinary_status, protected_status);
    if (!marker(markers, L"storage-comparison-status", status))
        return 16;
    return ordinary_status ? ordinary_status : protected_status;
}

int wmain(int argc, WCHAR **argv)
{
    static const char original[] = "original synthetic content";
    static const char saved[] = "protected synthetic save";
    HANDLE file = INVALID_HANDLE_VALUE, section = NULL;
    const char *view = NULL;
    const char *stage = "configuration";
    LARGE_INTEGER beginning = {0};
    char bytes[sizeof(original) - 1];
    DWORD count;
    BOOL ok = FALSE;
    if (argc == 2 && !wcscmp(argv[1], L"--try-noop-child"))
        return (int)try_noop_child();
    if (argc == 5 && !wcscmp(argv[1], L"--compare-storage"))
        return compare_storage_on_protected_desktop(argv[2], argv[3], argv[4]);
    BOOL check_child = argc == 4 && !wcscmp(argv[3], L"--try-noop-child");
    BOOL check_relative = argc == 4 && !wcscmp(argv[3], L"--check-relative-read");
    if (argc != 3 && !check_child && !check_relative)
        return 2;
    if (!wcscmp(argv[1], L"--read-by-final-name"))
        return read_fixture_file(argv[2], TRUE, FALSE);
    if (!wcscmp(argv[1], L"--read-direct"))
        return read_fixture_file(argv[2], FALSE, FALSE);
    if (!wcscmp(argv[1], L"--map-read"))
        return read_fixture_file(argv[2], FALSE, TRUE);
    PCWSTR path = argv[1];
    PCWSTR markers = argv[2];
    if (!marker(markers, L"started", "ready"))
        return 3;

    stage = "broker metadata";
    for (int retry = 0; retry < 200; ++retry) {
        WIN32_FILE_ATTRIBUTE_DATA attributes;
        if (GetFileAttributesExW(path, GetFileExInfoStandard, &attributes) &&
            !attributes.nFileSizeHigh && attributes.nFileSizeLow == sizeof(bytes))
            break;
        if (retry == 199)
            goto done;
        Sleep(25);
    }
    stage = "file open/read";
    file = CreateFileW(path, GENERIC_READ | GENERIC_WRITE,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL,
        OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (file == INVALID_HANDLE_VALUE || !non_inheritable(file) ||
        !ReadFile(file, bytes, sizeof(bytes), &count, NULL) ||
        count != sizeof(bytes) || memcmp(bytes, original, sizeof(bytes)))
        goto done;
    if (check_child) {
        stage = "child creation probe";
        char status[32];
        sprintf_s(status, sizeof(status), "%lu", try_noop_child());
        if (!marker(markers, L"child-status", status))
            goto done;
    }
    if (check_relative) {
        stage = "relative read probe";
        PCWSTR leaf = wcsrchr(path, L'\\');
        char status[32];
        if (!leaf || !leaf[1])
            goto done;
        sprintf_s(status, sizeof(status), "%d", read_fixture_file(leaf + 1, FALSE, FALSE));
        if (!marker(markers, L"relative-read-status", status))
            goto done;
        stage = "executable access probe";
        if (!report_execution_rights(markers, path, file))
            goto done;
    }
    stage = "encrypted save";
    if (!SetFilePointerEx(file, beginning, NULL, FILE_BEGIN) ||
        !WriteFile(file, saved, sizeof(saved) - 1, &count, NULL) ||
        count != sizeof(saved) - 1 || !SetEndOfFile(file) || !FlushFileBuffers(file))
        goto done;
    stage = "mapping creation";
    section = CreateFileMappingW(file, NULL, PAGE_READONLY, 0, 0, NULL);
    if (!section || !non_inheritable(section))
        goto done;
    stage = "mapping view";
    view = MapViewOfFile(section, FILE_MAP_READ, 0, 0, sizeof(saved) - 1);
    if (!view)
        goto done;
    stage = "mapping page";
    char mapped[sizeof(saved) - 1];
    SIZE_T mapped_count = 0;
    if (!ReadProcessMemory(GetCurrentProcess(), view, mapped, sizeof(mapped), &mapped_count) ||
        mapped_count != sizeof(mapped) || memcmp(mapped, saved, sizeof(mapped)))
        goto done;
    stage = "holding marker";
    if (!marker(markers, L"holding", "mapped"))
        goto done;

    for (int retry = 0; retry < 480 && !marker(markers, L"revoked", NULL); ++retry)
        Sleep(25);
    stage = "revocation marker";
    if (!marker(markers, L"revoked", NULL) || !SetFilePointerEx(file, beginning, NULL, FILE_BEGIN))
        goto done;
    BOOL read_ok = ReadFile(file, bytes, 1, &count, NULL);
    BOOL write_ok = WriteFile(file, saved, 1, &count, NULL);
    BOOL flush_ok = FlushFileBuffers(file);
    BOOL mapped_ok = ReadProcessMemory(GetCurrentProcess(), view, mapped, sizeof(mapped), &mapped_count) &&
        mapped_count == sizeof(mapped) && !memcmp(mapped, saved, sizeof(mapped));
    stage = "result marker";
    if (!marker(markers, L"result", read_ok || write_ok || flush_ok ?
        "unexpected-access" : mapped_ok ? "save-denied;cached-page-readable" : "save-denied"))
        goto done;
    /* The supervisor terminates the job with all objects still live. */
    Sleep(15000);
    ok = TRUE;
done:
    if (!ok) {
        DWORD error = GetLastError();
        char message[100];
        if (sprintf_s(message, sizeof(message), "%s: Windows error %lu", stage, error) > 0)
            marker(markers, L"error", message);
    }
    if (view)
        UnmapViewOfFile(view);
    if (section)
        CloseHandle(section);
    if (file != INVALID_HANDLE_VALUE)
        CloseHandle(file);
    return ok ? 0 : 4;
}
