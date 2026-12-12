/* Reports profile resolution from inside the disposable Office AppContainer. */
#include <windows.h>
#include <shlobj.h>
#include <stdio.h>
#include <wchar.h>

#pragma comment(lib, "Advapi32.lib")

static void show_environment(FILE *report, PCWSTR name)
{
    WCHAR value[MAX_PATH];
    DWORD length = GetEnvironmentVariableW(name, value, _countof(value));
    fwprintf(report, L"%ls env: %ls\n", name,
        length && length < _countof(value) ? value : L"(unavailable)");
}

static void show_folder(FILE *report, PCWSTR name, REFKNOWNFOLDERID id, DWORD flags)
{
    PWSTR path = NULL;
    HRESULT result = SHGetKnownFolderPath(id, flags, NULL, &path);
    fwprintf(report, L"%ls [%#lx]: %#08lx %ls\n", name, flags, (ULONG)result, path ? path : L"");
    CoTaskMemFree(path);
}

static void probe_startup_write(FILE *report, PCWSTR approved_root)
{
    WCHAR appdata[MAX_PATH], file[MAX_PATH];
    DWORD length = GetEnvironmentVariableW(L"APPDATA", appdata, _countof(appdata));
    if (!length || length >= _countof(appdata) || _wcsicmp(appdata, approved_root) ||
        swprintf_s(file, _countof(file), L"%ls\\Microsoft\\Office\\mexasafe-probe.txt", approved_root) < 0) {
        fwprintf(report, L"Office startup write: environment did not resolve to the private root\n");
        return;
    }
    HANDLE handle = CreateFileW(file, GENERIC_WRITE, 0, NULL, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, NULL);
    if (handle == INVALID_HANDLE_VALUE) {
        fwprintf(report, L"Office startup write: %lu\n", GetLastError());
        return;
    }
    const char bytes[] = "Mexasafe synthetic startup probe";
    DWORD written = 0;
    BOOL saved = WriteFile(handle, bytes, sizeof(bytes) - 1, &written, NULL) &&
        written == sizeof(bytes) - 1 && FlushFileBuffers(handle);
    fwprintf(report, L"Office startup write: %lu\n", saved ? ERROR_SUCCESS : GetLastError());
    CloseHandle(handle);
}

static HANDLE open_directory(PCWSTR path)
{
    return CreateFileW(path, FILE_READ_ATTRIBUTES,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL, OPEN_EXISTING,
        FILE_FLAG_BACKUP_SEMANTICS, NULL);
}

static void probe_private_write(FILE *report, PCWSTR name, PCWSTR root, PCWSTR anchor, PCWSTR directory)
{
    WCHAR file[MAX_PATH];
    size_t root_length = wcslen(root);
    if (_wcsnicmp(root, directory, root_length) || directory[root_length] != L'\\' ||
        swprintf_s(file, _countof(file), L"%ls\\mexasafe-write-probe-%lu.tmp",
            directory, GetCurrentProcessId()) < 0) {
        fwprintf(report, L"%ls write: path is outside the dedicated profile\n", name);
        return;
    }
    HANDLE roaming = open_directory(anchor);
    DWORD anchor_open = roaming == INVALID_HANDLE_VALUE ? GetLastError() : ERROR_SUCCESS;
    HANDLE folder = open_directory(directory);
    DWORD folder_open = folder == INVALID_HANDLE_VALUE ? GetLastError() : ERROR_SUCCESS;
    fwprintf(report, L"%ls directory open: %lu (encrypted Roaming control: %lu)\n",
        name, folder_open, anchor_open);
    FILE_ID_INFO anchor_id = {0}, folder_id = {0};
    BOOL anchor_identified = roaming != INVALID_HANDLE_VALUE &&
        GetFileInformationByHandleEx(roaming, FileIdInfo, &anchor_id, sizeof(anchor_id));
    DWORD anchor_query = anchor_identified ? ERROR_SUCCESS : (anchor_open ? anchor_open : GetLastError());
    BOOL folder_identified = folder != INVALID_HANDLE_VALUE &&
        GetFileInformationByHandleEx(folder, FileIdInfo, &folder_id, sizeof(folder_id));
    DWORD folder_query = folder_identified ? ERROR_SUCCESS : (folder_open ? folder_open : GetLastError());
    fwprintf(report, L"%ls volume identity query: %lu (encrypted Roaming control: %lu)\n",
        name, folder_query, anchor_query);
    if (roaming != INVALID_HANDLE_VALUE)
        CloseHandle(roaming);
    if (folder != INVALID_HANDLE_VALUE)
        CloseHandle(folder);
    if (!anchor_identified || !folder_identified ||
        anchor_id.VolumeSerialNumber != folder_id.VolumeSerialNumber) {
        fwprintf(report, L"%ls write: encrypted volume identity could not be verified\n", name);
        return;
    }
    HANDLE marker = CreateFileW(file, GENERIC_WRITE | DELETE, 0, NULL, CREATE_NEW,
        FILE_ATTRIBUTE_TEMPORARY | FILE_FLAG_DELETE_ON_CLOSE, NULL);
    if (marker == INVALID_HANDLE_VALUE) {
        fwprintf(report, L"%ls write: %lu\n", name, GetLastError());
        return;
    }
    DWORD transferred = 0;
    BOOL saved = WriteFile(marker, "M", 1, &transferred, NULL) && transferred == 1 &&
        FlushFileBuffers(marker);
    fwprintf(report, L"%ls write: %lu\n", name, saved ? ERROR_SUCCESS : GetLastError());
    CloseHandle(marker);
}

static void probe_office_registry(FILE *report)
{
    static const PCWSTR paths[] = {
        L"Software\\Microsoft\\Office",
        L"Software\\Microsoft\\Office\\16.0",
        L"Software\\Microsoft\\Office\\16.0\\Common",
    };
    static const REGSAM rights[] = { KEY_READ, KEY_WRITE, KEY_READ | KEY_WRITE | DELETE, KEY_ALL_ACCESS };
    for (size_t i = 0; i < _countof(paths); ++i) {
        for (size_t j = 0; j < _countof(rights); ++j) {
            HKEY key = NULL;
            LSTATUS status = RegOpenKeyExW(HKEY_CURRENT_USER, paths[i], 0, rights[j], &key);
            fwprintf(report, L"Office registry open: %ls access=%#lx status=%ld\n",
                paths[i], rights[j], status);
            if (key)
                RegCloseKey(key);
        }
    }
}

int wmain(int argc, WCHAR **argv)
{
    if (argc < 2 || argc > 4)
        return 2;
    FILE *report = NULL;
    if (_wfopen_s(&report, argv[1], L"wt, ccs=UTF-8") || !report)
        return 3;
    show_environment(report, L"APPDATA");
    show_environment(report, L"LOCALAPPDATA");
    show_environment(report, L"USERPROFILE");
    show_environment(report, L"TEMP");
    show_folder(report, L"RoamingAppData", &FOLDERID_RoamingAppData, KF_FLAG_DEFAULT);
    show_folder(report, L"RoamingAppData", &FOLDERID_RoamingAppData, KF_FLAG_DONT_VERIFY);
    show_folder(report, L"RoamingAppData", &FOLDERID_RoamingAppData, KF_FLAG_FORCE_PACKAGE_REDIRECTION);
    show_folder(report, L"LocalAppData", &FOLDERID_LocalAppData, KF_FLAG_DEFAULT);
    show_folder(report, L"Profile", &FOLDERID_Profile, KF_FLAG_DEFAULT);
    show_folder(report, L"Documents", &FOLDERID_Documents, KF_FLAG_DEFAULT);
    WCHAR legacy[MAX_PATH] = {0};
    HRESULT status = SHGetFolderPathW(NULL, CSIDL_APPDATA, NULL, SHGFP_TYPE_CURRENT, legacy);
    fwprintf(report, L"CSIDL_APPDATA: %#08lx %ls\n", (ULONG)status, legacy);
    if (argc >= 3)
        probe_startup_write(report, argv[2]);
    if (argc == 4) {
        HANDLE profile = open_directory(argv[3]);
        fwprintf(report, L"Profile root directory open: %lu\n",
            profile == INVALID_HANDLE_VALUE ? GetLastError() : ERROR_SUCCESS);
        if (profile != INVALID_HANDLE_VALUE)
            CloseHandle(profile);
        ULARGE_INTEGER available = {0}, capacity = {0};
        BOOL space_known = GetDiskFreeSpaceExW(argv[3], &available, &capacity, NULL);
        fwprintf(report, L"Profile disk space: %lu (available %llu, capacity %llu)\n",
            space_known ? ERROR_SUCCESS : GetLastError(), available.QuadPart, capacity.QuadPart);
        WCHAR temporary[MAX_PATH];
        DWORD length = GetEnvironmentVariableW(L"TEMP", temporary, _countof(temporary));
        if (length && length < _countof(temporary))
            probe_private_write(report, L"AppContainer TEMP", argv[3], argv[2], temporary);
        PWSTR cache = NULL;
        HRESULT cache_result = SHGetKnownFolderPath(&FOLDERID_InternetCache, 0, NULL, &cache);
        fwprintf(report, L"InternetCache: %#08lx %ls\n", (ULONG)cache_result, cache ? cache : L"");
        if (SUCCEEDED(cache_result))
            probe_private_write(report, L"InternetCache", argv[3], argv[2], cache);
        CoTaskMemFree(cache);
        probe_office_registry(report);
    }
    fclose(report);
    return 0;
}
