/* Test-only editor for the disposable Explorer service fixture. */
#include <windows.h>
#include <sddl.h>
#include <wchar.h>

#ifndef REPLACE_SAVE
#define REPLACE_SAVE 0
#endif
#ifndef TEST_REPLACE_BY_RENAME
#define TEST_REPLACE_BY_RENAME 0
#endif
#ifndef HANDOFF_HELPER
#define HANDOFF_HELPER 0
#endif

static DWORD check_immutable_dacl(const wchar_t *path, DWORD share)
{
    HANDLE file = CreateFileW(path, WRITE_DAC, share, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (file == INVALID_HANDLE_VALUE)
        return 0xb0000 | GetLastError();
    CloseHandle(file);
    DWORD before[512], after[512], required;
    if (!GetFileSecurityW(path, DACL_SECURITY_INFORMATION, before, sizeof(before), &required))
        return 0xc0000 | GetLastError();
    PSECURITY_DESCRIPTOR descriptor = NULL;
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(L"D:P(A;;FR;;;SY)",
            SDDL_REVISION_1, &descriptor, NULL))
        return 0xa0000 | GetLastError();
    BOOL changed = SetFileSecurityW(path, DACL_SECURITY_INFORMATION, descriptor);
    LocalFree(descriptor);
    if (changed)
        return 0xd0000;
    if (!GetFileSecurityW(path, DACL_SECURITY_INFORMATION, after, sizeof(after), &required))
        return 0xe0000 | GetLastError();
    BOOL present_before, present_after, default_before, default_after;
    PACL first, last;
    if (!GetSecurityDescriptorDacl(before, &present_before, &first, &default_before) ||
        !GetSecurityDescriptorDacl(after, &present_after, &last, &default_after) ||
        !present_before || !present_after || !first || !last ||
        !IsValidAcl(first) || !IsValidAcl(last) || default_before != default_after ||
        first->AclSize != last->AclSize || memcmp(first, last, first->AclSize))
        return 0xf0000;
    return ERROR_SUCCESS;
}

int wmain(int argc, wchar_t **argv)
{
    BOOL crash_before_replace = argc == 3 && HANDOFF_HELPER && !wcscmp(argv[2], L"--crash-before-replace");
    BOOL delay_save = argc == 3 && !wcscmp(argv[2], L"--delay-save");
    if (argc != 2 && !crash_before_replace && !delay_save)
        return 2;
    const wchar_t *path = argv[1];
    DWORD share = FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE;
    HANDLE file = CreateFileW(path, GENERIC_READ, share, NULL,
        OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (file == INVALID_HANDLE_VALUE)
        return (int)(0x10000 | GetLastError());
    char original[4];
    DWORD count = 0;
    if (!ReadFile(file, original, sizeof(original), &count, NULL) || count != sizeof(original) ||
        memcmp(original, HANDOFF_HELPER ? "edit" : "test", sizeof(original))) {
        CloseHandle(file);
        return 4;
    }
    CloseHandle(file);
    if (delay_save)
        Sleep(12000);
    if (crash_before_replace) {
        wchar_t draft[MAX_PATH];
        if (swprintf_s(draft, _countof(draft), L"%ls.fixture-draft", path) < 0)
            return 5;
        HANDLE temporary = CreateFileW(draft, GENERIC_READ | GENERIC_WRITE, share, NULL,
            CREATE_NEW, FILE_ATTRIBUTE_NORMAL, NULL);
        if (temporary == INVALID_HANDLE_VALUE)
            return (int)(0x20000 | GetLastError());
        LARGE_INTEGER start = {0};
        char staged[4];
        if (!WriteFile(temporary, "part", 4, &count, NULL) || count != 4 ||
            !FlushFileBuffers(temporary) || !SetFilePointerEx(temporary, start, NULL, FILE_BEGIN) ||
            !ReadFile(temporary, staged, sizeof(staged), &count, NULL) || count != sizeof(staged) ||
            memcmp(staged, "part", sizeof(staged))) {
            CloseHandle(temporary);
            return 12;
        }
        /* Leave the draft handle open and terminate before any replacement request. */
        TerminateProcess(GetCurrentProcess(), 0x4d584843);
        return 13;
    }
    BOOL saved = FALSE;
    if (REPLACE_SAVE) {
        wchar_t draft[MAX_PATH];
        if (swprintf_s(draft, _countof(draft), L"%ls.fixture-draft", path) < 0)
            return 5;
        HANDLE temporary = CreateFileW(draft, GENERIC_WRITE, share, NULL,
            CREATE_NEW, FILE_ATTRIBUTE_NORMAL, NULL);
        if (temporary == INVALID_HANDLE_VALUE)
            return (int)(0x20000 | GetLastError());
        BOOL written = WriteFile(temporary, "swap", 4, &count, NULL) && count == 4;
        DWORD write_error = written ? ERROR_SUCCESS : GetLastError();
        BOOL flushed = written && FlushFileBuffers(temporary);
        DWORD flush_error = flushed ? ERROR_SUCCESS : GetLastError();
        CloseHandle(temporary);
        if (!flushed) {
            DeleteFileW(draft);
            return (int)(written ? (0x60000 | flush_error) : (0x50000 | write_error));
        }
        saved = TEST_REPLACE_BY_RENAME ? MoveFileExW(draft, path, MOVEFILE_REPLACE_EXISTING) :
            ReplaceFileW(path, draft, NULL, 0, NULL, NULL);
        if (!saved) {
            DWORD error = GetLastError();
            HANDLE source = CreateFileW(draft, DELETE, share, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
            DWORD source_error = source == INVALID_HANDLE_VALUE ? GetLastError() : ERROR_SUCCESS;
            if (source != INVALID_HANDLE_VALUE)
                CloseHandle(source);
            HANDLE destination = CreateFileW(path, DELETE, share, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
            DWORD destination_error = destination == INVALID_HANDLE_VALUE ? GetLastError() : ERROR_SUCCESS;
            if (destination != INVALID_HANDLE_VALUE)
                CloseHandle(destination);
            HANDLE preserve = CreateFileW(draft, WRITE_DAC, share, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
            DWORD preserve_error = preserve == INVALID_HANDLE_VALUE ? GetLastError() : ERROR_SUCCESS;
            if (preserve != INVALID_HANDLE_VALUE)
                CloseHandle(preserve);
            DeleteFileW(draft);
            if (source_error)
                return (int)(0x70000 | source_error);
            if (destination_error)
                return (int)(0x80000 | destination_error);
            if (preserve_error)
                return (int)(0x90000 | preserve_error);
            return (int)(0x30000 | error);
        }
        if (!TEST_REPLACE_BY_RENAME) {
            const DWORD dacl = check_immutable_dacl(path, share);
            if (dacl)
                return (int)dacl;
        }
        file = CreateFileW(path, GENERIC_READ, share, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
        if (file == INVALID_HANDLE_VALUE)
            return 8;
    } else {
        file = CreateFileW(path, GENERIC_READ | GENERIC_WRITE, share, NULL,
            OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
        if (file == INVALID_HANDLE_VALUE)
            return (int)(0x40000 | GetLastError());
        LARGE_INTEGER start = {0};
        saved = SetFilePointerEx(file, start, NULL, FILE_BEGIN) &&
            WriteFile(file, HANDOFF_HELPER ? "help" : "edit", 4, &count, NULL) &&
            count == 4 && FlushFileBuffers(file);
    }
    if (!saved) {
        CloseHandle(file);
        return 9;
    }
    if (DeleteFileW(path)) {
        CloseHandle(file);
        return 11;
    }
    /* Keep both objects live so the broker has to empty the job on revocation. */
    HANDLE section = CreateFileMappingW(file, NULL, PAGE_READONLY, 0, 0, NULL);
    const void *view = section ? MapViewOfFile(section, FILE_MAP_READ, 0, 0, 4) : NULL;
    const char *expected = HANDOFF_HELPER ? "help" : (REPLACE_SAVE ? "swap" : "edit");
    if (view && !memcmp(view, expected, 4))
        Sleep(60000);
    if (view)
        UnmapViewOfFile(view);
    if (section)
        CloseHandle(section);
    CloseHandle(file);
    return 10;
}
