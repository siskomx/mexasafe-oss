/* Synthetic startup only. Exit status is the exact first failed Win32 call. */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <wchar.h>

int WINAPI wWinMain(HINSTANCE instance, HINSTANCE previous, PWSTR command, int show)
{
    wchar_t path[32768], desktop[256];
    DWORD used = 0;
    BYTE header[2];
    HANDLE image, self;
    HMODULE user32;
    typedef HDESK (WINAPI *ThreadDesktop)(DWORD);
    typedef BOOL (WINAPI *ObjectInfo)(HANDLE, int, PVOID, DWORD, LPDWORD);
    ThreadDesktop thread_desktop;
    ObjectInfo object_info;
    UNREFERENCED_PARAMETER(instance);
    UNREFERENCED_PARAMETER(previous);
    UNREFERENCED_PARAMETER(command);
    UNREFERENCED_PARAMETER(show);
    SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX | SEM_NOOPENFILEERRORBOX);
    if (!GetModuleFileNameW(NULL, path, ARRAYSIZE(path))) return (int)GetLastError();
    image = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_DELETE,
        NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (image == INVALID_HANDLE_VALUE) return (int)GetLastError();
    if (!ReadFile(image, header, sizeof(header), &used, NULL)) {
        DWORD error = GetLastError(); CloseHandle(image); return (int)error;
    }
    CloseHandle(image);
    if (used != 2 || header[0] != 'M' || header[1] != 'Z') return ERROR_INVALID_DATA;
    user32 = LoadLibraryW(L"user32.dll");
    if (!user32) return (int)GetLastError();
    thread_desktop = (ThreadDesktop)(void *)GetProcAddress(user32, "GetThreadDesktop");
    object_info = (ObjectInfo)(void *)GetProcAddress(user32, "GetUserObjectInformationW");
    if (!thread_desktop || !object_info) return ERROR_PROC_NOT_FOUND;
    if (!object_info(thread_desktop(GetCurrentThreadId()), 2, desktop, sizeof(desktop), &used))
        return (int)GetLastError();
    if (wcsncmp(desktop, L"Mexasafe-", 9)) return ERROR_INVALID_NAME;
    self = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE, FALSE, GetCurrentProcessId());
    if (!self) return (int)GetLastError();
    CloseHandle(self);
    FreeLibrary(user32);
    return 0;
}
