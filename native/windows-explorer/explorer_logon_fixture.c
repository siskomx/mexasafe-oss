/* Report only the current Windows token identity for the disposable VM harness. */
#include <windows.h>
#include <sddl.h>
#include <stdio.h>
#include <wchar.h>

static DWORD probe_read_open(const wchar_t *path)
{
    HANDLE file = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (file == INVALID_HANDLE_VALUE)
        return GetLastError();
    CloseHandle(file);
    return ERROR_SUCCESS;
}

int wmain(int argc, wchar_t **argv)
{
    if (argc != 1 && argc != 3 && (argc != 2 || wcscmp(argv[1], L"--hold")))
        return 3;
    HANDLE token;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY | TOKEN_DUPLICATE, &token))
        return 1;
    DWORD user_buffer[64], size = 0, session = 0;
    TOKEN_STATISTICS statistics = {0};
    TOKEN_ELEVATION elevation = {0};
    BOOL interactive = FALSE;
    DWORD sid_buffer[SECURITY_MAX_SID_SIZE / sizeof(DWORD) + 1];
    DWORD sid_size = sizeof(sid_buffer);
    PSID interactive_sid = (PSID)sid_buffer;
    BOOL valid = GetTokenInformation(token, TokenUser, user_buffer, sizeof(user_buffer), &size) &&
        GetTokenInformation(token, TokenStatistics, &statistics, sizeof(statistics), &size) &&
        GetTokenInformation(token, TokenSessionId, &session, sizeof(session), &size) &&
        GetTokenInformation(token, TokenElevation, &elevation, sizeof(elevation), &size) &&
        CreateWellKnownSid(WinInteractiveSid, NULL, interactive_sid, &sid_size) &&
        CheckTokenMembership(NULL, interactive_sid, &interactive);
    CloseHandle(token);
    LPWSTR user = NULL;
    if (!valid || !ConvertSidToStringSidW(((TOKEN_USER *)user_buffer)->User.Sid, &user))
        return 2;
    const LUID logon = statistics.AuthenticationId;
    printf("{\"User\":\"%ls\",\"AuthenticationId\":\"%08lx%08lx\",\"Session\":%lu,"
        "\"Interactive\":%s,\"Unelevated\":%s",
        user, (DWORD)logon.HighPart, logon.LowPart, session, interactive ? "true" : "false",
        elevation.TokenIsElevated ? "false" : "true");
    if (argc == 3)
        printf(",\"FirstOpen\":%lu,\"SecondOpen\":%lu", probe_read_open(argv[1]), probe_read_open(argv[2]));
    puts("}");
    fflush(stdout);
    LocalFree(user);
    if (argc == 2)
        Sleep(60000);
    return 0;
}
