#include "explorer_client.h"
#include <atomic>
#include <cstring>

namespace {
const explorer_client::Id root_session{1}, child_session{2}, grandchild_session{3}, scoped_session{7};
std::atomic<bool> allowed{true};
std::atomic<bool> files_only_once{false};
std::atomic<bool> omit_file_once{false};
std::atomic<bool> child_opened{false};
std::atomic<bool> grandchild_opened{false};
std::atomic<bool> scoped_allowed{true};
std::atomic<bool> root_copy_allowed{false};
std::atomic<bool> fail_listing_once{false};

const std::wstring &fixture_marker() {
    static const auto marker = [] {
        HMODULE module = nullptr;
        wchar_t path[MAX_PATH];
        if (!GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS |
                GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                reinterpret_cast<LPCWSTR>(&allowed), &module))
            return std::wstring{};
        const DWORD length = GetModuleFileNameW(module, path, ARRAYSIZE(path));
        if (!length || length >= ARRAYSIZE(path))
            return std::wstring{};
        return std::wstring(path, length) + L".locked";
    }();
    return marker;
}

bool locked_from_test_runner(bool child) {
    const auto &marker = fixture_marker();
    if (marker.empty() || GetFileAttributesW(marker.c_str()) == INVALID_FILE_ATTRIBUTES)
        return false;
    static std::atomic<bool> observed[2]{};
    if (!observed[child].exchange(true)) {
        const auto signal = marker + (child ? L".child-observed" : L".root-observed");
        const HANDLE event = CreateFileW(signal.c_str(), GENERIC_WRITE, FILE_SHARE_READ, nullptr,
            CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (event != INVALID_HANDLE_VALUE)
            CloseHandle(event);
    }
    return true;
}
}

extern "C" void record_fixture_event(const char *event) {
    const auto &marker = fixture_marker();
    if (marker.empty())
        return;
    const std::wstring path = marker + L".trace";
    const HANDLE file = CreateFileW(path.c_str(), FILE_APPEND_DATA, FILE_SHARE_READ | FILE_SHARE_WRITE,
        nullptr, OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (file != INVALID_HANDLE_VALUE) {
        DWORD bytes = 0;
        WriteFile(file, event, static_cast<DWORD>(std::strlen(event)), &bytes, nullptr);
        CloseHandle(file);
    }
}

extern "C" __declspec(dllexport) void WINAPI SetFixtureAvailable(BOOL value) {
    allowed = value != FALSE;
}

extern "C" __declspec(dllexport) void WINAPI SetFixtureFilesOnlyOnce() {
    files_only_once = true;
}

extern "C" __declspec(dllexport) void WINAPI OmitFixtureFileOnce() {
    omit_file_once = true;
}

extern "C" __declspec(dllexport) void WINAPI SetScopedFixtureAvailable(BOOL value) {
    scoped_allowed = value != FALSE;
}

extern "C" __declspec(dllexport) void WINAPI SetRootCopyFixtureAvailable(BOOL value) {
    root_copy_allowed = value != FALSE;
}

extern "C" __declspec(dllexport) void WINAPI FailFixtureListingOnce() {
    fail_listing_once = true;
}

namespace explorer_client {
bool available(const Id *child) {
    if (child && *child == scoped_session) {
        const auto &marker = fixture_marker();
        return allowed && scoped_allowed && !locked_from_test_runner(true) &&
            (marker.empty() || GetFileAttributesW((marker + L".scoped").c_str()) == INVALID_FILE_ATTRIBUTES);
    }
    return allowed && !locked_from_test_runner(child != nullptr) && (!child ||
        (*child == child_session && child_opened) ||
        (*child == grandchild_session && grandchild_opened));
}

std::optional<WatchState> watch_state(const Id *child) {
    if (!available(child))
        return std::nullopt;
    return WatchState{child ? *child : root_session, 0};
}

bool listing(Listing &view, const Id *child) {
    view = {};
    if (fail_listing_once.exchange(false) || !available(child))
        return false;
    view.session = child ? *child : root_session;
    view.snapshot[0] = 4;
    if (view.session == root_session) {
        if (!files_only_once.exchange(false))
            view.children = {L"Schedules"};
    } else if (view.session == child_session) {
        view.children = {L"Archive"};
    } else if (!omit_file_once.exchange(false)) {
        File file{};
        std::copy(view.session.begin(), view.session.end(), file.row.begin());
        std::copy(view.snapshot.begin(), view.snapshot.end(), file.row.begin() + 16);
        file.row[32] = 5;
        file.row[48] = 6;
        file.name = view.session == scoped_session ? L"imported notes" : L"notes";
        file.size = 4097;
        file.modified = 1704067200;
        view.files.push_back(std::move(file));
    }
    return true;
}

bool files(Listing &result) {
    const bool listed = listing(result);
    result.children.clear();
    return listed;
}

std::optional<Id> navigate_child(const Listing &view, const std::wstring &name, const Id *child) {
    if (!available(child) || view.children != std::vector<std::wstring>{name})
        return std::nullopt;
    if (!child && view.session == root_session && name == L"Schedules") {
        child_opened = true;
        return child_session;
    }
    if (child && view.session == *child && *child == child_session && name == L"Archive") {
        grandchild_opened = true;
        return grandchild_session;
    }
    return std::nullopt;
}

std::optional<std::array<Id, 2>> app_review_scope(const Row &, const Id *) {
    return std::nullopt;
}

std::optional<std::array<Id, 2>> root_copy_scope(const Id &session) {
    if (root_copy_allowed && session == root_session && available(nullptr))
        return std::array<Id, 2>{Id{8}, Id{9}};
    return std::nullopt;
}

std::optional<std::array<Id, 2>> copy_destination(const Id &session, const Id *child) {
    if (!child && root_copy_scope(session))
        return std::array<Id, 2>{Id{8}, session};
    if (child && *child == grandchild_session && session == *child &&
            root_copy_allowed && available(child))
        return std::array<Id, 2>{Id{8}, session};
    return std::nullopt;
}

HRESULT open(HWND, const Row &, const Id *) {
    return E_ACCESSDENIED;
}
}
