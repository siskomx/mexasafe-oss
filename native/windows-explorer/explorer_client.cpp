#define UNICODE
#define _UNICODE
#include "explorer_client.h"

#include <bcrypt.h>
#include <commctrl.h>
#include <algorithm>
#include <cstring>
#include <cwchar>
#include <memory>
#include <new>

#pragma comment(linker, "/manifestdependency:\"type='win32' name='Microsoft.Windows.Common-Controls' version='6.0.0.0' processorArchitecture='*' publicKeyToken='6595b64144ccf1df' language='*'\"")

namespace explorer_client {
namespace {
constexpr size_t header = 19;
constexpr unsigned files_limit = 256;
constexpr unsigned children_limit = 4096;
constexpr unsigned page_size = 16;
constexpr DWORD client_access = 0x00120183;
constexpr DWORD reply_capacity = 32000;
constexpr BYTE connect_tag = 10;
constexpr BYTE app_requirements_tag = 11;
constexpr BYTE root_copy_scope_tag = 12;
constexpr BYTE copy_destination_tag = 13;
constexpr BYTE pending_tag = 118;
constexpr BYTE denied_tag = 129;
constexpr BYTE unavailable_tag = 130;
constexpr BYTE stale_tag = 131;
constexpr BYTE navigate_child_tag = 213;
using Frame = std::vector<BYTE>;

struct Handle {
    HANDLE value = nullptr;
    ~Handle() { if (value && value != INVALID_HANDLE_VALUE) CloseHandle(value); }
};
struct Service {
    SC_HANDLE value = nullptr;
    ~Service() { if (value) CloseServiceHandle(value); }
};

DWORD service_process(SC_HANDLE service) {
    SERVICE_STATUS_PROCESS status{};
    DWORD bytes = 0;
    return QueryServiceStatusEx(service, SC_STATUS_PROCESS_INFO,
               reinterpret_cast<BYTE *>(&status), sizeof status, &bytes) &&
            status.dwCurrentState == SERVICE_RUNNING ? status.dwProcessId : 0;
}

bool pipe_owner(HANDLE pipe, SC_HANDLE service) {
    ULONG actual = 0;
    const DWORD expected = service_process(service);
    return expected && GetNamedPipeServerProcessId(pipe, &actual) && actual == expected;
}

bool exchange(BYTE tag, const Frame &payload, Frame &reply, const Id *child = nullptr,
        Id *request_id = nullptr) {
    Frame request(header, 0);
    request[0] = 1;
    request[18] = tag;
    if (BCryptGenRandom(nullptr, request.data() + 2, 16, BCRYPT_USE_SYSTEM_PREFERRED_RNG) < 0)
        return false;
    request.insert(request.end(), payload.begin(), payload.end());

    Handle token;
    TOKEN_STATISTICS stats{};
    DWORD bytes = 0;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token.value) ||
        !GetTokenInformation(token.value, TokenStatistics, &stats, sizeof stats, &bytes))
        return false;
    const auto logon = (static_cast<std::uint64_t>(static_cast<DWORD>(stats.AuthenticationId.HighPart)) << 32)
        | stats.AuthenticationId.LowPart;
    const std::wstring name = endpoint_name(logon, child);

    Service manager{OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT)};
    Service service{manager.value ? OpenServiceW(manager.value, L"Mexasafe", SERVICE_QUERY_STATUS) : nullptr};
    if (!service.value)
        return false;

    Handle pipe;
    const ULONGLONG until = GetTickCount64() + 1100;
    do {
        pipe.value = CreateFileW(name.c_str(), client_access, 0, nullptr, OPEN_EXISTING,
            SECURITY_SQOS_PRESENT | SECURITY_IMPERSONATION, nullptr);
        if (pipe.value != INVALID_HANDLE_VALUE)
            break;
        if (GetLastError() != ERROR_PIPE_BUSY)
            return false;
        Sleep(8);
    } while (GetTickCount64() < until);
    if (pipe.value == INVALID_HANDLE_VALUE || !pipe_owner(pipe.value, service.value))
        return false;
    DWORD flags = PIPE_READMODE_MESSAGE | PIPE_NOWAIT;
    if (!SetNamedPipeHandleState(pipe.value, &flags, nullptr, nullptr) ||
        !WriteFile(pipe.value, request.data(), static_cast<DWORD>(request.size()), &bytes, nullptr) ||
        bytes != request.size())
        return false;
    reply.resize(reply_capacity);
    do {
        if (ReadFile(pipe.value, reply.data(), static_cast<DWORD>(reply.size()), &bytes, nullptr)) {
            if (bytes < header || !pipe_owner(pipe.value, service.value) ||
                !std::equal(request.begin(), request.begin() + 18, reply.begin()))
                return false;
            reply.resize(bytes);
            const BYTE received = 1;
            DWORD sent = 0;
            WriteFile(pipe.value, &received, sizeof received, &sent, nullptr);
            if (request_id)
                std::copy_n(request.data() + 2, request_id->size(), request_id->begin());
            return true;
        }
        if (GetLastError() != ERROR_NO_DATA)
            return false;
        Sleep(8);
    } while (GetTickCount64() < until);
    return false;
}

bool nonzero(const BYTE *bytes) {
    return std::any_of(bytes, bytes + 16, [](BYTE byte) { return byte != 0; });
}

bool label(const BYTE *bytes, size_t count, std::wstring &result) {
    if (!count || std::find(bytes, bytes + count, 0) != bytes + count)
        return false;
    const auto text = reinterpret_cast<const char *>(bytes);
    const int size = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, text, static_cast<int>(count), nullptr, 0);
    if (!size)
        return false;
    result.resize(size);
    return MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, text, static_cast<int>(count), result.data(), size) == size;
}

bool component_label(const BYTE *bytes, size_t count, std::wstring &result) {
    return label(bytes, count, result) && result != L"." && result != L".." &&
        result.find_first_of(L"/\\") == std::wstring::npos;
}

struct App {
    Id id;
    bool edit;
    std::wstring name;
};

HRESULT choose_application(HWND owner, const wchar_t *file, const std::vector<App> &apps,
        size_t &selected) {
    if (apps.empty())
        return HRESULT_FROM_WIN32(ERROR_NO_ASSOCIATION);
    if (apps.size() == 1) {
        selected = 0;
        return S_OK;
    }
    constexpr int first = 100;
    std::vector<std::wstring> labels;
    labels.reserve(apps.size());
    for (const auto &app : apps)
        labels.push_back(app.name + (app.edit ? L"\nView and edit" : L"\nView only"));
    std::vector<TASKDIALOG_BUTTON> buttons;
    buttons.reserve(apps.size());
    for (size_t i = 0; i < labels.size(); ++i)
        buttons.push_back({first + static_cast<int>(i), labels[i].c_str()});
    TASKDIALOGCONFIG dialog{};
    dialog.cbSize = sizeof dialog;
    dialog.hwndParent = owner ? GetAncestor(owner, GA_ROOT) : nullptr;
    dialog.dwFlags = TDF_USE_COMMAND_LINKS | TDF_ALLOW_DIALOG_CANCELLATION | TDF_POSITION_RELATIVE_TO_WINDOW;
    dialog.dwCommonButtons = TDCBF_CANCEL_BUTTON;
    dialog.pszWindowTitle = L"Mexasafe";
    dialog.pszMainInstruction = L"Choose an approved app";
    dialog.pszContent = file;
    dialog.cButtons = static_cast<UINT>(buttons.size());
    dialog.pButtons = buttons.data();
    int choice = IDCANCEL;
    const HRESULT result = TaskDialogIndirect(&dialog, &choice, nullptr, nullptr);
    if (FAILED(result))
        return result;
    if (choice < first || static_cast<size_t>(choice - first) >= apps.size())
        return HRESULT_FROM_WIN32(ERROR_CANCELLED);
    selected = static_cast<size_t>(choice - first);
    return S_OK;
}

bool applications(const Row &row, std::vector<App> &result, const Id *child) {
    Id after{};
    constexpr size_t entry_bytes = 273;
    for (size_t page = 0; page < 32; ++page) {
        Frame payload(row.begin(), row.end());
        payload.insert(payload.end(), after.begin(), after.end());
        payload.push_back(1); // Existing folder approval required.
        Frame reply;
        if (!exchange(119, payload, reply, child) || reply[18] != 120 ||
            reply.size() != header + 2 + 8 * entry_bytes)
            return false;
        const BYTE count = reply[19], more = reply[20];
        if (count > 8 || more > 1 || (more && count != 8))
            return false;
        for (size_t i = 0; i < count; ++i) {
            const BYTE *entry = reply.data() + header + 2 + i * entry_bytes;
            App app{};
            std::copy_n(entry, 16, app.id.begin());
            if (app.id <= after || entry[16] > 1 || !label(entry + 18, entry[17], app.name))
                return false;
            app.edit = entry[16] != 0;
            after = app.id;
            result.push_back(std::move(app));
        }
        if (!more)
            return true;
    }
    return false;
}

struct OpenReceipt {
    HMODULE module = nullptr;
    Id session{};
    Id request{};
    std::optional<Id> child;
};

HRESULT open_submission_result(const Frame &reply) {
    if (reply.size() != header)
        return HRESULT_FROM_WIN32(ERROR_INVALID_DATA);
    switch (reply[18]) {
    case pending_tag: return S_OK;
    case denied_tag: return E_ACCESSDENIED;
    case unavailable_tag: return HRESULT_FROM_WIN32(ERROR_NOT_READY);
    case stale_tag: return HRESULT_FROM_WIN32(ERROR_RETRY);
    default: return HRESULT_FROM_WIN32(ERROR_INVALID_DATA);
    }
}

DWORD WINAPI observe_open(LPVOID input) {
    auto receipt = std::unique_ptr<OpenReceipt>(static_cast<OpenReceipt *>(input));
    const HMODULE retained = receipt->module;
    const wchar_t *message = L"Mexasafe could not confirm that the approved app opened the file.";
    try {
        Frame payload(receipt->session.begin(), receipt->session.end());
        payload.insert(payload.end(), receipt->request.begin(), receipt->request.end());
        const ULONGLONG deadline = GetTickCount64() + 75000;
        while (GetTickCount64() < deadline) {
            Sleep(750);
            Frame reply;
            if (!exchange(217, payload, reply, receipt->child ? &*receipt->child : nullptr))
                continue;
            if (reply.size() != header + 16 || reply[18] != 86) {
                message = L"Mexasafe can no longer check this protected open.";
                break;
            }
            const BYTE state = reply[header];
            if (state == 2) { // Active after protected file delivery.
                message = nullptr;
                break;
            }
            if (state == 1 || state == 5 || state == 9 || state == 15)
                continue;
            if (state == 14)
                message = L"The protected file changed. Refresh Mexasafe in File Explorer and try again.";
            else if (state == 16)
                message = L"Mexasafe started the approved app, but delivery of the protected file timed out.";
            else if (state == 11)
                message = L"The approved app did not open the protected file.";
            else if (state == 10 || state == 18)
                message = L"Mexasafe could not start or connect to the approved app in its protected session.";
            else if (state == 20 || state == 21)
                message = L"Mexasafe could not prepare a protected workspace for this file.";
            else
                message = L"The protected open ended before Mexasafe delivered the file.";
            break;
        }
    } catch (const std::bad_alloc &) {
        // The open still runs under broker authority.
    }
    receipt.reset();
    if (message)
        MessageBoxW(nullptr, message, L"Mexasafe", MB_OK | MB_ICONWARNING | MB_SETFOREGROUND);
    FreeLibraryAndExitThread(retained, 0);
}

void watch_open(const Row &row, const Id &request, const Id *child) {
    auto receipt = std::unique_ptr<OpenReceipt>(new (std::nothrow) OpenReceipt());
    if (!receipt)
        return;
    std::copy_n(row.begin(), receipt->session.size(), receipt->session.begin());
    receipt->request = request;
    if (child)
        receipt->child = *child;
    static const BYTE module_anchor = 0;
    if (!GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS,
            reinterpret_cast<LPCWSTR>(&module_anchor), &receipt->module))
        return;
    auto *context = receipt.release();
    const HANDLE thread = CreateThread(nullptr, 0, observe_open, context, 0, nullptr);
    if (thread) {
        CloseHandle(thread);
    } else {
        FreeLibrary(context->module);
        delete context;
    }
}
}

std::wstring endpoint_name(std::uint64_t logon, const Id *child) {
    constexpr wchar_t hex[] = L"0123456789abcdef";
    std::wstring name = L"\\\\.\\pipe\\Mexasafe.Explorer.";
    for (int shift = 60; shift >= 0; shift -= 4)
        name.push_back(hex[(logon >> shift) & 15]);
    if (child) {
        name.push_back(L'.');
        for (BYTE byte : *child) {
            name.push_back(hex[byte >> 4]);
            name.push_back(hex[byte & 15]);
        }
    }
    return name;
}

std::optional<Id> decode_session_reply(const Frame &reply, BYTE tag, const Id *expected) {
    if (reply.size() != header + 16 || reply[18] != tag || !nonzero(reply.data() + header))
        return std::nullopt;
    Id found{};
    std::copy_n(reply.data() + header, found.size(), found.begin());
    if (expected && found != *expected)
        return std::nullopt;
    return found;
}

bool available(const Id *child) {
    Frame reply;
    return exchange(connect_tag, {}, reply, child)
        && decode_session_reply(reply, connect_tag, child).has_value();
}

std::optional<WatchState> watch_state(const Id *child) {
    Frame reply;
    unsigned files = 0;
    std::uint64_t revision = 0;
    const bool watch_revision = exchange(connect_tag, {2}, reply, child);
    if (watch_revision || exchange(connect_tag, {1}, reply, child)) {
        if (reply.size() != header + (watch_revision ? 26 : 18))
            return std::nullopt;
        files = reply[header + 16] | (static_cast<unsigned>(reply[header + 17]) << 8);
        if (files > 256)
            return std::nullopt;
        if (watch_revision) {
            for (unsigned byte = 0; byte < 8; ++byte)
                revision |= static_cast<std::uint64_t>(reply[header + 18 + byte]) << (byte * 8);
        }
        reply.resize(header + 16);
    } else if (!exchange(connect_tag, {}, reply, child)) {
        return std::nullopt;
    }
    const auto session = decode_session_reply(reply, connect_tag, child);
    if (!session)
        return std::nullopt;
    return WatchState{*session, files, revision};
}

std::optional<Frame> encode_child_selection(const Listing &listing, const std::wstring &name) {
    if (!nonzero(listing.session.data()) || !nonzero(listing.snapshot.data()) ||
        name.empty() || name.size() > 255 || name == L"." || name == L".." ||
        name.find_first_of(L"/\\") != std::wstring::npos || name.find(L'\0') != std::wstring::npos ||
        std::find(listing.children.begin(), listing.children.end(), name) == listing.children.end())
        return std::nullopt;

    const int units = static_cast<int>(name.size());
    const int bytes = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, name.data(), units,
        nullptr, 0, nullptr, nullptr);
    if (bytes <= 0 || bytes > 255)
        return std::nullopt;
    Frame payload(listing.session.begin(), listing.session.end());
    payload.insert(payload.end(), listing.snapshot.begin(), listing.snapshot.end());
    const size_t prefix = payload.size();
    payload.resize(prefix + static_cast<size_t>(bytes));
    if (WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, name.data(), units,
            reinterpret_cast<char *>(payload.data() + prefix), bytes, nullptr, nullptr) != bytes)
        return std::nullopt;
    return payload;
}

std::optional<Id> navigate_child(const Listing &listing, const std::wstring &name, const Id *child) {
    if (child && *child != listing.session)
        return std::nullopt;
    const auto payload = encode_child_selection(listing, name);
    Frame reply;
    if (!payload || !exchange(navigate_child_tag, *payload, reply, child))
        return std::nullopt;
    const auto pending = decode_session_reply(reply, pending_tag);
    return pending != listing.session ? pending : std::nullopt;
}

static std::uint64_t read_u64_le(const BYTE *bytes) {
    std::uint64_t value = 0;
    for (unsigned i = 0; i < 8; ++i)
        value |= static_cast<std::uint64_t>(bytes[i]) << (i * 8);
    return value;
}

std::optional<ListingPage> decode_listing_page(const Frame &reply,
        const Id &session, const Id &snapshot, unsigned offset, bool include_children,
        bool include_dates) {
    const unsigned limit = files_limit + (include_children ? children_limit : 0);
    if (!nonzero(session.data()) || offset >= limit || offset % page_size ||
        (offset != 0) != nonzero(snapshot.data()) || reply.size() < header + 16 ||
        !nonzero(reply.data() + header) ||
        (offset && !std::equal(snapshot.begin(), snapshot.end(), reply.data() + header)))
        return std::nullopt;

    ListingPage page;
    page.items.session = session;
    std::copy_n(reply.data() + header, 16, page.items.snapshot.begin());
    if (reply[18] == 154 && reply.size() == header + 16 && !offset)
        return page;

    size_t position = header + 21 + (include_children ? 1 : 0);
    if (reply[18] != 113 || reply.size() < position ||
        (static_cast<unsigned>(reply[35]) | (static_cast<unsigned>(reply[36]) << 8)) != offset)
        return std::nullopt;
    const BYTE flags = reply[37];
    const unsigned parent_count = reply[38];
    const unsigned file_count = reply[39];
    const unsigned child_count = include_children ? reply[40] : 0;
    const unsigned count = file_count + child_count;
    page.more = (flags & 1) != 0;
    if ((flags & ~static_cast<unsigned>(include_children ? 5 : 1)) ||
        (include_children && parent_count) || (child_count && !(flags & 4)) ||
        !count || count > page_size || (file_count && offset + file_count > files_limit) ||
        offset + count > limit ||
        (page.more && (count != page_size || offset + count == limit)))
        return std::nullopt;

    for (unsigned parent = 0; parent < parent_count; ++parent) {
        if (position == reply.size() || reply.size() - position - 1 < reply[position])
            return std::nullopt;
        position += 1 + reply[position];
    }
    for (unsigned i = 0; i < file_count; ++i) {
        if (reply.size() - position < 41)
            return std::nullopt;
        const BYTE *row = reply.data() + position;
        const BYTE length = row[40];
        if (!nonzero(row) || !nonzero(row + 16) || reply.size() - position - 41 < length)
            return std::nullopt;
        File file{};
        std::copy(session.begin(), session.end(), file.row.begin());
        std::copy(page.items.snapshot.begin(), page.items.snapshot.end(), file.row.begin() + 16);
        std::copy_n(row, 32, file.row.begin() + 32);
        file.size = read_u64_le(row + 32);
        if (!component_label(row + 41, length, file.name))
            return std::nullopt;
        page.items.files.push_back(std::move(file));
        position += 41 + length;
    }
    for (unsigned i = 0; i < child_count; ++i) {
        if (position == reply.size() || reply.size() - position - 1 < reply[position])
            return std::nullopt;
        const BYTE length = reply[position++];
        std::wstring child;
        if (!component_label(reply.data() + position, length, child))
            return std::nullopt;
        page.items.children.push_back(std::move(child));
        position += length;
    }
    if (include_dates) {
        if (reply.size() - position != page.items.files.size() * 8)
            return std::nullopt;
        for (auto &file : page.items.files) {
            file.modified = read_u64_le(reply.data() + position);
            position += 8;
        }
    }
    return position == reply.size() ? std::make_optional(std::move(page)) : std::nullopt;
}

namespace {
bool fetch_listing(Listing &result, bool include_children, const Id *child) {
    result = {};
    Frame found;
    if (!exchange(connect_tag, {}, found, child))
        return false;
    Listing list;
    const auto session = decode_session_reply(found, connect_tag, child);
    if (!session)
        return false;
    list.session = *session;
    const unsigned limit = files_limit + (include_children ? children_limit : 0);
    for (unsigned offset = 0; offset < limit; offset += page_size) {
        Frame payload(list.session.begin(), list.session.end());
        payload.insert(payload.end(), list.snapshot.begin(), list.snapshot.end());
        payload.push_back(static_cast<BYTE>(offset));
        payload.push_back(static_cast<BYTE>(offset >> 8));
        payload.push_back(1); // Request the current committed version's timestamp.
        Frame reply;
        if (!exchange(include_children ? 134 : 112, payload, reply, child))
            return false;
        auto page = decode_listing_page(reply, list.session, list.snapshot, offset, include_children, true);
        if (!page)
            return false;
        list.snapshot = page->items.snapshot;
        for (auto &file : page->items.files)
            list.files.push_back(std::move(file));
        for (auto &name : page->items.children)
            list.children.push_back(std::move(name));
        if (!page->more) {
            Frame confirm(list.session.begin(), list.session.end());
            confirm.insert(confirm.end(), list.snapshot.begin(), list.snapshot.end());
            if (!exchange(228, confirm, reply, child) || reply.size() != header ||
                reply[18] != pending_tag)
                return false;
            result = std::move(list);
            return true;
        }
    }
    return false;
}
}

bool listing(Listing &result, const Id *child) {
    return fetch_listing(result, true, child);
}

bool files(Listing &result) {
    return fetch_listing(result, false, nullptr);
}

HRESULT open(HWND owner, const Row &requested, const Id *child) {
    // A save of another file changes the folder snapshot. Rebind only the same
    // session, resource and saved version before asking for an app.
    Listing view;
    auto &current = view.files;
    if (!fetch_listing(view, false, child))
        return E_ACCESSDENIED;
    const auto selected = std::find_if(current.begin(), current.end(), [&](const File &file) {
        return same_file(requested, file.row);
    });
    if (selected == current.end())
        return HRESULT_FROM_WIN32(ERROR_RETRY);
    const auto &row = selected->row;
    std::vector<App> apps;
    if (!applications(row, apps, child))
        return E_ACCESSDENIED;
    size_t choice = 0;
    const HRESULT selection = choose_application(owner, selected->name.c_str(), apps, choice);
    if (FAILED(selection))
        return selection;
    if (apps.size() > 1) {
        // Explorer can re-enumerate the folder while the chooser is open.
        if (!fetch_listing(view, false, child))
            return E_ACCESSDENIED;
    }
    const auto &app = apps[choice];
    const auto latest = std::find_if(current.begin(), current.end(), [&](const File &file) {
        return same_file(requested, file.row);
    });
    if (latest == current.end())
        return HRESULT_FROM_WIN32(ERROR_RETRY);
    Frame payload(latest->row.begin(), latest->row.end());
    payload.insert(payload.end(), app.id.begin(), app.id.end());
    payload.push_back(app.edit ? 0x82 : 0x81);
    Frame reply;
    Id request{};
    if (!exchange(117, payload, reply, child, &request))
        return HRESULT_FROM_WIN32(ERROR_NOT_READY);
    const HRESULT submitted = open_submission_result(reply);
    if (FAILED(submitted))
        return submitted;
    watch_open(latest->row, request, child);
    return S_OK;
}

static std::optional<std::array<Id, 2>> fetch_scope(BYTE tag, const Frame &payload, const Id *child) {
    Frame reply;
    if (!exchange(tag, payload, reply, child) || reply.size() != header + 32 || reply[18] != tag ||
        !nonzero(reply.data() + header) || !nonzero(reply.data() + header + 16))
        return std::nullopt;
    std::array<Id, 2> scope{};
    std::copy_n(reply.begin() + header, 16, scope[0].begin());
    std::copy_n(reply.begin() + header + 16, 16, scope[1].begin());
    return scope;
}

std::optional<std::array<Id, 2>> root_copy_scope(const Id &session) {
    return fetch_scope(root_copy_scope_tag, Frame(session.begin(), session.end()), nullptr);
}

std::optional<std::array<Id, 2>> copy_destination(const Id &session, const Id *child) {
    const auto scope = fetch_scope(copy_destination_tag, Frame(session.begin(), session.end()), child);
    return scope && (*scope)[1] == session ? scope : std::nullopt;
}

std::optional<std::array<Id, 2>> app_review_scope(const Row &requested, const Id *child) {
    Listing view;
    if (!fetch_listing(view, false, child))
        return std::nullopt;
    const auto selected = std::find_if(view.files.begin(), view.files.end(), [&](const File &file) {
        return same_file(requested, file.row);
    });
    if (selected == view.files.end())
        return std::nullopt;
    return fetch_scope(app_requirements_tag, Frame(selected->row.begin(), selected->row.end()), child);
}

#ifdef MEXASAFE_EXPLORER_CLIENT_TEST
bool test_open_submission_reply() {
    Frame reply(header, 0);
    reply[18] = 118;
    if (open_submission_result(reply) != S_OK)
        return false;
    reply[18] = 129;
    if (open_submission_result(reply) != E_ACCESSDENIED)
        return false;
    reply[18] = 130;
    if (open_submission_result(reply) != HRESULT_FROM_WIN32(ERROR_NOT_READY))
        return false;
    reply[18] = 131;
    if (open_submission_result(reply) != HRESULT_FROM_WIN32(ERROR_RETRY))
        return false;
    reply[18] = 0;
    if (open_submission_result(reply) != HRESULT_FROM_WIN32(ERROR_INVALID_DATA))
        return false;
    reply[18] = 118;
    reply.push_back(0);
    return open_submission_result(reply) == HRESULT_FROM_WIN32(ERROR_INVALID_DATA);
}

bool test_approved_app_choice(bool interactive) {
    constexpr size_t unset = static_cast<size_t>(-1);
    size_t choice = unset;
    const wchar_t *file = L"Disposable notes";
    if (choose_application(nullptr, file, {}, choice) != HRESULT_FROM_WIN32(ERROR_NO_ASSOCIATION)
        || choice != unset)
        return false;
    const App editor{Id{1}, true, L"Disposable Editor"};
    if (choose_application(nullptr, file, {editor}, choice) != S_OK || choice != 0)
        return false;
    if (!interactive)
        return true;
    const App viewer{Id{2}, false, L"Disposable Viewer"};
    return choose_application(nullptr, file, {editor, viewer}, choice) == S_OK && choice == 1;
}
#endif
}
