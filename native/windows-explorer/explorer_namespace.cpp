#define UNICODE
#define _UNICODE
#include <windows.h>
#include <bcrypt.h>
#include <commctrl.h>
#include <exdisp.h>
#include <oleauto.h>
#include <shlobj.h>
#include <shlwapi.h>
#include <strsafe.h>
#include <propkey.h>
#include <servprov.h>
#include <shlguid.h>
#include <wrl/client.h>

#include <atomic>
#include <cstring>
#include <cwchar>
#include <map>
#include <memory>
#include <mutex>
#include <new>
#include <set>
#include <string_view>
#include "explorer_client.h"

// {B3388149-0DA0-4680-BA45-FD97E6E14977}
static const CLSID MexasafeFolder = {
    0xb3388149, 0x0da0, 0x4680, {0xba, 0x45, 0xfd, 0x97, 0xe6, 0xe1, 0x49, 0x77}};
static HMODULE module;
static std::atomic<long> references;
static std::atomic<bool> watching;
static std::mutex scoped_watchers_mutex;
static std::set<explorer_client::Id> scoped_watchers;
#ifdef MEXASAFE_EXPLORER_FIXTURE
extern "C" void record_fixture_event(const char *event);
#endif
#ifdef MEXASAFE_EXPLORER_SCOPE_TRACE
static void trace_scope(const char *stage) {
    wchar_t path[MAX_PATH];
    const DWORD length = GetTempPathW(ARRAYSIZE(path), path);
    if (!length || length >= ARRAYSIZE(path) || !PathAppendW(path, L"Mexasafe-scoped-shell-116721.log"))
        return;
    char line[160];
    if (FAILED(StringCchPrintfA(line, ARRAYSIZE(line), "%lu %s\r\n", GetCurrentProcessId(), stage)))
        return;
    const HANDLE file = CreateFileW(path, FILE_APPEND_DATA, FILE_SHARE_READ | FILE_SHARE_WRITE,
        nullptr, OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (file == INVALID_HANDLE_VALUE)
        return;
    DWORD written;
    WriteFile(file, line, static_cast<DWORD>(std::strlen(line)), &written, nullptr);
    CloseHandle(file);
}

static void trace_scope_result(const char *stage, HRESULT result) {
    char message[128];
    if (SUCCEEDED(StringCchPrintfA(message, ARRAYSIZE(message), "%s: 0x%08lx", stage,
            static_cast<unsigned long>(result))))
        trace_scope(message);
}
#endif
enum class RootAction : BYTE { None, Unlock, Setup = 5, ImportedFolders, Copy };
static constexpr size_t ActionItemSize = 5;
static constexpr size_t RootCopyItemSize = 3 + sizeof(explorer_client::Id) + 2;
static constexpr USHORT FileIdSize = 3 + sizeof(explorer_client::Row);
static constexpr BYTE ScopedFolderItem = 4;
static constexpr std::wstring_view ScopedPrefix = L"mexasafe:session-";
using explorer_client::Id;
using explorer_client::Row;

struct DetailColumn {
    const PROPERTYKEY *key;
    const wchar_t *label;
    SHCOLSTATEF state;
    int width;
};
static constexpr DetailColumn columns[] = {
    {&PKEY_ItemNameDisplay, L"Name", SHCOLSTATE_TYPE_STR | SHCOLSTATE_ONBYDEFAULT, 32},
    {&PKEY_ItemTypeText, L"Type", SHCOLSTATE_TYPE_STR | SHCOLSTATE_ONBYDEFAULT, 23},
    {&PKEY_Size, L"Size", SHCOLSTATE_TYPE_INT | SHCOLSTATE_ONBYDEFAULT, 15},
    {&PKEY_DateModified, L"Date modified (UTC)", SHCOLSTATE_TYPE_DATE | SHCOLSTATE_ONBYDEFAULT, 22},
};

static bool committed_time(std::uint64_t seconds, SYSTEMTIME &utc) {
    constexpr std::uint64_t unix_epoch = 11644473600;
    constexpr std::uint64_t ticks_per_second = 10000000;
    if (!seconds || seconds > (UINT64_MAX / ticks_per_second) - unix_epoch)
        return false;
    const auto ticks = (seconds + unix_epoch) * ticks_per_second;
    const FILETIME time{static_cast<DWORD>(ticks), static_cast<DWORD>(ticks >> 32)};
    return FileTimeToSystemTime(&time, &utc) != 0;
}

struct FreePidl {
    void operator()(void *pidl) const { CoTaskMemFree(pidl); }
};
using OwnedPidl = std::unique_ptr<void, FreePidl>;
using Microsoft::WRL::ComPtr;
static HRESULT top_level_browser(IUnknown *site, IShellBrowser **browser);

static HRESULT leave_revoked_view(IShellView *view) {
    HWND expected = nullptr;
    if (FAILED(view->GetWindow(&expected)) || !expected)
        return E_HANDLE;

    ComPtr<IShellWindows> windows;
    HRESULT result = CoCreateInstance(CLSID_ShellWindows, nullptr, CLSCTX_LOCAL_SERVER,
        IID_PPV_ARGS(&windows));
    if (FAILED(result))
        return result;
    long count = 0;
    result = windows->get_Count(&count);
    if (FAILED(result))
        return result;
    for (long i = 0; i < count; ++i) {
        VARIANT index{};
        index.vt = VT_I4;
        index.lVal = i;
        ComPtr<IDispatch> site;
        ComPtr<IShellBrowser> browser;
        ComPtr<IShellView> active;
        HWND window = nullptr;
        if (FAILED(windows->Item(index, &site)) || FAILED(top_level_browser(site.Get(), &browser)) ||
            FAILED(browser->QueryActiveShellView(&active)) || FAILED(active->GetWindow(&window)) ||
            window != expected)
            continue;

        PIDLIST_ABSOLUTE parsed = nullptr;
        result = SHParseDisplayName(
            L"::{20D04FE0-3AEA-1069-A2D8-08002B30309D}\\::{B3388149-0DA0-4680-BA45-FD97E6E14977}",
            nullptr, &parsed, 0, nullptr);
        const OwnedPidl root(parsed);
        if (FAILED(result) || !root)
            return FAILED(result) ? result : E_FAIL;
        return browser->BrowseObject(static_cast<PCIDLIST_ABSOLUTE>(root.get()),
            SBSP_ABSOLUTE | SBSP_SAMEBROWSER | SBSP_ACTIVATE_NOFOCUS | SBSP_WRITENOHISTORY);
    }
    return HRESULT_FROM_WIN32(ERROR_NOT_FOUND);
}

static std::mutex folder_views_mutex;
struct FolderView {
    const void *identity;
    std::optional<Id> scoped_root;
    std::optional<Id> session;
    HWND window = nullptr;
    UINT_PTR token = 0;
};
static std::map<const void *, FolderView> folder_views;

static UINT child_refresh_message() {
    static const UINT message = RegisterWindowMessageW(
        L"Mexasafe.FolderRefresh.{B3388149-0DA0-4680-BA45-FD97E6E14977}");
    return message;
}

static void refresh_folder_views(const std::optional<Id> &scoped_root,
        const std::optional<Id> &session,
        bool revoked) {
    std::vector<OwnedPidl> views;
    {
        const std::lock_guard<std::mutex> lock(folder_views_mutex);
        views.reserve(folder_views.size());
        for (const auto &entry : folder_views) {
            const auto &view = entry.second;
            if (view.scoped_root != scoped_root || (!revoked && view.session != session))
                continue;
            const UINT message = child_refresh_message();
            if (view.window && message && PostMessageW(view.window, message, view.token, revoked)) {
#ifdef MEXASAFE_EXPLORER_FIXTURE
                record_fixture_event("queued direct refresh\n");
#endif
                continue;
            }
#ifdef MEXASAFE_EXPLORER_FIXTURE
            record_fixture_event("queued Shell notification\n");
#endif
            const auto pidl = static_cast<PCIDLIST_ABSOLUTE>(view.identity);
            if (auto copy = ILCloneFull(pidl))
                views.emplace_back(static_cast<void *>(copy));
        }
    }
    for (const auto &view : views)
        SHChangeNotify(SHCNE_UPDATEDIR, SHCNF_IDLIST | SHCNF_FLUSHNOWAIT, view.get(), nullptr);
}

struct Item {
    Row row{};
    bool folder = false;
    bool scoped = false;
    RootAction action = RootAction::None;
};

static std::optional<Item> parse_scoped_folder(std::wstring_view name) {
    if (name.substr(0, ScopedPrefix.size()) != ScopedPrefix ||
        name.size() != ScopedPrefix.size() + Id{}.size() * 2)
        return std::nullopt;
    name.remove_prefix(ScopedPrefix.size());
    Item item{{}, true, true};
    for (size_t i = 0; i < name.size(); ++i) {
        const wchar_t digit = name[i];
        const unsigned value = digit >= L'0' && digit <= L'9' ? digit - L'0'
            : digit >= L'a' && digit <= L'f' ? digit - L'a' + 10 : 16;
        if (value >= 16)
            return std::nullopt;
        item.row[i / 2] |= static_cast<BYTE>(value << (i % 2 ? 0 : 4));
    }
    if (std::all_of(item.row.begin(), item.row.begin() + 16, [](BYTE b) { return b == 0; }))
        return std::nullopt;
    return item;
}

static Id scoped_session(const Item &item) {
    Id session{};
    std::copy_n(item.row.begin(), session.size(), session.begin());
    return session;
}

static std::optional<Row> child_row(const explorer_client::Listing &view, const std::wstring &name) {
    static const auto secret = []() -> std::optional<Id> {
        Id key{};
        if (BCryptGenRandom(nullptr, key.data(), static_cast<ULONG>(key.size()),
                BCRYPT_USE_SYSTEM_PREFERRED_RNG) < 0)
            return std::nullopt;
        return key;
    }();
    if (!secret)
        return std::nullopt;
    std::vector<BYTE> input(view.session.begin(), view.session.end());
    const auto *bytes = reinterpret_cast<const BYTE *>(name.data());
    input.insert(input.end(), bytes, bytes + name.size() * sizeof(wchar_t));
    Row row{};
    std::copy(view.session.begin(), view.session.end(), row.begin());
    auto key = *secret;
    if (BCryptHash(BCRYPT_HMAC_SHA256_ALG_HANDLE, key.data(), static_cast<ULONG>(key.size()),
            input.data(), static_cast<ULONG>(input.size()), row.data() + 32, 32) < 0)
        return std::nullopt;
    return row;
}

class Lifetime {
    std::atomic<ULONG> ref_count{1};

protected:
    Lifetime() { ++references; }
    virtual ~Lifetime() { --references; }
    ULONG retain() { return ++ref_count; }
    ULONG release() {
        const ULONG remaining = --ref_count;
        if (!remaining)
            delete this;
        return remaining;
    }
};

class FolderViewEvents final : public IShellFolderViewCB, private Lifetime {
    OwnedPidl identity;
    bool child;
    IShellView *view = nullptr;
    HWND view_window = nullptr;

    static bool clear_displayed_items(IShellView *view) {
        Microsoft::WRL::ComPtr<IFolderView> items;
        Microsoft::WRL::ComPtr<IShellFolderView> contents;
        int count = 0;
        if (FAILED(view->QueryInterface(IID_PPV_ARGS(&items))) ||
            FAILED(view->QueryInterface(IID_PPV_ARGS(&contents))) ||
            FAILED(items->ItemCount(SVGIO_ALLVIEW, &count)))
            return false;
        for (int index = count - 1; index >= 0; --index) {
            PITEMID_CHILD item = nullptr;
            if (FAILED(items->Item(index, &item)))
                return false;
            UINT removed = 0;
            const HRESULT result = contents->RemoveObject(item, &removed);
            CoTaskMemFree(item);
            if (FAILED(result))
                return false;
        }
        return SUCCEEDED(items->ItemCount(SVGIO_ALLVIEW, &count)) && count == 0;
    }

    static LRESULT CALLBACK refresh_view(HWND hwnd, UINT message, WPARAM wparam,
            LPARAM lparam, UINT_PTR token, DWORD_PTR context) {
        auto *events = reinterpret_cast<FolderViewEvents *>(context);
        if (message == child_refresh_message() && wparam == token) {
            ComPtr<IShellView> view(events->view);
            // Refresh can fail when the Shell asks to resolve the revoked
            // folder again. Remove the already rendered rows from this view.
            const bool cleared = lparam && clear_displayed_items(view.Get());
            const HRESULT outcome = cleared && events->child ? S_OK : view->Refresh();
#ifdef MEXASAFE_EXPLORER_FIXTURE
            record_fixture_event(cleared ? "cleared displayed child items\n" :
                (SUCCEEDED(outcome) ? "view refresh returned success\n" :
                    "view refresh returned failure\n"));
#else
            (void)outcome;
#endif
            if (lparam && events->child && FAILED(leave_revoked_view(view.Get())) && IsWindow(hwnd))
                SetTimer(hwnd, token, 1000, nullptr);
            return 0;
        }
        if (message == WM_TIMER && wparam == token) {
            ComPtr<IShellView> view(events->view);
            if (IsWindowVisible(hwnd) && GetForegroundWindow() == GetAncestor(hwnd, GA_ROOT) &&
                SUCCEEDED(leave_revoked_view(view.Get())))
                KillTimer(hwnd, token);
            return 0;
        }
        if (message == WM_NCDESTROY) {
            KillTimer(hwnd, token);
            RemoveWindowSubclass(hwnd, refresh_view, token);
            events->view_window = nullptr;
            {
                const std::lock_guard<std::mutex> lock(folder_views_mutex);
                const auto watched = folder_views.find(events);
                if (watched != folder_views.end())
                    watched->second.window = nullptr;
            }
            const LRESULT result = DefSubclassProc(hwnd, message, wparam, lparam);
            events->view->Release();
            events->Release();
            return result;
        }
        return DefSubclassProc(hwnd, message, wparam, lparam);
    }

public:
    FolderViewEvents(OwnedPidl id, const std::optional<Id> &session,
            const std::optional<Id> &scoped_root)
        : identity(std::move(id)), child(session.has_value()) {
        const std::lock_guard<std::mutex> lock(folder_views_mutex);
        folder_views.emplace(this, FolderView{identity.get(), scoped_root, session});
    }
    ~FolderViewEvents() override {
        const std::lock_guard<std::mutex> lock(folder_views_mutex);
        folder_views.erase(this);
    }
    HRESULT STDMETHODCALLTYPE QueryInterface(REFIID iid, void **out) override {
        if (!out)
            return E_POINTER;
        *out = nullptr;
        if (iid != IID_IUnknown && iid != IID_IShellFolderViewCB)
            return E_NOINTERFACE;
        *out = static_cast<IShellFolderViewCB *>(this);
        AddRef();
        return S_OK;
    }
    ULONG STDMETHODCALLTYPE AddRef() override { return retain(); }
    ULONG STDMETHODCALLTYPE Release() override { return release(); }
    void set_view(IShellView *shell_view) { view = shell_view; }
    HRESULT STDMETHODCALLTYPE MessageSFVCB(UINT message, WPARAM wparam, LPARAM lparam) override {
        if (message == SFVM_WINDOWCREATED && view && !view_window) {
#ifdef MEXASAFE_EXPLORER_FIXTURE
            record_fixture_event(child ? "child view window created\n" : "root view window created\n");
#endif
            const auto hwnd = reinterpret_cast<HWND>(wparam);
            const auto token = reinterpret_cast<UINT_PTR>(this);
            const auto context = reinterpret_cast<DWORD_PTR>(this);
            if (hwnd && GetWindowThreadProcessId(hwnd, nullptr) == GetCurrentThreadId() &&
                SetWindowSubclass(hwnd, refresh_view, token, context)) {
                // Hold both objects only while their Shell view window exists.
                AddRef();
                view->AddRef();
                view_window = hwnd;
                const std::lock_guard<std::mutex> lock(folder_views_mutex);
                auto &watched = folder_views.at(this);
                watched.window = hwnd;
                watched.token = token;
#ifdef MEXASAFE_EXPLORER_FIXTURE
                record_fixture_event(child ? "child view window attached\n" : "root view window attached\n");
#endif
            }
            return S_OK;
        }
        if (message != SFVM_GETNOTIFY || !wparam || !lparam)
            return E_NOTIMPL;
        // The view borrows this PIDL for the lifetime of the callback.
        *reinterpret_cast<PIDLIST_ABSOLUTE *>(wparam) =
            static_cast<PIDLIST_ABSOLUTE>(identity.get());
        *reinterpret_cast<LONG *>(lparam) = SHCNE_UPDATEDIR;
        return S_OK;
    }
};

static const wchar_t *action_label(RootAction action, bool nested = false) {
    switch (action) {
    case RootAction::Unlock: return L"Unlock Mexasafe";
    case RootAction::Setup: return L"Add files or folders\u2026";
    case RootAction::ImportedFolders: return L"Open an imported folder\u2026";
    case RootAction::Copy: return nested ? L"Add files or folders here\u2026" : L"Add files to Mexasafe\u2026";
    default: return L"Open";
    }
}

static RootAction root_action(PCUIDLIST_RELATIVE item) {
    if (!item)
        return RootAction::None;
    const auto *bytes = reinterpret_cast<const BYTE *>(item);
    if (item->mkid.cb == RootCopyItemSize - 2 && bytes[2] == static_cast<BYTE>(RootAction::Copy))
        return RootAction::Copy;
    if (item->mkid.cb != ActionItemSize - 2)
        return RootAction::None;
    if (bytes[3] || bytes[4])
        return RootAction::None;
    switch (static_cast<RootAction>(bytes[2])) {
    case RootAction::Unlock: return RootAction::Unlock;
    case RootAction::Setup: return RootAction::Setup;
    case RootAction::ImportedFolders: return RootAction::ImportedFolders;
    default: return RootAction::None;
    }
}

static PITEMID_CHILD make_item(const Item &entry) {
    const bool action = entry.action != RootAction::None;
    const size_t size = entry.action == RootAction::Copy
        ? RootCopyItemSize : (action ? ActionItemSize : FileIdSize + 2);
    auto item = static_cast<PITEMID_CHILD>(CoTaskMemAlloc(size));
    if (item) {
        auto bytes = reinterpret_cast<BYTE *>(item);
        std::memset(bytes, 0, size);
        if (action) {
            item->mkid.cb = static_cast<USHORT>(size - 2);
            bytes[2] = static_cast<BYTE>(entry.action);
            if (entry.action == RootAction::Copy)
                std::copy_n(entry.row.begin(), Id{}.size(), bytes + 3);
        } else {
            item->mkid.cb = FileIdSize;
            bytes[2] = entry.scoped ? ScopedFolderItem : (entry.folder ? 3 : 2);
            std::memcpy(bytes + 3, entry.row.data(), entry.row.size());
        }
    }
    return item;
}

static bool read_item(PCUIDLIST_RELATIVE item, Item &entry, bool single = true) {
    if (!item || item->mkid.cb != FileIdSize)
        return false;
    const auto bytes = reinterpret_cast<const BYTE *>(item);
    if ((bytes[2] != 2 && bytes[2] != 3 && bytes[2] != ScopedFolderItem) ||
        (single && (bytes[FileIdSize] || bytes[FileIdSize + 1])))
        return false;
    entry.scoped = bytes[2] == ScopedFolderItem;
    entry.folder = bytes[2] != 2;
    std::memcpy(entry.row.data(), bytes + 3, entry.row.size());
    return !entry.scoped ||
        (std::any_of(entry.row.begin(), entry.row.begin() + 16, [](BYTE b) { return b != 0; }) &&
         std::all_of(entry.row.begin() + 16, entry.row.end(), [](BYTE b) { return b == 0; }));
}

static bool same_item(const Item &first, const Item &second) {
    return first.folder == second.folder && first.scoped == second.scoped &&
        explorer_client::same_file(first.row, second.row);
}

struct WatchRequest {
    HMODULE library;
    bool visible;
    std::optional<Id> scoped_root;
};

static void stop_watching(const std::optional<Id> &scoped_root) {
    if (scoped_root) {
        const std::lock_guard<std::mutex> lock(scoped_watchers_mutex);
        scoped_watchers.erase(*scoped_root);
    } else {
        watching.store(false);
    }
}

static void watch_children(const std::optional<Id> &scoped_root,
        std::map<Id, explorer_client::WatchState> &previous) {
    std::set<Id> sessions;
    {
        const std::lock_guard<std::mutex> lock(folder_views_mutex);
        for (const auto &entry : folder_views) {
            const auto &child = entry.second;
            if (child.scoped_root == scoped_root && child.session && child.session != scoped_root)
                sessions.insert(*child.session);
        }
    }
    for (auto entry = previous.begin(); entry != previous.end();) {
        if (sessions.find(entry->first) == sessions.end())
            entry = previous.erase(entry);
        else
            ++entry;
    }
    for (const auto &session : sessions) {
        if (const auto current = explorer_client::watch_state(&session)) {
            const auto found = previous.find(session);
            if (found != previous.end() && found->second != *current)
                refresh_folder_views(scoped_root, session, false);
            previous.insert_or_assign(session, *current);
        }
    }
}

static DWORD WINAPI watch_availability(LPVOID payload) {
    auto request = std::unique_ptr<WatchRequest>(static_cast<WatchRequest *>(payload));
    const auto library = request->library;
    bool registered = true;
    if (SUCCEEDED(CoInitializeEx(nullptr, COINIT_MULTITHREADED))) {
        try {
            bool visible = request->visible;
            std::optional<explorer_client::WatchState> previous;
            std::map<Id, explorer_client::WatchState> children;
            const ULONGLONG unlock_deadline = GetTickCount64() + 90000;
            const ULONGLONG expiry = unlock_deadline + 3 * 60 * 60 * 1000;
            unsigned absent = 0;
            while (request->scoped_root || GetTickCount64() < (visible ? expiry : unlock_deadline)) {
                if (request->scoped_root) {
                    const std::scoped_lock lock(scoped_watchers_mutex, folder_views_mutex);
                    if (std::none_of(folder_views.begin(), folder_views.end(), [&](const auto &view) {
                            return view.second.scoped_root == request->scoped_root;
                        })) {
                        scoped_watchers.erase(*request->scoped_root);
                        registered = false;
                        break;
                    }
                }
                const auto current = explorer_client::watch_state(
                    request->scoped_root ? &*request->scoped_root : nullptr);
                if (current) {
                    absent = 0;
                    if (!visible || (previous && previous != current)) {
                        visible = true;
                        refresh_folder_views(request->scoped_root, request->scoped_root, false);
                    }
                    previous = current;
                    watch_children(request->scoped_root, children);
                } else if (visible && ++absent == 2) {
                    refresh_folder_views(request->scoped_root, std::nullopt, true);
                    break;
                }
                Sleep(750);
            }
        } catch (const std::bad_alloc &) {
            // The broker still enforces revocation if the view cannot refresh.
        }
        CoUninitialize();
    }
    if (registered)
        stop_watching(request->scoped_root);
    request.reset();
    FreeLibraryAndExitThread(library, 0);
}

static void watch_folder(bool visible = false,
        const std::optional<Id> &scoped_root = std::nullopt) {
    if (scoped_root) {
        try {
            const std::lock_guard<std::mutex> lock(scoped_watchers_mutex);
            if (!scoped_watchers.insert(*scoped_root).second)
                return;
        } catch (const std::bad_alloc &) {
            return;
        }
    } else if (watching.exchange(true)) {
        return;
    }
    HMODULE retained = nullptr;
    if (GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS,
            reinterpret_cast<LPCWSTR>(&module), &retained)) {
        auto request = new (std::nothrow) WatchRequest{retained, visible, scoped_root};
        if (request) {
            const HANDLE thread = CreateThread(nullptr, 0, watch_availability, request, 0, nullptr);
            if (thread) {
                CloseHandle(thread);
                return;
            }
            delete request;
        }
        FreeLibrary(retained);
    }
    stop_watching(scoped_root);
}

class Items final : public IEnumIDList, private Lifetime {
    std::vector<Item> rows;
    size_t position;

public:
    Items(std::vector<Item> items, size_t start = 0)
        : rows(std::move(items)), position(start) {}
    HRESULT STDMETHODCALLTYPE QueryInterface(REFIID iid, void **out) override {
        if (!out)
            return E_POINTER;
        *out = nullptr;
        if (iid != IID_IUnknown && iid != IID_IEnumIDList)
            return E_NOINTERFACE;
        *out = static_cast<IEnumIDList *>(this);
        AddRef();
        return S_OK;
    }
    ULONG STDMETHODCALLTYPE AddRef() override { return retain(); }
    ULONG STDMETHODCALLTYPE Release() override { return release(); }
    HRESULT STDMETHODCALLTYPE Next(ULONG count, PITEMID_CHILD *out, ULONG *fetched) override {
        if (fetched)
            *fetched = 0;
        if (!out || (!fetched && count != 1))
            return E_POINTER;
        const size_t size = rows.size();
        ULONG delivered = 0;
        while (delivered < count && position < size) {
            out[delivered] = make_item(rows[position]);
            if (!out[delivered]) {
                while (delivered)
                    CoTaskMemFree(out[--delivered]);
                return E_OUTOFMEMORY;
            }
            ++position;
            ++delivered;
        }
        if (fetched)
            *fetched = delivered;
        return delivered == count ? S_OK : S_FALSE;
    }
    HRESULT STDMETHODCALLTYPE Skip(ULONG count) override {
        const size_t size = rows.size();
        const bool enough = count <= size - position;
        position = enough ? position + count : size;
        return enough ? S_OK : S_FALSE;
    }
    HRESULT STDMETHODCALLTYPE Reset() override { position = 0; return S_OK; }
    HRESULT STDMETHODCALLTYPE Clone(IEnumIDList **out) override {
        if (!out)
            return E_POINTER;
        try {
            *out = new (std::nothrow) Items(rows, position);
            return *out ? S_OK : E_OUTOFMEMORY;
        } catch (const std::bad_alloc &) {
            *out = nullptr;
            return E_OUTOFMEMORY;
        }
    }
};

static bool desktop_path(wchar_t (&path)[MAX_PATH]) {
    const DWORD length = GetModuleFileNameW(module, path, ARRAYSIZE(path));
    return length && length < ARRAYSIZE(path) && PathRemoveFileSpecW(path) &&
        PathAppendW(path, L"vault-desktop.exe");
}

static HRESULT start_desktop(HWND owner, const wchar_t *arguments) {
    wchar_t path[MAX_PATH];
    if (!desktop_path(path))
        return HRESULT_FROM_WIN32(ERROR_BAD_PATHNAME);
    SHELLEXECUTEINFOW launch{};
    launch.cbSize = sizeof launch;
    launch.fMask = SEE_MASK_FLAG_NO_UI;
    launch.hwnd = owner;
    launch.lpVerb = L"open";
    launch.lpFile = path;
    launch.lpParameters = arguments;
    launch.nShow = SW_SHOWNORMAL;
    if (ShellExecuteExW(&launch))
        return S_OK;
    const DWORD error = GetLastError();
    return error ? HRESULT_FROM_WIN32(error) : E_FAIL;
}

struct CloseNativeHandle {
    void operator()(void *handle) const { CloseHandle(handle); }
};
using OwnedHandle = std::unique_ptr<void, CloseNativeHandle>;
static HRESULT top_level_browser(IUnknown *site, IShellBrowser **browser) {
    ComPtr<IServiceProvider> services;
    if (!site || FAILED(site->QueryInterface(IID_PPV_ARGS(&services))))
        return E_NOINTERFACE;
    return services->QueryService(SID_STopLevelBrowser, IID_PPV_ARGS(browser));
}

struct FolderOpenResult {
    OwnedHandle pipe;
    OwnedPidl root;
    ComPtr<IStream> browser_stream;
    HMODULE library = nullptr;
    HWND window = nullptr;

    void navigate() {
        ComPtr<IShellBrowser> browser;
        if (FAILED(CoGetInterfaceAndReleaseStream(browser_stream.Detach(), IID_PPV_ARGS(&browser))))
            return;
        Id session{};
        while (IsWindow(window)) {
            DWORD available = 0;
            if (!PeekNamedPipe(pipe.get(), nullptr, 0, nullptr, &available, nullptr))
                return;
            if (available < session.size()) {
                Sleep(100);
                continue;
            }
            DWORD read = 0;
            if (available != session.size() ||
                !ReadFile(pipe.get(), session.data(), static_cast<DWORD>(session.size()), &read, nullptr) ||
                read != session.size() || !explorer_client::available(&session))
                return;
            ComPtr<IShellView> view;
            HWND active = nullptr;
            if (FAILED(browser->QueryActiveShellView(&view)) || FAILED(view->GetWindow(&active)) ||
                active != window)
                return;
            Item scoped{{}, true, true};
            std::copy(session.begin(), session.end(), scoped.row.begin());
            const OwnedPidl child(make_item(scoped));
            if (!child)
                return;
            const OwnedPidl target(ILCombine(static_cast<PCIDLIST_ABSOLUTE>(root.get()),
                static_cast<PCUIDLIST_RELATIVE>(child.get())));
            if (target) {
                const auto outcome = browser->BrowseObject(
                    static_cast<PCIDLIST_ABSOLUTE>(target.get()), SBSP_ABSOLUTE | SBSP_SAMEBROWSER);
#ifdef MEXASAFE_EXPLORER_SCOPE_TRACE
                trace_scope_result("Imported picker: browser navigation", outcome);
#endif
                if (FAILED(outcome))
                    MessageBoxW(window, L"Mexasafe could not open this protected folder in File Explorer.",
                        L"Mexasafe", MB_OK | MB_ICONWARNING);
            }
            return;
        }
    }

    static DWORD WINAPI receive(void *data) {
        std::unique_ptr<FolderOpenResult> pending(static_cast<FolderOpenResult *>(data));
        const HMODULE library = pending->library;
        const auto initialized = CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED);
        if (SUCCEEDED(initialized)) {
            pending->navigate();
            pending.reset();
            CoUninitialize();
        } else {
            pending.reset();
        }
        FreeLibraryAndExitThread(library, 0);
    }
};

static HRESULT start_folder_desktop(IUnknown *site, PCIDLIST_ABSOLUTE root, RootAction action) {
    if (!root)
        return E_INVALIDARG;
    auto result = std::make_unique<FolderOpenResult>();
    ComPtr<IShellBrowser> browser;
    const auto connected = top_level_browser(site, &browser);
#ifdef MEXASAFE_EXPLORER_SCOPE_TRACE
    trace_scope_result("Imported picker: top-level browser", connected);
#endif
    if (FAILED(connected))
        return connected;
    ComPtr<IShellView> view;
    const auto active_view = browser->QueryActiveShellView(&view);
    const auto window_result = SUCCEEDED(active_view) ? view->GetWindow(&result->window) : active_view;
#ifdef MEXASAFE_EXPLORER_SCOPE_TRACE
    trace_scope_result("Imported picker: active view", active_view);
    trace_scope_result("Imported picker: view window", window_result);
#endif
    if (FAILED(window_result) || !result->window)
        return FAILED(window_result) ? window_result : E_FAIL;
    result->root.reset(ILCloneFull(root));
    if (!result->root)
        return E_OUTOFMEMORY;

    wchar_t path[MAX_PATH];
    wchar_t command[MAX_PATH + 48];
    const auto argument = action == RootAction::Setup
        ? L"--explorer-setup" : L"--explorer-imported-folders";
    if (!desktop_path(path) || FAILED(StringCchPrintfW(command, ARRAYSIZE(command),
            L"\"%s\" %s --return-scope", path, argument)))
        return HRESULT_FROM_WIN32(ERROR_BAD_PATHNAME);
    SECURITY_ATTRIBUTES inherited{sizeof(inherited), nullptr, TRUE};
    HANDLE read = nullptr, write = nullptr;
    if (!CreatePipe(&read, &write, &inherited, 0))
        return HRESULT_FROM_WIN32(GetLastError());
    result->pipe.reset(read);
    const OwnedHandle writer(write);
    if (!SetHandleInformation(read, HANDLE_FLAG_INHERIT, 0))
        return HRESULT_FROM_WIN32(GetLastError());
    HANDLE null_handle = CreateFileW(L"NUL", GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
        &inherited, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (null_handle == INVALID_HANDLE_VALUE)
        return HRESULT_FROM_WIN32(GetLastError());
    const OwnedHandle null_file(null_handle);
    HANDLE handles[]{write, null_handle};
    SIZE_T attributes_size = 0;
    InitializeProcThreadAttributeList(nullptr, 1, 0, &attributes_size);
    std::vector<BYTE> attributes(attributes_size);
    STARTUPINFOEXW startup{};
    startup.StartupInfo.cb = sizeof(startup);
    startup.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
    startup.StartupInfo.hStdOutput = write;
    startup.StartupInfo.hStdInput = null_handle;
    startup.StartupInfo.hStdError = null_handle;
    startup.lpAttributeList = reinterpret_cast<LPPROC_THREAD_ATTRIBUTE_LIST>(attributes.data());
    if (!InitializeProcThreadAttributeList(startup.lpAttributeList, 1, 0, &attributes_size))
        return HRESULT_FROM_WIN32(GetLastError());
    HRESULT launched = S_OK;
    PROCESS_INFORMATION process{};
    if (!UpdateProcThreadAttribute(startup.lpAttributeList, 0, PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
            handles, sizeof(handles), nullptr, nullptr) ||
        !CreateProcessW(path, command, nullptr, nullptr, TRUE, EXTENDED_STARTUPINFO_PRESENT,
            nullptr, nullptr, &startup.StartupInfo, &process))
        launched = HRESULT_FROM_WIN32(GetLastError());
    DeleteProcThreadAttributeList(startup.lpAttributeList);
#ifdef MEXASAFE_EXPLORER_SCOPE_TRACE
    trace_scope_result("Imported picker: desktop launch", launched);
#endif
    if (FAILED(launched))
        return launched;
    CloseHandle(process.hThread);
    CloseHandle(process.hProcess);
    const auto marshaled = CoMarshalInterThreadInterfaceInStream(IID_IShellBrowser, browser.Get(),
        &result->browser_stream);
    if (FAILED(marshaled))
        return marshaled;
    if (!GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS,
            reinterpret_cast<LPCWSTR>(&module), &result->library)) {
        const auto failure = HRESULT_FROM_WIN32(GetLastError());
        CoReleaseMarshalData(result->browser_stream.Get());
        return failure;
    }
    auto *pending = result.release();
    const HANDLE thread = CreateThread(nullptr, 0, FolderOpenResult::receive, pending, 0, nullptr);
    if (!thread) {
        const auto failure = HRESULT_FROM_WIN32(GetLastError());
        CoReleaseMarshalData(pending->browser_stream.Get());
        FreeLibrary(pending->library);
        delete pending;
        return failure;
    }
    CloseHandle(thread);
    return S_OK;
}

static HRESULT start_scoped_desktop(HWND owner, const wchar_t *command, const Id &vault, const Id &target) {
    std::wstring arguments(command);
    constexpr wchar_t hex[] = L"0123456789abcdef";
    for (const Id *id : {&vault, &target}) {
        arguments.push_back(L' ');
        for (BYTE byte : *id) {
            arguments.push_back(hex[byte >> 4]);
            arguments.push_back(hex[byte & 15]);
        }
    }
    return start_desktop(owner, arguments.c_str());
}

static HRESULT open_app_review(HWND owner, const Row &row, const Id *route, const wchar_t *command) {
    const auto scope = explorer_client::app_review_scope(row, route);
    const HRESULT launched = scope
        ? start_scoped_desktop(owner, command, (*scope)[0], (*scope)[1])
        : E_ACCESSDENIED;
    if (FAILED(launched))
        MessageBoxW(owner, L"Mexasafe could not open app approvals for this file. Refresh the protected folder and try again.",
            L"Mexasafe", MB_OK | MB_ICONWARNING);
    return launched;
}

static HRESULT show_app_requirements(HWND owner, const Row &row, const Id *route) {
    constexpr int requirements = 100;
    const TASKDIALOG_BUTTON action{requirements, L"View app requirements"};
    TASKDIALOGCONFIG dialog{};
    dialog.cbSize = sizeof dialog;
    dialog.hwndParent = owner;
    dialog.pszWindowTitle = L"Mexasafe";
    dialog.pszMainInstruction = L"No approved app can open this file";
    dialog.pszContent = L"Request approval for an app that supports this file in this protected folder.";
    dialog.dwCommonButtons = TDCBF_CLOSE_BUTTON;
    dialog.cButtons = 1;
    dialog.pButtons = &action;
    int button = IDCLOSE;
    const HRESULT shown = TaskDialogIndirect(&dialog, &button, nullptr, nullptr);
    if (SUCCEEDED(shown) && button == requirements)
        return open_app_review(owner, row, route, L"--explorer-app-requirements");
    return FAILED(shown) ? shown : HRESULT_FROM_WIN32(ERROR_CANCELLED);
}

class OpenCommand final : public IContextMenu, public IObjectWithSite, private Lifetime {
    RootAction action;
    explorer_client::Row row;
    std::optional<Id> route;
    OwnedPidl destination;
    IUnknown *site = nullptr;

    bool is_protected_file() const { return action == RootAction::None && !destination; }

    // Revalidates the displayed row, then passes its vault and file ID to the desktop app.
    HRESULT file_action(HWND owner, const wchar_t *command) {
        if (!is_protected_file())
            return E_INVALIDARG;
        try {
            const auto scope = explorer_client::app_review_scope(row, route ? &*route : nullptr);
            if (!scope) {
                MessageBoxW(owner, L"Mexasafe could not confirm this protected folder. Refresh File Explorer and try again.",
                    L"Mexasafe", MB_OK | MB_ICONWARNING);
                return E_ACCESSDENIED;
            }
            Id file{};
            std::copy_n(row.begin() + 32, file.size(), file.begin());
            return start_scoped_desktop(owner, command, (*scope)[0], file);
        } catch (const std::bad_alloc &) {
            return E_OUTOFMEMORY;
        }
    }

    HRESULT app_review(HWND owner, const wchar_t *command) {
        if (!is_protected_file())
            return E_INVALIDARG;
        try {
            return open_app_review(owner, row, route ? &*route : nullptr, command);
        } catch (const std::bad_alloc &) {
            return E_OUTOFMEMORY;
        }
    }

    HRESULT launch(HWND owner) {
        try {
            if (action != RootAction::None) {
                if (action == RootAction::Copy) {
                    Id session{};
                    std::copy_n(row.begin(), session.size(), session.begin());
                    if (const auto scope = explorer_client::copy_destination(session, route ? &*route : nullptr))
                        return start_scoped_desktop(owner, L"--explorer-add-to-folder", (*scope)[0], (*scope)[1]);
                    MessageBoxW(owner, L"Unlock this protected folder before adding files.",
                        L"Mexasafe", MB_OK | MB_ICONWARNING);
                    return E_ACCESSDENIED;
                }
                if (action == RootAction::ImportedFolders || action == RootAction::Setup) {
                    const auto launched = start_folder_desktop(site,
                        static_cast<PCIDLIST_ABSOLUTE>(destination.get()), action);
                    if (FAILED(launched))
                        MessageBoxW(owner, L"Mexasafe could not open this folder action from the current File Explorer window.",
                            L"Mexasafe", MB_OK | MB_ICONWARNING);
                    return launched;
                }
                const auto launched = start_desktop(owner, L"--explorer-unlock");
                if (SUCCEEDED(launched))
                    watch_folder();
                return launched;
            }
            if (destination) {
                ComPtr<IShellBrowser> browser;
                const HRESULT connected = top_level_browser(site, &browser);
                if (FAILED(connected))
                    return connected;
                const HRESULT result = browser->BrowseObject(
                    static_cast<PCIDLIST_ABSOLUTE>(destination.get()),
                    SBSP_ABSOLUTE | SBSP_SAMEBROWSER);
                return result;
            }
            const HRESULT result = explorer_client::open(owner, row, route ? &*route : nullptr);
            if (FAILED(result) && result != HRESULT_FROM_WIN32(ERROR_CANCELLED)) {
                const wchar_t *message =
                    L"Mexasafe could not queue the protected open. If another file is opening, wait for it to finish.";
                if (result == HRESULT_FROM_WIN32(ERROR_RETRY)) {
                    message = L"The protected file changed. Refresh Mexasafe in File Explorer and try again.";
                } else if (result == E_ACCESSDENIED) {
                    message = L"Mexasafe could not authorize this open. If the folder is locked, unlock it. If it is already unlocked, check which apps are approved for the folder.";
                } else if (result == HRESULT_FROM_WIN32(ERROR_NO_ASSOCIATION)) {
                    return show_app_requirements(owner, row, route ? &*route : nullptr);
                }
                MessageBoxW(owner, message, L"Mexasafe", MB_OK | MB_ICONWARNING);
            }
            return result;
        } catch (const std::bad_alloc &) {
            return E_OUTOFMEMORY;
        }
    }

public:
    OpenCommand(RootAction root_action, const Row &file, const std::optional<Id> &child,
            OwnedPidl folder)
        : action(root_action), row(file), route(child), destination(std::move(folder)) {}
    ~OpenCommand() override { if (site) site->Release(); }
    HRESULT STDMETHODCALLTYPE QueryInterface(REFIID iid, void **out) override {
        if (!out)
            return E_POINTER;
        *out = nullptr;
        if (iid == IID_IUnknown || iid == IID_IContextMenu)
            *out = static_cast<IContextMenu *>(this);
        else if (iid == IID_IObjectWithSite)
            *out = static_cast<IObjectWithSite *>(this);
        else
            return E_NOINTERFACE;
        AddRef();
        return S_OK;
    }
    ULONG STDMETHODCALLTYPE AddRef() override { return retain(); }
    ULONG STDMETHODCALLTYPE Release() override { return release(); }
    HRESULT STDMETHODCALLTYPE SetSite(IUnknown *next) override {
        if (next)
            next->AddRef();
        if (site)
            site->Release();
        site = next;
        return S_OK;
    }
    HRESULT STDMETHODCALLTYPE GetSite(REFIID iid, void **out) override {
        if (!out)
            return E_POINTER;
        *out = nullptr;
        return site ? site->QueryInterface(iid, out) : E_FAIL;
    }
    HRESULT STDMETHODCALLTYPE QueryContextMenu(HMENU menu, UINT index, UINT first, UINT last, UINT flags) override {
        if ((flags & CMF_NOVERBS) || first > last)
            return S_OK;
        if (!InsertMenuW(menu, index, MF_BYPOSITION | MF_STRING, first, action_label(action, route.has_value())))
            return E_FAIL;
        SetMenuDefaultItem(menu, first, FALSE);
        if (!is_protected_file() || (flags & CMF_DEFAULTONLY) || last - first < 1 ||
            !InsertMenuW(menu, index + 1, MF_BYPOSITION | MF_STRING, first + 1, L"Add files to this protected folder\u2026"))
            return MAKE_HRESULT(SEVERITY_SUCCESS, 0, 1);
        if (last - first < 2 ||
            !InsertMenuW(menu, index + 2, MF_BYPOSITION | MF_STRING, first + 2, L"Request app approval\u2026"))
            return MAKE_HRESULT(SEVERITY_SUCCESS, 0, 2);
        if (last - first < 3 ||
            !InsertMenuW(menu, index + 3, MF_BYPOSITION | MF_STRING, first + 3, L"App approval status\u2026"))
            return MAKE_HRESULT(SEVERITY_SUCCESS, 0, 3);
        const bool added_history = last - first >= 4 &&
            InsertMenuW(menu, index + 4, MF_BYPOSITION | MF_STRING, first + 4, L"Version history\u2026");
        return MAKE_HRESULT(SEVERITY_SUCCESS, 0, added_history ? 5 : 4);
    }
    HRESULT STDMETHODCALLTYPE InvokeCommand(CMINVOKECOMMANDINFO *info) override {
        if (!info || info->cbSize < sizeof(CMINVOKECOMMANDINFO))
            return E_INVALIDARG;
        if (IS_INTRESOURCE(info->lpVerb)) {
            const auto command = LOWORD(info->lpVerb);
            if (command == 0)
                return launch(info->hwnd);
            if (command == 1)
                return file_action(info->hwnd, L"--explorer-add-files");
            if (command == 2)
                return app_review(info->hwnd, L"--explorer-app-requirements");
            if (command == 3)
                return app_review(info->hwnd, L"--explorer-app-review-status");
            return command == 4 ? file_action(info->hwnd, L"--explorer-version-history") : E_INVALIDARG;
        }
        if (_stricmp(info->lpVerb, "open") == 0)
            return launch(info->hwnd);
        if (_stricmp(info->lpVerb, "mexasafe-add-files") == 0)
            return file_action(info->hwnd, L"--explorer-add-files");
        if (_stricmp(info->lpVerb, "mexasafe-version-history") == 0)
            return file_action(info->hwnd, L"--explorer-version-history");
        if (_stricmp(info->lpVerb, "mexasafe-request-app") == 0)
            return app_review(info->hwnd, L"--explorer-app-requirements");
        return _stricmp(info->lpVerb, "mexasafe-app-review-status") == 0
            ? app_review(info->hwnd, L"--explorer-app-review-status") : E_INVALIDARG;
    }
    HRESULT STDMETHODCALLTYPE GetCommandString(UINT_PTR id, UINT type, UINT *, LPSTR value, UINT length) override {
        if (id > 4 || (id != 0 && !is_protected_file()))
            return E_INVALIDARG;
        if (type == GCS_VALIDATEA || type == GCS_VALIDATEW)
            return S_OK;
        if (type == GCS_VERBA || type == GCS_VERBW) {
            if (!value)
                return E_INVALIDARG;
            if (type == GCS_VERBA) {
                constexpr const char *verbs[] = {"open", "mexasafe-add-files", "mexasafe-request-app", "mexasafe-app-review-status", "mexasafe-version-history"};
                return StringCchCopyA(value, length, verbs[id]);
            }
            constexpr const wchar_t *verbs[] = {L"open", L"mexasafe-add-files", L"mexasafe-request-app", L"mexasafe-app-review-status", L"mexasafe-version-history"};
            return StringCchCopyW(reinterpret_cast<LPWSTR>(value), length, verbs[id]);
        }
        return E_NOTIMPL;
    }
};

class ExplorerFolder final : public IShellFolder2, public IPersistFolder2, private Lifetime {
    PIDLIST_ABSOLUTE root = nullptr;
    explorer_client::Listing listing;
    std::vector<Row> directory_rows;
    std::optional<Id> route;
    std::optional<Id> scoped_root;
    bool unlocked = false;

    bool refresh() {
        directory_rows.clear();
        const Id *child = route ? &*route : nullptr;
        unlocked = explorer_client::listing(listing, child);
        if (!unlocked && !child)
            unlocked = explorer_client::files(listing);
        if (!unlocked)
            return false;
        for (const auto &name : listing.children) {
            const auto row = child_row(listing, name);
            if (!row) {
                directory_rows.clear();
                listing = {};
                unlocked = false;
                return false;
            }
            directory_rows.push_back(*row);
        }
        return true;
    }

    const explorer_client::File *listed_file(const Row &row) const {
        for (const auto &file : listing.files)
            if (explorer_client::same_file(file.row, row))
                return &file;
        return nullptr;
    }

    const wchar_t *item_name(const Item &item) const {
        if (item.folder) {
            const auto found = std::find(directory_rows.begin(), directory_rows.end(), item.row);
            if (found != directory_rows.end())
                return listing.children[found - directory_rows.begin()].c_str();
        } else {
            if (const auto *file = listed_file(item.row))
                return file->name.c_str();
        }
        return nullptr;
    }

public:
    ~ExplorerFolder() override { CoTaskMemFree(root); }
    HRESULT STDMETHODCALLTYPE QueryInterface(REFIID iid, void **out) override {
        if (!out)
            return E_POINTER;
        *out = nullptr;
        if (iid == IID_IUnknown || iid == IID_IShellFolder || iid == IID_IShellFolder2)
            *out = static_cast<IShellFolder2 *>(this);
        else if (iid == IID_IPersist || iid == IID_IPersistFolder || iid == IID_IPersistFolder2)
            *out = static_cast<IPersistFolder2 *>(this);
        else
            return E_NOINTERFACE;
        AddRef();
        return S_OK;
    }
    ULONG STDMETHODCALLTYPE AddRef() override { return retain(); }
    ULONG STDMETHODCALLTYPE Release() override { return release(); }
    HRESULT STDMETHODCALLTYPE GetClassID(CLSID *out) override {
        if (!out)
            return E_POINTER;
        *out = MexasafeFolder;
        return S_OK;
    }
    HRESULT STDMETHODCALLTYPE Initialize(PCIDLIST_ABSOLUTE id) override {
        if (!id)
            return E_INVALIDARG;
        auto copy = ILCloneFull(id);
        if (!copy)
            return E_OUTOFMEMORY;
        CoTaskMemFree(root);
        root = copy;
        return S_OK;
    }
    HRESULT STDMETHODCALLTYPE GetCurFolder(PIDLIST_ABSOLUTE *out) override {
        if (!out)
            return E_POINTER;
        *out = root ? ILCloneFull(root) : nullptr;
        return root ? (*out ? S_OK : E_OUTOFMEMORY) : S_FALSE;
    }
    HRESULT STDMETHODCALLTYPE ParseDisplayName(HWND, IBindCtx *, LPWSTR name, ULONG *eaten, PIDLIST_RELATIVE *out, ULONG *attrs) override {
        if (!out)
            return E_POINTER;
        *out = nullptr;
        if (!name)
            return HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND);
        try {
            if (!route && std::wstring_view(name).substr(0, ScopedPrefix.size()) == ScopedPrefix) {
#ifdef MEXASAFE_EXPLORER_SCOPE_TRACE
                trace_scope("ParseDisplayName: scoped folder");
#endif
                const auto scoped = parse_scoped_folder(name);
                if (!scoped)
                    return E_INVALIDARG;
                const auto session = scoped_session(*scoped);
                if (!explorer_client::available(&session))
                    return E_ACCESSDENIED;
                *out = make_item(*scoped);
                if (!*out)
                    return E_OUTOFMEMORY;
                if (eaten)
                    *eaten = static_cast<ULONG>(wcslen(name));
                if (attrs)
                    *attrs &= SFGAO_FOLDER | SFGAO_BROWSABLE;
                return S_OK;
            }
            if (!unlocked)
                refresh();
            std::optional<Item> match;
            const auto inspect = [&](const std::wstring &label, const Item &entry) {
                if (CompareStringOrdinal(name, -1, label.c_str(), -1, TRUE) != CSTR_EQUAL)
                    return true;
                if (match)
                    return false;
                match = entry;
                return true;
            };
            for (const auto &file : listing.files)
                if (!inspect(file.name, Item{file.row, false}))
                    return HRESULT_FROM_WIN32(ERROR_DUP_NAME);
            for (size_t i = 0; i < directory_rows.size(); ++i)
                if (!inspect(listing.children[i], Item{directory_rows[i], true}))
                    return HRESULT_FROM_WIN32(ERROR_DUP_NAME);
            if (!match) {
                if (!route && !unlocked && !_wcsicmp(name, action_label(RootAction::Unlock)))
                    match = Item{{}, false, false, RootAction::Unlock};
                else if (!route && !_wcsicmp(name, action_label(RootAction::Setup)))
                    match = Item{{}, false, false, RootAction::Setup};
                else if (!route && !_wcsicmp(name, action_label(RootAction::ImportedFolders)))
                    match = Item{{}, false, false, RootAction::ImportedFolders};
                else if (unlocked && !_wcsicmp(name, action_label(RootAction::Copy, route.has_value())) &&
                        explorer_client::copy_destination(listing.session, route ? &*route : nullptr)) {
                    match = Item{{}, false, false, RootAction::Copy};
                    std::copy(listing.session.begin(), listing.session.end(), match->row.begin());
                }
                else
                    return HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND);
            }
            *out = make_item(*match);
            if (!*out)
                return E_OUTOFMEMORY;
            if (eaten)
                *eaten = static_cast<ULONG>(wcslen(name));
            if (attrs)
                *attrs &= match->folder ? SFGAO_FOLDER | SFGAO_BROWSABLE : 0;
            return S_OK;
        } catch (const std::bad_alloc &) {
            return E_OUTOFMEMORY;
        }
    }
    HRESULT STDMETHODCALLTYPE EnumObjects(HWND, SHCONTF flags, IEnumIDList **out) override {
        if (!out)
            return E_POINTER;
        *out = nullptr;
        try {
            const bool include_files = (flags & SHCONTF_NONFOLDERS) != 0;
            const bool include_folders = (flags & SHCONTF_FOLDERS) != 0;
            const bool usable = (include_files || include_folders) && refresh();
            std::vector<Item> rows;
            if (usable) {
                if (!route)
                    watch_folder(true);
                rows.reserve((include_files ? listing.files.size() : 0) +
                    (include_folders ? directory_rows.size() : 0));
                if (include_folders)
                    for (const auto &row : directory_rows)
                        rows.push_back({row, true});
                if (include_files)
                    for (const auto &file : listing.files)
                        rows.push_back({file.row, false});
            }
            // ADR 0801: an unlocked, set-up folder shows one action, "Add files to
            // Mexasafe…". Setup shows only until then; imported folders stay
            // reachable by name and from the desktop app's advanced options.
            const bool show_copy = include_files && usable &&
                explorer_client::copy_destination(listing.session, route ? &*route : nullptr);
            if (include_files && !route) {
                if (!usable)
                    rows.push_back({{}, false, false, RootAction::Unlock});
                if (!show_copy)
                    rows.push_back({{}, false, false, RootAction::Setup});
            }
            if (show_copy) {
                Item copy{{}, false, false, RootAction::Copy};
                std::copy(listing.session.begin(), listing.session.end(), copy.row.begin());
                rows.push_back(copy);
            }
            *out = new (std::nothrow) Items(std::move(rows));
            return *out ? S_OK : E_OUTOFMEMORY;
        } catch (const std::bad_alloc &) {
            return E_OUTOFMEMORY;
        }
    }
    HRESULT STDMETHODCALLTYPE BindToObject(PCUIDLIST_RELATIVE item, IBindCtx *context, REFIID iid, void **out) override {
        if (!out)
            return E_POINTER;
        *out = nullptr;
        Item entry{};
        if (!read_item(item, entry, false) || !entry.folder ||
            (iid != IID_IUnknown && iid != IID_IShellFolder && iid != IID_IShellFolder2 &&
                iid != IID_IPersist && iid != IID_IPersistFolder && iid != IID_IPersistFolder2))
            return E_NOINTERFACE;
        try {
            struct BoundChild { Id session; ULONGLONG wait_until; };
            static std::mutex mutex;
            static std::map<std::pair<std::optional<Id>, Row>, BoundChild> sessions;
            BoundChild child{};
            bool ready = false;
            if (entry.scoped) {
#ifdef MEXASAFE_EXPLORER_SCOPE_TRACE
                trace_scope("BindToObject: scoped folder");
#endif
                if (route)
                    return E_ACCESSDENIED;
                child.session = scoped_session(entry);
                if (!explorer_client::available(&child.session)) {
#ifdef MEXASAFE_EXPLORER_SCOPE_TRACE
                    trace_scope("BindToObject: scope unavailable");
#endif
                    return E_ACCESSDENIED;
                }
#ifdef MEXASAFE_EXPLORER_SCOPE_TRACE
                trace_scope("BindToObject: scope available");
#endif
                ready = true;
            } else {
                const auto key = std::make_pair(route, entry.row);
                const std::lock_guard<std::mutex> lock(mutex);
                const auto found = sessions.find(key);
                if (found != sessions.end())
                    ready = explorer_client::available(&found->second.session);
                // The broker checks the cached child's live parent approval.
                // Explorer can bind the same PIDL repeatedly during navigation.
                if (found != sessions.end() && (ready || GetTickCount64() < found->second.wait_until)) {
                    child = found->second;
                } else {
                    if (!refresh())
                        return E_ACCESSDENIED;
                    const wchar_t *name = item_name(entry);
                    if (!name)
                        return HRESULT_FROM_WIN32(ERROR_RETRY);
                    const auto opened = explorer_client::navigate_child(listing, name, route ? &*route : nullptr);
                    if (!opened)
                        return E_ACCESSDENIED;
                    child = {*opened, GetTickCount64() + 5000};
                    if (sessions.size() >= 256)
                        sessions.erase(sessions.begin());
                    sessions.insert_or_assign(key, child);
                }
            }
            while (!ready && !explorer_client::available(&child.session)) {
                if (GetTickCount64() >= child.wait_until)
                    return HRESULT_FROM_WIN32(ERROR_RETRY);
                Sleep(50);
            }
            if (child.wait_until) {
                const auto key = std::make_pair(route, entry.row);
                const std::lock_guard<std::mutex> lock(mutex);
                const auto found = sessions.find(key);
                if (found != sessions.end() && found->second.session == child.session)
                    found->second.wait_until = 0;
            }

            auto *folder = new (std::nothrow) ExplorerFolder;
            if (!folder)
                return E_OUTOFMEMORY;
            folder->route = child.session;
            folder->scoped_root = entry.scoped ? folder->route : scoped_root;
            if (root) {
                const auto first = ILCloneFirst(item);
                folder->root = first ? ILCombine(root, first) : nullptr;
                CoTaskMemFree(first);
                if (!folder->root) {
                    folder->Release();
                    return E_OUTOFMEMORY;
                }
            }
            const auto next = ILNext(item);
            const auto result = next->mkid.cb
                ? folder->BindToObject(next, context, iid, out)
                : folder->QueryInterface(iid, out);
            folder->Release();
            return result;
        } catch (const std::bad_alloc &) {
            return E_OUTOFMEMORY;
        }
    }
    HRESULT STDMETHODCALLTYPE BindToStorage(PCUIDLIST_RELATIVE, IBindCtx *, REFIID, void **out) override {
        if (out)
            *out = nullptr;
        return E_ACCESSDENIED;
    }
    HRESULT STDMETHODCALLTYPE CompareIDs(LPARAM, PCUIDLIST_RELATIVE left, PCUIDLIST_RELATIVE right) override {
        const auto first_action = root_action(left);
        const auto second_action = root_action(right);
        if (first_action != RootAction::None || second_action != RootAction::None) {
            if (first_action == second_action) {
                if (first_action != RootAction::Copy)
                    return S_OK;
                const int order = std::memcmp(reinterpret_cast<const BYTE *>(left) + 3,
                    reinterpret_cast<const BYTE *>(right) + 3, Id{}.size());
                return order < 0 ? 0x0000ffff : order > 0 ? S_FALSE : S_OK;
            }
            return second_action == RootAction::None ||
                (first_action != RootAction::None && first_action < second_action)
                ? 0x0000ffff : S_FALSE;
        }
        Item first{}, second{};
        if (!read_item(left, first) || !read_item(right, second))
            return E_INVALIDARG;
        if (same_item(first, second))
            return S_OK;
        if (first.folder != second.folder)
            return first.folder ? 0x0000ffff : S_FALSE;
        if (first.scoped != second.scoped)
            return first.scoped ? 0x0000ffff : S_FALSE;
        const wchar_t *first_name = item_name(first);
        const wchar_t *second_name = item_name(second);
        if (first_name && second_name) {
            const int order = CompareStringOrdinal(first_name, -1, second_name, -1, TRUE);
            if (order == CSTR_LESS_THAN)
                return 0x0000ffff;
            if (order == CSTR_GREATER_THAN)
                return S_FALSE;
        }
        const int resource_order = std::memcmp(first.row.data() + 32, second.row.data() + 32, 32);
        const int identity_order = resource_order ? resource_order :
            std::memcmp(first.row.data(), second.row.data(), 16);
        return identity_order < 0 ? 0x0000ffff : S_FALSE;
    }
    HRESULT STDMETHODCALLTYPE CreateViewObject(HWND, REFIID iid, void **out) override {
        if (!out)
            return E_POINTER;
        *out = nullptr;
        if (iid != IID_IShellView)
            return E_NOINTERFACE;
        SFV_CREATE view{};
        view.cbSize = sizeof view;
        view.pshf = this;
        try {
            if (root) {
                OwnedPidl identity(static_cast<void *>(ILCloneFull(root)));
                if (!identity)
                    return E_OUTOFMEMORY;
                view.psfvcb = new FolderViewEvents(std::move(identity), route, scoped_root);
            }
        } catch (const std::bad_alloc &) {
            return E_OUTOFMEMORY;
        }
        const HRESULT result = SHCreateShellFolderView(&view, reinterpret_cast<IShellView **>(out));
        if (view.psfvcb) {
            if (SUCCEEDED(result))
                static_cast<FolderViewEvents *>(view.psfvcb)->set_view(static_cast<IShellView *>(*out));
            view.psfvcb->Release();
        }
        if (SUCCEEDED(result) && route && root) {
            if (scoped_root)
                watch_folder(true, scoped_root);
            else
                watch_folder();
        }
        return result;
    }
    HRESULT STDMETHODCALLTYPE GetAttributesOf(UINT count, PCUITEMID_CHILD_ARRAY items, SFGAOF *attrs) override {
        if (!attrs)
            return E_POINTER;
        SFGAOF provided = SFGAO_FOLDER | SFGAO_BROWSABLE;
        for (UINT i = 0; i < count; ++i) {
            Item entry{};
            if (!items || (root_action(items[i]) == RootAction::None && !read_item(items[i], entry)))
                return E_INVALIDARG;
            if (!entry.folder)
                provided = 0;
        }
        *attrs &= provided;
        return S_OK;
    }
    HRESULT STDMETHODCALLTYPE GetUIObjectOf(HWND, UINT count, PCUITEMID_CHILD_ARRAY items, REFIID iid, UINT *, void **out) override {
        if (!out)
            return E_POINTER;
        *out = nullptr;
        if (iid != IID_IContextMenu || count != 1 || !items)
            return E_NOINTERFACE;
        Item entry{};
        const auto action = root_action(items[0]);
        if (action != RootAction::None ? (route.has_value() && action != RootAction::Copy) : !read_item(items[0], entry))
            return E_NOINTERFACE;
        OwnedPidl folder;
        if (action == RootAction::Copy) {
            std::copy_n(reinterpret_cast<const BYTE *>(items[0]) + 3, Id{}.size(), entry.row.begin());
        } else if (action != RootAction::None) {
            if (!root)
                return E_NOINTERFACE;
            folder.reset(static_cast<void *>(ILCloneFull(root)));
            if (!folder)
                return E_OUTOFMEMORY;
        } else if (entry.folder) {
            if (!root)
                return E_NOINTERFACE;
            folder.reset(static_cast<void *>(ILCombine(root, items[0])));
            if (!folder)
                return E_OUTOFMEMORY;
        }
        *out = static_cast<IContextMenu *>(new (std::nothrow)
            OpenCommand(action, entry.row, route, std::move(folder)));
        return *out ? S_OK : E_OUTOFMEMORY;
    }
    HRESULT STDMETHODCALLTYPE GetDisplayNameOf(PCUITEMID_CHILD item, SHGDNF flags, STRRET *out) override {
        if (!out)
            return E_POINTER;
        out->uType = STRRET_WSTR;
        const auto action = root_action(item);
        if (action != RootAction::None)
            return route && action != RootAction::Copy
                ? E_INVALIDARG : SHStrDupW(action_label(action, route.has_value()), &out->pOleStr);
        try {
            Item entry{};
            if (read_item(item, entry)) {
                if (entry.scoped) {
                    if (route)
                        return E_INVALIDARG;
                    if (!(flags & SHGDN_FORPARSING))
                        return SHStrDupW(L"Protected folder", &out->pOleStr);
                    std::wstring name(ScopedPrefix);
                    static constexpr wchar_t hex[] = L"0123456789abcdef";
                    for (const auto byte : scoped_session(entry)) {
                        name.push_back(hex[byte >> 4]);
                        name.push_back(hex[byte & 15]);
                    }
                    if (!(flags & SHGDN_INFOLDER) && root) {
                        PWSTR parent = nullptr;
                        const HRESULT result = SHGetNameFromIDList(root,
                            SIGDN_DESKTOPABSOLUTEPARSING, &parent);
                        OwnedPidl parent_name(parent);
                        if (FAILED(result))
                            return result;
                        name = std::wstring(parent) + L"\\" + name;
                    }
                    return SHStrDupW(name.c_str(), &out->pOleStr);
                }
                // Explorer can resolve an item using an older folder object.
                const auto *name = unlocked ? item_name(entry) : nullptr;
                if (!name) {
                    if (!refresh())
                        return E_ACCESSDENIED;
                    name = item_name(entry);
                }
                if (name) {
                    if (entry.folder && (flags & SHGDN_FORPARSING) && !(flags & SHGDN_INFOLDER)) {
                        if (!root)
                            return E_INVALIDARG;
                        const std::wstring label(name);
                        PWSTR parent = nullptr;
                        const HRESULT result = SHGetNameFromIDList(root,
                            SIGDN_DESKTOPABSOLUTEPARSING, &parent);
                        OwnedPidl parent_name(parent);
                        if (FAILED(result))
                            return result;
                        const std::wstring full = std::wstring(parent) + L"\\" + label;
                        return SHStrDupW(full.c_str(), &out->pOleStr);
                    }
                    return SHStrDupW(name, &out->pOleStr);
                }
            }
            return E_INVALIDARG;
        } catch (const std::bad_alloc &) {
            return E_OUTOFMEMORY;
        }
    }
    HRESULT STDMETHODCALLTYPE SetNameOf(HWND, PCUITEMID_CHILD, LPCWSTR, SHGDNF, PITEMID_CHILD *out) override {
        if (out)
            *out = nullptr;
        return E_ACCESSDENIED;
    }
    HRESULT STDMETHODCALLTYPE GetDefaultSearchGUID(GUID *) override { return E_NOTIMPL; }
    HRESULT STDMETHODCALLTYPE EnumSearches(IEnumExtraSearch **out) override {
        if (out)
            *out = nullptr;
        return E_NOTIMPL;
    }
    HRESULT STDMETHODCALLTYPE GetDefaultColumn(DWORD, ULONG *sort, ULONG *display) override {
        if (sort)
            *sort = 0;
        if (display)
            *display = 0;
        return S_OK;
    }
    HRESULT STDMETHODCALLTYPE GetDefaultColumnState(UINT column, SHCOLSTATEF *state) override {
        if (!state)
            return E_POINTER;
        if (column >= ARRAYSIZE(columns))
            return E_INVALIDARG;
        *state = columns[column].state;
        return S_OK;
    }
    HRESULT STDMETHODCALLTYPE GetDetailsEx(PCUITEMID_CHILD item, const SHCOLUMNID *property, VARIANT *value) override {
        if (!property || !value)
            return E_POINTER;
        VariantInit(value);
        const bool name_property = IsEqualPropertyKey(*property, PKEY_ItemNameDisplay);
        const bool type_property = IsEqualPropertyKey(*property, PKEY_ItemTypeText);
        const bool size_property = IsEqualPropertyKey(*property, PKEY_Size);
        const bool date_property = IsEqualPropertyKey(*property, PKEY_DateModified);
        if (!name_property && !type_property && !size_property && !date_property)
            return E_NOTIMPL;
        if (!name_property && root_action(item) != RootAction::None)
            return S_OK;
        STRRET name{};
        const HRESULT result = GetDisplayNameOf(item, SHGDN_NORMAL, &name);
        if (FAILED(result))
            return result;
        OwnedPidl display_name(name.pOleStr);
        Item entry{};
        if (!name_property && !read_item(item, entry))
            return E_INVALIDARG;
        if (size_property || date_property) {
            const auto *file = entry.folder ? nullptr : listed_file(entry.row);
            if (!file)
                return S_OK;
            if (size_property) {
                V_VT(value) = VT_UI8;
                V_UI8(value) = file->size;
            } else {
                SYSTEMTIME utc{};
                DATE date;
                if (committed_time(file->modified, utc) && SystemTimeToVariantTime(&utc, &date)) {
                    V_VT(value) = VT_DATE;
                    V_DATE(value) = date;
                }
            }
            return S_OK;
        }
        const wchar_t *text = name.pOleStr;
        SHFILEINFOW type{};
        if (type_property) {
            const DWORD attributes = entry.folder ? FILE_ATTRIBUTE_DIRECTORY : FILE_ATTRIBUTE_NORMAL;
            text = SHGetFileInfoW(name.pOleStr, attributes, &type, sizeof type,
                SHGFI_USEFILEATTRIBUTES | SHGFI_TYPENAME)
                ? type.szTypeName : (entry.folder ? L"File folder" : L"File");
        }
        BSTR label = SysAllocString(text);
        if (!label)
            return E_OUTOFMEMORY;
        V_VT(value) = VT_BSTR;
        V_BSTR(value) = label;
        return S_OK;
    }
    HRESULT STDMETHODCALLTYPE GetDetailsOf(PCUITEMID_CHILD item, UINT column, SHELLDETAILS *details) override {
        if (!details)
            return E_POINTER;
        if (column >= ARRAYSIZE(columns))
            return E_INVALIDARG;
        details->fmt = column == 2 ? LVCFMT_RIGHT : LVCFMT_LEFT;
        details->cxChar = columns[column].width;
        details->str.uType = STRRET_WSTR;
        if (!item)
            return SHStrDupW(columns[column].label, &details->str.pOleStr);
        if (column == 0)
            return GetDisplayNameOf(item, SHGDN_NORMAL, &details->str);
        VARIANT value{};
        HRESULT result = GetDetailsEx(item, columns[column].key, &value);
        if (FAILED(result))
            return result;
        wchar_t formatted[40]{};
        const wchar_t *text = formatted;
        if (V_VT(&value) == VT_BSTR) {
            text = V_BSTR(&value);
        } else if (V_VT(&value) == VT_UI8) {
            result = StringCchPrintfW(formatted, ARRAYSIZE(formatted), L"%llu bytes", V_UI8(&value));
        } else if (V_VT(&value) == VT_DATE) {
            SYSTEMTIME utc{};
            if (VariantTimeToSystemTime(V_DATE(&value), &utc))
                result = StringCchPrintfW(formatted, ARRAYSIZE(formatted), L"%04u-%02u-%02u %02u:%02u",
                    utc.wYear, utc.wMonth, utc.wDay, utc.wHour, utc.wMinute);
        }
        if (SUCCEEDED(result))
            result = SHStrDupW(text, &details->str.pOleStr);
        VariantClear(&value);
        return result;
    }
    HRESULT STDMETHODCALLTYPE MapColumnToSCID(UINT column, SHCOLUMNID *property) override {
        if (!property)
            return E_POINTER;
        if (column >= ARRAYSIZE(columns))
            return E_INVALIDARG;
        *property = *columns[column].key;
        return S_OK;
    }
};

class Factory final : public IClassFactory, private Lifetime {
public:
    HRESULT STDMETHODCALLTYPE QueryInterface(REFIID iid, void **out) override {
        if (!out)
            return E_POINTER;
        *out = nullptr;
        if (iid != IID_IUnknown && iid != IID_IClassFactory)
            return E_NOINTERFACE;
        *out = static_cast<IClassFactory *>(this);
        AddRef();
        return S_OK;
    }
    ULONG STDMETHODCALLTYPE AddRef() override { return retain(); }
    ULONG STDMETHODCALLTYPE Release() override { return release(); }
    HRESULT STDMETHODCALLTYPE CreateInstance(IUnknown *outer, REFIID iid, void **out) override {
        if (!out)
            return E_POINTER;
        *out = nullptr;
        if (outer)
            return CLASS_E_NOAGGREGATION;
        auto folder = new (std::nothrow) ExplorerFolder;
        if (!folder)
            return E_OUTOFMEMORY;
        const HRESULT result = folder->QueryInterface(iid, out);
        folder->Release();
        return result;
    }
    HRESULT STDMETHODCALLTYPE LockServer(BOOL locked) override {
        if (locked)
            ++references;
        else
            --references;
        return S_OK;
    }
};

BOOL WINAPI DllMain(HINSTANCE instance, DWORD reason, LPVOID) {
    if (reason == DLL_PROCESS_ATTACH)
        module = instance;
    return TRUE;
}

STDAPI DllGetClassObject(REFCLSID clsid, REFIID iid, void **out) {
    if (!out)
        return E_POINTER;
    *out = nullptr;
    if (clsid != MexasafeFolder)
        return CLASS_E_CLASSNOTAVAILABLE;
    auto factory = new (std::nothrow) Factory;
    if (!factory)
        return E_OUTOFMEMORY;
    const HRESULT result = factory->QueryInterface(iid, out);
    factory->Release();
    return result;
}

STDAPI DllCanUnloadNow() {
    return references == 0 ? S_OK : S_FALSE;
}
