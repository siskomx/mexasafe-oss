#define UNICODE
#define _UNICODE
#include <windows.h>
#include <shlobj.h>
#include <wrl/client.h>

#include <cassert>
#include <cstdio>
#include <cstring>
#include <cwchar>

#include "explorer_client.h"

using Microsoft::WRL::ComPtr;

template <class Function>
static Function exported(HMODULE library, const char *name) {
    FARPROC address = GetProcAddress(library, name);
    Function function = nullptr;
    static_assert(sizeof function == sizeof address);
    std::memcpy(&function, &address, sizeof function);
    assert(function);
    return function;
}

static void check_listing_pages() {
    using explorer_client::decode_listing_page;
    using explorer_client::Id;
    const Id session{1};
    const Id snapshot{2};
    std::vector<BYTE> mixed(41, 0);
    mixed[18] = 113;
    mixed[19] = snapshot[0];
    mixed[37] = 4;
    mixed[39] = 1;
    mixed[40] = 1;
    const size_t file = mixed.size();
    mixed.resize(file + 41, 0);
    mixed[file] = 3;
    mixed[file + 16] = 4;
    mixed[file + 32] = 1;
    mixed[file + 33] = 16;
    mixed[file + 40] = 4;
    mixed.insert(mixed.end(), {'n', 'o', 't', 'e'});
    mixed.insert(mixed.end(), {4, 'P', 'l', 'a', 'n'});

    const auto page = decode_listing_page(mixed, session, {}, 0, true);
    assert(page && !page->more && page->items.snapshot == snapshot);
    assert(page->items.files.size() == 1 && page->items.files[0].name == L"note");
    assert(page->items.files[0].row[0] == 1 && page->items.files[0].row[16] == 2 &&
           page->items.files[0].row[32] == 3 && page->items.files[0].row[48] == 4);
    assert(page->items.children == std::vector<std::wstring>{L"Plan"});
    assert(!decode_listing_page(mixed, session, {}, 0, false));
    auto dated = mixed;
    dated.insert(dated.end(), {0x80, 0, 0, 0, 1, 0, 0, 0});
    const auto dated_page = decode_listing_page(dated, session, {}, 0, true, true);
    assert(dated_page && dated_page->items.files[0].size == 4097 &&
           dated_page->items.files[0].modified == 0x100000080ULL);
    assert(!decode_listing_page(mixed, session, {}, 0, true, true));
    assert(!decode_listing_page(dated, session, {}, 0, true));

    auto flat = mixed;
    flat[37] = 0;
    flat.resize(flat.size() - 5);
    flat.erase(flat.begin() + 40);
    const auto flat_page = decode_listing_page(flat, session, {}, 0, false);
    assert(flat_page && flat_page->items.files.size() == 1 && flat_page->items.children.empty());

    auto invalid = mixed;
    invalid.back() = '\\';
    assert(!decode_listing_page(invalid, session, {}, 0, true));
    invalid = mixed;
    invalid.pop_back();
    assert(!decode_listing_page(invalid, session, {}, 0, true));
    invalid = mixed;
    invalid[38] = 1;
    assert(!decode_listing_page(invalid, session, {}, 0, true));

    std::vector<BYTE> continuation(41, 0);
    continuation[18] = 113;
    continuation[19] = 2;
    continuation[36] = 1;
    continuation[37] = 4;
    continuation[40] = 1;
    continuation.insert(continuation.end(), {4, 'N', 'e', 'x', 't'});
    const auto last = decode_listing_page(continuation, session, snapshot, 256, true);
    assert(last && !last->more && last->items.files.empty() &&
           last->items.children == std::vector<std::wstring>{L"Next"});
    assert(!decode_listing_page(continuation, session, Id{3}, 256, true));
    assert(!decode_listing_page(continuation, session, snapshot, 16, true));

    std::vector<BYTE> empty(35, 0);
    empty[18] = 154;
    empty[19] = 2;
    const auto empty_page = decode_listing_page(empty, session, {}, 0, true);
    assert(empty_page && empty_page->items.files.empty() && empty_page->items.children.empty());
}

static void check_child_transport() {
    using namespace explorer_client;
    const Id child{0x3a, 0x81};
    assert(endpoint_name(23, nullptr) == LR"(\\.\pipe\Mexasafe.Explorer.0000000000000017)");
    assert(endpoint_name(23, &child) ==
        LR"(\\.\pipe\Mexasafe.Explorer.0000000000000017.3a810000000000000000000000000000)");

    Listing view;
    view.session[0] = 1;
    view.snapshot[0] = 2;
    view.children = {L"Plan \u03a9", L"..", L"Outside\\Folder"};
    const auto payload = encode_child_selection(view, view.children[0]);
    const std::vector<BYTE> utf8{'P', 'l', 'a', 'n', ' ', 0xce, 0xa9};
    assert(payload && payload->size() == 32 + utf8.size());
    assert(std::equal(view.session.begin(), view.session.end(), payload->begin()));
    assert(std::equal(view.snapshot.begin(), view.snapshot.end(), payload->begin() + 16));
    assert(std::equal(utf8.begin(), utf8.end(), payload->begin() + 32));
    assert(!encode_child_selection(view, L"Unknown"));
    assert(!encode_child_selection(view, view.children[1]));
    assert(!encode_child_selection(view, view.children[2]));
    view.snapshot = {};
    assert(!encode_child_selection(view, view.children[0]));

    std::vector<BYTE> reply(19, 0);
    reply[18] = 118;
    reply.insert(reply.end(), child.begin(), child.end());
    assert(decode_session_reply(reply, 118) == child);
    assert(!decode_session_reply(reply, 10, &child));
    reply[18] = 10;
    assert(decode_session_reply(reply, 10, &child) == child);
    assert(!decode_session_reply(reply, 10, &view.session));
    reply.pop_back();
    assert(!decode_session_reply(reply, 10, &child));
}

static PITEMID_CHILD only_entry(IShellFolder *folder, SHCONTF flags, const wchar_t *name) {
    ComPtr<IEnumIDList> items;
    assert(folder->EnumObjects(nullptr, flags, &items) == S_OK);
    PITEMID_CHILD entry = nullptr;
    assert(items->Next(1, &entry, nullptr) == S_OK && entry);
    PITEMID_CHILD extra = nullptr;
    assert(items->Next(1, &extra, nullptr) == S_FALSE && !extra);
    STRRET label{};
    assert(folder->GetDisplayNameOf(entry, SHGDN_NORMAL, &label) == S_OK);
    assert(label.uType == STRRET_WSTR && wcscmp(label.pOleStr, name) == 0);
    CoTaskMemFree(label.pOleStr);
    return entry;
}

static void check_child_binding(const wchar_t *fixture, const CLSID &class_id) {
    auto library = LoadLibraryExW(fixture, nullptr, LOAD_LIBRARY_SEARCH_SYSTEM32 | LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR);
    assert(library);
    const auto get_class = exported<LPFNGETCLASSOBJECT>(library, "DllGetClassObject");
    const auto set_available = exported<void (WINAPI *)(BOOL)>(library, "SetFixtureAvailable");
    const auto files_only_once = exported<void (WINAPI *)()>(library, "SetFixtureFilesOnlyOnce");
    const auto omit_file_once = exported<void (WINAPI *)()>(library, "OmitFixtureFileOnce");
    const auto set_scoped_available =
        exported<void (WINAPI *)(BOOL)>(library, "SetScopedFixtureAvailable");
    {
        ComPtr<IClassFactory> factory;
        assert(get_class(class_id, IID_PPV_ARGS(&factory)) == S_OK);
        ComPtr<IShellFolder> root;
        assert(factory->CreateInstance(nullptr, IID_PPV_ARGS(&root)) == S_OK);
        ComPtr<IPersistFolder2> persist;
        assert(root.As(&persist) == S_OK);
        PIDLIST_ABSOLUTE root_path = nullptr;
        assert(SHGetSpecialFolderLocation(nullptr, CSIDL_DESKTOP, &root_path) == S_OK);
        assert(persist->Initialize(root_path) == S_OK);
        CoTaskMemFree(root_path);

        const auto schedules = only_entry(root.Get(), SHCONTF_FOLDERS, L"Schedules");
        // The desktop appends the same private marker to the installed root.
        alignas(2) BYTE scoped_item[69] = {67, 0, 4, 7};
        const auto scoped_id = reinterpret_cast<PCUIDLIST_RELATIVE>(scoped_item);
        ComPtr<IShellFolder> scoped;
        assert(root->BindToObject(scoped_id, nullptr, IID_PPV_ARGS(&scoped)) == S_OK);
        const auto scoped_row = only_entry(scoped.Get(), SHCONTF_NONFOLDERS, L"imported notes");
        omit_file_once();
        ComPtr<IEnumIDList> older_items;
        assert(scoped->EnumObjects(nullptr, SHCONTF_NONFOLDERS, &older_items) == S_OK);
        PITEMID_CHILD omitted = nullptr;
        assert(older_items->Next(1, &omitted, nullptr) == S_FALSE && !omitted);
        STRRET current_name{};
        assert(scoped->GetDisplayNameOf(scoped_row, SHGDN_NORMAL, &current_name) == S_OK);
        assert(wcscmp(current_name.pOleStr, L"imported notes") == 0);
        CoTaskMemFree(current_name.pOleStr);
        STRRET canonical{};
        assert(root->GetDisplayNameOf(scoped_id, SHGDN_FORPARSING | SHGDN_INFOLDER, &canonical) == S_OK);
        PIDLIST_RELATIVE reparsed = nullptr;
        assert(root->ParseDisplayName(nullptr, nullptr, canonical.pOleStr, nullptr, &reparsed, nullptr) == S_OK);
        assert(std::memcmp(reparsed, scoped_item, sizeof scoped_item) == 0);
        CoTaskMemFree(reparsed);
        CoTaskMemFree(canonical.pOleStr);
        set_scoped_available(FALSE);
        ComPtr<IShellFolder> scoped_denied;
        assert(root->BindToObject(scoped_id, nullptr, IID_PPV_ARGS(&scoped_denied)) == E_ACCESSDENIED);
        scoped_item[3] = 9;
        assert(root->BindToObject(scoped_id, nullptr, IID_PPV_ARGS(&scoped_denied)) == E_ACCESSDENIED);
        ComPtr<IEnumIDList> scoped_empty;
        assert(scoped->EnumObjects(nullptr, SHCONTF_NONFOLDERS, &scoped_empty) == S_OK);
        PITEMID_CHILD stale = nullptr;
        assert(scoped_empty->Next(1, &stale, nullptr) == S_FALSE && !stale);
        assert(scoped->GetDisplayNameOf(scoped_row, SHGDN_NORMAL, &current_name) == E_ACCESSDENIED);
        CoTaskMemFree(scoped_row);
        const auto regular_row = only_entry(root.Get(), SHCONTF_FOLDERS, L"Schedules");
        CoTaskMemFree(regular_row);
        const auto set_root_copy =
            exported<void (WINAPI *)(BOOL)>(library, "SetRootCopyFixtureAvailable");
        set_root_copy(TRUE);
        exported<void (WINAPI *)()>(library, "FailFixtureListingOnce")();
        files_only_once();
        ComPtr<IEnumIDList> empty_root_actions;
        assert(root->EnumObjects(nullptr, SHCONTF_NONFOLDERS, &empty_root_actions) == S_OK);
        // A set-up, unlocked root shows only the copy action.
        for (const wchar_t *action : {L"Add files to Mexasafe\u2026"}) {
            PITEMID_CHILD item = nullptr;
            assert(empty_root_actions->Next(1, &item, nullptr) == S_OK && item);
            STRRET label{};
            assert(root->GetDisplayNameOf(item, SHGDN_NORMAL, &label) == S_OK);
            assert(label.uType == STRRET_WSTR && wcscmp(label.pOleStr, action) == 0);
            CoTaskMemFree(label.pOleStr);
            CoTaskMemFree(item);
        }
        PITEMID_CHILD extra_action = nullptr;
        assert(empty_root_actions->Next(1, &extra_action, nullptr) == S_FALSE && !extra_action);
        set_root_copy(FALSE);
        files_only_once();
        ComPtr<IEnumIDList> files_only;
        assert(root->EnumObjects(nullptr, SHCONTF_FOLDERS, &files_only) == S_OK);
        PITEMID_CHILD missing = nullptr;
        assert(files_only->Next(1, &missing, nullptr) == S_FALSE && !missing);
        STRRET recovered_name{};
        assert(root->GetDisplayNameOf(schedules, SHGDN_NORMAL, &recovered_name) == S_OK);
        assert(wcscmp(recovered_name.pOleStr, L"Schedules") == 0);
        CoTaskMemFree(recovered_name.pOleStr);
        PCUITEMID_CHILD selected[] = {schedules};
        SFGAOF attributes = SFGAO_FOLDER | SFGAO_BROWSABLE | SFGAO_FILESYSTEM | SFGAO_STREAM;
        assert(root->GetAttributesOf(1, selected, &attributes) == S_OK);
        assert(attributes == (SFGAO_FOLDER | SFGAO_BROWSABLE));
        ComPtr<IStream> stream;
        assert(root->BindToObject(schedules, nullptr, IID_PPV_ARGS(&stream)) == E_NOINTERFACE);
        assert(!stream);
        assert(root->BindToStorage(schedules, nullptr, IID_PPV_ARGS(&stream)) == E_ACCESSDENIED);

        ComPtr<IShellFolder> child;
        assert(root->BindToObject(schedules, nullptr, IID_PPV_ARGS(&child)) == S_OK);
        ComPtr<IShellView> child_view;
        assert(child->CreateViewObject(nullptr, IID_PPV_ARGS(&child_view)) == S_OK);
        const auto archive = only_entry(child.Get(), SHCONTF_FOLDERS, L"Archive");
        const auto path = ILCombine(schedules, archive);
        assert(path);
        ComPtr<IShellFolder> grandchild;
        assert(root->BindToObject(path, nullptr, IID_PPV_ARGS(&grandchild)) == S_OK);
        const auto notes = only_entry(grandchild.Get(), SHCONTF_NONFOLDERS, L"notes");
        set_root_copy(TRUE);
        PITEMID_CHILD add_here = nullptr;
        wchar_t add_label[] = L"Add files or folders here\u2026";
        assert(grandchild->ParseDisplayName(nullptr, nullptr, add_label, nullptr, &add_here, nullptr) == S_OK);
        PCUITEMID_CHILD add_item[] = {add_here};
        ComPtr<IContextMenu> add_command;
        assert(grandchild->GetUIObjectOf(nullptr, 1, add_item, IID_IContextMenu, nullptr, &add_command) == S_OK);
        set_root_copy(FALSE);
        PITEMID_CHILD unavailable_add = nullptr;
        assert(grandchild->ParseDisplayName(nullptr, nullptr, add_label, nullptr, &unavailable_add, nullptr)
            == HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND));
        CoTaskMemFree(add_here);
        assert(grandchild->BindToStorage(notes, nullptr, IID_PPV_ARGS(&stream)) == E_ACCESSDENIED);
        PCUITEMID_CHILD selected_file[] = {notes};
        ComPtr<IContextMenu> file_menu;
        assert(grandchild->GetUIObjectOf(nullptr, 1, selected_file, IID_IContextMenu, nullptr, &file_menu) == S_OK);
        char file_verb[32]{};
        assert(file_menu->GetCommandString(1, GCS_VERBA, nullptr, file_verb, ARRAYSIZE(file_verb)) == S_OK);
        assert(std::strcmp(file_verb, "mexasafe-add-files") == 0);
        assert(file_menu->GetCommandString(2, GCS_VERBA, nullptr, file_verb, ARRAYSIZE(file_verb)) == S_OK);
        assert(std::strcmp(file_verb, "mexasafe-request-app") == 0);
        assert(file_menu->GetCommandString(3, GCS_VERBA, nullptr, file_verb, ARRAYSIZE(file_verb)) == S_OK);
        assert(std::strcmp(file_verb, "mexasafe-app-review-status") == 0);
        assert(file_menu->GetCommandString(4, GCS_VERBA, nullptr, file_verb, ARRAYSIZE(file_verb)) == S_OK);
        assert(std::strcmp(file_verb, "mexasafe-version-history") == 0);
        assert(file_menu->GetCommandString(5, GCS_VALIDATEA, nullptr, nullptr, 0) == E_INVALIDARG);
        assert(add_command->GetCommandString(3, GCS_VALIDATEA, nullptr, nullptr, 0) == E_INVALIDARG);
        assert(add_command->GetCommandString(4, GCS_VALIDATEA, nullptr, nullptr, 0) == E_INVALIDARG);
        HMENU commands = CreatePopupMenu();
        assert(commands);
        assert(file_menu->QueryContextMenu(commands, 0, 30, 31, CMF_NORMAL) == MAKE_HRESULT(SEVERITY_SUCCESS, 0, 2));
        assert(GetMenuDefaultItem(commands, FALSE, 0) == 30);
        DestroyMenu(commands);
        commands = CreatePopupMenu();
        assert(commands);
        assert(file_menu->QueryContextMenu(commands, 0, 30, 32, CMF_NORMAL) == MAKE_HRESULT(SEVERITY_SUCCESS, 0, 3));
        assert(GetMenuItemID(commands, 2) == 32);
        assert(GetMenuDefaultItem(commands, FALSE, 0) == 30);
        DestroyMenu(commands);
        commands = CreatePopupMenu();
        assert(commands);
        assert(file_menu->QueryContextMenu(commands, 0, 30, 33, CMF_NORMAL) == MAKE_HRESULT(SEVERITY_SUCCESS, 0, 4));
        assert(GetMenuItemID(commands, 3) == 33);
        assert(GetMenuDefaultItem(commands, FALSE, 0) == 30);
        DestroyMenu(commands);
        commands = CreatePopupMenu();
        assert(commands);
        assert(file_menu->QueryContextMenu(commands, 0, 30, 34, CMF_NORMAL) == MAKE_HRESULT(SEVERITY_SUCCESS, 0, 5));
        assert(GetMenuItemID(commands, 4) == 34);
        DestroyMenu(commands);
        ComPtr<IShellFolder2> details;
        assert(grandchild.As(&details) == S_OK);
        for (UINT column = 1; column <= 3; ++column) {
            SHELLDETAILS cell{};
            assert(details->GetDetailsOf(notes, column, &cell) == S_OK);
            assert(cell.str.uType == STRRET_WSTR && *cell.str.pOleStr);
            if (column == 2)
                assert(wcscmp(cell.str.pOleStr, L"4097 bytes") == 0);
            if (column == 3)
                assert(wcscmp(cell.str.pOleStr, L"2024-01-01 00:00") == 0);
            CoTaskMemFree(cell.str.pOleStr);
        }
        CoTaskMemFree(path);
        CoTaskMemFree(archive);

        const auto parent_again = only_entry(root.Get(), SHCONTF_FOLDERS, L"Schedules");
        assert(root->CompareIDs(0, schedules, parent_again) == S_OK);
        CoTaskMemFree(parent_again);
        set_available(FALSE);
        ComPtr<IShellFolder> after_lock;
        assert(root->BindToObject(schedules, nullptr, IID_PPV_ARGS(&after_lock)) == E_ACCESSDENIED);
        assert(!after_lock);
        ComPtr<IEnumIDList> after_lock_items;
        assert(grandchild->EnumObjects(nullptr, SHCONTF_NONFOLDERS, &after_lock_items) == S_OK);
        SHELLDETAILS denied{};
        assert(FAILED(details->GetDetailsOf(notes, 2, &denied)));
        CoTaskMemFree(notes);
        CoTaskMemFree(schedules);
    }
    FreeLibrary(library);
    std::puts("Explorer COM subfolder binding and stale-item denial passed against the fixture.");
}

int wmain(int argc, wchar_t **argv) {
    if (argc == 2 && wcscmp(argv[1], L"--app-picker") == 0)
        return explorer_client::test_approved_app_choice(true) ? 0 : 1;
    assert(argc == 2 || argc == 3);
    assert(explorer_client::test_approved_app_choice(false));
    assert(explorer_client::test_open_submission_reply());
    check_listing_pages();
    check_child_transport();
    explorer_client::Row original{};
    auto next_snapshot = original;
    next_snapshot[16] = 1;
    assert(explorer_client::same_file(original, next_snapshot));
    next_snapshot[48] = 1;
    assert(!explorer_client::same_file(original, next_snapshot));
    assert(SUCCEEDED(CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED)));
    HMODULE library = LoadLibraryExW(argv[1], nullptr, LOAD_LIBRARY_SEARCH_SYSTEM32 | LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR);
    assert(library);
    auto get_class = exported<LPFNGETCLASSOBJECT>(library, "DllGetClassObject");
    auto can_unload = exported<LPFNCANUNLOADNOW>(library, "DllCanUnloadNow");
    const CLSID class_id = {0xb3388149, 0x0da0, 0x4680, {0xba, 0x45, 0xfd, 0x97, 0xe6, 0xe1, 0x49, 0x77}};
    {
        ComPtr<IClassFactory> factory;
        assert(get_class(class_id, IID_PPV_ARGS(&factory)) == S_OK);
        assert(can_unload() == S_FALSE);

        ComPtr<IShellFolder> folder;
        assert(factory->CreateInstance(nullptr, IID_PPV_ARGS(&folder)) == S_OK);
        ComPtr<IShellFolder2> columns;
        assert(folder.As(&columns) == S_OK);
        SHELLDETAILS name_column{};
        assert(columns->GetDetailsOf(nullptr, 0, &name_column) == S_OK);
        assert(name_column.str.uType == STRRET_WSTR && wcscmp(name_column.str.pOleStr, L"Name") == 0);
        CoTaskMemFree(name_column.str.pOleStr);
        ComPtr<IPersistFolder2> persist;
        assert(folder.As(&persist) == S_OK);
        PIDLIST_ABSOLUTE root = nullptr;
        assert(SHGetSpecialFolderLocation(nullptr, CSIDL_DESKTOP, &root) == S_OK);
        assert(persist->Initialize(root) == S_OK);
        CoTaskMemFree(root);
        ComPtr<IShellView> view;
        const HRESULT view_result = folder->CreateViewObject(nullptr, IID_PPV_ARGS(&view));
        if (FAILED(view_result))
            std::fprintf(stderr, "Shell view creation returned 0x%08lx.\n", static_cast<unsigned long>(view_result));
        assert(view_result == S_OK);
        ComPtr<IEnumIDList> children;
        assert(folder->EnumObjects(nullptr, SHCONTF_FOLDERS, &children) == S_OK);
        assert(children->Reset() == S_OK);
        PITEMID_CHILD item = nullptr;
        assert(children->Next(1, &item, nullptr) == S_FALSE);
        assert(!item);
        children.Reset();

        assert(folder->EnumObjects(nullptr, SHCONTF_NONFOLDERS, &children) == S_OK);
        assert(children->Next(1, &item, nullptr) == S_OK);
        STRRET label{};
        assert(folder->GetDisplayNameOf(item, SHGDN_NORMAL, &label) == S_OK);
        assert(label.uType == STRRET_WSTR && wcscmp(label.pOleStr, L"Unlock Mexasafe") == 0);
        CoTaskMemFree(label.pOleStr);

        ComPtr<IStream> stream;
        assert(folder->BindToStorage(item, nullptr, IID_PPV_ARGS(&stream)) == E_ACCESSDENIED);
        assert(!stream);
        PCUITEMID_CHILD selected[] = {item};
        SFGAOF attributes = SFGAO_FILESYSTEM | SFGAO_STREAM | SFGAO_CANCOPY;
        assert(folder->GetAttributesOf(1, selected, &attributes) == S_OK);
        assert(attributes == 0);

        ComPtr<IContextMenu> menu;
        assert(folder->GetUIObjectOf(nullptr, 1, selected, IID_IContextMenu, nullptr, &menu) == S_OK);
        char verb[8]{};
        assert(menu->GetCommandString(0, GCS_VERBA, nullptr, verb, ARRAYSIZE(verb)) == S_OK);
        assert(std::strcmp(verb, "open") == 0);
        CoTaskMemFree(item);
        item = nullptr;
        assert(children->Next(1, &item, nullptr) == S_OK && item);
        assert(folder->GetDisplayNameOf(item, SHGDN_NORMAL, &label) == S_OK);
        assert(label.uType == STRRET_WSTR && wcscmp(label.pOleStr, L"Add files or folders\u2026") == 0);
        PIDLIST_RELATIVE parsed_setup = nullptr;
        assert(folder->ParseDisplayName(nullptr, nullptr, label.pOleStr, nullptr,
            &parsed_setup, nullptr) == S_OK);
        assert(folder->CompareIDs(0, item, parsed_setup) == S_OK);
        CoTaskMemFree(parsed_setup);
        CoTaskMemFree(label.pOleStr);
        assert(folder->BindToStorage(item, nullptr, IID_PPV_ARGS(&stream)) == E_ACCESSDENIED);
        selected[0] = item;
        attributes = SFGAO_FILESYSTEM | SFGAO_STREAM | SFGAO_CANCOPY;
        assert(folder->GetAttributesOf(1, selected, &attributes) == S_OK && attributes == 0);
        menu.Reset();
        assert(folder->GetUIObjectOf(nullptr, 1, selected, IID_IContextMenu, nullptr, &menu) == S_OK);
        assert(menu->GetCommandString(0, GCS_VERBA, nullptr, verb, ARRAYSIZE(verb)) == S_OK);
        assert(std::strcmp(verb, "open") == 0);
        CoTaskMemFree(item);
        item = nullptr;
        // Imported folders are no longer listed, but still parse by name.
        assert(children->Next(1, &item, nullptr) == S_FALSE);
        wchar_t imported_label[] = L"Open an imported folder\u2026";
        PIDLIST_RELATIVE parsed_imported = nullptr;
        assert(folder->ParseDisplayName(nullptr, nullptr, imported_label, nullptr,
            &parsed_imported, nullptr) == S_OK);
        CoTaskMemFree(parsed_imported);
    }
    assert(can_unload() == S_OK);
    FreeLibrary(library);
    if (argc == 3)
        check_child_binding(argv[2], class_id);
    CoUninitialize();
    std::puts("Explorer paging, child routing, locked root, and content denial passed.");
}
