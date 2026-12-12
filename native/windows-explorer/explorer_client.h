#pragma once

#include <windows.h>
#include <algorithm>
#include <array>
#include <cstdint>
#include <optional>
#include <string>
#include <vector>

namespace explorer_client {
using Id = std::array<BYTE, 16>;
using Row = std::array<BYTE, 64>; // session, snapshot, resource, version

inline bool same_file(const Row &first, const Row &second) {
    return std::equal(first.begin(), first.begin() + 16, second.begin()) &&
        std::equal(first.begin() + 32, first.end(), second.begin() + 32);
}

struct File {
    Row row;
    std::wstring name;
    std::uint64_t size = 0;
    std::uint64_t modified = 0; // Unix seconds of the current committed version; zero if unavailable.
};

struct Listing {
    Id session{};
    Id snapshot{};
    std::vector<File> files;
    std::vector<std::wstring> children;
};

struct ListingPage {
    Listing items;
    bool more = false;
};

std::optional<ListingPage> decode_listing_page(const std::vector<BYTE> &reply,
        const Id &session, const Id &snapshot, unsigned offset, bool include_children,
        bool include_dates = false);
std::wstring endpoint_name(std::uint64_t logon, const Id *child);
std::optional<Id> decode_session_reply(const std::vector<BYTE> &reply, BYTE tag,
        const Id *expected = nullptr);
std::optional<std::vector<BYTE>> encode_child_selection(const Listing &listing,
        const std::wstring &name);
std::optional<Id> navigate_child(const Listing &listing, const std::wstring &name,
        const Id *child = nullptr);
bool listing(Listing &result, const Id *child = nullptr);
bool files(Listing &result);
bool available(const Id *child = nullptr);
struct WatchState {
    Id session;
    unsigned files;
    std::uint64_t revision = 0;
    bool operator!=(const WatchState &other) const {
        return session != other.session || files != other.files || revision != other.revision;
    }
};
std::optional<WatchState> watch_state(const Id *child);
std::optional<std::array<Id, 2>> app_review_scope(const Row &row, const Id *child);
std::optional<std::array<Id, 2>> root_copy_scope(const Id &session);
std::optional<std::array<Id, 2>> copy_destination(const Id &session, const Id *child);
HRESULT open(HWND owner, const Row &row, const Id *child = nullptr);
#ifdef MEXASAFE_EXPLORER_CLIENT_TEST
bool test_open_submission_reply();
bool test_approved_app_choice(bool interactive);
#endif
}
