// The live changes feed's model: entries cached to diff, the events made from
// RFC 4533 sync messages or DirSync results, the timeline filter and JSON.
// No I/O.
#pragma once

#include "model.hpp"
#include "time_format.hpp"

#include "jhetz/ldap/content_sync.hpp"
#include "jhetz/ldap/error.hpp"

#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <unordered_map>
#include <unordered_set>
#include <vector>

namespace browser {

enum class change_kind : std::uint8_t { added, modified, renamed, deleted };
inline constexpr std::size_t change_kinds = 4;

// "add", "modify", "rename", "delete".
[[nodiscard]] auto change_label(change_kind k) noexcept -> std::string_view;

struct cached_attribute
{
	std::string name{};
	std::vector<std::string> values{};
};

// An entry as last seen, attributes sorted by lowercased name.
struct cached_entry
{
	std::string dn{};
	std::vector<cached_attribute> attributes{};

	[[nodiscard]] auto find(std::string_view name) const -> const cached_attribute *;
};

[[nodiscard]] auto cache_entry(const ldap::entry &e) -> cached_entry;
[[nodiscard]] auto kind_of(const cached_entry &e) -> entry_kind;

// One attribute's change: the values that went away and those that came.
struct attribute_change
{
	std::string name{};
	std::vector<std::string> before{};
	std::vector<std::string> after{};
};

// Attribute names compared ignoring ASCII case, values byte for byte.
[[nodiscard]] auto diff_entries(const cached_entry &before, const cached_entry &after) -> std::vector<attribute_change>;

struct live_event
{
	change_kind kind = change_kind::modified;
	std::chrono::system_clock::time_point time{};
	std::string dn{};
	std::string old_dn{};// renamed: the DN before
	entry_kind entry = entry_kind::other;
	std::vector<attribute_change> changes{};
	// deleted: the entry as last seen, if it was cached
	std::optional<cached_entry> snapshot{};
	std::uint64_t serial = 0;// the timeline's own numbering, from 1
};

// Where an event's entry is now: its DN after later renames, or deleted.
struct event_target
{
	std::string dn{};
	bool deleted = false;
	const live_event *deletion = nullptr;// the delete event, when deleted
};

// For the event numbered `serial` in `newest_first`; nullopt if not there.
[[nodiscard]] auto resolve_target(const std::deque<live_event> &newest_first, std::uint64_t serial)
  -> std::optional<event_target>;

// A group's value naming the deleted entry, dropped by a modify close to the
// delete (by hand, or by referential integrity).
struct lost_membership
{
	std::string group{};
	std::string attribute{};// member, uniqueMember or memberUid
	std::string value{};
};

inline constexpr std::chrono::seconds membership_window{ 60 };

[[nodiscard]] auto lost_memberships(const std::deque<live_event> &newest_first,
  const live_event &deletion,
  std::chrono::seconds window = membership_window) -> std::vector<lost_membership>;

// A cached entry as an ldap::entry, for the entry view and LDIF.
[[nodiscard]] auto to_entry(const cached_entry &e) -> ldap::entry;

// The content of a syncrepl search, by entryUUID. A refresh with nothing
// cached and no cookie only fills the cache; any later one, and the persist
// stage, turn what the server sends into events.
class sync_tracker
{
  public:
	void begin_refresh();
	[[nodiscard]] auto on_entry(const ldap::sync_state &state, cached_entry e) -> std::optional<live_event>;
	[[nodiscard]] auto on_info(const ldap::sync_info &info) -> std::vector<live_event>;
	// e-syncRefreshRequired: resume from `cookie`, or else reload all, still
	// diffed against the cache.
	void refresh_required(std::optional<std::string> cookie);
	void set_cookie(std::optional<std::string> cookie);

	[[nodiscard]] auto cookie() const noexcept -> const std::optional<std::string> & { return cookie_; }
	[[nodiscard]] auto refreshing() const noexcept -> bool { return refreshing_; }
	[[nodiscard]] auto size() const noexcept -> std::size_t { return cache_.size(); }
	// Null if not cached.
	[[nodiscard]] auto find(const std::string &uuid) const -> const cached_entry *;

  private:
	[[nodiscard]] auto removed(const std::string &uuid, std::string_view dn) -> std::optional<live_event>;

	std::unordered_map<std::string, cached_entry> cache_{};
	std::unordered_set<std::string> seen_{};
	std::optional<std::string> cookie_{};
	bool refreshing_ = false;
	bool silent_ = false;
};

// Active Directory DirSync results, by objectGUID: each result holds only
// the changed attributes. The first poll (no cookie) only fills the cache.
class dirsync_tracker
{
  public:
	[[nodiscard]] auto apply(const ldap::entry &e) -> std::optional<live_event>;
	// DirSync reads a whole naming context: only objects under `base` (and
	// the ones already seen, wherever they go) are tracked.
	void watch(std::string base) { base_ = std::move(base); }
	// The poll's last round: later results are changes.
	void finish_poll(std::string cookie, bool more_results);
	// DirSync with object security does not return deleted objects: the
	// cached ones missing from `present` (a listing of the base, with
	// objectGUID) are reported deleted.
	[[nodiscard]] auto vanished(std::span<const ldap::entry> present) -> std::vector<live_event>;

	[[nodiscard]] auto cookie() const noexcept -> const std::string & { return cookie_; }
	[[nodiscard]] auto loaded() const noexcept -> bool { return loaded_; }
	[[nodiscard]] auto size() const noexcept -> std::size_t { return cache_.size(); }

  private:
	std::unordered_map<std::string, cached_entry> cache_{};
	std::string cookie_{};
	std::string base_{};
	bool loaded_ = false;
};

// DirSync refused for want of the "Replicating Directory Changes" right.
[[nodiscard]] auto missing_replication_right(const ldap::error &e) -> bool;
// A lost connection or a busy server, as opposed to a refusal.
[[nodiscard]] auto worth_retrying(const ldap::error &e) -> bool;
// 1 s, doubled per attempt, at most 60 s.
[[nodiscard]] auto backoff_delay(int attempt) noexcept -> std::chrono::seconds;

struct live_filter
{
	std::array<bool, change_kinds> kinds{ true, true, true, true };
	std::string text{};// in the DN, an attribute name or a value, case folded
};

[[nodiscard]] auto matches(const live_event &e, const live_filter &f) -> bool;

// "14:03:27": the time of day in the formatter's zone and locale.
[[nodiscard]] auto clock_time(std::chrono::system_clock::time_point t, const date_formatter &dates = system_dates())
  -> std::string;
// A JSON array; binary values as {"base64": ...}.
[[nodiscard]] auto to_json(std::span<const live_event> events) -> std::string;

}// namespace browser
