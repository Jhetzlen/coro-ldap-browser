// The history of the changes made from the app, one per server: what each
// write did, with what it takes to undo it, kept in a file (mode 0600) next
// to the saved connections so that it outlives a restart. Undoing is a write
// of its own, recorded like any other (session_history.cpp sends it).
//
// Passwords being set are never recorded. A deleted entry is kept as it was
// read, the password hash included when the server showed it: that is what
// brings it back.
#pragma once

#include "directory_schema.hpp"
#include "edit.hpp"
#include "live.hpp"

#include "jhetz/ldap/entry.hpp"
#include "jhetz/ldap/message.hpp"

#include <cstddef>
#include <cstdint>
#include <expected>
#include <filesystem>
#include <functional>
#include <memory>
#include <mutex>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace browser {

enum class write_kind : std::uint8_t { modify, add, rename, remove, password };

// The values a modify took from an attribute, and those it gave it.
struct value_delta
{
	std::string attribute{};
	std::vector<std::string> removed{};
	std::vector<std::string> added{};

	friend auto operator==(const value_delta &, const value_delta &) -> bool = default;
};

struct saved_entry
{
	std::string dn{};
	std::vector<edit_attribute> attributes{};// objectClass first; what a client may write

	friend auto operator==(const saved_entry &, const saved_entry &) -> bool = default;
};

enum class change_state : std::uint8_t {
	done,
	started,// a delete, saved before the first request: it may have stopped anywhere
	undone,
	dropped,// nothing was written after all
};

struct change_record
{
	std::uint64_t id = 0;// increasing; set by change_log::add()
	std::int64_t time = 0;// seconds since 1970; set by add() when 0
	std::string who{};// the identity bound
	write_kind kind = write_kind::modify;
	change_state state = change_state::done;
	std::string dn{};
	// Changes made together (a bulk edit, an import): shown and undone as one.
	std::uint64_t group = 0;
	std::string label{};
	std::uint64_t undoes = 0;// the change this one undid
	std::string blocked{};// why it cannot be undone; empty: it can

	std::vector<value_delta> values{};// modify
	std::string new_dn{};// rename
	bool keep_new_rdn = false;// rename: the new naming value was there before, undoing keeps it
	std::string note{};// what the record could not hold
	// remove: the deepest first, as deleted. add: the entry as it was right
	// after, without its password.
	std::vector<saved_entry> entries{};
	std::vector<lost_membership> memberships{};// remove: the groups that listed them
};

// Set through their own operations, and write-only or hashed by the server: never recorded.
[[nodiscard]] auto secret_attribute(std::string_view name) -> bool;

// What `changes` do to the entry. `before`: its values of the attributes
// changed, as read just before; null when unknown, which only matters for
// what the request does not say itself (a replace, an attribute deleted
// whole, an increment). The error: why it could not be undone.
[[nodiscard]] auto deltas_of(std::span<const ldap::modify_change> changes, const ldap::entry *before)
  -> std::expected<std::vector<value_delta>, std::string>;
// Whether deltas_of() needs `before`.
[[nodiscard]] auto needs_before(std::span<const ldap::modify_change> changes) -> bool;

// The modify that takes `deltas` back from the entry as it is `now`: only
// what they changed, so later changes to other values stay. Empty when it is
// all as before already. The error names what was changed again since.
[[nodiscard]] auto undo_changes(std::span<const value_delta> deltas, const ldap::entry &now)
  -> std::expected<std::vector<ldap::modify_change>, std::string>;

// "Changed title, mail", "Created", "Renamed to ou=...", "Deleted with 12 entries below".
[[nodiscard]] auto change_title(const change_record &r) -> std::string;
// The record as diff lines, for display; at most `limit`, then one saying how many more.
[[nodiscard]] auto change_lines(const change_record &r, std::size_t limit = 200) -> std::vector<diff_line>;

// The file for a server, below `directory`: a name made of its address.
[[nodiscard]] auto change_log_file(const std::filesystem::path &directory, std::string_view server)
  -> std::filesystem::path;

// Records and state changes appended to the file as they come. Any thread.
class change_log
{
  public:
	// An empty path: in memory only.
	explicit change_log(std::filesystem::path file);
	change_log(const change_log &) = delete;
	auto operator=(const change_log &) -> change_log & = delete;

	using record_ptr = std::shared_ptr<const change_record>;

	// The record's id; also a fresh group number.
	[[nodiscard]] auto next_id() -> std::uint64_t;
	auto add(change_record r) -> std::uint64_t;
	void set_state(std::uint64_t id, change_state state);

	// Oldest first, dropped ones left out.
	[[nodiscard]] auto records() -> std::vector<record_ptr>;
	[[nodiscard]] auto find(std::uint64_t id) -> record_ptr;
	// Where the entry `dn` is after the renames and moves recorded since `id`.
	[[nodiscard]] auto current_dn(std::string dn, std::uint64_t id) -> std::string;
	// Forgets everything, the file included.
	void clear();
	// Why the file could not be read or written; the history then ends with the app.
	[[nodiscard]] auto problem() -> std::string;
	// Called after each change, on the thread that made it, no lock held.
	void listen(std::function<void()> changed);

	static constexpr std::size_t max_records = 20000;
	static constexpr std::uintmax_t max_file_size = 64U << 20U;

  private:
	void load();// once; mutex_ held
	void append(std::string_view text);
	// The oldest records dropped, whole batches at a time, and the file written anew.
	void trim();
	void rewrite();
	void notify();

	std::mutex mutex_{};
	std::filesystem::path file_{};
	bool loaded_ = false;
	std::uint64_t last_id_ = 0;
	std::vector<record_ptr> records_{};
	std::string problem_{};
	std::function<void()> changed_{};
};

// The file's text: a record, a state change; and all of them read back (a
// last one cut short by a crash is left out).
[[nodiscard]] auto to_text(const change_record &r) -> std::string;
[[nodiscard]] auto to_text(std::uint64_t id, change_state state) -> std::string;
[[nodiscard]] auto parse_changes(std::string_view text) -> std::vector<change_record>;

}// namespace browser
