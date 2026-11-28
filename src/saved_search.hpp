// Saved searches and the results table's columns, kept with a saved
// connection in profiles.conf. No I/O, no UI.
#pragma once

#include <functional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace browser {

// A search as the search area had it: text (words or an RFC 4515 filter),
// "Contains" (0) or "Starts with" (1), base (empty: the first root) and
// scope (0 base, 1 one level, 2 subtree).
struct saved_search
{
	std::string name{};
	std::string text{};
	int mode = 0;
	std::string base{};
	int scope = 2;

	friend auto operator==(const saved_search &, const saved_search &) -> bool = default;
};

// What a saved connection keeps besides its settings.
struct search_settings
{
	std::vector<saved_search> searches{};
	std::vector<std::string> columns{};// the results table's, in order
	bool table = false;// the Results tab shown as a table

	friend auto operator==(const search_settings &, const search_settings &) -> bool = default;
};

// One "key=value" of a [profile] section: true when it is one of these
// (search, search_text, search_mode, search_base, search_scope apply to the
// last "search" named; result_columns, result_view).
auto read_search_setting(search_settings &s, std::string_view key, std::string value) -> bool;
// The lines read_search_setting() reads back, through `line(key, value)`.
void write_search_settings(const search_settings &s,
  const std::function<void(std::string_view key, std::string_view value)> &line);

// "cn,mail,telephoneNumber": attribute names never hold commas or spaces.
[[nodiscard]] auto join_columns(std::span<const std::string> columns) -> std::string;
// Empty names and repeats (ignoring case) dropped.
[[nodiscard]] auto split_columns(std::string_view text) -> std::vector<std::string>;

// `wanted` trimmed, or "Search" when empty, with " (2)", " (3)"... when
// another saved search has that name (ignoring case); `except`: the index
// of the one being renamed, -1 for none.
[[nodiscard]] auto unique_search_name(std::span<const saved_search> searches, std::string_view wanted, int except = -1)
  -> std::string;
// A name for the search shown: its text, cut to 40 characters on a UTF-8 boundary.
[[nodiscard]] auto suggested_search_name(std::string_view text) -> std::string;

}// namespace browser
