// The Results tab as a table: a cell's text, the row order when sorted by a
// column (ICU collation for text, numbers and dates by value), the column
// picker's choices and the export of the columns shown. No I/O, no UI.
#pragma once

#include "directory_schema.hpp"
#include "search.hpp"
#include "time_format.hpp"

#include "jhetz/ldap/entry.hpp"

#include <chrono>
#include <cstddef>
#include <memory>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace browser {

// Compares UTF-8 text the way the user's locale sorts it (ICU collator).
class text_collator
{
  public:
	// `locale`: an ICU or POSIX id; empty for LC_ALL, LC_COLLATE or LANG, else ICU's default.
	explicit text_collator(std::string_view locale = {});
	// <0, 0 or >0; byte order when the collator could not be made.
	[[nodiscard]] auto compare(std::string_view a, std::string_view b) const -> int;

  private:
	struct impl;
	std::shared_ptr<impl> impl_;
};

// Most values a cell shows before "+N".
inline constexpr std::size_t cell_values = 3;

// A cell: each value as the entry view reads it (dates, FILETIMEs, flags...;
// binary ones as "N bytes"), "; " between them, at most cell_values.
[[nodiscard]] auto cell_text(std::string_view column,
  std::span<const std::string> values,
  const directory_schema *schema,
  std::chrono::system_clock::time_point now,
  const date_formatter &dates = system_dates()) -> std::string;

// The order of `hits` by `column` (-1: the title; else an index into each
// hit's cells): numbers by value when every non-empty cell is an integer,
// GeneralizedTimes by date when every one is, else `texts` (the cells as
// shown) through the collator. Empty cells last; ties keep their order.
[[nodiscard]] auto table_order(std::span<const search_hit> hits,
  std::span<const std::vector<std::string>> texts,
  int column,
  bool ascending,
  const text_collator &collator) -> std::vector<std::size_t>;

// The hit as an entry of its DN and the columns' values (none for an empty cell).
[[nodiscard]] auto table_entry(const search_hit &hit, std::span<const std::string> columns) -> ldap::entry;
// RFC 4180, UTF-8 with a byte order mark: dn, then the columns in order;
// values on separate lines of a cell, binary ones base64.
[[nodiscard]] auto table_csv(std::span<const ldap::entry> entries, std::span<const std::string> columns) -> std::string;

struct column_choice
{
	std::string name{};
	std::string detail{};// "shown", "in these results", the syntax...
	bool checked = false;
};

// Most choices the picker lists.
inline constexpr std::size_t max_column_choices = 200;

// The picker's list: the columns shown, then the attributes seen (in the
// results and the entry open), then the schema's, matching `filter` (a
// case-insensitive substring); a name typed that is none of them comes
// first, to add as typed.
[[nodiscard]] auto column_choices(std::span<const std::string> shown,
  std::span<const std::string> seen,
  const directory_schema *schema,
  std::string_view filter) -> std::vector<column_choice>;

// Whether `name` is an attribute description a filter or request can carry
// (letters, digits, '-', ';' options, or an OID).
[[nodiscard]] auto valid_column_name(std::string_view name) -> bool;

}// namespace browser
