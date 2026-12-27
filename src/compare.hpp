// Entries and subtrees compared across two connections: each entry keyed
// by its DN relative to its side's base, values compared by their equality
// rule (LDAPprep, DN normalization), entries only on one side or different.
// No I/O: the entries are added a page at a time.
#pragma once

#include "directory_schema.hpp"

#include "jhetz/ldap/entry.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <map>
#include <optional>
#include <set>
#include <string>
#include <string_view>
#include <vector>

namespace browser {

// A value as written and as its equality rule sees it.
struct compared_value
{
	std::string key{};
	std::string text{};
};

struct compared_attribute
{
	std::string name{};// as the schema names it
	std::vector<compared_value> values{};// sorted by key, no duplicates
};

// An entry ready to compare: `key` is its DN relative to the base (dn_key
// form, empty for the base itself), `order` sorts parents before children.
struct compared_entry
{
	std::string key{};
	std::string order{};
	std::string relative{};// as the server wrote it; empty for the base
	std::string dn{};
	std::vector<compared_attribute> attributes{};// sorted by lower-case name
};

// A value by its rule: case folded or exact LDAPprep, numeric strings and
// telephone numbers without spaces, DNs normalized; else the bytes.
[[nodiscard]] auto equality_key(std::string_view rule, std::string_view value) -> std::string;

// `e` keyed against `base`; false when it is not at or below `base`.
// `ignored`: lower-case attribute names left out. `schema` may be null.
[[nodiscard]] auto make_compared(const ldap::entry &e,
  std::string_view base,
  const directory_schema *schema,
  const std::set<std::string> &ignored,
  compared_entry &out) -> bool;

// "userPassword, modifiersName" as lower-case names.
[[nodiscard]] auto ignore_list(std::string_view text) -> std::set<std::string>;

enum class diff_kind : std::uint8_t { different, only_left, only_right, same };
inline constexpr std::size_t diff_kinds = 4;

struct attribute_diff
{
	std::string name{};
	diff_kind kind = diff_kind::same;
	std::vector<std::string> left{};// values only on the left
	std::vector<std::string> right{};// values only on the right
	std::vector<std::string> common{};
};

// Every attribute of either side, sorted by name; the differing ones first.
[[nodiscard]] auto compare_attributes(const compared_entry &left, const compared_entry &right)
  -> std::vector<attribute_diff>;

struct compare_row
{
	std::string key{};
	std::string relative{};
	std::string left_dn{};
	std::string right_dn{};
	diff_kind kind = diff_kind::same;
	std::size_t attributes = 0;// differing attributes
};

enum class compare_side : std::uint8_t { left, right };

// Entries of both sides by relative key, capped per side.
class subtree_compare
{
  public:
	explicit subtree_compare(std::size_t cap = 10000) : cap_(cap) {}

	// Adds one side's page; false once that side reached the cap (the
	// rest of the page is dropped).
	auto add(compare_side side, std::vector<compared_entry> entries) -> bool;

	[[nodiscard]] auto capped() const noexcept -> bool { return capped_; }
	[[nodiscard]] auto count(compare_side side) const noexcept -> std::size_t
	{
		return side == compare_side::left ? left_count_ : right_count_;
	}

	// In tree order, parents first.
	[[nodiscard]] auto rows() const -> std::vector<compare_row>;
	// Null when that side has no entry of `key`.
	[[nodiscard]] auto find(compare_side side, std::string_view key) const -> const compared_entry *;

  private:
	struct slot
	{
		std::optional<compared_entry> left{};
		std::optional<compared_entry> right{};
	};

	std::size_t cap_;
	bool capped_ = false;
	std::size_t left_count_ = 0;
	std::size_t right_count_ = 0;
	std::map<std::string, slot, std::less<>> by_key_{};
};

// The base to compare `base` with on a server holding `roots`: the same DN
// when one of them holds it, else the first.
[[nodiscard]] auto matching_base(std::string_view base, const std::vector<std::string> &roots) -> std::string;

// The entries of the kinds in `shown`, each with its differing attributes'
// values ("- " only on the left, "+ " only on the right), as text to paste.
[[nodiscard]] auto compare_report(const subtree_compare &result,
  const std::vector<compare_row> &rows,
  const std::array<bool, diff_kinds> &shown) -> std::string;

}// namespace browser
