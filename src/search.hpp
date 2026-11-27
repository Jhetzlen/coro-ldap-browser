// The quick search: which attributes to search (from the server's schema),
// the filter for the words typed, and what matched where. No I/O.
#pragma once

#include "model.hpp"

#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace browser {

enum class match_mode : std::uint8_t { contains, starts_with };

// RFC 4515 value escaping: *, (, ), \ and NUL as \2a, \28, \29, \5c, \00;
// everything else, UTF-8 included, as is.
[[nodiscard]] auto escape_filter_value(std::string_view value) -> std::string;

// The words of `text`, split on ASCII whitespace.
[[nodiscard]] auto split_words(std::string_view text) -> std::vector<std::string>;

// A text starting with '(' as is; otherwise every word must match one of
// `attributes` ((&(|(a=*w*)...)...)), or (anr=w) per word for Active
// Directory. No words: (objectClass=*).
[[nodiscard]] auto build_quick_filter(std::string_view text,
  std::span<const std::string> attributes,
  match_mode mode,
  bool active_directory = false) -> std::string;

// What an attribute type description (RFC 4512 section 4.1.2) says, as far
// as the quick search needs it.
struct schema_attribute
{
	std::string oid{};
	std::vector<std::string> names{};
	std::string sup{};
	std::string syntax{};// OID, {length} removed
	std::string substr{};
	std::string equality{};
	bool single_value = false;
	bool obsolete = false;
	bool no_user_modification = false;
	bool user_application = true;
	std::string desc{};
	std::string ordering{};
	std::string usage{};// as written; empty: userApplications
	bool collective = false;
};

[[nodiscard]] auto parse_schema_attribute(std::string_view text) -> std::optional<schema_attribute>;

// An object class description (RFC 4512 section 4.1.1), DESC and OBSOLETE
// included.
struct schema_class
{
	std::string oid{};
	std::vector<std::string> names{};
	std::string desc{};
	bool obsolete = false;
	std::vector<std::string> sup{};
	std::string kind{};// "STRUCTURAL", "AUXILIARY" or "ABSTRACT"
	std::vector<std::string> must{};
	std::vector<std::string> may{};
};

[[nodiscard]] auto parse_schema_class(std::string_view text) -> std::optional<schema_class>;

// A matching rule (4.1.3) or an LDAP syntax (4.1.5): OID, names, DESC and,
// for a rule, its SYNTAX.
struct schema_rule
{
	std::string oid{};
	std::vector<std::string> names{};
	std::string desc{};
	std::string syntax{};
	bool obsolete = false;
};

[[nodiscard]] auto parse_schema_rule(std::string_view text) -> std::optional<schema_rule>;

// Most attributes a quick search ORs together.
inline constexpr std::size_t max_search_attributes = 40;

// The user attributes of text syntax with a substring matching rule (both
// possibly inherited through SUP), not obsolete, one name each, the usual
// naming attributes first, at most `limit`.
[[nodiscard]] auto searchable_attributes(std::span<const std::string> attribute_types,
  std::size_t limit = max_search_attributes) -> std::vector<std::string>;

// Used when the schema cannot be read.
[[nodiscard]] auto default_search_attributes() -> std::vector<std::string>;
// What (anr=...) covers on Active Directory, to show the match.
[[nodiscard]] auto active_directory_attributes() -> std::vector<std::string>;

// Byte range of the first occurrence of `needle` in `text`, comparing
// Unicode code points after simple case folding; nullopt if none.
struct text_range
{
	std::size_t begin = 0;
	std::size_t end = 0;
};
[[nodiscard]] auto find_folded(std::string_view text, std::string_view needle, match_mode mode = match_mode::contains)
  -> std::optional<text_range>;

// One search result: what it is, and where the words matched.
struct search_hit
{
	std::string dn{};
	entry_kind kind = entry_kind::other;
	std::string title{};
	std::vector<std::string> matched{};// attribute names, in search order
	std::string before{};// the first match's value, cut around the match
	std::string match{};
	std::string after{};
	// The values of the columns the search asked for (the results table), in order.
	std::vector<std::vector<std::string>> cells{};
};

// Characters of context kept before a match.
inline constexpr std::size_t match_context = 24;

[[nodiscard]] auto describe_hit(const ldap::entry &e,
  std::span<const std::string> words,
  std::span<const std::string> attributes,
  match_mode mode) -> search_hit;

}// namespace browser
