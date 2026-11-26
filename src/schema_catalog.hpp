// The server's schema for browsing: object classes and attribute types with
// SUP inheritance, MUST / MAY, syntaxes and matching rules, and a search.
// From the subschema subentry's texts; no I/O.
#pragma once

#include "search.hpp"

#include <span>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

namespace browser {

enum class schema_kind : std::uint8_t { object_class, attribute, matching_rule, syntax };

// A name with what it is, for a list or a link.
struct schema_ref
{
	std::string name{};
	schema_kind kind = schema_kind::attribute;
	std::string note{};// "inherited from person", the OID, a kind...
};

// One line of a definition's details: a label and text, or links.
struct schema_field
{
	std::string label{};
	std::string text{};
	std::vector<schema_ref> links{};
};

struct schema_details
{
	std::string name{};
	std::string oid{};
	std::string desc{};
	std::string kind{};// "Structural class", "Attribute type", ...
	bool obsolete = false;
	std::vector<schema_field> fields{};
	std::string definition{};// the server's text
};

class schema_catalog
{
  public:
	[[nodiscard]] static auto parse(std::span<const std::string> attribute_types,
	  std::span<const std::string> object_classes,
	  std::span<const std::string> matching_rules = {},
	  std::span<const std::string> syntaxes = {}) -> schema_catalog;

	[[nodiscard]] auto empty() const noexcept -> bool { return classes_.empty() && attributes_.empty(); }
	[[nodiscard]] auto count(schema_kind kind) const noexcept -> std::size_t;

	// The definitions of `kind` whose name, OID or description contains
	// `text` (case folded), sorted by name.
	[[nodiscard]] auto list(schema_kind kind, std::string_view text = {}) const -> std::vector<schema_ref>;
	// By name or OID; nullopt if unknown.
	[[nodiscard]] auto details(schema_kind kind, std::string_view name) const -> std::optional<schema_details>;

	// The SUP chain from `name` up (itself first); cycle-safe.
	[[nodiscard]] auto class_chain(std::string_view name) const -> std::vector<const schema_class *>;
	[[nodiscard]] auto attribute_chain(std::string_view name) const -> std::vector<const schema_attribute *>;

	[[nodiscard]] auto find_class(std::string_view name) const -> const schema_class *;
	[[nodiscard]] auto find_attribute(std::string_view name) const -> const schema_attribute *;

  private:
	[[nodiscard]] auto class_details(const schema_class &c) const -> schema_details;
	[[nodiscard]] auto attribute_details(const schema_attribute &a) const -> schema_details;
	[[nodiscard]] auto rule_name(std::string_view oid_or_name) const -> std::string;
	[[nodiscard]] auto syntax_name(std::string_view oid) const -> std::string;

	std::vector<schema_class> classes_{};
	std::vector<schema_attribute> attributes_{};
	std::vector<schema_rule> rules_{};
	std::vector<schema_rule> syntaxes_{};
	std::vector<std::string> class_texts_{};
	std::vector<std::string> attribute_texts_{};
	std::vector<std::string> rule_texts_{};
	std::vector<std::string> syntax_texts_{};
	std::unordered_map<std::string, std::size_t> class_index_{};// lower-case name or OID
	std::unordered_map<std::string, std::size_t> attribute_index_{};
	std::unordered_map<std::string, std::size_t> rule_index_{};
	std::unordered_map<std::string, std::size_t> syntax_index_{};
};

}// namespace browser
