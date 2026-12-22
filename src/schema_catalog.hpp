// The server's schema for browsing: object classes and attribute types with
// SUP inheritance, MUST / MAY, syntaxes and matching rules, and a search.
// From the subschema subentry's texts; no I/O.
#pragma once

#include "model.hpp"

#include "jhetz/ldap/schema.hpp"

#include <cstdint>
#include <memory_resource>
#include <optional>
#include <span>
#include <string>
#include <string_view>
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
	[[nodiscard]] static auto parse(std::span<const std::pmr::string> attribute_types,
	  std::span<const std::pmr::string> object_classes,
	  std::span<const std::pmr::string> matching_rules = {},
	  std::span<const std::pmr::string> syntaxes = {}) -> schema_catalog;

	[[nodiscard]] auto empty() const noexcept -> bool
	{
		return schema_.object_class_count() == 0 && schema_.attribute_count() == 0;
	}
	[[nodiscard]] auto count(schema_kind kind) const noexcept -> std::size_t;

	// The definitions of `kind` whose name, OID or description contains
	// `text` (case folded), sorted by name.
	[[nodiscard]] auto list(schema_kind kind, std::string_view text = {}) const -> std::vector<schema_ref>;
	// By name or OID; nullopt if unknown.
	[[nodiscard]] auto details(schema_kind kind, std::string_view name) const -> std::optional<schema_details>;

	// The SUP chain from `name` up (itself first); cycle-safe.
	[[nodiscard]] auto class_chain(std::string_view name) const -> std::vector<const ldap::object_class_description *>;
	[[nodiscard]] auto attribute_chain(std::string_view name) const -> std::vector<const ldap::attribute_type *>;

  private:
	[[nodiscard]] auto class_details(const ldap::object_class_description &c) const -> schema_details;
	[[nodiscard]] auto attribute_details(const ldap::attribute_type &a) const -> schema_details;
	[[nodiscard]] auto rule_name(std::string_view oid_or_name) const -> std::string;
	[[nodiscard]] auto syntax_name(std::string_view oid) const -> std::string;

	ldap::server_schema schema_{};
	// The server's texts, for schema_details::definition.
	std::vector<std::string> class_texts_{};
	std::vector<std::string> attribute_texts_{};
	std::vector<std::string> rule_texts_{};
	std::vector<std::string> syntax_texts_{};
};

}// namespace browser
