// What the editor needs from the server's schema: the attributes an entry's
// object classes allow (MUST, MAY, through SUP chains and DIT content
// rules), whether one is single-valued, binary, and a hint of its syntax.
#pragma once

#include "search.hpp"

#include "jhetz/ldap/schema.hpp"

#include <span>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

namespace browser {

struct allowed_attributes
{
	std::vector<std::string> must{};// canonical names (an attribute's first NAME)
	std::vector<std::string> may{};// without the MUST ones
};

class directory_schema
{
  public:
	// The subschema's attributeTypes, objectClasses and dITContentRules
	// (Active Directory names each class's auxiliary classes in the latter).
	[[nodiscard]] static auto parse(std::span<const std::string> attribute_types,
	  std::span<const std::string> object_classes,
	  std::span<const std::string> dit_content_rules = {}) -> directory_schema;

	[[nodiscard]] auto empty() const noexcept -> bool { return attributes_.empty(); }
	[[nodiscard]] auto attribute(std::string_view name) const -> const schema_attribute *;
	[[nodiscard]] auto object_class(std::string_view name) const -> const ldap::object_class_description *;
	// The attribute's first NAME, or `name` itself when unknown.
	[[nodiscard]] auto canonical(std::string_view name) const -> std::string;
	// Every attribute type's first NAME, as defined (obsolete ones left out).
	[[nodiscard]] auto attribute_names() const -> std::vector<std::string>;

	// Through SUP chains; `object_classes` as an entry lists them (auxiliary
	// ones included), with each class's DIT content rule: its AUX classes
	// (through SUP too), MUST and MAY, its NOT taken out of the MAY.
	// objectClass itself is left out.
	[[nodiscard]] auto allowed(std::span<const std::string> object_classes) const -> allowed_attributes;

	[[nodiscard]] auto single_value(std::string_view attribute) const -> bool;
	// Octet string, JPEG, certificates, or a ;binary option.
	[[nodiscard]] auto binary(std::string_view attribute) const -> bool;
	// "Text", "Telephone number", "DN", ...; empty when unknown.
	[[nodiscard]] auto syntax_hint(std::string_view attribute) const -> std::string;
	// The syntax OID, through SUP; empty when unknown.
	[[nodiscard]] auto syntax(std::string_view attribute) const -> std::string;
	// The equality rule, through SUP; empty when none.
	[[nodiscard]] auto equality(std::string_view attribute) const -> std::string;
	// The ordering rule, through SUP; empty when none.
	[[nodiscard]] auto ordering(std::string_view attribute) const -> std::string;

	// Names of the structural and auxiliary classes, sorted.
	[[nodiscard]] auto classes_of(ldap::object_class_kind kind) const -> std::vector<std::string>;

  private:
	[[nodiscard]] auto inherited(std::string_view attribute, std::string schema_attribute::*field) const -> std::string;

	std::vector<schema_attribute> attributes_{};
	std::vector<ldap::object_class_description> classes_{};
	std::unordered_map<std::string, std::size_t> attribute_index_{};// lower-case name or OID
	std::unordered_map<std::string, std::size_t> class_index_{};
	std::vector<ldap::dit_content_rule> rules_{};
	std::unordered_map<std::string, std::size_t> rule_index_{};// lower-case structural class OID
};

}// namespace browser
