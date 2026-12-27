// What the editor needs from the server's schema: the attributes an entry's
// object classes allow (MUST, MAY, through SUP chains and DIT content
// rules), whether one is single-valued, binary, and a hint of its syntax.
#pragma once

#include "model.hpp"

#include "jhetz/ldap/schema.hpp"

#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace browser {

struct allowed_attributes
{
	std::vector<std::string> must{};// canonical names (an attribute's first NAME)
	std::vector<std::string> may{};// without the MUST ones
};

// Passwords and their hashes, never asked of the server: session reads every
// other attribute by name, and drops these should they come anyway.
[[nodiscard]] auto secret_attribute(std::string_view name) -> bool;
void drop_secrets(ldap::entry &e);

class directory_schema
{
  public:
	explicit directory_schema(ldap::server_schema schema) : schema_(std::move(schema)) {}

	[[nodiscard]] auto empty() const noexcept -> bool { return schema_.attribute_count() == 0; }
	[[nodiscard]] auto attribute(std::string_view name) const -> const ldap::attribute_type *
	{
		return schema_.find_attribute(name);
	}
	[[nodiscard]] auto object_class(std::string_view name) const -> const ldap::object_class_description *
	{
		return schema_.find_object_class(name);
	}
	// The attribute's first NAME, or `name` itself when unknown.
	[[nodiscard]] auto canonical(std::string_view name) const -> std::string;
	// Every attribute type's first NAME, as defined (obsolete ones left out).
	[[nodiscard]] auto attribute_names() const -> std::vector<std::string>;
	// What "*" (or "+", when operational) stands for, by name, the passwords left out.
	[[nodiscard]] auto readable_names(bool operational) const -> std::vector<std::string>;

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
	ldap::server_schema schema_{};
};

}// namespace browser
