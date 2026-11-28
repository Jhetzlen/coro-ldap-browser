// Editing an entry: values changed in place, checked against the schema,
// turned into one ModifyRequest; and the new-entry templates. No I/O.
#pragma once

#include "directory_schema.hpp"

#include "jhetz/ldap/entry.hpp"
#include "jhetz/ldap/message.hpp"

#include <cstddef>
#include <cstdint>
#include <memory>
#include <string>
#include <string_view>
#include <vector>

namespace browser {

struct entry_rights;

struct edit_attribute
{
	std::string name{};
	std::vector<std::string> values{};// raw bytes; empty strings are values still being typed

	friend auto operator==(const edit_attribute &, const edit_attribute &) -> bool = default;
};

struct diff_line
{
	char kind = '~';// '+' added, '-' removed, '~' replaced
	std::string attribute{};
	std::string text{};// the value, or "old → new"
};

// The user attributes of one entry, as edited. objectClass and userPassword
// are not editable here (userPassword goes through Password Modify).
class entry_edit
{
  public:
	entry_edit() = default;
	entry_edit(const ldap::entry &user, std::shared_ptr<const directory_schema> schema);

	[[nodiscard]] auto dn() const noexcept -> const std::string & { return dn_; }
	[[nodiscard]] auto object_classes() const noexcept -> const std::vector<std::string> & { return object_classes_; }
	[[nodiscard]] auto attributes() const noexcept -> const std::vector<edit_attribute> & { return current_; }

	// Each returns an error sentence, empty on success.
	[[nodiscard]] auto set_value(std::string_view attribute, std::size_t index, std::string value) -> std::string;
	[[nodiscard]] auto add_value(std::string_view attribute, std::string value = {}) -> std::string;
	[[nodiscard]] auto remove_value(std::string_view attribute, std::size_t index) -> std::string;
	void discard() { current_ = original_; }
	// The edits were written: they become the original.
	void committed() { original_ = current_; }

	[[nodiscard]] auto editable(std::string_view attribute) const -> bool;
	// The bound identity's rights on the entry (rights.hpp): an attribute
	// they refuse is locked, neither editable nor offered by addable().
	void set_rights(std::shared_ptr<const entry_rights> rights) { rights_ = std::move(rights); }
	[[nodiscard]] auto locked(std::string_view attribute) const -> bool;
	[[nodiscard]] auto required(std::string_view attribute) const -> bool;
	[[nodiscard]] auto single_value(std::string_view attribute) const -> bool;
	[[nodiscard]] auto binary(std::string_view attribute) const -> bool;
	[[nodiscard]] auto syntax_hint(std::string_view attribute) const -> std::string;
	// Allowed by the object classes (the schema's MUST/MAY, MUST first; else
	// Active Directory's allowedAttributes, else the writable attributes,
	// sorted), not present yet, editable and not refused by the rights.
	// Empty with neither a schema nor rights.
	[[nodiscard]] auto addable() const -> std::vector<std::string>;

	// Delete/add of the values that changed, replace for a single-valued
	// attribute, a delete without values for one emptied completely.
	[[nodiscard]] auto changes() const -> std::vector<ldap::modify_change>;
	[[nodiscard]] auto diff() const -> std::vector<diff_line>;
	[[nodiscard]] auto dirty() const -> bool { return !changes().empty(); }

  private:
	[[nodiscard]] auto find(std::string_view attribute) -> edit_attribute *;
	[[nodiscard]] auto in_rdn(std::string_view attribute, std::string_view value) const -> bool;

	std::string dn_{};
	std::vector<std::string> object_classes_{};
	std::vector<std::pair<std::string, std::string>> rdn_{};// type, value
	std::vector<edit_attribute> original_{};
	std::vector<edit_attribute> current_{};
	std::shared_ptr<const directory_schema> schema_{};
	allowed_attributes allowed_{};
	std::shared_ptr<const entry_rights> rights_{};
};

// A value for display: text as is, binary as "image/jpeg · n bytes".
[[nodiscard]] auto show_value(std::string_view attribute, std::string_view value) -> std::string;

enum class entry_template : std::uint8_t { person, group, unit, custom };

// The object classes of a template (custom: none).
[[nodiscard]] auto template_classes(entry_template t) -> std::vector<std::string>;
// The RDN attributes offered, the first one being the default.
[[nodiscard]] auto template_rdn_choices(entry_template t) -> std::vector<std::string>;
// Attributes worth a field from the start, after the MUST ones.
[[nodiscard]] auto template_suggested(entry_template t) -> std::vector<std::string>;

// "type=escaped value,parent"; empty if the type or value is empty.
[[nodiscard]] auto child_dn(std::string_view rdn_type, std::string_view rdn_value, std::string_view parent)
  -> std::string;

// What re-adds a deleted entry from its copy: objectClass first, then the
// user attributes a client may write (operational and NO-USER-MODIFICATION
// ones, by the schema or by name, left out).
[[nodiscard]] auto restore_attributes(const ldap::entry &copy, const directory_schema *schema)
  -> std::vector<edit_attribute>;

// The AddRequest attributes: objectClass first, empty values dropped.
[[nodiscard]] auto add_attributes(const std::vector<std::string> &object_classes,
  const std::vector<edit_attribute> &fields) -> std::vector<edit_attribute>;

}// namespace browser
