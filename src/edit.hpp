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
#include <utility>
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

// An auxiliary class of the schema, and whether the entry (as edited) has it.
struct class_choice
{
	std::string name{};
	bool present = false;
	std::vector<std::string> must{};// its own MUST attributes
};

// An attribute both the user and someone else changed, in ways that do not
// add up: the user says which values stay.
struct edit_conflict
{
	std::string attribute{};
	std::vector<std::string> mine{};// none: removed
	std::vector<std::string> theirs{};
	bool both = false;// keeping both makes sense: not single-valued, neither side removed it
};
enum class conflict_choice : std::uint8_t { mine, theirs, both };

// The user attributes of one entry, as edited. userPassword is not editable
// here (it goes through Password Modify); objectClass only by adding or
// removing auxiliary classes.
class entry_edit
{
  public:
	entry_edit() = default;
	entry_edit(const ldap::entry &user, std::shared_ptr<const directory_schema> schema);

	[[nodiscard]] auto dn() const noexcept -> const std::string & { return dn_; }
	[[nodiscard]] auto attributes() const noexcept -> const std::vector<edit_attribute> & { return current_; }

	// Each returns an error sentence, empty on success.
	[[nodiscard]] auto set_value(std::string_view attribute, std::size_t index, std::string value) -> std::string;
	[[nodiscard]] auto add_value(std::string_view attribute, std::string value = {}) -> std::string;
	[[nodiscard]] auto remove_value(std::string_view attribute, std::size_t index) -> std::string;
	void discard();
	// The edits were written: they become the original.
	void committed()
	{
		original_ = current_;
		original_classes_ = object_classes_;
	}

	// Someone else changed the entry, now `theirs`: it becomes the original,
	// with the pending edits on top. Values either side added or removed are
	// merged; an attribute where that says nothing certain is in conflicts(),
	// with the user's values pending until resolve().
	void rebase(const ldap::entry &theirs);
	[[nodiscard]] auto conflicts() const noexcept -> const std::vector<edit_conflict> & { return conflicts_; }
	void resolve(std::string_view attribute, conflict_choice choice);

	// The schema's auxiliary classes, sorted; empty without a schema.
	[[nodiscard]] auto auxiliary_classes() const -> std::vector<class_choice>;
	// An auxiliary class added: its MUST attributes come as empty fields.
	[[nodiscard]] auto add_class(std::string_view name) -> std::string;
	// Refused while an attribute only it allows still has values.
	[[nodiscard]] auto remove_class(std::string_view name) -> std::string;
	// A required attribute without a value once the classes changed, as a
	// sentence; empty if none.
	// The value is part of the entry's name: only a rename changes it.
	[[nodiscard]] auto names_entry(std::string_view attribute, std::string_view value) const -> bool
	{
		return in_rdn(attribute, value);
	}
	[[nodiscard]] auto missing() const -> std::string;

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
	// attribute, a delete without values for one emptied completely; classes
	// added first, classes removed last.
	[[nodiscard]] auto changes() const -> std::vector<ldap::modify_change>;
	[[nodiscard]] auto diff() const -> std::vector<diff_line>;
	[[nodiscard]] auto dirty() const -> bool { return !changes().empty(); }

  private:
	[[nodiscard]] auto find(std::string_view attribute) -> edit_attribute *;
	[[nodiscard]] auto in_rdn(std::string_view attribute, std::string_view value) const -> bool;

	// The schema's class `name` stands for, by lower-case first name; else `name` lowered.
	[[nodiscard]] auto class_key(std::string_view name) const -> std::string;
	[[nodiscard]] auto has_class(std::string_view name) const -> bool;
	// The classes of `a` not in `b`.
	[[nodiscard]] auto classes_minus(const std::vector<std::string> &a, const std::vector<std::string> &b) const
	  -> std::vector<std::string>;
	// Classes added, classes removed.
	[[nodiscard]] auto class_delta() const -> std::pair<std::vector<std::string>, std::vector<std::string>>;
	// Why the auxiliary class `name` cannot be added or removed; else empty, `shown` its name.
	[[nodiscard]] auto class_problem(std::string_view name, std::string &shown) const -> std::string;
	void reallow();

	std::string dn_{};
	std::vector<std::string> object_classes_{};
	std::vector<std::string> original_classes_{};
	std::vector<edit_conflict> conflicts_{};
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
