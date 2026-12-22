#include "edit.hpp"
#include "rights.hpp"
#include "text.hpp"

#include "jhetz/ldap/dn.hpp"
#include "jhetz/ldap/operations.hpp"

#include <algorithm>
#include <format>
#include <unordered_set>
#include <utility>

namespace browser {

namespace {

	auto non_empty(const std::vector<std::string> &values) -> std::vector<std::string>
	{
		std::vector<std::string> out;
		for (const auto &v : values) {
			if (!v.empty()) {
				out.push_back(v);
			}
		}
		return out;
	}

	// The schema's name for the type of an attribute description, its options
	// (";lang-fr", ";binary") kept as given.
	auto canonical_description(const directory_schema *schema, std::string_view name) -> std::string
	{
		const auto semicolon = std::min(name.find(';'), name.size());
		const auto type = name.substr(0, semicolon);
		return (schema != nullptr ? schema->canonical(type) : std::string(type)) + std::string(name.substr(semicolon));
	}

	// canonical_description() as a lookup key: description and
	// description;lang-fr are two keys, DESCRIPTION and description one.
	auto description_key(const directory_schema *schema, std::string_view name) -> std::string
	{
		return text::ascii_lower(canonical_description(schema, name));
	}

	// a minus b, as multisets.
	auto minus(std::vector<std::string> a, std::vector<std::string> b) -> std::vector<std::string>
	{
		std::ranges::sort(a);
		std::ranges::sort(b);
		std::vector<std::string> out;
		std::ranges::set_difference(a, b, std::back_inserter(out));
		return out;
	}

}// namespace

entry_edit::entry_edit(const ldap::entry &user, std::shared_ptr<const directory_schema> schema)
  : dn_(user.dn), schema_(std::move(schema))
{
	for (const auto &a : user.attributes) {
		if (text::iequals(a.type.text(), "objectclass")) {
			object_classes_.assign(a.values.begin(), a.values.end());
			continue;
		}
		original_.push_back({ .name = std::string(a.type.text()), .values = { a.values.begin(), a.values.end() } });
	}
	current_ = original_;
	if (auto parsed = ldap::dn::parse(dn_); parsed && !parsed->empty()) {
		for (const auto &ava : parsed->rdns().front().avas) {
			rdn_.emplace_back(ava.type.text(), ava.value);
		}
	}
	if (schema_) {
		allowed_ = schema_->allowed(object_classes_);
	}
}

auto entry_edit::find(std::string_view attribute) -> edit_attribute *
{
	const auto key = description_key(schema_.get(), attribute);
	for (auto &a : current_) {
		if (description_key(schema_.get(), a.name) == key) {
			return &a;
		}
	}
	return nullptr;
}

auto entry_edit::in_rdn(std::string_view attribute, std::string_view value) const -> bool
{
	const auto key = description_key(schema_.get(), attribute);
	return std::ranges::any_of(rdn_, [&](const auto &ava) {
		return description_key(schema_.get(), ava.first) == key && text::iequals(ava.second, value);
	});
}

auto entry_edit::editable(std::string_view attribute) const -> bool
{
	const auto name = text::ascii_lower(attribute);
	if (name == "objectclass" || name == "userpassword" || name == "authpassword") {
		return false;
	}
	if (locked(attribute)) {
		return false;
	}
	const auto *a = schema_ ? schema_->attribute(attribute) : nullptr;
	return a == nullptr || (!a->no_user_modification && a->usage == ldap::attribute_usage::user_applications);
}

auto entry_edit::locked(std::string_view attribute) const -> bool
{
	return rights_ && rights_->write(attribute, schema_.get()) == allowance::refused;
}

auto entry_edit::required(std::string_view attribute) const -> bool
{
	// MUST names a type: description;lang-fr is not the required description.
	const auto key = description_key(schema_.get(), attribute);
	return std::ranges::any_of(allowed_.must, [&key](const std::string &m) { return text::ascii_lower(m) == key; });
}

auto entry_edit::single_value(std::string_view attribute) const -> bool
{
	return schema_ && schema_->single_value(attribute);
}

auto entry_edit::binary(std::string_view attribute) const -> bool { return schema_ && schema_->binary(attribute); }

auto entry_edit::syntax_hint(std::string_view attribute) const -> std::string
{
	return schema_ ? schema_->syntax_hint(attribute) : std::string();
}

auto entry_edit::addable() const -> std::vector<std::string>
{
	// What the object classes allow: the schema's MUST/MAY (MUST first),
	// else Active Directory's allowedAttributes, else what the rights make
	// writable. Then without the attributes present, those not editable and
	// those the rights refuse.
	const bool by_schema = schema_ && !schema_->empty() && !(allowed_.must.empty() && allowed_.may.empty());
	std::vector<std::string> candidates;
	if (by_schema) {
		candidates = allowed_.must;
		candidates.insert(candidates.end(), allowed_.may.begin(), allowed_.may.end());
	} else if (rights_ && rights_->class_allowed_known) {
		candidates = rights_->class_allowed;
	} else if (rights_ && rights_->known()) {
		candidates = rights_->writable;
	}
	const auto key_of = [this](std::string_view name) { return description_key(schema_.get(), name); };
	// entry_rights::write() for each candidate, without rescanning its lists
	// (an Active Directory user allows hundreds of attributes).
	std::unordered_set<std::string> writable;
	std::unordered_set<std::string> read_only;
	if (rights_ && rights_->known()) {
		for (const auto &w : rights_->writable) {
			writable.insert(key_of(w));
		}
		for (const auto &r : rights_->read_only) {
			read_only.insert(key_of(r));
		}
	}
	const bool refuse_unlisted = rights_ && rights_->source == rights_source::active_directory;
	std::unordered_set<std::string> seen{ "objectclass" };
	for (const auto &a : current_) {
		seen.insert(key_of(a.name));
	}
	std::vector<std::string> out;
	for (const auto &name : candidates) {
		const auto key = key_of(name);
		if (!seen.insert(key).second) {
			continue;
		}
		const bool refused = !writable.contains(key) && (refuse_unlisted || read_only.contains(key));
		const auto *a = schema_ ? schema_->attribute(name) : nullptr;
		const bool user_writable =
		  a == nullptr || (!a->no_user_modification && a->usage == ldap::attribute_usage::user_applications);
		if (!refused && user_writable && key != "userpassword" && key != "authpassword") {
			out.push_back(schema_ ? schema_->canonical(name) : name);
		}
	}
	if (!by_schema) {
		std::ranges::sort(
		  out, [](const std::string &x, const std::string &y) { return text::ascii_lower(x) < text::ascii_lower(y); });
	}
	return out;
}

auto entry_edit::set_value(std::string_view attribute, std::size_t index, std::string value) -> std::string
{
	if (!editable(attribute)) {
		return std::format("{} cannot be edited here", attribute);
	}
	auto *a = find(attribute);
	if (a == nullptr || index >= a->values.size()) {
		return std::format("{} has no such value", attribute);
	}
	if (a->values[index] != value && in_rdn(attribute, a->values[index])) {
		return "This value names the entry: use Rename to change it";
	}
	a->values[index] = std::move(value);
	return {};
}

auto entry_edit::add_value(std::string_view attribute, std::string value) -> std::string
{
	if (!editable(attribute)) {
		return std::format("{} cannot be edited here", attribute);
	}
	auto *a = find(attribute);
	if (a == nullptr) {
		// What the classes allow is a type; its options are the client's choice.
		const auto key =
		  description_key(schema_.get(), attribute.substr(0, std::min(attribute.find(';'), attribute.size())));
		// Classes the schema does not know: the server decides.
		const bool allowed =
		  !schema_ || schema_->empty() || (allowed_.must.empty() && allowed_.may.empty())
		  || std::ranges::any_of(allowed_.must, [&key](const auto &m) { return text::ascii_lower(m) == key; })
		  || std::ranges::any_of(allowed_.may, [&key](const auto &m) { return text::ascii_lower(m) == key; });
		if (!allowed) {
			return std::format("{} is not allowed by this entry's object classes", attribute);
		}
		current_.push_back({ .name = canonical_description(schema_.get(), attribute) });
		a = &current_.back();
	}
	if (single_value(attribute) && !non_empty(a->values).empty()) {
		return std::format("{} holds a single value: edit it instead", a->name);
	}
	a->values.push_back(std::move(value));
	return {};
}

auto entry_edit::remove_value(std::string_view attribute, std::size_t index) -> std::string
{
	if (!editable(attribute)) {
		return std::format("{} cannot be edited here", attribute);
	}
	auto *a = find(attribute);
	if (a == nullptr || index >= a->values.size()) {
		return std::format("{} has no such value", attribute);
	}
	if (in_rdn(attribute, a->values[index])) {
		return "This value names the entry: use Rename to change it";
	}
	if (!a->values[index].empty() && required(attribute) && non_empty(a->values).size() == 1) {
		return std::format("{} is required: it must keep a value", a->name);
	}
	a->values.erase(a->values.begin() + static_cast<std::ptrdiff_t>(index));
	if (a->values.empty()) {
		std::erase_if(current_, [a](const edit_attribute &x) { return &x == a; });
	}
	return {};
}

auto entry_edit::changes() const -> std::vector<ldap::modify_change>
{
	std::vector<ldap::modify_change> out;
	std::vector<std::string> names;
	for (const auto *list : { &original_, &current_ }) {
		for (const auto &a : *list) {
			if (std::ranges::none_of(names, [&a](const std::string &n) { return text::iequals(n, a.name); })) {
				names.push_back(a.name);
			}
		}
	}
	const auto values_of = [](const std::vector<edit_attribute> &list, const std::string &name) {
		for (const auto &a : list) {
			if (text::iequals(a.name, name)) {
				return non_empty(a.values);
			}
		}
		return std::vector<std::string>{};
	};
	for (const auto &name : names) {
		const auto before = values_of(original_, name);
		const auto after = values_of(current_, name);
		const auto removed = minus(before, after);
		const auto added = minus(after, before);
		if (removed.empty() && added.empty()) {
			continue;
		}
		if (before.empty()) {
			out.push_back(ldap::mod::add(name, after));
		} else if (after.empty()) {
			out.push_back(ldap::mod::remove(name, std::vector<std::string>{}));
		} else if (single_value(name)) {
			out.push_back(ldap::mod::replace(name, after));
		} else {
			if (!removed.empty()) {
				out.push_back(ldap::mod::remove(name, removed));
			}
			if (!added.empty()) {
				out.push_back(ldap::mod::add(name, added));
			}
		}
	}
	return out;
}

auto entry_edit::diff() const -> std::vector<diff_line>
{
	std::vector<diff_line> out;
	std::vector<std::string> names;
	for (const auto *list : { &original_, &current_ }) {
		for (const auto &a : *list) {
			if (std::ranges::none_of(names, [&a](const std::string &n) { return text::iequals(n, a.name); })) {
				names.push_back(a.name);
			}
		}
	}
	const auto values_of = [](const std::vector<edit_attribute> &list, std::string_view name) {
		for (const auto &a : list) {
			if (text::iequals(a.name, name)) {
				return non_empty(a.values);
			}
		}
		return std::vector<std::string>{};
	};
	for (const auto &name : names) {
		const auto before = values_of(original_, name);
		const auto after = values_of(current_, name);
		const auto removed = minus(before, after);
		const auto added = minus(after, before);
		if (removed.size() == 1 && added.size() == 1 && before.size() == 1 && after.size() == 1) {
			out.push_back({ .kind = '~',
			  .attribute = name,
			  .text = std::format("{} → {}", show_value(name, before.front()), show_value(name, after.front())) });
			continue;
		}
		for (const auto &v : removed) {
			out.push_back({ .kind = '-', .attribute = name, .text = show_value(name, v) });
		}
		for (const auto &v : added) {
			out.push_back({ .kind = '+', .attribute = name, .text = show_value(name, v) });
		}
	}
	return out;
}

auto show_value(std::string_view attribute, std::string_view value) -> std::string
{
	return format_value(attribute, value).text;
}

auto template_classes(entry_template t) -> std::vector<std::string>
{
	switch (t) {
	case entry_template::person:
		return { "top", "person", "organizationalPerson", "inetOrgPerson" };
	case entry_template::group:
		return { "top", "groupOfNames" };
	case entry_template::unit:
		return { "top", "organizationalUnit" };
	case entry_template::custom:
		break;
	}
	return {};
}

auto template_rdn_choices(entry_template t) -> std::vector<std::string>
{
	switch (t) {
	case entry_template::person:
		return { "cn", "uid" };
	case entry_template::group:
		return { "cn" };
	case entry_template::unit:
		return { "ou" };
	case entry_template::custom:
		break;
	}
	return {};
}

auto template_suggested(entry_template t) -> std::vector<std::string>
{
	switch (t) {
	case entry_template::person:
		return { "givenName", "uid", "mail", "telephoneNumber", "title" };
	case entry_template::group:
	case entry_template::unit:
		return { "description" };
	case entry_template::custom:
		break;
	}
	return {};
}

auto child_dn(std::string_view rdn_type, std::string_view rdn_value, std::string_view parent) -> std::string
{
	if (rdn_type.empty() || rdn_value.empty()) {
		return {};
	}
	std::string out = std::format("{}={}", rdn_type, ldap::escape_dn_value(rdn_value));
	if (!parent.empty()) {
		out += ',';
		out += parent;
	}
	return out;
}

auto restore_attributes(const ldap::entry &copy, const directory_schema *schema) -> std::vector<edit_attribute>
{
	static constexpr std::string_view operational[] = {
		"entryuuid",
		"entrycsn",
		"entrydn",
		"createtimestamp",
		"modifytimestamp",
		"creatorsname",
		"modifiersname",
		"structuralobjectclass",
		"hassubordinates",
		"subschemasubentry",
		"memberof",
		"contextcsn",
		"pwdchangedtime",
		"objectguid",
		"objectsid",
		"whencreated",
		"whenchanged",
		"usncreated",
		"usnchanged",
		"dscorepropagationdata",
		"instancetype",
		"isdeleted",
		"distinguishedname",
		"name",
		"objectcategory",
	};
	std::vector<std::string> classes;
	std::vector<edit_attribute> fields;
	for (const auto &a : copy.attributes) {
		const auto name = text::ascii_lower(a.type.text());
		if (name == "objectclass") {
			classes.assign(a.values.begin(), a.values.end());
			continue;
		}
		if (std::ranges::find(operational, name) != std::end(operational)) {
			continue;
		}
		const auto *type = schema != nullptr ? schema->attribute(a.type.text()) : nullptr;
		if (type != nullptr
			&& (type->no_user_modification || type->usage != ldap::attribute_usage::user_applications)) {
			continue;
		}
		fields.push_back({ .name = std::string(a.type.text()), .values = { a.values.begin(), a.values.end() } });
	}
	return add_attributes(classes, fields);
}

auto add_attributes(const std::vector<std::string> &object_classes, const std::vector<edit_attribute> &fields)
  -> std::vector<edit_attribute>
{
	std::vector<edit_attribute> out{ { .name = "objectClass", .values = object_classes } };
	for (const auto &f : fields) {
		auto values = non_empty(f.values);
		if (values.empty()) {
			continue;
		}
		const auto same =
		  std::ranges::find_if(out, [&f](const edit_attribute &a) { return text::iequals(a.name, f.name); });
		if (same == out.end()) {
			out.push_back({ .name = f.name, .values = std::move(values) });
		} else {
			for (auto &v : values) {
				if (std::ranges::find(same->values, v) == same->values.end()) {
					same->values.push_back(std::move(v));
				}
			}
		}
	}
	return out;
}

}// namespace browser
