#include "rights.hpp"

#include <algorithm>
#include <charconv>
#include <format>

namespace browser {

namespace {

	auto lower(std::string_view s) -> std::string
	{
		std::string out(s);
		std::ranges::transform(out, out.begin(), [](char c) { return c >= 'A' && c <= 'Z' ? static_cast<char>(c + ('a' - 'A')) : c; });
		return out;
	}

	auto trim(std::string_view s) -> std::string_view
	{
		const auto first = s.find_first_not_of(" \t\r\n");
		if (first == std::string_view::npos) {
			return {};
		}
		const auto last = s.find_last_not_of(" \t\r\n");
		return s.substr(first, last - first + 1);
	}

	auto key_of(std::string_view name, const directory_schema *schema) -> std::string
	{
		return lower(schema != nullptr && !schema->empty() ? schema->canonical(name) : std::string(name));
	}

	auto listed(const std::vector<std::string> &names, std::string_view key, const directory_schema *schema) -> bool
	{
		return std::ranges::any_of(names, [&](const std::string &n) { return key_of(n, schema) == key; });
	}

	auto values(const ldap::entry &e, std::string_view type) -> std::vector<std::string>
	{
		std::vector<std::string> out;
		if (const auto *v = e.find(type)) {
			for (const auto &x : *v) {
				out.emplace_back(x);
			}
		}
		return out;
	}

	void sort_unique(std::vector<std::string> &names)
	{
		std::ranges::stable_sort(names, [](const std::string &a, const std::string &b) { return lower(a) < lower(b); });
		const auto [first, last] =
		  std::ranges::unique(names, [](const std::string &a, const std::string &b) { return lower(a) == lower(b); });
		names.erase(first, last);
	}

	// The naming attribute of `dn`'s first RDN ("CN=x,…" → "cn"); empty if none.
	auto rdn_type(std::string_view dn) -> std::string
	{
		const auto eq = dn.find('=');
		if (eq == std::string_view::npos) {
			return {};
		}
		const auto type = trim(dn.substr(0, eq));
		return type.find_first_of(",+") == std::string_view::npos ? lower(type) : std::string();
	}

}// namespace

auto entry_rights::write(std::string_view attribute, const directory_schema *schema) const -> allowance
{
	if (!known()) {
		return allowance::unknown;
	}
	const auto key = key_of(attribute, schema);
	if (listed(writable, key, schema)) {
		return allowance::allowed;
	}
	if (source == rights_source::active_directory || listed(read_only, key, schema)) {
		return allowance::refused;
	}
	return allowance::unknown;
}

auto parse_attribute_level_rights(std::string_view text) -> std::vector<std::pair<std::string, std::string>>
{
	std::vector<std::pair<std::string, std::string>> out;
	while (!text.empty()) {
		const auto comma = text.find(',');
		const auto item = trim(text.substr(0, comma));
		text = comma == std::string_view::npos ? std::string_view{} : text.substr(comma + 1);
		const auto colon = item.find(':');
		const auto name = trim(item.substr(0, colon));
		if (name.empty()) {
			continue;
		}
		auto letters = colon == std::string_view::npos ? std::string_view{} : trim(item.substr(colon + 1));
		if (lower(letters) == "none") {
			letters = {};
		}
		out.emplace_back(std::string(name), std::string(letters));
	}
	return out;
}

auto ad_rights(const ldap::entry &e) -> entry_rights
{
	entry_rights r;
	r.source = rights_source::active_directory;
	r.dn = std::string(e.dn);
	r.writable = values(e, "allowedAttributesEffective");
	r.class_allowed_known = e.find("allowedAttributes") != nullptr;
	r.class_allowed = values(e, "allowedAttributes");
	r.child_classes = values(e, "allowedChildClassesEffective");
	r.child_classes_known = true;
	r.create_children = r.child_classes.empty() ? allowance::refused : allowance::allowed;
	if (const auto sd = values(e, "sDRightsEffective"); !sd.empty()) {
		std::uint32_t bits = 0;
		const auto &text = sd.front();
		const auto [end, ec] = std::from_chars(text.data(), text.data() + text.size(), bits);
		if (ec == std::errc{} && end == text.data() + text.size()) {
			r.security_descriptor = bits;
		}
	}
	// A rename writes the naming attribute and "name"; a move needs rights on
	// the parents too, which nothing here says.
	if (const auto type = rdn_type(r.dn); !type.empty()) {
		const bool name = listed(r.writable, "name", nullptr);
		const bool naming = listed(r.writable, type, nullptr);
		r.rename = name && naming ? allowance::unknown : allowance::refused;
	}
	return r;
}

auto effective_rights(const ldap::entry &e) -> entry_rights
{
	entry_rights r;
	const auto *entry_level = e.find("entryLevelRights");
	const auto *attribute_level = e.find("attributeLevelRights");
	if (entry_level == nullptr && attribute_level == nullptr) {
		return r;
	}
	r.source = rights_source::effective_rights;
	r.dn = std::string(e.dn);
	if (entry_level != nullptr && !entry_level->empty()) {
		const std::string letters(entry_level->front());
		const auto has = [&letters](char c) { return letters.contains(c) ? allowance::allowed : allowance::refused; };
		r.create_children = has('a');
		r.remove = has('d');
		r.rename = has('n');
	}
	if (attribute_level != nullptr) {
		for (const auto &v : *attribute_level) {
			for (auto &[name, letters] : parse_attribute_level_rights(v)) {
				(letters.contains('w') ? r.writable : r.read_only).push_back(std::move(name));
			}
		}
	}
	return r;
}

auto rights_request_attributes(const ldap::entry &user, const directory_schema *schema) -> std::vector<std::string>
{
	std::vector<std::string> out;
	for (const auto &a : user.attributes) {
		out.emplace_back(a.type.text());
	}
	if (schema != nullptr && !schema->empty()) {
		const auto classes = values(user, "objectClass");
		const auto allowed = schema->allowed(classes);
		out.insert(out.end(), allowed.must.begin(), allowed.must.end());
		out.insert(out.end(), allowed.may.begin(), allowed.may.end());
	}
	std::vector<std::string> unique;
	for (auto &name : out) {
		if (std::ranges::none_of(unique, [&](const std::string &u) { return lower(u) == lower(name); })) {
			unique.push_back(std::move(name));
		}
	}
	return unique;
}

auto rights_authz_id(std::string_view bind_dn, std::string_view who_am_i) -> std::string
{
	if (!trim(bind_dn).empty()) {
		return std::format("dn:{}", trim(bind_dn));
	}
	if (who_am_i.starts_with("dn:")) {
		return std::string(who_am_i);
	}
	return "dn:";
}

auto writable_attributes(const entry_rights &r, const allowed_attributes &allowed, const directory_schema *schema)
  -> std::vector<std::string>
{
	std::vector<std::string> out;
	if (!r.known()) {
		return out;
	}
	if (allowed.must.empty() && allowed.may.empty()) {
		out = r.writable;
	} else {
		for (const auto *list : { &allowed.must, &allowed.may }) {
			for (const auto &name : *list) {
				if (r.write(name, schema) == allowance::allowed) {
					out.push_back(name);
				}
			}
		}
	}
	sort_unique(out);
	return out;
}

auto addable_with_rights(const entry_rights &r,
  std::span<const std::string> addable,
  std::span<const std::string> present,
  const directory_schema *schema) -> std::vector<std::string>
{
	std::vector<std::string> out;
	if (!r.known()) {
		out.assign(addable.begin(), addable.end());
		return out;
	}
	if (schema != nullptr && !schema->empty()) {
		for (const auto &name : addable) {
			if (r.write(name, schema) != allowance::refused) {
				out.push_back(name);
			}
		}
		return out;
	}
	// No schema read: what the server rates writable.
	for (const auto &name : r.writable) {
		const auto key = lower(name);
		if (key != "objectclass" && std::ranges::none_of(present, [&](const std::string &p) { return lower(p) == key; })) {
			out.push_back(name);
		}
	}
	sort_unique(out);
	return out;
}

auto creatable_classes(const entry_rights &r, const directory_schema *schema) -> std::vector<std::string>
{
	std::vector<std::string> out;
	if (!r.child_classes_known) {
		return out;
	}
	for (const auto &c : r.child_classes) {
		const auto *d = schema != nullptr ? schema->object_class(c) : nullptr;
		if (d == nullptr || d->kind == ldap::object_class_kind::structural) {
			out.push_back(c);
		}
	}
	sort_unique(out);
	return out;
}

auto may_create(const entry_rights &r, std::span<const std::string> classes) -> allowance
{
	if (r.create_children == allowance::refused) {
		return allowance::refused;
	}
	if (!r.child_classes_known) {
		return r.create_children;
	}
	const bool any = std::ranges::any_of(classes, [&r](const std::string &c) {
		return lower(c) != "top" && listed(r.child_classes, lower(c), nullptr);
	});
	return any ? allowance::allowed : allowance::refused;
}

auto summarize(const entry_rights &r, const allowed_attributes &allowed, const directory_schema *schema)
  -> rights_summary
{
	rights_summary s;
	if (!r.known()) {
		s.label = "Rights unknown";
		s.source = "The server does not say: not Active Directory, and no Get Effective Rights control.";
		return s;
	}
	s.source = r.source == rights_source::active_directory
				 ? "Active Directory: allowedAttributesEffective, allowedChildClassesEffective, sDRightsEffective"
				 : "Get Effective Rights control: attributeLevelRights, entryLevelRights";
	s.writable = writable_attributes(r, allowed, schema);
	s.child_classes = creatable_classes(r, schema);
	std::vector<std::string> can;
	if (!s.writable.empty()) {
		can.push_back(std::format("edit {} attribute{}", s.writable.size(), s.writable.size() == 1 ? "" : "s"));
	}
	if (r.create_children == allowance::allowed) {
		can.emplace_back("create children");
	}
	if (r.remove == allowance::allowed) {
		can.emplace_back("delete");
	}
	if (can.empty()) {
		s.tone = 1;
		s.label = "Read only";
	} else {
		s.tone = 2;
		s.label = "Can";
		for (std::size_t i = 0; i < can.size(); ++i) {
			s.label += (i == 0 ? " " : " · ") + can[i];
		}
	}
	s.actions.emplace_back("Create child entries", r.create_children);
	s.actions.emplace_back("Delete", r.remove);
	s.actions.emplace_back("Rename or move", r.rename);
	if (r.security_descriptor) {
		s.actions.emplace_back(
		  "Change permissions", (*r.security_descriptor & sd_dacl) != 0 ? allowance::allowed : allowance::refused);
		s.actions.emplace_back(
		  "Take ownership", (*r.security_descriptor & sd_owner) != 0 ? allowance::allowed : allowance::refused);
	}
	return s;
}

auto refusal(const entry_rights &r, std::string_view action) -> std::string
{
	if (action == "delete" && r.remove == allowance::refused) {
		return "Your rights don't allow deleting this entry";
	}
	if ((action == "rename" || action == "move") && r.rename == allowance::refused) {
		return "Your rights don't allow renaming or moving this entry";
	}
	if (action == "create" && r.create_children == allowance::refused) {
		return "Your rights don't allow creating entries here";
	}
	return {};
}

}// namespace browser
