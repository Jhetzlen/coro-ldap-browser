#include "schema_catalog.hpp"

#include "search.hpp"
#include "text.hpp"

#include <algorithm>
#include <array>
#include <format>
#include <unordered_set>

namespace browser {

namespace {

	// Links listed in a field at most; the rest is counted.
	constexpr std::size_t max_links = 300;

	template<class T> auto name_of(const T &d) -> std::string { return d.names.empty() ? d.oid : d.names.front(); }

	auto name_of(const ldap::ldap_syntax &s) -> std::string { return s.desc.value_or(s.oid); }

	auto texts_of(std::span<const std::pmr::string> values) -> std::vector<std::string>
	{
		return { values.begin(), values.end() };
	}

	// The text that `parse` reads as `d`: only parsed when details are shown.
	template<class T, class Parse>
	auto definition_of(const std::vector<std::string> &texts, const T &d, Parse parse) -> std::string
	{
		const auto it = std::ranges::find_if(texts, [&](const std::string &t) {
			const auto parsed = parse(t);
			return parsed && parsed->oid == d.oid && name_of(*parsed) == name_of(d);
		});
		return it == texts.end() ? std::string() : *it;
	}

	auto usage_name(ldap::attribute_usage usage) -> std::string_view
	{
		switch (usage) {
		case ldap::attribute_usage::directory_operation:
			return "directoryOperation";
		case ldap::attribute_usage::distributed_operation:
			return "distributedOperation";
		case ldap::attribute_usage::dsa_operation:
			return "dSAOperation";
		case ldap::attribute_usage::user_applications:
			break;
		}
		return "userApplications";
	}

	auto matches_text(std::string_view text,
	  std::string_view oid,
	  std::span<const std::string> names,
	  const std::optional<std::string> &desc) -> bool
	{
		if (text.empty() || oid.starts_with(text) || (desc && find_folded(*desc, text))) {
			return true;
		}
		return std::ranges::any_of(names, [text](const std::string &n) { return find_folded(n, text).has_value(); });
	}

	auto sorted(std::vector<schema_ref> refs) -> std::vector<schema_ref>
	{
		std::ranges::sort(refs, [](const schema_ref &a, const schema_ref &b) {
			return text::ascii_lower(a.name) < text::ascii_lower(b.name);
		});
		return refs;
	}

	void cap(schema_field &f)
	{
		if (f.links.size() > max_links) {
			f.text = std::format("{} in all, the first {} listed", f.links.size(), max_links);
			f.links.resize(max_links);
		}
	}

	auto kind_label(ldap::object_class_kind kind) -> std::string
	{
		if (kind == ldap::object_class_kind::auxiliary) {
			return "Auxiliary object class";
		}
		if (kind == ldap::object_class_kind::abstract) {
			return "Abstract object class";
		}
		return "Structural object class";
	}

}// namespace

auto schema_catalog::parse(std::span<const std::pmr::string> attribute_types,
  std::span<const std::pmr::string> object_classes,
  std::span<const std::pmr::string> matching_rules,
  std::span<const std::pmr::string> syntaxes) -> schema_catalog
{
	schema_catalog c;
	c.schema_ = ldap::server_schema::parse(attribute_types, object_classes, {}, matching_rules, syntaxes);
	c.class_texts_ = texts_of(object_classes);
	c.attribute_texts_ = texts_of(attribute_types);
	c.rule_texts_ = texts_of(matching_rules);
	c.syntax_texts_ = texts_of(syntaxes);
	return c;
}

auto schema_catalog::count(schema_kind kind) const noexcept -> std::size_t
{
	switch (kind) {
	case schema_kind::object_class:
		return schema_.object_class_count();
	case schema_kind::attribute:
		return schema_.attribute_count();
	case schema_kind::matching_rule:
		return schema_.matching_rules().size();
	case schema_kind::syntax:
		return schema_.syntaxes().size();
	}
	return 0;
}

auto schema_catalog::list(schema_kind kind, std::string_view text) const -> std::vector<schema_ref>
{
	std::vector<schema_ref> out;
	switch (kind) {
	case schema_kind::object_class:
		for (const auto &c : schema_.object_classes()) {
			if (matches_text(text, c.oid, c.names, c.desc)) {
				out.push_back({ .name = name_of(c), .kind = kind, .note = kind_label(c.kind) });
			}
		}
		break;
	case schema_kind::attribute:
		for (const auto &a : schema_.attributes()) {
			if (matches_text(text, a.oid, a.names, a.desc)) {
				out.push_back({ .name = name_of(a), .kind = kind, .note = syntax_name(a.syntax.value_or("")) });
			}
		}
		break;
	case schema_kind::matching_rule:
		for (const auto &r : schema_.matching_rules()) {
			if (matches_text(text, r.oid, r.names, r.desc)) {
				out.push_back({ .name = name_of(r), .kind = kind, .note = r.oid });
			}
		}
		break;
	case schema_kind::syntax:
		for (const auto &s : schema_.syntaxes()) {
			if (matches_text(text, s.oid, {}, s.desc)) {
				out.push_back({ .name = name_of(s), .kind = kind, .note = s.oid });
			}
		}
		break;
	}
	return sorted(std::move(out));
}

auto schema_catalog::class_chain(std::string_view name) const -> std::vector<const ldap::object_class_description *>
{
	std::vector<const ldap::object_class_description *> out;
	std::unordered_set<const ldap::object_class_description *> seen;
	std::vector<std::string> pending{ std::string(name) };
	while (!pending.empty()) {
		const auto *c = schema_.find_object_class(pending.front());
		pending.erase(pending.begin());
		if (c == nullptr || !seen.insert(c).second) {
			continue;
		}
		out.push_back(c);
		pending.insert(pending.end(), c->sup.begin(), c->sup.end());
	}
	return out;
}

auto schema_catalog::attribute_chain(std::string_view name) const -> std::vector<const ldap::attribute_type *>
{
	std::vector<const ldap::attribute_type *> out;
	for (const auto *a = schema_.find_attribute(name); a != nullptr;
	  a = a->sup ? schema_.find_attribute(*a->sup) : nullptr) {
		if (std::ranges::find(out, a) != out.end()) {
			break;
		}
		out.push_back(a);
	}
	return out;
}

auto schema_catalog::rule_name(std::string_view oid_or_name) const -> std::string
{
	const auto *r = schema_.find_matching_rule(oid_or_name);
	return r == nullptr ? std::string(oid_or_name) : name_of(*r);
}

auto schema_catalog::syntax_name(std::string_view oid) const -> std::string
{
	if (oid.empty()) {
		return {};
	}
	const auto *s = schema_.find_syntax(oid);
	return s == nullptr ? std::string(oid) : name_of(*s);
}

auto schema_catalog::details(schema_kind kind, std::string_view name) const -> std::optional<schema_details>
{
	const auto add_users = [this](schema_details &d, auto uses) {
		schema_field used{ .label = "Used by" };
		for (const auto &a : schema_.attributes()) {
			if (uses(a)) {
				used.links.push_back({ .name = name_of(a), .kind = schema_kind::attribute });
			}
		}
		used.links = sorted(std::move(used.links));
		cap(used);
		if (!used.links.empty()) {
			d.fields.push_back(std::move(used));
		}
	};
	switch (kind) {
	case schema_kind::object_class:
		if (const auto *c = schema_.find_object_class(name)) {
			auto d = class_details(*c);
			d.definition = definition_of(class_texts_, *c, ldap::parse_object_class);
			return d;
		}
		break;
	case schema_kind::attribute:
		if (const auto *a = schema_.find_attribute(name)) {
			auto d = attribute_details(*a);
			d.definition = definition_of(attribute_texts_, *a, ldap::parse_attribute_type);
			return d;
		}
		break;
	case schema_kind::matching_rule:
		if (const auto *r = schema_.find_matching_rule(name)) {
			schema_details d{ .name = name_of(*r),
				.oid = r->oid,
				.desc = r->desc.value_or(""),
				.kind = "Matching rule",
				.obsolete = r->obsolete };
			if (r->syntax) {
				d.fields.push_back(
				  { .label = "Syntax", .text = std::format("{} · {}", syntax_name(*r->syntax), *r->syntax) });
			}
			add_users(d, [&](const ldap::attribute_type &a) {
				return std::ranges::any_of(std::array{ &a.equality, &a.ordering, &a.substr },
				  [&](const auto *x) { return *x && schema_.find_matching_rule(**x) == r; });
			});
			d.definition = definition_of(rule_texts_, *r, ldap::parse_matching_rule);
			return d;
		}
		break;
	case schema_kind::syntax: {
		const auto *s = schema_.find_syntax(name);
		if (s == nullptr) {// by its description, as listed
			const auto all = schema_.syntaxes();
			const auto it = std::ranges::find_if(all, [name](const auto &x) { return x.desc == name; });
			s = it == all.end() ? nullptr : &*it;
		}
		if (s == nullptr) {
			break;
		}
		schema_details d{ .name = name_of(*s), .oid = s->oid, .kind = "LDAP syntax" };
		add_users(d, [s](const ldap::attribute_type &a) { return a.syntax == s->oid; });
		d.definition = definition_of(syntax_texts_, *s, ldap::parse_ldap_syntax);
		return d;
	}
	}
	return std::nullopt;
}

auto schema_catalog::class_details(const ldap::object_class_description &c) const -> schema_details
{
	schema_details d{ .name = name_of(c),
		.oid = c.oid,
		.desc = c.desc.value_or(""),
		.kind = kind_label(c.kind),
		.obsolete = c.obsolete };
	if (c.names.size() > 1) {
		std::string aliases;
		for (std::size_t i = 1; i < c.names.size(); ++i) {
			aliases += (i == 1 ? "" : ", ") + c.names[i];
		}
		d.fields.push_back({ .label = "Also named", .text = aliases });
	}
	const auto chain = class_chain(name_of(c));
	schema_field sup{ .label = "Superclasses" };
	for (std::size_t i = 1; i < chain.size(); ++i) {
		sup.links.push_back(
		  { .name = name_of(*chain[i]), .kind = schema_kind::object_class, .note = kind_label(chain[i]->kind) });
	}
	if (!sup.links.empty()) {
		d.fields.push_back(std::move(sup));
	}
	std::unordered_set<std::string> must_seen;
	for (const auto which : { &ldap::object_class_description::must, &ldap::object_class_description::may }) {
		const bool must = which == &ldap::object_class_description::must;
		schema_field f{ .label = must ? "Required (MUST)" : "Optional (MAY)" };
		std::unordered_set<std::string> seen;
		for (const auto *k : chain) {
			for (const auto &n : k->*which) {
				const auto *a = schema_.find_attribute(n);
				const std::string shown = a != nullptr ? name_of(*a) : n;
				const auto key = text::ascii_lower(shown);
				if (!seen.insert(key).second || (!must && must_seen.contains(key)) || key == "objectclass") {
					continue;
				}
				if (must) {
					must_seen.insert(key);
				}
				f.links.push_back({ .name = shown,
				  .kind = schema_kind::attribute,
				  .note = k == chain.front() ? std::string() : std::format("from {}", name_of(*k)) });
			}
		}
		cap(f);
		if (f.links.empty()) {
			f.text = "None";
		}
		d.fields.push_back(std::move(f));
	}
	schema_field subclasses{ .label = "Subclasses" };
	for (const auto &other : schema_.object_classes()) {
		if (std::ranges::any_of(other.sup, [&](const std::string &s) { return schema_.find_object_class(s) == &c; })) {
			subclasses.links.push_back(
			  { .name = name_of(other), .kind = schema_kind::object_class, .note = kind_label(other.kind) });
		}
	}
	subclasses.links = sorted(std::move(subclasses.links));
	cap(subclasses);
	if (!subclasses.links.empty()) {
		d.fields.push_back(std::move(subclasses));
	}
	return d;
}

auto schema_catalog::attribute_details(const ldap::attribute_type &a) const -> schema_details
{
	schema_details d{
		.name = name_of(a), .oid = a.oid, .desc = a.desc.value_or(""), .kind = "Attribute type", .obsolete = a.obsolete
	};
	if (a.names.size() > 1) {
		std::string aliases;
		for (std::size_t i = 1; i < a.names.size(); ++i) {
			aliases += (i == 1 ? "" : ", ") + a.names[i];
		}
		d.fields.push_back({ .label = "Also named", .text = aliases });
	}
	const auto chain = attribute_chain(name_of(a));
	schema_field sup{ .label = "Supertypes" };
	for (std::size_t i = 1; i < chain.size(); ++i) {
		sup.links.push_back({ .name = name_of(*chain[i]), .kind = schema_kind::attribute });
	}
	if (!sup.links.empty()) {
		d.fields.push_back(std::move(sup));
	}
	// A field, from the type or the nearest supertype that sets it.
	const auto inherited =
	  [&chain](std::optional<std::string> ldap::attribute_type::*field) -> std::pair<std::string, std::string> {
		for (const auto *x : chain) {
			if (x->*field) {
				return { *(x->*field), x == chain.front() ? std::string() : name_of(*x) };
			}
		}
		return {};
	};
	const auto from = [](const std::string &sup_name) {
		return sup_name.empty() ? std::string() : std::format(" (from {})", sup_name);
	};
	if (const auto [syntax, by] = inherited(&ldap::attribute_type::syntax); !syntax.empty()) {
		d.fields.push_back(
		  { .label = "Syntax", .text = std::format("{} · {}{}", syntax_name(syntax), syntax, from(by)) });
	}
	for (const auto &[label, field] : { std::pair{ "Equality", &ldap::attribute_type::equality },
		   std::pair{ "Ordering", &ldap::attribute_type::ordering },
		   std::pair{ "Substrings", &ldap::attribute_type::substr } }) {
		if (const auto [rule, by] = inherited(field); !rule.empty()) {
			d.fields.push_back({ .label = label,
			  .links = { { .name = rule_name(rule), .kind = schema_kind::matching_rule, .note = from(by) } } });
		}
	}
	std::vector<std::string> flags;
	flags.emplace_back(a.single_value ? "single-valued" : "multi-valued");
	if (a.no_user_modification) {
		flags.emplace_back("read only (NO-USER-MODIFICATION)");
	}
	if (a.collective) {
		flags.emplace_back("collective");
	}
	flags.push_back(a.usage == ldap::attribute_usage::user_applications
					  ? std::string("user attribute")
					  : std::format("operational ({})", usage_name(a.usage)));
	std::string text;
	for (const auto &f : flags) {
		text += (text.empty() ? "" : ", ") + f;
	}
	d.fields.push_back({ .label = "Use", .text = text });
	for (const auto which : { &ldap::object_class_description::must, &ldap::object_class_description::may }) {
		schema_field f{ .label = which == &ldap::object_class_description::must ? "Required by" : "Allowed by" };
		for (const auto &c : schema_.object_classes()) {
			if (std::ranges::any_of(c.*which, [&](const std::string &n) { return schema_.find_attribute(n) == &a; })) {
				f.links.push_back(
				  { .name = name_of(c), .kind = schema_kind::object_class, .note = kind_label(c.kind) });
			}
		}
		f.links = sorted(std::move(f.links));
		cap(f);
		if (!f.links.empty()) {
			d.fields.push_back(std::move(f));
		}
	}
	schema_field subtypes{ .label = "Subtypes" };
	for (const auto &other : schema_.attributes()) {
		if (other.sup && schema_.find_attribute(*other.sup) == &a) {
			subtypes.links.push_back({ .name = name_of(other), .kind = schema_kind::attribute });
		}
	}
	subtypes.links = sorted(std::move(subtypes.links));
	cap(subtypes);
	if (!subtypes.links.empty()) {
		d.fields.push_back(std::move(subtypes));
	}
	return d;
}

}// namespace browser
