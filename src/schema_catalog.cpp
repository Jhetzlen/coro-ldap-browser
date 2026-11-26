#include "schema_catalog.hpp"

#include <algorithm>
#include <array>
#include <cctype>
#include <format>
#include <unordered_set>

namespace browser {

namespace {

	auto lower(std::string_view s) -> std::string
	{
		std::string out(s);
		for (char &c : out) {
			c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
		}
		return out;
	}

	// Links listed in a field at most; the rest is counted.
	constexpr std::size_t max_links = 300;

	template<class T> auto name_of(const T &d) -> std::string { return d.names.empty() ? d.oid : d.names.front(); }

	template<class T> void index(std::vector<T> &items, std::unordered_map<std::string, std::size_t> &by_name, T item)
	{
		const std::size_t n = items.size();
		by_name.emplace(lower(item.oid), n);
		for (const auto &name : item.names) {
			by_name.emplace(lower(name), n);
		}
		items.push_back(std::move(item));
	}

	template<class T>
	auto lookup(const std::vector<T> &items,
	  const std::unordered_map<std::string, std::size_t> &by_name,
	  std::string_view name) -> const T *
	{
		const auto it = by_name.find(lower(name));
		return it == by_name.end() ? nullptr : &items[it->second];
	}

	auto matches_text(std::string_view text,
	  std::string_view oid,
	  const std::vector<std::string> &names,
	  std::string_view desc) -> bool
	{
		if (text.empty() || oid.starts_with(text) || find_folded(desc, text)) {
			return true;
		}
		return std::ranges::any_of(names, [text](const std::string &n) { return find_folded(n, text).has_value(); });
	}

	auto sorted(std::vector<schema_ref> refs) -> std::vector<schema_ref>
	{
		std::ranges::sort(refs, [](const schema_ref &a, const schema_ref &b) { return lower(a.name) < lower(b.name); });
		return refs;
	}

	void cap(schema_field &f)
	{
		if (f.links.size() > max_links) {
			f.text = std::format("{} in all, the first {} listed", f.links.size(), max_links);
			f.links.resize(max_links);
		}
	}

	auto kind_label(const std::string &kind) -> std::string
	{
		if (kind == "AUXILIARY") {
			return "Auxiliary object class";
		}
		if (kind == "ABSTRACT") {
			return "Abstract object class";
		}
		return "Structural object class";
	}

}// namespace

auto schema_catalog::parse(std::span<const std::string> attribute_types,
  std::span<const std::string> object_classes,
  std::span<const std::string> matching_rules,
  std::span<const std::string> syntaxes) -> schema_catalog
{
	schema_catalog c;
	for (const auto &t : attribute_types) {
		if (auto a = parse_schema_attribute(t)) {
			index(c.attributes_, c.attribute_index_, std::move(*a));
			c.attribute_texts_.push_back(t);
		}
	}
	for (const auto &t : object_classes) {
		if (auto o = parse_schema_class(t)) {
			index(c.classes_, c.class_index_, std::move(*o));
			c.class_texts_.push_back(t);
		}
	}
	for (const auto &t : matching_rules) {
		if (auto r = parse_schema_rule(t)) {
			index(c.rules_, c.rule_index_, std::move(*r));
			c.rule_texts_.push_back(t);
		}
	}
	for (const auto &t : syntaxes) {
		if (auto r = parse_schema_rule(t)) {
			index(c.syntaxes_, c.syntax_index_, std::move(*r));
			c.syntax_texts_.push_back(t);
		}
	}
	return c;
}

auto schema_catalog::count(schema_kind kind) const noexcept -> std::size_t
{
	switch (kind) {
	case schema_kind::object_class:
		return classes_.size();
	case schema_kind::attribute:
		return attributes_.size();
	case schema_kind::matching_rule:
		return rules_.size();
	case schema_kind::syntax:
		return syntaxes_.size();
	}
	return 0;
}

auto schema_catalog::find_class(std::string_view name) const -> const schema_class *
{
	return lookup(classes_, class_index_, name);
}

auto schema_catalog::find_attribute(std::string_view name) const -> const schema_attribute *
{
	return lookup(attributes_, attribute_index_, name.substr(0, name.find(';')));
}

auto schema_catalog::list(schema_kind kind, std::string_view text) const -> std::vector<schema_ref>
{
	std::vector<schema_ref> out;
	switch (kind) {
	case schema_kind::object_class:
		for (const auto &c : classes_) {
			if (matches_text(text, c.oid, c.names, c.desc)) {
				out.push_back({ .name = name_of(c), .kind = kind, .note = kind_label(c.kind) });
			}
		}
		break;
	case schema_kind::attribute:
		for (const auto &a : attributes_) {
			if (matches_text(text, a.oid, a.names, a.desc)) {
				out.push_back({ .name = name_of(a), .kind = kind, .note = syntax_name(a.syntax) });
			}
		}
		break;
	case schema_kind::matching_rule:
		for (const auto &r : rules_) {
			if (matches_text(text, r.oid, r.names, r.desc)) {
				out.push_back({ .name = name_of(r), .kind = kind, .note = r.oid });
			}
		}
		break;
	case schema_kind::syntax:
		for (const auto &r : syntaxes_) {
			if (matches_text(text, r.oid, r.names, r.desc)) {
				out.push_back({ .name = r.desc.empty() ? r.oid : r.desc, .kind = kind, .note = r.oid });
			}
		}
		break;
	}
	return sorted(std::move(out));
}

auto schema_catalog::class_chain(std::string_view name) const -> std::vector<const schema_class *>
{
	std::vector<const schema_class *> out;
	std::unordered_set<const schema_class *> seen;
	std::vector<std::string> pending{ std::string(name) };
	while (!pending.empty()) {
		const auto *c = find_class(pending.front());
		pending.erase(pending.begin());
		if (c == nullptr || !seen.insert(c).second) {
			continue;
		}
		out.push_back(c);
		pending.insert(pending.end(), c->sup.begin(), c->sup.end());
	}
	return out;
}

auto schema_catalog::attribute_chain(std::string_view name) const -> std::vector<const schema_attribute *>
{
	std::vector<const schema_attribute *> out;
	for (const auto *a = find_attribute(name); a != nullptr; a = a->sup.empty() ? nullptr : find_attribute(a->sup)) {
		if (std::ranges::find(out, a) != out.end()) {
			break;
		}
		out.push_back(a);
	}
	return out;
}

auto schema_catalog::rule_name(std::string_view oid_or_name) const -> std::string
{
	const auto *r = lookup(rules_, rule_index_, oid_or_name);
	return r == nullptr ? std::string(oid_or_name) : name_of(*r);
}

auto schema_catalog::syntax_name(std::string_view oid) const -> std::string
{
	if (oid.empty()) {
		return {};
	}
	const auto *s = lookup(syntaxes_, syntax_index_, oid);
	return s == nullptr || s->desc.empty() ? std::string(oid) : s->desc;
}

auto schema_catalog::details(schema_kind kind, std::string_view name) const -> std::optional<schema_details>
{
	switch (kind) {
	case schema_kind::object_class:
		if (const auto *c = find_class(name)) {
			auto d = class_details(*c);
			d.definition = class_texts_[static_cast<std::size_t>(c - classes_.data())];
			return d;
		}
		break;
	case schema_kind::attribute:
		if (const auto *a = find_attribute(name)) {
			auto d = attribute_details(*a);
			d.definition = attribute_texts_[static_cast<std::size_t>(a - attributes_.data())];
			return d;
		}
		break;
	case schema_kind::matching_rule:
	case schema_kind::syntax: {
		const bool rule = kind == schema_kind::matching_rule;
		const auto *r = rule ? lookup(rules_, rule_index_, name) : lookup(syntaxes_, syntax_index_, name);
		if (r == nullptr && !rule) {
			const auto it = std::ranges::find(syntaxes_, name, &schema_rule::desc);
			r = it == syntaxes_.end() ? nullptr : &*it;
		}
		if (r == nullptr) {
			break;
		}
		schema_details d{
			.name = rule ? name_of(*r) : (r->desc.empty() ? r->oid : r->desc),
			.oid = r->oid,
			.desc = rule ? r->desc : std::string(),
			.kind = rule ? "Matching rule" : "LDAP syntax",
			.obsolete = r->obsolete,
		};
		if (rule && !r->syntax.empty()) {
			d.fields.push_back(
			  { .label = "Syntax", .text = std::format("{} · {}", syntax_name(r->syntax), r->syntax) });
		}
		schema_field used{ .label = "Used by" };
		for (const auto &a : attributes_) {
			const bool uses = rule ? (std::ranges::any_of(std::array{ &a.equality, &a.ordering, &a.substr },
									   [&](const std::string *x) { return lookup(rules_, rule_index_, *x) == r; }))
								   : a.syntax == r->oid;
			if (uses) {
				used.links.push_back({ .name = name_of(a), .kind = schema_kind::attribute });
			}
		}
		used.links = sorted(std::move(used.links));
		cap(used);
		if (!used.links.empty()) {
			d.fields.push_back(std::move(used));
		}
		d.definition = rule ? rule_texts_[static_cast<std::size_t>(r - rules_.data())]
							: syntax_texts_[static_cast<std::size_t>(r - syntaxes_.data())];
		return d;
	}
	}
	return std::nullopt;
}

auto schema_catalog::class_details(const schema_class &c) const -> schema_details
{
	schema_details d{
		.name = name_of(c), .oid = c.oid, .desc = c.desc, .kind = kind_label(c.kind), .obsolete = c.obsolete
	};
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
	for (const auto which : { &schema_class::must, &schema_class::may }) {
		const bool must = which == &schema_class::must;
		schema_field f{ .label = must ? "Required (MUST)" : "Optional (MAY)" };
		std::unordered_set<std::string> seen;
		for (const auto *k : chain) {
			for (const auto &n : k->*which) {
				const auto *a = find_attribute(n);
				const std::string shown = a != nullptr ? name_of(*a) : n;
				const auto key = lower(shown);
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
	for (const auto &other : classes_) {
		if (std::ranges::any_of(other.sup, [&](const std::string &s) { return find_class(s) == &c; })) {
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

auto schema_catalog::attribute_details(const schema_attribute &a) const -> schema_details
{
	schema_details d{
		.name = name_of(a), .oid = a.oid, .desc = a.desc, .kind = "Attribute type", .obsolete = a.obsolete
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
	const auto inherited = [&chain](std::string schema_attribute::*field) -> std::pair<std::string, std::string> {
		for (const auto *x : chain) {
			if (!(x->*field).empty()) {
				return { x->*field, x == chain.front() ? std::string() : name_of(*x) };
			}
		}
		return {};
	};
	const auto from = [](const std::string &sup_name) {
		return sup_name.empty() ? std::string() : std::format(" (from {})", sup_name);
	};
	if (const auto [syntax, by] = inherited(&schema_attribute::syntax); !syntax.empty()) {
		d.fields.push_back(
		  { .label = "Syntax", .text = std::format("{} · {}{}", syntax_name(syntax), syntax, from(by)) });
	}
	for (const auto &[label, field] : { std::pair{ "Equality", &schema_attribute::equality },
		   std::pair{ "Ordering", &schema_attribute::ordering },
		   std::pair{ "Substrings", &schema_attribute::substr } }) {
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
	flags.push_back(a.user_application ? std::string("user attribute") : std::format("operational ({})", a.usage));
	std::string text;
	for (const auto &f : flags) {
		text += (text.empty() ? "" : ", ") + f;
	}
	d.fields.push_back({ .label = "Use", .text = text });
	for (const auto which : { &schema_class::must, &schema_class::may }) {
		schema_field f{ .label = which == &schema_class::must ? "Required by" : "Allowed by" };
		for (const auto &c : classes_) {
			if (std::ranges::any_of(c.*which, [&](const std::string &n) { return find_attribute(n) == &a; })) {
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
	for (const auto &other : attributes_) {
		if (!other.sup.empty() && find_attribute(other.sup) == &a) {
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
