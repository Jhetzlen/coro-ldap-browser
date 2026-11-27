#include "directory_schema.hpp"

#include <algorithm>
#include <cctype>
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

	struct syntax_name
	{
		std::string_view oid;
		std::string_view hint;
		bool binary = false;
	};

	constexpr syntax_name syntaxes[] = {
		{ .oid = "1.3.6.1.4.1.1466.115.121.1.15", .hint = "Text" },
		{ .oid = "1.3.6.1.4.1.1466.115.121.1.26", .hint = "ASCII text" },
		{ .oid = "1.3.6.1.4.1.1466.115.121.1.44", .hint = "Printable string (A-Z a-z 0-9 '()+,-./:? and space)" },
		{ .oid = "1.3.6.1.4.1.1466.115.121.1.41", .hint = "Postal address, lines separated by $" },
		{ .oid = "1.3.6.1.4.1.1466.115.121.1.50", .hint = "Telephone number" },
		{ .oid = "1.3.6.1.4.1.1466.115.121.1.22", .hint = "Fax number" },
		{ .oid = "1.3.6.1.4.1.1466.115.121.1.11", .hint = "Country code, two letters" },
		{ .oid = "1.3.6.1.4.1.1466.115.121.1.12", .hint = "DN, e.g. cn=admin,dc=example,dc=org" },
		{ .oid = "1.3.6.1.4.1.1466.115.121.1.34", .hint = "DN with an optional #'bits'B UID" },
		{ .oid = "1.3.6.1.4.1.1466.115.121.1.27", .hint = "Integer" },
		{ .oid = "1.3.6.1.4.1.1466.115.121.1.36", .hint = "Digits and spaces" },
		{ .oid = "1.3.6.1.4.1.1466.115.121.1.7", .hint = "TRUE or FALSE" },
		{ .oid = "1.3.6.1.4.1.1466.115.121.1.24", .hint = "Time, YYYYMMDDHHMMSSZ" },
		{ .oid = "1.3.6.1.4.1.1466.115.121.1.38", .hint = "OID or name" },
		{ .oid = "1.3.6.1.4.1.1466.115.121.1.39", .hint = "Mailbox type$address" },
		{ .oid = "1.3.6.1.4.1.1466.115.121.1.6", .hint = "Bit string, '0101'B" },
		{ .oid = "1.3.6.1.4.1.1466.115.121.1.40", .hint = "Bytes", .binary = true },
		{ .oid = "1.3.6.1.4.1.1466.115.121.1.28", .hint = "JPEG image", .binary = true },
		{ .oid = "1.3.6.1.4.1.1466.115.121.1.8", .hint = "Certificate (DER)", .binary = true },
		{ .oid = "1.3.6.1.4.1.1466.115.121.1.9", .hint = "Certificate list (DER)", .binary = true },
		{ .oid = "1.3.6.1.4.1.1466.115.121.1.10", .hint = "Certificate pair (DER)", .binary = true },
		{ .oid = "1.3.6.1.4.1.1466.115.121.1.5", .hint = "Binary", .binary = true },
	};

	auto syntax_of(std::string_view oid) -> const syntax_name *
	{
		const auto it = std::ranges::find(syntaxes, oid, &syntax_name::oid);
		return it == std::end(syntaxes) ? nullptr : &*it;
	}

	auto base_name(std::string_view description) -> std::string_view
	{
		return description.substr(0, description.find(';'));
	}

}// namespace

auto directory_schema::parse(std::span<const std::string> attribute_types, std::span<const std::string> object_classes)
  -> directory_schema
{
	directory_schema s;
	for (const auto &text : attribute_types) {
		if (auto a = parse_schema_attribute(text)) {
			const std::size_t n = s.attributes_.size();
			s.attribute_index_.emplace(lower(a->oid), n);
			for (const auto &name : a->names) {
				s.attribute_index_.emplace(lower(name), n);
			}
			s.attributes_.push_back(std::move(*a));
		}
	}
	for (const auto &text : object_classes) {
		if (auto c = ldap::parse_object_class(text)) {
			const std::size_t n = s.classes_.size();
			s.class_index_.emplace(lower(c->oid), n);
			for (const auto &name : c->names) {
				s.class_index_.emplace(lower(name), n);
			}
			s.classes_.push_back(std::move(*c));
		}
	}
	return s;
}

auto directory_schema::attribute(std::string_view name) const -> const schema_attribute *
{
	const auto it = attribute_index_.find(lower(base_name(name)));
	return it == attribute_index_.end() ? nullptr : &attributes_[it->second];
}

auto directory_schema::object_class(std::string_view name) const -> const ldap::object_class_description *
{
	const auto it = class_index_.find(lower(name));
	return it == class_index_.end() ? nullptr : &classes_[it->second];
}

auto directory_schema::canonical(std::string_view name) const -> std::string
{
	const auto *a = attribute(name);
	return a != nullptr && !a->names.empty() ? a->names.front() : std::string(name);
}

auto directory_schema::attribute_names() const -> std::vector<std::string>
{
	std::vector<std::string> out;
	for (const auto &a : attributes_) {
		if (!a.obsolete && !a.names.empty()) {
			out.push_back(a.names.front());
		}
	}
	return out;
}

auto directory_schema::allowed(std::span<const std::string> object_classes) const -> allowed_attributes
{
	allowed_attributes out;
	std::unordered_set<std::string> visited;
	std::unordered_set<std::string> must_seen;
	std::unordered_set<std::string> may_seen;
	std::vector<std::string> pending(object_classes.begin(), object_classes.end());
	std::vector<std::string> may;
	while (!pending.empty()) {
		const std::string name = std::move(pending.back());
		pending.pop_back();
		const auto *c = object_class(name);
		if (c == nullptr || !visited.insert(lower(c->oid)).second) {
			continue;
		}
		for (const auto &m : c->must) {
			auto n = canonical(m);
			if (lower(n) != "objectclass" && must_seen.insert(lower(n)).second) {
				out.must.push_back(std::move(n));
			}
		}
		for (const auto &m : c->may) {
			auto n = canonical(m);
			if (lower(n) != "objectclass" && may_seen.insert(lower(n)).second) {
				may.push_back(std::move(n));
			}
		}
		pending.insert(pending.end(), c->sup.begin(), c->sup.end());
	}
	for (auto &m : may) {
		if (!must_seen.contains(lower(m))) {
			out.may.push_back(std::move(m));
		}
	}
	const auto by_name = [](const std::string &a, const std::string &b) { return lower(a) < lower(b); };
	std::ranges::sort(out.may, by_name);
	return out;
}

auto directory_schema::inherited(std::string_view attribute_name, std::string schema_attribute::*field) const
  -> std::string
{
	const schema_attribute *a = attribute(attribute_name);
	for (int depth = 0; a != nullptr && depth < 16; ++depth) {
		if (!(a->*field).empty()) {
			return a->*field;
		}
		a = a->sup.empty() ? nullptr : attribute(a->sup);
	}
	return {};
}

auto directory_schema::single_value(std::string_view name) const -> bool
{
	const auto *a = attribute(name);
	return a != nullptr && a->single_value;
}

auto directory_schema::binary(std::string_view name) const -> bool
{
	if (lower(name).find(";binary") != std::string::npos) {
		return true;
	}
	const auto *s = syntax_of(inherited(name, &schema_attribute::syntax));
	return s != nullptr && s->binary;
}

auto directory_schema::syntax_hint(std::string_view name) const -> std::string
{
	const auto *s = syntax_of(inherited(name, &schema_attribute::syntax));
	return s == nullptr ? std::string() : std::string(s->hint);
}

auto directory_schema::syntax(std::string_view name) const -> std::string
{
	return inherited(name, &schema_attribute::syntax);
}

auto directory_schema::equality(std::string_view name) const -> std::string
{
	return inherited(name, &schema_attribute::equality);
}

auto directory_schema::classes_of(ldap::object_class_kind kind) const -> std::vector<std::string>
{
	std::vector<std::string> out;
	for (const auto &c : classes_) {
		if (c.kind == kind && !c.names.empty()) {
			out.push_back(c.names.front());
		}
	}
	std::ranges::sort(out, [](const std::string &a, const std::string &b) { return lower(a) < lower(b); });
	return out;
}

}// namespace browser
