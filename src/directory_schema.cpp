#include "directory_schema.hpp"

#include "text.hpp"

#include <algorithm>
#include <unordered_set>

namespace browser {

namespace {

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
		{ .oid = "1.3.6.1.4.1.1466.115.121.1.53", .hint = "UTC time, YYMMDDHHMMSSZ" },
		{ .oid = "1.3.6.1.4.1.1466.115.121.1.43", .hint = "Presentation address" },
		// Active Directory's own syntaxes.
		{ .oid = "1.2.840.113556.1.4.906", .hint = "Large integer" },
		{ .oid = "1.2.840.113556.1.4.905", .hint = "Text (Teletex)" },
		{ .oid = "1.2.840.113556.1.4.1362", .hint = "Text, case-sensitive" },
		{ .oid = "1.2.840.113556.1.4.903", .hint = "DN with binary, B:count:hex:DN" },
		{ .oid = "1.2.840.113556.1.4.904", .hint = "DN with string, S:count:text:DN" },
		{ .oid = "1.2.840.113556.1.4.1221", .hint = "OR name" },
		{ .oid = "1.2.840.113556.1.4.907", .hint = "Security descriptor", .binary = true },
	};

	auto syntax_of(std::string_view oid) -> const syntax_name *
	{
		const auto it = std::ranges::find(syntaxes, oid, &syntax_name::oid);
		return it == std::end(syntaxes) ? nullptr : &*it;
	}

	using inherited_field = auto (ldap::server_schema::*)(const ldap::attribute_type &) const noexcept
	  -> const std::string *;

	// The attribute's field, through SUP; empty when unknown or not set.
	auto inherited(const ldap::server_schema &schema, std::string_view name, inherited_field field) -> std::string
	{
		const auto *a = schema.find_attribute(name);
		const auto *value = a == nullptr ? nullptr : (schema.*field)(*a);
		return value == nullptr ? std::string() : *value;
	}

}// namespace

auto directory_schema::canonical(std::string_view name) const -> std::string
{
	const auto *a = attribute(name);
	return a != nullptr && !a->names.empty() ? a->names.front() : std::string(name);
}

auto directory_schema::attribute_names() const -> std::vector<std::string>
{
	std::vector<std::string> out;
	for (const auto &a : schema_.attributes()) {
		if (!a.obsolete && !a.names.empty()) {
			out.push_back(a.names.front());
		}
	}
	return out;
}

auto secret_attribute(std::string_view name) -> bool
{
	static constexpr std::string_view secrets[] = {
		"userpassword",
		"unicodepwd",
		"authpassword",
		"dbcspwd",
		"sambantpassword",
		"sambalmpassword",
		"krbprincipalkey",
		"pwdhistory",// the hashes of the previous ones
		"passwordhistory",
		"ntpwdhistory",
		"lmpwdhistory",
		"supplementalcredentials",
	};
	const auto type = text::ascii_lower(name.substr(0, std::min(name.find(';'), name.size())));
	return std::ranges::find(secrets, type) != std::end(secrets);
}

void drop_secrets(ldap::entry &e)
{
	std::erase_if(e.attributes, [](const auto &a) { return secret_attribute(a.type.text()); });
}

auto directory_schema::readable_names(bool operational) const -> std::vector<std::string>
{
	std::vector<std::string> out;
	for (const auto &a : schema_.attributes()) {
		if ((a.usage != ldap::attribute_usage::user_applications) == operational
			&& std::ranges::none_of(a.names, [](const auto &n) { return secret_attribute(n); })) {
			out.push_back(a.names.empty() ? a.oid : a.names.front());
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
	std::unordered_set<std::string> precluded;
	std::vector<std::string> pending(object_classes.begin(), object_classes.end());
	std::vector<std::string> may;
	const auto take =
	  [this](const std::vector<std::string> &names, std::unordered_set<std::string> &seen, std::vector<std::string> &into) {
		  for (const auto &m : names) {
			  auto n = canonical(m);
			  if (!text::iequals(n, "objectclass") && seen.insert(text::ascii_lower(n)).second) {
				  into.push_back(std::move(n));
			  }
		  }
	  };
	while (!pending.empty()) {
		const std::string name = std::move(pending.back());
		pending.pop_back();
		const auto *c = object_class(name);
		if (c == nullptr || !visited.insert(text::ascii_lower(c->oid)).second) {
			continue;
		}
		take(c->must, must_seen, out.must);
		take(c->may, may_seen, may);
		pending.insert(pending.end(), c->sup.begin(), c->sup.end());
		// The class's DIT content rule: its auxiliary classes (on Active
		// Directory auxiliaryClass and systemAuxiliaryClass, which entries do
		// not list in objectClass), what it adds and what it precludes.
		if (const auto *r = schema_.find_dit_content_rule(c->oid); r != nullptr && !r->obsolete) {
			take(r->must, must_seen, out.must);
			take(r->may, may_seen, may);
			for (const auto &p : r->precluded) {
				precluded.insert(text::ascii_lower(canonical(p)));
			}
			pending.insert(pending.end(), r->aux.begin(), r->aux.end());
		}
	}
	for (auto &m : may) {
		if (!must_seen.contains(text::ascii_lower(m)) && !precluded.contains(text::ascii_lower(m))) {
			out.may.push_back(std::move(m));
		}
	}
	const auto by_name = [](const std::string &a, const std::string &b) {
		return text::ascii_lower(a) < text::ascii_lower(b);
	};
	std::ranges::sort(out.may, by_name);
	return out;
}

auto directory_schema::single_value(std::string_view name) const -> bool
{
	const auto *a = attribute(name);
	return a != nullptr && a->single_value;
}

auto directory_schema::binary(std::string_view name) const -> bool
{
	if (text::ascii_lower(name).find(";binary") != std::string::npos) {
		return true;
	}
	const auto *s = syntax_of(inherited(schema_, name, &ldap::server_schema::syntax_of));
	return s != nullptr && s->binary;
}

auto directory_schema::syntax_hint(std::string_view name) const -> std::string
{
	const auto *s = syntax_of(inherited(schema_, name, &ldap::server_schema::syntax_of));
	return s == nullptr ? std::string() : std::string(s->hint);
}

auto directory_schema::syntax(std::string_view name) const -> std::string
{
	return inherited(schema_, name, &ldap::server_schema::syntax_of);
}

auto directory_schema::equality(std::string_view name) const -> std::string
{
	return inherited(schema_, name, &ldap::server_schema::equality_of);
}

auto directory_schema::ordering(std::string_view name) const -> std::string
{
	return inherited(schema_, name, &ldap::server_schema::ordering_of);
}

auto directory_schema::classes_of(ldap::object_class_kind kind) const -> std::vector<std::string>
{
	std::vector<std::string> out;
	for (const auto &c : schema_.object_classes()) {
		if (c.kind == kind && !c.names.empty()) {
			out.push_back(c.names.front());
		}
	}
	std::ranges::sort(
	  out, [](const std::string &a, const std::string &b) { return text::ascii_lower(a) < text::ascii_lower(b); });
	return out;
}

}// namespace browser
