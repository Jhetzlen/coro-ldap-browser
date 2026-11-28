#include "model.hpp"

#include "jhetz/ldap/dn.hpp"
#include "jhetz/ldap/matching.hpp"

#include <algorithm>
#include <cstdint>
#include <format>
#include <initializer_list>
#include <ranges>
#include <unordered_map>
#include <unordered_set>
#include <utility>

namespace browser {

namespace {

	// ASCII letters lowered, other bytes (UTF-8 included) kept.
	auto ascii_lower(std::string_view s) -> std::string
	{
		std::string out(s);
		for (char &c : out) {
			if (c >= 'A' && c <= 'Z') {
				c = static_cast<char>(c + ('a' - 'A'));
			}
		}
		return out;
	}

	// Length of the UTF-8 sequence at s[i], 0 if ill-formed (RFC 3629).
	auto utf8_length(std::string_view s, std::size_t i) noexcept -> std::size_t
	{
		const auto b = [&](std::size_t k) { return static_cast<unsigned char>(s[i + k]); };
		const auto cont = [&](std::size_t k) { return i + k < s.size() && (b(k) & 0xC0U) == 0x80U; };
		const unsigned char lead = b(0);
		if (lead < 0x80U) {
			return 1;
		}
		if (lead >= 0xC2U && lead <= 0xDFU) {
			return cont(1) ? 2 : 0;
		}
		if (lead >= 0xE0U && lead <= 0xEFU) {
			if (!cont(1) || !cont(2)) {
				return 0;
			}
			if ((lead == 0xE0U && b(1) < 0xA0U) || (lead == 0xEDU && b(1) > 0x9FU)) {
				return 0;
			}
			return 3;
		}
		if (lead >= 0xF0U && lead <= 0xF4U) {
			if (!cont(1) || !cont(2) || !cont(3)) {
				return 0;
			}
			if ((lead == 0xF0U && b(1) < 0x90U) || (lead == 0xF4U && b(1) > 0x8FU)) {
				return 0;
			}
			return 4;
		}
		return 0;
	}

	auto has_binary_option(std::string_view type) noexcept -> bool
	{
		for (auto part : type | std::views::split(';') | std::views::drop(1)) {
			const std::string_view option(part.begin(), part.end());
			if (option.size() == 6 && std::ranges::equal(option, std::string_view("binary"), [](char a, char b) {
					return (a | 0x20) == b;
				})) {
				return true;
			}
		}
		return false;
	}

	auto iequals_ascii(std::string_view a, std::string_view b) noexcept -> bool
	{
		const auto lower = [](char c) { return c >= 'A' && c <= 'Z' ? static_cast<char>(c + ('a' - 'A')) : c; };
		return std::ranges::equal(a, b, [&lower](char x, char y) { return lower(x) == lower(y); });
	}

}// namespace

auto is_text(std::string_view value) noexcept -> bool
{
	for (std::size_t i = 0; i < value.size();) {
		const auto c = static_cast<unsigned char>(value[i]);
		if ((c < 0x20U && c != '\t' && c != '\n' && c != '\r') || c == 0x7FU) {
			return false;
		}
		const std::size_t n = utf8_length(value, i);
		if (n == 0) {
			return false;
		}
		i += n;
	}
	return true;
}

auto base64(std::string_view bytes) -> std::string
{
	static constexpr std::string_view table = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
	std::string out;
	out.reserve((bytes.size() + 2) / 3 * 4);
	for (std::size_t i = 0; i < bytes.size(); i += 3) {
		const std::size_t rest = std::min<std::size_t>(3, bytes.size() - i);
		std::uint32_t n = static_cast<std::uint32_t>(static_cast<unsigned char>(bytes[i])) << 16U;
		if (rest > 1) {
			n |= static_cast<std::uint32_t>(static_cast<unsigned char>(bytes[i + 1])) << 8U;
		}
		if (rest > 2) {
			n |= static_cast<unsigned char>(bytes[i + 2]);
		}
		out += table[(n >> 18U) & 0x3FU];
		out += table[(n >> 12U) & 0x3FU];
		out += rest > 1 ? table[(n >> 6U) & 0x3FU] : '=';
		out += rest > 2 ? table[n & 0x3FU] : '=';
	}
	return out;
}

auto sniff_media_type(std::string_view bytes) noexcept -> std::string_view
{
	struct magic
	{
		std::string_view prefix;
		std::string_view type;
	};
	static constexpr magic known[] = {
		{ .prefix = "\xFF\xD8\xFF", .type = "image/jpeg" },
		{ .prefix = "\x89PNG\r\n\x1A\n", .type = "image/png" },
		{ .prefix = "GIF8", .type = "image/gif" },
		{ .prefix = "%PDF-", .type = "application/pdf" },
		{ .prefix = "PK\x03\x04", .type = "application/zip" },
		{ .prefix = "\x30\x82", .type = "DER" },
	};
	for (const auto &m : known) {
		if (bytes.starts_with(m.prefix)) {
			return m.type;
		}
	}
	return {};
}

auto format_value(std::string_view type, std::string_view value) -> display_value
{
	if (has_binary_option(type) || !is_text(value)) {
		const auto media = sniff_media_type(value);
		return {
			.text = std::format("{} · {} bytes", media.empty() ? std::string_view("binary") : media, value.size()),
			.full = base64(value),
			.binary = true,
		};
	}
	std::size_t end = 0;
	std::size_t chars = 0;
	while (end < value.size() && value[end] != '\n' && value[end] != '\r' && chars < max_line_chars) {
		end += utf8_length(value, end);
		++chars;
	}
	display_value shown{ .text = std::string(value.substr(0, end)), .full = std::string(value) };
	if (end < value.size()) {
		shown.text += "…";
	}
	return shown;
}

auto attribute_rows(const ldap::entry &user, const ldap::entry *operational, const row_describer &describe)
  -> std::vector<attribute_row>
{
	std::vector<attribute_row> rows;
	const auto add = [&rows, &describe](const ldap::entry &e, bool is_operational) {
		for (const auto &a : e.attributes) {
			if (!is_operational && iequals_ascii(a.type.text(), "objectClass")) {
				continue;
			}
			std::size_t index = 0;
			for (const auto &v : a.values) {
				auto shown = format_value(a.type.text(), v);
				rows.push_back({
				  .name = std::string(a.type.text()),
				  .value = std::move(shown.text),
				  .full = std::move(shown.full),
				  .binary = shown.binary,
				  .first = index == 0,
				  .index = index++,
				  .count = a.values.size(),
				  .group = is_operational ? section::operational : section_of(a.type.text()),
				});
				if (describe) {
					describe(rows.back(), v);
				}
			}
		}
	};
	add(user, false);
	if (operational != nullptr) {
		add(*operational, true);
	}
	std::ranges::stable_sort(rows, {}, &attribute_row::group);
	return rows;
}

auto section_of(std::string_view attribute) noexcept -> section
{
	struct named
	{
		std::string_view name;
		section group;
	};
	static constexpr named known[] = {
		{ "cn", section::identity },
		{ "commonName", section::identity },
		{ "sn", section::identity },
		{ "surname", section::identity },
		{ "givenName", section::identity },
		{ "displayName", section::identity },
		{ "initials", section::identity },
		{ "uid", section::identity },
		{ "userid", section::identity },
		{ "title", section::identity },
		{ "description", section::identity },
		{ "o", section::identity },
		{ "ou", section::identity },
		{ "dc", section::identity },
		{ "employeeNumber", section::identity },
		{ "employeeType", section::identity },
		{ "departmentNumber", section::identity },
		{ "preferredLanguage", section::identity },
		{ "jpegPhoto", section::identity },
		{ "photo", section::identity },
		{ "uidNumber", section::identity },
		{ "gidNumber", section::identity },
		{ "homeDirectory", section::identity },
		{ "loginShell", section::identity },
		{ "gecos", section::identity },
		{ "mail", section::contact },
		{ "telephoneNumber", section::contact },
		{ "mobile", section::contact },
		{ "homePhone", section::contact },
		{ "facsimileTelephoneNumber", section::contact },
		{ "pager", section::contact },
		{ "postalAddress", section::contact },
		{ "postalCode", section::contact },
		{ "street", section::contact },
		{ "l", section::contact },
		{ "st", section::contact },
		{ "c", section::contact },
		{ "postOfficeBox", section::contact },
		{ "homePostalAddress", section::contact },
		{ "labeledURI", section::contact },
		{ "roomNumber", section::contact },
		{ "physicalDeliveryOfficeName", section::contact },
		{ "member", section::membership },
		{ "uniqueMember", section::membership },
		{ "memberUid", section::membership },
		{ "memberOf", section::membership },
		{ "owner", section::membership },
		{ "manager", section::membership },
		{ "secretary", section::membership },
		{ "seeAlso", section::membership },
		{ "roleOccupant", section::membership },
		{ "userPassword", section::security },
		{ "authPassword", section::security },
		{ "userCertificate", section::security },
		{ "userSMIMECertificate", section::security },
		{ "userPKCS12", section::security },
		{ "sshPublicKey", section::security },
		{ "objectSid", section::security },
		{ "shadowLastChange", section::security },
		{ "shadowMax", section::security },
		{ "shadowWarning", section::security },
		{ "shadowExpire", section::security },
	};
	const std::string_view base = attribute.substr(0, attribute.find(';'));
	for (const auto &k : known) {
		if (iequals_ascii(k.name, base)) {
			return k.group;
		}
	}
	if (base.size() > 3 && (iequals_ascii(base.substr(0, 3), "pwd") || iequals_ascii(base.substr(0, 3), "krb"))) {
		return section::security;
	}
	return section::other;
}

auto section_title(section s) noexcept -> std::string_view
{
	switch (s) {
	case section::identity:
		return "Identity";
	case section::contact:
		return "Contact";
	case section::membership:
		return "Membership";
	case section::security:
		return "Security";
	case section::other:
		return "Other";
	case section::operational:
		return "Operational";
	}
	return {};
}

auto kind_of(const std::pmr::vector<std::pmr::string> *object_classes) -> entry_kind
{
	if (object_classes == nullptr) {
		return entry_kind::other;
	}
	const auto has = [object_classes](std::initializer_list<std::string_view> names) {
		return std::ranges::any_of(*object_classes, [names](const auto &oc) {
			return std::ranges::any_of(names, [&oc](std::string_view n) { return iequals_ascii(oc, n); });
		});
	};
	if (has({ "person", "inetOrgPerson", "organizationalPerson", "posixAccount", "user" })) {
		return entry_kind::person;
	}
	if (has({ "groupOfNames", "groupOfUniqueNames", "posixGroup", "group", "groupOfMembers" })) {
		return entry_kind::group;
	}
	if (has({ "organizationalUnit", "organization", "container" })) {
		return entry_kind::unit;
	}
	if (has({ "domain", "dcObject", "domainDNS", "country", "locality" })) {
		return entry_kind::domain;
	}
	return entry_kind::other;
}

auto kind_of_dn(std::string_view dn) -> entry_kind
{
	auto parsed = ldap::dn::parse(dn);
	if (!parsed || parsed->empty() || parsed->rdns().front().avas.empty()) {
		return entry_kind::domain;
	}
	const std::string_view type = parsed->rdns().front().avas.front().type.name();
	if (iequals_ascii(type, "dc") || iequals_ascii(type, "c") || iequals_ascii(type, "l")) {
		return entry_kind::domain;
	}
	if (iequals_ascii(type, "ou") || iequals_ascii(type, "o")) {
		return entry_kind::unit;
	}
	return entry_kind::other;
}

auto display_name(const ldap::entry &e) -> std::string
{
	for (const auto *type : { "displayName", "cn" }) {
		if (const auto *v = e.find(type); v != nullptr && !v->empty() && is_text(v->front())) {
			return std::string(v->front());
		}
	}
	const std::string label = rdn_label(e.dn);
	const auto eq = label.find('=');
	return eq == std::string::npos ? label : label.substr(eq + 1);
}

auto initials(std::string_view name) -> std::string
{
	std::string out;
	int taken = 0;
	bool at_word = true;
	for (std::size_t i = 0; i < name.size() && taken < 2;) {
		const std::size_t n = std::max<std::size_t>(1, utf8_length(name, i));
		const std::string_view cp = name.substr(i, n);
		const bool separator = cp == " " || cp == "-" || cp == "." || cp == "," || cp == "_" || cp == "(";
		if (at_word && !separator) {
			std::string letter(cp);
			if (letter.size() == 1 && letter[0] >= 'a' && letter[0] <= 'z') {
				letter[0] = static_cast<char>(letter[0] - ('a' - 'A'));
			}
			out += letter;
			++taken;
		}
		at_word = separator;
		i += n;
	}
	return out.empty() ? std::string("?") : out;
}

auto avatar_slot(std::string_view name) noexcept -> int
{
	std::uint32_t h = 2166136261U;
	for (const char c : name) {
		h = (h ^ static_cast<unsigned char>(c)) * 16777619U;
	}
	return static_cast<int>(h % 8U);
}

auto parent_text(std::string_view dn) -> std::string
{
	auto parsed = ldap::dn::parse(dn);
	if (!parsed || parsed->rdns().size() < 2) {
		return {};
	}
	return std::string(parsed->parent().to_string());
}

auto quick_filter(std::string_view text) -> std::string
{
	const std::size_t start = text.find_first_not_of(' ');
	if (start == std::string_view::npos) {
		return "(objectClass=*)";
	}
	text = text.substr(start, text.find_last_not_of(' ') - start + 1);
	if (text.starts_with('(')) {
		return std::string(text);
	}
	std::string value;
	for (const char c : text) {
		switch (c) {
		case '*':
			value += "\\2a";
			break;
		case '(':
			value += "\\28";
			break;
		case ')':
			value += "\\29";
			break;
		case '\\':
			value += "\\5c";
			break;
		case '\0':
			value += "\\00";
			break;
		default:
			value += c;
		}
	}
	std::string out = "(|";
	for (const auto *type : { "cn", "sn", "givenName", "displayName", "uid", "mail", "ou" }) {
		out += std::format("({}=*{}*)", type, value);
	}
	out += ')';
	return out;
}

auto filter_rows(const std::vector<attribute_row> &rows, std::string_view needle) -> std::vector<attribute_row>
{
	const auto lower = [](char c) { return c >= 'A' && c <= 'Z' ? static_cast<char>(c + ('a' - 'A')) : c; };
	std::vector<attribute_row> out;
	for (const auto &r : rows) {
		if (!std::ranges::search(r.name, needle, {}, lower, lower).empty() || needle.empty()) {
			out.push_back(r);
		}
	}
	return out;
}

auto dn_within(std::string_view dn, std::string_view base) -> bool
{
	auto parsed = ldap::dn::parse(dn);
	if (!parsed) {
		return same_dn(dn, base);
	}
	for (auto d = std::move(*parsed);; d = d.parent()) {
		if (same_dn(d.to_string(), base)) {
			return true;
		}
		if (d.empty()) {
			return false;
		}
	}
}

auto same_dn(std::string_view a, std::string_view b) -> bool
{
	const auto canonical = [](std::string_view text) {
		auto parsed = ldap::dn::parse(text);
		std::string out = parsed ? std::string(parsed->to_string()) : std::string(text);
		for (char &c : out) {
			if (c >= 'A' && c <= 'Z') {
				c = static_cast<char>(c + ('a' - 'A'));
			}
		}
		return out;
	};
	return a == b || canonical(a) == canonical(b);
}

auto dn_key(std::string_view dn) -> std::string
{
	auto parsed = ldap::dn::parse(dn);
	if (!parsed) {
		return std::string(dn);
	}
	std::string out;
	for (const auto &r : parsed->rdns()) {
		std::vector<std::string> avas;
		for (const auto &a : r.avas) {
			auto value = ldap::prepare_string(a.value, { .case_fold = true });
			avas.push_back(std::format("{}={}",
			  ascii_lower(a.type.text()),
			  std::string_view(ldap::escape_dn_value(value ? std::string_view(*value) : std::string_view(a.value)))));
		}
		std::ranges::sort(avas);
		if (!out.empty()) {
			out += ',';
		}
		for (std::size_t i = 0; i < avas.size(); ++i) {
			out += (i == 0 ? "" : "+") + avas[i];
		}
	}
	return out;
}

auto rdn_label(std::string_view dn) -> std::string
{
	if (dn.empty()) {
		return "Root DSE";
	}
	auto parsed = ldap::dn::parse(dn);
	if (!parsed || parsed->empty()) {
		return std::string(dn);
	}
	const ldap::rdn &first = parsed->rdns().front();
	const bool plain =
	  std::ranges::all_of(first.avas, [](const ldap::ava &a) { return !a.hex_form && is_text(a.value); });
	if (!plain) {
		return std::string(first.to_string());
	}
	std::string label;
	for (const auto &a : first.avas) {
		if (!label.empty()) {
			label += '+';
		}
		label += a.type.text();
		label += '=';
		label += a.value;
	}
	return label;
}

void dit_tree::reset(const std::vector<std::string> &roots)
{
	roots_.clear();
	for (const auto &dn : roots) {
		roots_.push_back(
		  std::make_unique<node>(node{ .dn = dn, .label = dn.empty() ? rdn_label(dn) : dn, .kind = kind_of_dn(dn) }));
	}
}

auto dit_tree::find(std::string_view dn) const -> node *
{
	std::vector<node *> pending;
	for (const auto &r : roots_) {
		pending.push_back(r.get());
	}
	while (!pending.empty()) {
		node *n = pending.back();
		pending.pop_back();
		if (n->dn == dn) {
			return n;
		}
		for (const auto &c : n->children) {
			pending.push_back(c.get());
		}
	}
	return nullptr;
}

auto dit_tree::find_same(std::string_view dn) const -> node *
{
	if (node *n = find(dn)) {
		return n;
	}
	std::vector<node *> pending;
	for (const auto &r : roots_) {
		pending.push_back(r.get());
	}
	while (!pending.empty()) {
		node *n = pending.back();
		pending.pop_back();
		if (same_dn(n->dn, dn)) {
			return n;
		}
		for (const auto &c : n->children) {
			pending.push_back(c.get());
		}
	}
	return nullptr;
}

auto dit_tree::insert(std::string_view dn, entry_kind kind, std::optional<bool> has_children) -> bool
{
	if (find_same(dn) != nullptr) {
		return false;
	}
	node *parent = find_same(parent_text(dn));
	if (parent == nullptr) {
		return false;
	}
	if (!parent->loaded) {
		const bool changed = parent->has_children != true;
		parent->has_children = true;
		return changed;
	}
	auto label = rdn_label(dn);
	auto child = std::make_unique<node>(
	  node{ .dn = std::string(dn), .label = std::move(label), .has_children = has_children, .kind = kind });
	const auto at = std::ranges::upper_bound(
	  parent->children, child->label, {}, [](const auto &c) -> const std::string & { return c->label; });
	parent->children.insert(at, std::move(child));
	parent->has_children = true;
	return parent->expanded;
}

auto dit_tree::erase(std::string_view dn) -> bool
{
	node *gone = find_same(dn);
	if (gone == nullptr) {
		return false;
	}
	node *parent = find_same(parent_text(gone->dn));
	if (parent == nullptr) {
		return false;
	}
	std::erase_if(parent->children, [gone](const auto &c) { return c.get() == gone; });
	if (parent->children.empty() && parent->loaded) {
		parent->has_children = false;
		parent->expanded = false;
	}
	return true;
}

auto dit_tree::toggle(std::string_view dn) -> toggle_result
{
	node *n = find(dn);
	if (n == nullptr || n->loading || n->has_children == false) {
		return toggle_result::none;
	}
	if (n->expanded) {
		n->expanded = false;
		return toggle_result::collapsed;
	}
	if (n->loaded) {
		n->expanded = true;
		return toggle_result::expanded;
	}
	n->loading = true;
	return toggle_result::needs_load;
}

void dit_tree::set_children(std::string_view dn,
  std::vector<tree_child> children,
  std::optional<page_token> more,
  bool sorted)
{
	node *n = find(dn);
	if (n == nullptr) {
		return;
	}
	n->children.clear();
	n->more.reset();
	n->loading_more = false;
	append_children(dn, std::move(children), std::move(more), sorted);
	n->loading = false;
	n->loaded = true;
	n->has_children = !n->children.empty();
	n->expanded = !n->children.empty();
}

void dit_tree::append_children(std::string_view dn,
  std::vector<tree_child> children,
  std::optional<page_token> more,
  bool sorted)
{
	node *n = find(dn);
	if (n == nullptr) {
		return;
	}
	std::unordered_set<std::string> known;
	if (!n->children.empty()) {
		known.reserve(n->children.size());
		for (const auto &c : n->children) {
			known.insert(ascii_lower(c->dn));
		}
	}
	n->children.reserve(n->children.size() + children.size());
	for (auto &c : children) {
		if (!known.empty() && known.contains(ascii_lower(c.dn))) {
			continue;
		}
		auto label = rdn_label(c.dn);
		n->children.push_back(std::make_unique<node>(
		  node{ .dn = std::move(c.dn), .label = std::move(label), .has_children = c.has_children, .kind = c.kind }));
	}
	n->server_order = sorted && (more || n->server_order);
	if (!n->server_order) {
		std::ranges::stable_sort(n->children, {}, [](const auto &c) -> const std::string & { return c->label; });
	}
	n->more = std::move(more);
	n->loading_more = false;
	n->has_children = !n->children.empty() || n->more;
}

auto dit_tree::more(std::string_view dn) const -> const page_token *
{
	const node *n = find(dn);
	return n != nullptr && n->more ? &*n->more : nullptr;
}

auto dit_tree::load_more(std::string_view dn) -> bool
{
	node *n = find(dn);
	if (n == nullptr || !n->more || n->loading_more) {
		return false;
	}
	n->loading_more = true;
	return true;
}

void dit_tree::more_failed(std::string_view dn)
{
	if (node *n = find(dn)) {
		n->loading_more = false;
	}
}

void dit_tree::set_failed(std::string_view dn)
{
	if (node *n = find(dn)) {
		n->loading = false;
		n->expanded = false;
	}
}

auto dit_tree::loaded(std::string_view dn) const -> bool
{
	const node *n = find_same(dn);
	return n != nullptr && n->loaded && !n->loading;
}

auto dit_tree::reload(std::string_view dn) -> bool
{
	node *n = find(dn);
	if (n == nullptr) {
		return false;
	}
	n->children.clear();
	n->more.reset();
	n->loading_more = false;
	n->server_order = false;
	n->loaded = false;
	n->expanded = false;
	n->has_children.reset();
	n->loading = true;
	return true;
}

auto dit_tree::reveal(std::string_view dn) -> reveal_result
{
	std::vector<std::string> chain;// dn first, then its ancestors
	if (auto parsed = ldap::dn::parse(dn)) {
		for (ldap::dn d = std::move(*parsed); !d.empty(); d = d.parent()) {
			chain.emplace_back(d.to_string());
		}
	}
	node *n = nullptr;
	while (!chain.empty() && n == nullptr) {
		for (const auto &r : roots_) {
			if (same_dn(r->dn, chain.back())) {
				n = r.get();
			}
		}
		chain.pop_back();
	}
	if (n == nullptr) {
		return {};
	}
	while (!chain.empty()) {
		if (n->loading) {
			return {};
		}
		if (!n->loaded) {
			n->loading = true;
			return { .load = n->dn };
		}
		auto next =
		  std::ranges::find(n->children, chain.back(), [](const auto &c) -> const std::string & { return c->dn; });
		if (next == n->children.end()) {
			next = std::ranges::find_if(n->children, [&](const auto &c) { return same_dn(c->dn, chain.back()); });
		}
		if (next == n->children.end()) {
			if (!n->more) {
				return {};
			}
			// Not loaded yet among a long list: shown ahead of its page.
			n->children.push_back(std::make_unique<node>(
			  node{ .dn = chain.back(), .label = rdn_label(chain.back()), .kind = kind_of_dn(chain.back()) }));
			next = std::prev(n->children.end());
		}
		n->expanded = true;
		n = next->get();
		chain.pop_back();
	}
	return { .visible = true, .dn = n->dn };
}

void dit_tree::flatten(const node &n, int depth, std::vector<tree_row> &out)
{
	out.push_back({
	  .dn = n.dn,
	  .label = n.label,
	  .depth = depth,
	  .kind = n.kind,
	  .expandable = n.has_children != false,
	  .expanded = n.expanded,
	  .loading = n.loading,
	});
	if (n.expanded) {
		for (const auto &c : n.children) {
			flatten(*c, depth + 1, out);
		}
		if (n.more) {
			const std::size_t loaded = n.more->loaded;
			out.push_back({
			  .dn = n.dn,
			  .label = n.more->total >= 0 ? std::format("Show more · {} of {} loaded", loaded, n.more->total)
										  : std::format("Show more · {} loaded", loaded),
			  .depth = depth + 1,
			  .loading = n.loading_more,
			  .more = true,
			});
		}
	}
}

auto dit_tree::known(const std::vector<std::string> &dns) const -> std::vector<std::optional<tree_child>>
{
	std::vector<std::optional<tree_child>> out(dns.size());
	if (dns.empty()) {
		return out;
	}
	std::unordered_map<std::string, std::size_t> wanted;
	wanted.reserve(dns.size());
	for (std::size_t i = 0; i < dns.size(); ++i) {
		wanted.try_emplace(ascii_lower(dns[i]), i);
	}
	std::size_t left = wanted.size();
	std::vector<const node *> pending;
	for (const auto &r : roots_) {
		pending.push_back(r.get());
	}
	while (!pending.empty() && left > 0) {
		const node *n = pending.back();
		pending.pop_back();
		if (const auto it = wanted.find(ascii_lower(n->dn)); it != wanted.end() && !out[it->second]) {
			out[it->second] = tree_child{ .dn = n->dn, .has_children = n->has_children, .kind = n->kind };
			--left;
		}
		for (const auto &c : n->children) {
			pending.push_back(c.get());
		}
	}
	for (std::size_t i = 0; i < dns.size(); ++i) {
		if (!out[i]) {
			if (const auto it = wanted.find(ascii_lower(dns[i])); it != wanted.end()) {
				out[i] = out[it->second];
			}
		}
	}
	return out;
}

auto dit_tree::nodes() const -> std::vector<tree_child>
{
	std::vector<tree_child> out;
	std::vector<const node *> pending;
	for (auto it = roots_.rbegin(); it != roots_.rend(); ++it) {
		pending.push_back(it->get());
	}
	while (!pending.empty()) {
		const node *n = pending.back();
		pending.pop_back();
		out.push_back({ .dn = n->dn, .has_children = n->has_children, .kind = n->kind });
		for (auto c = n->children.rbegin(); c != n->children.rend(); ++c) {
			pending.push_back(c->get());
		}
	}
	return out;
}

auto dit_tree::rows() const -> std::vector<tree_row>
{
	std::vector<tree_row> out;
	for (const auto &r : roots_) {
		flatten(*r, 0, out);
	}
	return out;
}

}// namespace browser
