#include "model.hpp"

#include "jhetz/ldap/dn.hpp"

#include <algorithm>
#include <cstdint>
#include <format>
#include <ranges>
#include <utility>

namespace browser {

namespace {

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
			.text = media.empty() ? std::format("<{} bytes>", value.size())
								  : std::format("<{} bytes, {}>", value.size(), media),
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

auto attribute_rows(const ldap::entry &e) -> std::vector<attribute_row>
{
	std::vector<attribute_row> rows;
	for (const auto &a : e.attributes) {
		bool first = true;
		for (const auto &v : a.values) {
			auto shown = format_value(a.type.name(), v);
			rows.push_back({
			  .name = std::string(a.type.name()),
			  .value = std::move(shown.text),
			  .full = std::move(shown.full),
			  .binary = shown.binary,
			  .first = std::exchange(first, false),
			});
		}
	}
	return rows;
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
		label += a.type.name();
		label += '=';
		label += a.value;
	}
	return label;
}

void dit_tree::reset(const std::vector<std::string> &roots)
{
	roots_.clear();
	for (const auto &dn : roots) {
		roots_.push_back(std::make_unique<node>(node{ .dn = dn, .label = dn.empty() ? rdn_label(dn) : dn }));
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

void dit_tree::set_children(std::string_view dn, std::vector<tree_child> children)
{
	node *n = find(dn);
	if (n == nullptr) {
		return;
	}
	n->children.clear();
	for (auto &c : children) {
		auto label = rdn_label(c.dn);
		n->children.push_back(std::make_unique<node>(
		  node{ .dn = std::move(c.dn), .label = std::move(label), .has_children = c.has_children }));
	}
	std::ranges::sort(n->children, {}, [](const auto &c) -> const std::string & { return c->label; });
	n->loading = false;
	n->loaded = true;
	n->has_children = !n->children.empty();
	n->expanded = !n->children.empty();
}

void dit_tree::set_failed(std::string_view dn)
{
	if (node *n = find(dn)) {
		n->loading = false;
		n->expanded = false;
	}
}

auto dit_tree::reload(std::string_view dn) -> bool
{
	node *n = find(dn);
	if (n == nullptr) {
		return false;
	}
	n->children.clear();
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
		const auto next =
		  std::ranges::find_if(n->children, [&](const auto &c) { return same_dn(c->dn, chain.back()); });
		if (next == n->children.end()) {
			return {};
		}
		n->expanded = true;
		n = next->get();
		chain.pop_back();
	}
	return { .visible = true };
}

void dit_tree::flatten(const node &n, int depth, std::vector<tree_row> &out)
{
	out.push_back({
	  .dn = n.dn,
	  .label = n.label,
	  .depth = depth,
	  .expandable = n.has_children != false,
	  .expanded = n.expanded,
	  .loading = n.loading,
	});
	if (n.expanded) {
		for (const auto &c : n.children) {
			flatten(*c, depth + 1, out);
		}
	}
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
