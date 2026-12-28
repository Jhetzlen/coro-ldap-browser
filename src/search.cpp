#include "search.hpp"

#include "text.hpp"

#include "jhetz/ldap/filter.hpp"

#include <unicode/uchar.h>
#include <unicode/utf8.h>

#include <algorithm>
#include <array>
#include <format>
#include <unordered_set>

namespace browser {

namespace {

	auto is_space(char c) noexcept -> bool { return c == ' ' || c == '\t' || c == '\n' || c == '\r'; }

	// Code points of `s` after simple case folding, with the byte offset of
	// each and one past the last.
	struct folded
	{
		std::vector<UChar32> points;
		std::vector<std::size_t> offsets;
	};

	auto fold(std::string_view s) -> folded
	{
		folded out;
		std::int32_t i = 0;
		const auto length = static_cast<std::int32_t>(s.size());
		while (i < length) {
			out.offsets.push_back(static_cast<std::size_t>(i));
			UChar32 c = 0;
			// NOLINTNEXTLINE(bugprone-inc-dec-in-conditions): ICU's macro
			U8_NEXT(s.data(), i, length, c);
			out.points.push_back(c < 0 ? 0xFFFD : u_foldCase(c, U_FOLD_CASE_DEFAULT));
		}
		out.offsets.push_back(s.size());
		return out;
	}

	constexpr std::array<std::string_view, 7> text_syntaxes{
		"1.3.6.1.4.1.1466.115.121.1.15",// Directory String
		"1.3.6.1.4.1.1466.115.121.1.26",// IA5 String
		"1.3.6.1.4.1.1466.115.121.1.44",// Printable String
		"1.3.6.1.4.1.1466.115.121.1.41",// Postal Address
		"1.3.6.1.4.1.1466.115.121.1.50",// Telephone Number
		"1.3.6.1.4.1.1466.115.121.1.22",// Facsimile Telephone Number
		"1.3.6.1.4.1.1466.115.121.1.11",// Country String
	};

	constexpr std::array<std::string_view, 16> preferred{
		"cn",
		"sn",
		"givenName",
		"displayName",
		"uid",
		"mail",
		"ou",
		"o",
		"description",
		"title",
		"telephoneNumber",
		"mobile",
		"l",
		"street",
		"employeeNumber",
		"initials",
	};

}// namespace

auto split_words(std::string_view text) -> std::vector<std::string>
{
	std::vector<std::string> words;
	std::size_t i = 0;
	while (i < text.size()) {
		while (i < text.size() && is_space(text[i])) {
			++i;
		}
		std::size_t j = i;
		while (j < text.size() && !is_space(text[j])) {
			++j;
		}
		if (j > i) {
			words.emplace_back(text.substr(i, j - i));
		}
		i = j;
	}
	return words;
}

auto build_quick_filter(std::string_view text,
  std::span<const std::string> attributes,
  match_mode mode,
  bool active_directory) -> std::string
{
	if (const auto trimmed = text::trim(text); trimmed.starts_with('(')) {
		return std::string(trimmed);
	}
	const auto words = split_words(text);
	if (words.empty() || (attributes.empty() && !active_directory)) {
		return "(objectClass=*)";
	}
	std::vector<std::string> parts;
	for (const auto &word : words) {
		const std::string value(ldap::escape_filter_value(word));
		if (active_directory) {
			parts.push_back(std::format("(anr={})", value));
			continue;
		}
		const std::string pattern =
		  mode == match_mode::contains ? std::format("*{}*", value) : std::format("{}*", value);
		std::string any = attributes.size() > 1 ? "(|" : "";
		for (const auto &a : attributes) {
			any += std::format("({}={})", a, pattern);
		}
		if (attributes.size() > 1) {
			any += ')';
		}
		parts.push_back(std::move(any));
	}
	if (parts.size() == 1) {
		return parts.front();
	}
	std::string all = "(&";
	for (const auto &p : parts) {
		all += p;
	}
	return all + ')';
}

auto searchable_attributes(const ldap::server_schema &schema, std::size_t limit) -> std::vector<std::string>
{
	std::vector<std::string> picked;
	std::unordered_set<std::string> seen;
	for (const auto &a : schema.attributes()) {
		if (a.names.empty() || a.obsolete || a.no_user_modification
			|| a.usage != ldap::attribute_usage::user_applications) {
			continue;
		}
		const auto *syntax = schema.syntax_of(a);
		if (schema.substr_of(a) == nullptr || syntax == nullptr
			|| std::ranges::find(text_syntaxes, *syntax) == text_syntaxes.end()) {
			continue;
		}
		if (seen.insert(text::ascii_lower(a.oid)).second) {
			picked.push_back(a.names.front());
		}
	}
	const auto rank = [](const std::string &name) {
		const auto lowered = text::ascii_lower(name);
		const auto it =
		  std::ranges::find_if(preferred, [&lowered](std::string_view p) { return text::ascii_lower(p) == lowered; });
		return static_cast<std::size_t>(it - preferred.begin());
	};
	std::ranges::sort(picked, [&rank](const std::string &x, const std::string &y) {
		const auto rx = rank(x);
		const auto ry = rank(y);
		return rx != ry ? rx < ry : text::ascii_lower(x) < text::ascii_lower(y);
	});
	if (picked.size() > limit) {
		picked.resize(limit);
	}
	return picked;
}

auto default_search_attributes() -> std::vector<std::string>
{
	return { "cn", "sn", "givenName", "displayName", "uid", "mail", "ou", "o", "description" };
}

auto active_directory_attributes() -> std::vector<std::string>
{
	return { "displayName", "givenName", "sn", "cn", "name", "sAMAccountName", "mail", "proxyAddresses" };
}

auto find_folded(std::string_view text, std::string_view needle, match_mode mode) -> std::optional<text_range>
{
	const auto hay = fold(text);
	const auto pin = fold(needle);
	const std::size_t n = pin.points.size();
	if (n == 0 || n > hay.points.size()) {
		return std::nullopt;
	}
	const std::size_t last = mode == match_mode::starts_with ? 0 : hay.points.size() - n;
	for (std::size_t i = 0; i <= last; ++i) {
		if (std::equal(pin.points.begin(), pin.points.end(), hay.points.begin() + static_cast<std::ptrdiff_t>(i))) {
			return text_range{ .begin = hay.offsets[i], .end = hay.offsets[i + n] };
		}
	}
	return std::nullopt;
}

auto describe_hit(const ldap::entry &e,
  std::span<const std::string> words,
  std::span<const std::string> attributes,
  match_mode mode) -> search_hit
{
	search_hit hit{
		.dn = std::string(e.dn),
		.kind = kind_of(e.find("objectClass")),
		.title = display_name(e),
	};
	bool highlighted = false;
	for (const auto &a : attributes) {
		const auto *values = e.find(a);
		if (values == nullptr) {
			continue;
		}
		bool matched = false;
		for (const auto &v : *values) {
			if (!is_text(v)) {
				continue;
			}
			for (const auto &w : words) {
				const auto r = find_folded(v, w, mode);
				if (!r) {
					continue;
				}
				matched = true;
				if (!highlighted) {
					highlighted = true;
					const std::string_view value(v);
					std::string_view before = value.substr(0, r->begin);
					const auto lead = fold(before);
					if (lead.points.size() > match_context) {
						before = before.substr(lead.offsets[lead.points.size() - match_context]);
						hit.before = "…";
					}
					hit.before += before;
					hit.match = value.substr(r->begin, r->end - r->begin);
					hit.after = value.substr(r->end);
					if (const auto nl = hit.after.find('\n'); nl != std::string::npos) {
						hit.after = hit.after.substr(0, nl) + " …";
					}
				}
			}
		}
		if (matched) {
			hit.matched.push_back(a);
		}
	}
	return hit;
}

}// namespace browser
