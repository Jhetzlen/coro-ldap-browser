#include "search.hpp"

#include <unicode/uchar.h>
#include <unicode/utf8.h>

#include <algorithm>
#include <array>
#include <cctype>
#include <format>
#include <unordered_map>
#include <unordered_set>

namespace browser {

namespace {

	auto lower_ascii(std::string_view s) -> std::string
	{
		std::string out(s);
		for (char &c : out) {
			c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
		}
		return out;
	}

	auto is_space(char c) noexcept -> bool { return c == ' ' || c == '\t' || c == '\n' || c == '\r'; }

	// RFC 4512 descriptions as tokens: "(", ")", quoted strings (quotes
	// dropped) and bare words.
	auto tokenize(std::string_view text) -> std::vector<std::string>
	{
		std::vector<std::string> out;
		std::size_t i = 0;
		while (i < text.size()) {
			const char c = text[i];
			if (is_space(c)) {
				++i;
			} else if (c == '(' || c == ')') {
				out.emplace_back(1, c);
				++i;
			} else if (c == '\'') {
				const auto end = text.find('\'', i + 1);
				const auto stop = end == std::string_view::npos ? text.size() : end;
				out.emplace_back(text.substr(i + 1, stop - i - 1));
				i = stop + 1;
			} else {
				std::size_t j = i;
				while (j < text.size() && !is_space(text[j]) && text[j] != '(' && text[j] != ')') {
					++j;
				}
				out.emplace_back(text.substr(i, j - i));
				i = j;
			}
		}
		return out;
	}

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

auto escape_filter_value(std::string_view value) -> std::string
{
	std::string out;
	out.reserve(value.size());
	for (const char c : value) {
		switch (c) {
		case '*':
			out += "\\2a";
			break;
		case '(':
			out += "\\28";
			break;
		case ')':
			out += "\\29";
			break;
		case '\\':
			out += "\\5c";
			break;
		case '\0':
			out += "\\00";
			break;
		default:
			out += c;
		}
	}
	return out;
}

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
	const auto start = text.find_first_not_of(" \t\r\n");
	if (start != std::string_view::npos && text[start] == '(') {
		return std::string(text.substr(start, text.find_last_not_of(" \t\r\n") - start + 1));
	}
	const auto words = split_words(text);
	if (words.empty() || (attributes.empty() && !active_directory)) {
		return "(objectClass=*)";
	}
	std::vector<std::string> parts;
	for (const auto &word : words) {
		const std::string value = escape_filter_value(word);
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

auto parse_schema_attribute(std::string_view text) -> std::optional<schema_attribute>
{
	const auto tokens = tokenize(text);
	if (tokens.size() < 3 || tokens.front() != "(") {
		return std::nullopt;
	}
	schema_attribute a{ .oid = tokens[1] };
	std::size_t i = 2;
	// One value, or a parenthesized list of them, from tokens[i].
	const auto values = [&tokens, &i]() -> std::vector<std::string> {
		std::vector<std::string> out;
		if (i >= tokens.size()) {
			return out;
		}
		if (tokens[i] != "(") {
			out.push_back(tokens[i++]);
			return out;
		}
		++i;
		while (i < tokens.size() && tokens[i] != ")") {
			if (tokens[i] != "$") {
				out.push_back(tokens[i]);
			}
			++i;
		}
		++i;
		return out;
	};
	const auto value = [&values] {
		auto v = values();
		return v.empty() ? std::string() : v.front();
	};
	while (i < tokens.size() && tokens[i] != ")") {
		const std::string key = tokens[i++];
		if (key == "NAME") {
			a.names = values();
		} else if (key == "SUP") {
			a.sup = value();
		} else if (key == "SYNTAX") {
			a.syntax = value();
			a.syntax = a.syntax.substr(0, a.syntax.find('{'));
		} else if (key == "SUBSTR") {
			a.substr = value();
		} else if (key == "OBSOLETE") {
			a.obsolete = true;
		} else if (key == "NO-USER-MODIFICATION") {
			a.no_user_modification = true;
		} else if (key == "USAGE") {
			a.user_application = value() == "userApplications";
		} else if (key == "EQUALITY") {
			a.equality = value();
		} else if (key == "SINGLE-VALUE") {
			a.single_value = true;
		} else if (key == "COLLECTIVE") {
			continue;
		} else {
			(void)values();// DESC, ORDERING, X-... and anything else
		}
	}
	return a;
}

auto searchable_attributes(std::span<const std::string> attribute_types, std::size_t limit) -> std::vector<std::string>
{
	std::vector<schema_attribute> all;
	std::unordered_map<std::string, std::size_t> index;
	for (const auto &text : attribute_types) {
		auto a = parse_schema_attribute(text);
		if (!a) {
			continue;
		}
		const std::size_t n = all.size();
		index.emplace(lower_ascii(a->oid), n);
		for (const auto &name : a->names) {
			index.emplace(lower_ascii(name), n);
		}
		all.push_back(std::move(*a));
	}
	// A field, from the type or the nearest supertype that sets it.
	const auto inherited = [&](const schema_attribute &a, std::string schema_attribute::*field) -> std::string {
		const schema_attribute *at = &a;
		for (int depth = 0; at != nullptr && depth < 16; ++depth) {
			if (!(at->*field).empty()) {
				return at->*field;
			}
			const auto sup = index.find(lower_ascii(at->sup));
			at = at->sup.empty() || sup == index.end() ? nullptr : &all[sup->second];
		}
		return {};
	};
	std::vector<std::string> picked;
	std::unordered_set<std::string> seen;
	for (const auto &a : all) {
		if (a.names.empty() || a.obsolete || a.no_user_modification || !a.user_application) {
			continue;
		}
		const std::string syntax = inherited(a, &schema_attribute::syntax);
		if (inherited(a, &schema_attribute::substr).empty()
			|| std::ranges::find(text_syntaxes, syntax) == text_syntaxes.end()) {
			continue;
		}
		if (seen.insert(lower_ascii(a.oid)).second) {
			picked.push_back(a.names.front());
		}
	}
	const auto rank = [](const std::string &name) {
		const auto lowered = lower_ascii(name);
		const auto it =
		  std::ranges::find_if(preferred, [&lowered](std::string_view p) { return lower_ascii(p) == lowered; });
		return static_cast<std::size_t>(it - preferred.begin());
	};
	std::ranges::sort(picked, [&rank](const std::string &x, const std::string &y) {
		const auto rx = rank(x);
		const auto ry = rank(y);
		return rx != ry ? rx < ry : lower_ascii(x) < lower_ascii(y);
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
