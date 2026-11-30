// Small ASCII text helpers shared by the model, session and app code.
// Attribute names, OIDs and rule names are ASCII keystrings (RFC 4512), so
// these fold ASCII only; user-visible text goes through ICU (find_folded).
#pragma once

#include <algorithm>
#include <cstddef>
#include <string>
#include <string_view>
#include <vector>

namespace browser::text {

[[nodiscard]] constexpr auto ascii_lower(char c) noexcept -> char
{
	return c >= 'A' && c <= 'Z' ? static_cast<char>(c + ('a' - 'A')) : c;
}

[[nodiscard]] inline auto ascii_lower(std::string_view s) -> std::string
{
	std::string out(s);
	std::ranges::transform(out, out.begin(), [](char c) { return ascii_lower(c); });
	return out;
}

// Equal ignoring ASCII case; other bytes must match exactly.
[[nodiscard]] constexpr auto iequals(std::string_view a, std::string_view b) noexcept -> bool
{
	return std::ranges::equal(a, b, [](char x, char y) { return ascii_lower(x) == ascii_lower(y); });
}

[[nodiscard]] inline auto contains_ci(std::string_view text, std::string_view needle) -> bool
{
	return ascii_lower(text).find(ascii_lower(needle)) != std::string::npos;
}

// Without leading and trailing spaces, tabs, CR and LF.
[[nodiscard]] constexpr auto trim(std::string_view s) noexcept -> std::string_view
{
	constexpr std::string_view space = " \t\r\n";
	const auto first = s.find_first_not_of(space);
	if (first == std::string_view::npos) {
		return {};
	}
	return s.substr(first, s.find_last_not_of(space) - first + 1);
}

// The parts with `separator` between them (also around empty parts).
[[nodiscard]] inline auto joined(const std::vector<std::string> &parts, std::string_view separator = ", ")
  -> std::string
{
	std::string out;
	for (std::size_t i = 0; i < parts.size(); ++i) {
		if (i != 0) {
			out += separator;
		}
		out += parts[i];
	}
	return out;
}

}// namespace browser::text
