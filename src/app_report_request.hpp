// What the search of a report shown in the Results table asks for
// (src/table_view.hpp); apart from the app's Slint types, for the tests.
#pragma once

#include "reports.hpp"
#include "text.hpp"

#include <algorithm>
#include <string>
#include <string_view>
#include <vector>

namespace browser {

// The attributes a report's search requests: all those build_report() put
// in `built` (report_keeps() checks some of them on each entry, whichever
// columns are shown), then the columns shown that the report did not make,
// added by the user. Removing one of the report's columns drops nothing.
[[nodiscard]] inline auto report_request(const report_query &built, const std::vector<std::string> &shown)
  -> std::vector<std::string>
{
	const auto has = [](const std::vector<std::string> &names, std::string_view name) {
		return std::ranges::any_of(names, [name](const std::string &n) { return text::iequals(n, name); });
	};
	std::vector<std::string> out = built.attributes;
	for (const auto &c : shown) {
		if (!has(built.columns, c) && !has(out, c)) {
			out.push_back(c);
		}
	}
	return out;
}

}// namespace browser
