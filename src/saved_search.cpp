#include "saved_search.hpp"

#include <algorithm>
#include <cctype>
#include <charconv>
#include <format>
#include <utility>

namespace browser {

namespace {

	auto lower(std::string_view s) -> std::string
	{
		std::string out(s);
		std::ranges::transform(out, out.begin(), [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
		return out;
	}

	auto to_int(std::string_view text, int fallback, int low, int high) -> int
	{
		int v = fallback;
		const auto [end, ec] = std::from_chars(text.data(), text.data() + text.size(), v);
		if (ec != std::errc{} || end != text.data() + text.size()) {
			return fallback;
		}
		return std::clamp(v, low, high);
	}

	auto trim(std::string_view s) -> std::string_view
	{
		const auto b = s.find_first_not_of(" \t\r\n");
		if (b == std::string_view::npos) {
			return {};
		}
		return s.substr(b, s.find_last_not_of(" \t\r\n") - b + 1);
	}

}// namespace

auto read_search_setting(search_settings &s, std::string_view key, std::string value) -> bool
{
	if (key == "search") {
		s.searches.push_back({ .name = std::move(value) });
		return true;
	}
	if (key == "result_columns") {
		s.columns = split_columns(value);
		return true;
	}
	if (key == "result_view") {
		s.table = value == "table";
		return true;
	}
	if (!key.starts_with("search_")) {
		return false;
	}
	if (s.searches.empty()) {
		return true;// a field before any "search": ignored
	}
	saved_search &last = s.searches.back();
	if (key == "search_text") {
		last.text = std::move(value);
	} else if (key == "search_mode") {
		last.mode = to_int(value, 0, 0, 1);
	} else if (key == "search_base") {
		last.base = std::move(value);
	} else if (key == "search_scope") {
		last.scope = to_int(value, 2, 0, 2);
	}
	return true;
}

void write_search_settings(const search_settings &s,
  const std::function<void(std::string_view key, std::string_view value)> &line)
{
	if (!s.columns.empty()) {
		line("result_columns", join_columns(s.columns));
	}
	if (s.table) {
		line("result_view", "table");
	}
	for (const auto &q : s.searches) {
		line("search", q.name);
		line("search_text", q.text);
		line("search_mode", std::to_string(q.mode));
		line("search_base", q.base);
		line("search_scope", std::to_string(q.scope));
	}
}

auto join_columns(std::span<const std::string> columns) -> std::string
{
	std::string out;
	for (const auto &c : columns) {
		if (!out.empty()) {
			out += ',';
		}
		out += c;
	}
	return out;
}

auto split_columns(std::string_view text) -> std::vector<std::string>
{
	std::vector<std::string> out;
	std::vector<std::string> seen;
	while (!text.empty()) {
		const auto comma = text.find(',');
		const auto name = trim(text.substr(0, comma));
		text = comma == std::string_view::npos ? std::string_view() : text.substr(comma + 1);
		if (name.empty() || std::ranges::contains(seen, lower(name))) {
			continue;
		}
		seen.push_back(lower(name));
		out.emplace_back(name);
	}
	return out;
}

auto unique_search_name(std::span<const saved_search> searches, std::string_view wanted, int except) -> std::string
{
	const std::string base(trim(wanted).empty() ? std::string_view("Search") : trim(wanted));
	const auto taken = [&](const std::string &name) {
		for (std::size_t i = 0; i < searches.size(); ++i) {
			if (static_cast<int>(i) != except && lower(searches[i].name) == lower(name)) {
				return true;
			}
		}
		return false;
	};
	std::string name = base;
	for (int n = 2; taken(name); ++n) {
		name = std::format("{} ({})", base, n);
	}
	return name;
}

auto suggested_search_name(std::string_view text) -> std::string
{
	constexpr std::size_t most = 40;
	text = trim(text);
	if (text.size() <= most) {
		return std::string(text);
	}
	std::size_t cut = most;
	while (cut > 0 && (static_cast<unsigned char>(text[cut]) & 0xC0U) == 0x80U) {
		--cut;// not inside a UTF-8 sequence
	}
	return std::string(trim(text.substr(0, cut))) + "…";
}

}// namespace browser
