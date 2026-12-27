#include "window_settings.hpp"

#include <charconv>
#include <fstream>
#include <string>
#include <string_view>
#include <system_error>

namespace browser {

namespace {

	auto number(std::string_view text, int lowest, int highest) -> std::optional<int>
	{
		int n = 0;
		const auto [end, ec] = std::from_chars(text.data(), text.data() + text.size(), n);
		if (ec != std::errc{} || end != text.data() + text.size() || n < lowest || n > highest) {
			return std::nullopt;
		}
		return n;
	}

}// namespace

auto window_settings_path(const std::filesystem::path &profiles) -> std::filesystem::path
{
	return profiles.parent_path() / "window.conf";
}

auto load_window_settings(const std::filesystem::path &file) -> window_settings
{
	window_settings s;
	std::ifstream in(file);
	std::string line;
	while (std::getline(in, line)) {
		const auto eq = line.find('=');
		if (eq == std::string::npos) {
			continue;
		}
		const auto key = std::string_view(line).substr(0, eq);
		const auto value = std::string_view(line).substr(eq + 1);
		if (key == "width") {
			s.width = number(value, 960, 16384);
		} else if (key == "height") {
			s.height = number(value, 600, 16384);
		} else if (key == "tree_width") {
			s.tree_width = number(value, 240, 4096);
		} else if (key == "maximized") {
			s.maximized = value == "1";
		} else if (key == "theme" && (value == "dark" || value == "light")) {
			s.dark = value == "dark";
		}
	}
	return s;
}

auto save_window_settings(const std::filesystem::path &file, const window_settings &s) -> bool
{
	std::error_code ec;
	std::filesystem::create_directories(file.parent_path(), ec);
	std::ofstream out(file, std::ios::trunc);
	const auto line = [&out](std::string_view key, const std::optional<int> &value) {
		if (value) {
			out << key << '=' << *value << '\n';
		}
	};
	line("width", s.width);
	line("height", s.height);
	line("tree_width", s.tree_width);
	out << "maximized=" << (s.maximized ? 1 : 0) << '\n';
	if (s.dark) {
		out << "theme=" << (*s.dark ? "dark" : "light") << '\n';
	}
	out.flush();
	return static_cast<bool>(out);
}

}// namespace browser
