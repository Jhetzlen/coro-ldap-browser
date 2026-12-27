// What the window looked like when it was closed: its size, the split
// between the tree and the entry, the theme if one was chosen. A key=value
// file beside the saved connections.
#pragma once

#include <filesystem>
#include <optional>

namespace browser {

struct window_settings
{
	// Logical pixels; the size to go back to when maximized.
	std::optional<int> width{};
	std::optional<int> height{};
	std::optional<int> tree_width{};
	bool maximized = false;
	std::optional<bool> dark{};// none: as the system
};

// "window.conf" in the saved connections' directory.
[[nodiscard]] auto window_settings_path(const std::filesystem::path &profiles) -> std::filesystem::path;

// Defaults for a missing file, a missing key or a size out of reason.
[[nodiscard]] auto load_window_settings(const std::filesystem::path &file) -> window_settings;
// Best effort: false when it could not be written.
auto save_window_settings(const std::filesystem::path &file, const window_settings &s) -> bool;

}// namespace browser
