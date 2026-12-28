// The desktop's own window to choose a file: the XDG portal on Linux (GTK's,
// KDE's... whichever the desktop has), the common item dialog on Windows.
#pragma once

#include <cstdint>
#include <expected>
#include <filesystem>
#include <optional>
#include <stop_token>
#include <string>
#include <vector>

namespace browser {

struct file_filter
{
	std::string name{};// "Certificates"
	std::vector<std::string> extensions{};// "pem", without the dot
};

struct file_request
{
	bool save = false;// a file to write: the window asks before one is replaced
	std::string title{};
	std::string start{};// the path typed so far: where the window opens, and the name proposed
	std::vector<file_filter> filters{};// "All files" is added
	std::uintptr_t owner = 0;// Windows: the HWND it belongs to
};

struct file_start
{
	std::string folder{};// one that exists, or empty
	std::string name{};
};

// Where to open for a path as typed, perhaps halfway.
[[nodiscard]] auto start_of(const std::string &path) -> file_start;

// Blocks until the user chose: call it on a thread of its own. The path; none
// when cancelled or stopped; or why there is no such window here.
[[nodiscard]] auto choose_file(const file_request &request, const std::stop_token &stop)
  -> std::expected<std::optional<std::string>, std::string>;

}// namespace browser
