// Whole files read and written by the app: exports, imports, attribute values.
#pragma once

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <optional>
#include <string>
#include <string_view>
#include <system_error>

namespace browser {

// The file's bytes; none when it cannot be read or is larger than `max_size`.
[[nodiscard]] inline auto read_file(const std::filesystem::path &path, std::uintmax_t max_size)
  -> std::optional<std::string>
{
	std::error_code ec;
	const auto size = std::filesystem::file_size(path, ec);
	if (ec || size > max_size) {
		return std::nullopt;
	}
	std::ifstream in(path, std::ios::binary);
	if (!in) {
		return std::nullopt;
	}
	std::string bytes{ std::istreambuf_iterator<char>(in), {} };
	if (!in.good() && !in.eof()) {
		return std::nullopt;
	}
	return bytes;
}

// Up to the first `n` bytes of the file (fewer when it is shorter or cannot be read).
[[nodiscard]] inline auto read_head(const std::filesystem::path &path, std::size_t n) -> std::string
{
	std::ifstream in(path, std::ios::binary);
	std::string head(n, '\0');
	in.read(head.data(), static_cast<std::streamsize>(head.size()));
	head.resize(static_cast<std::size_t>(in.gcount()));
	return head;
}

// Replaces the file with `bytes`; false when it could not be written.
[[nodiscard]] inline auto write_file(const std::filesystem::path &path, std::string_view bytes) -> bool
{
	std::ofstream out(path, std::ios::binary | std::ios::trunc);
	out.write(bytes.data(), static_cast<std::streamsize>(bytes.size()));
	out.close();
	return static_cast<bool>(out);
}

}// namespace browser
