#include "file_dialog.hpp"

namespace browser {

auto start_of(const std::string &path) -> file_start
{
	if (path.empty()) {
		return {};
	}
	const std::filesystem::path p(path);
	std::error_code ec;
	if (std::filesystem::is_directory(p, ec)) {
		return { .folder = path, .name = {} };
	}
	file_start out{ .folder = {}, .name = p.filename().string() };
	if (const auto parent = p.parent_path(); parent.is_absolute() && std::filesystem::is_directory(parent, ec)) {
		out.folder = parent.string();
	}
	return out;
}

}// namespace browser
