// file_paths
#pragma once

#include "app_page.hpp"

namespace browser {

class file_paths : public app_page
{
  public:
	explicit file_paths(app &a) : app_page(a) {}
	// False when the file exists: the form then asks, and the next call for the
	// same path is the answer.
	[[nodiscard]] auto may_write(const std::string &typed) -> bool;
	void forget_replace();
	// "Browse…" (app_files.cpp): `kind` names the path, see Files in state.slint.
	void connect_callbacks();
	[[nodiscard]] auto picker_serial() noexcept -> int & { return picker_serial_; }

  private:
	[[nodiscard]] auto typed_path(const std::string &kind) const -> std::string;
	void browse(const std::string &kind);
	void path_chosen(const std::string &kind, const std::string &path);

	std::string replace_agreed_{};// the existing file the user agreed to replace
	int picker_serial_ = 0;
	// Last: joined before what its result would touch.
	std::jthread picker_{};
};

}// namespace browser
