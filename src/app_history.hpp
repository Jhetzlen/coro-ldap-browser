// The History page, the changes made and their undo.
#pragma once

#include "app_page.hpp"

namespace browser {

class history_page : public app_page
{
  public:
	explicit history_page(app &a) : app_page(a) {}
	void connect_callbacks();
	// The history of the server `p` connects to, shared by its tabs.
	[[nodiscard]] auto log_for(const connect_params &p) -> std::shared_ptr<change_log>;
	void push(const tab &t);

  private:
	// The change selected, or the newest one that can be undone.
	void undo(const std::shared_ptr<tab> &t, bool last);

	std::map<std::filesystem::path, std::shared_ptr<change_log>> histories_;
};

}// namespace browser
