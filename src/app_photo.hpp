// The entry's photo (thumbnailPhoto / jpegPhoto), set or removed in edit mode.
#pragma once

#include "app_page.hpp"

namespace browser {

class photo_editor : public app_page
{
  public:
	explicit photo_editor(app &a) : app_page(a) {}
	void connect_callbacks();
	// The card's avatar from the pending edits, and the photo actions offered.
	void push(const tab &t);

  private:
	void pick(const std::shared_ptr<tab> &t);
	void use(const std::shared_ptr<tab> &t);

	// The photo dialog's attribute; the last pending photo shown, decoded once.
	std::string photo_attribute_{};
	std::string photo_shown_bytes_{};
	slint::Image photo_shown_{};
};

}// namespace browser
