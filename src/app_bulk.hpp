// bulk_editor
#pragma once

#include "app_page.hpp"

namespace browser {

class bulk_editor : public app_page
{
  public:
	explicit bulk_editor(app &a) : app_page(a) {}
	void connect_callbacks();

  private:
	void open(const std::shared_ptr<tab> &t);
	void push_choices();
	void suggest_attributes(const tab &t);
	void search_group(const std::shared_ptr<tab> &t);
	// Reads the entries chosen (and the rest of the search if asked), then previews the plan.
	void review(const std::shared_ptr<tab> &t);
	void export_plan();
	// Sends the plan; the dialog's Cancel stops it between requests.
	void apply(const std::shared_ptr<tab> &t);

	struct bulk_dialog;
	// The bulk edit dialog (app_bulk.cpp).
	std::shared_ptr<bulk_dialog> bulk_{};
};

}// namespace browser
