// The compare page.
#pragma once

#include "app_page.hpp"

namespace browser {

class compare_page : public app_page
{
  public:
	explicit compare_page(app &a) : app_page(a) {}
	void connect_callbacks();
	void stash(tab &t);
	// The bases from the entry selected, the first time.
	void init(tab &t);
	void start(const std::shared_ptr<tab> &t);
	// Compares waiting on `closed` stop with a note.
	void connection_closed(const std::shared_ptr<tab> &closed);
	void push(const tab &t);

  private:
	void default_side(tab &t);
	void stop(tab &t, std::string error = {});
	void fetch(const std::shared_ptr<tab> &owner,
	  const std::shared_ptr<tab> &source,
	  compare_side side,
	  std::optional<page_token> from);
	void open_compared(const std::shared_ptr<tab> &t, compare_side side);
	void push_rows(const tab &t);
	void push_detail(const tab &t);
};

}// namespace browser
