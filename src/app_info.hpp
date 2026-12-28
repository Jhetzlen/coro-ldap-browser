// The schema and server pages.
#pragma once

#include "app_page.hpp"

namespace browser {

class server_pages : public app_page
{
  public:
	explicit server_pages(app &a) : app_page(a) {}
	void push(const tab &t);
	void connect_callbacks();
	// Loads what the page shown needs; `force`: again.
	void load(const std::shared_ptr<tab> &t, bool force = false);
	void push_server(const tab &t);

  private:
	void push_schema_list(tab &t);
	void push_schema_info(const tab &t);
};

}// namespace browser
