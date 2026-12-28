// The Reports page.
#pragma once

#include "app_page.hpp"

namespace browser {

class reports_page : public app_page
{
  public:
	explicit reports_page(app &a) : app_page(a) {}
	void connect_callbacks();
	void push(const tab &t);
	// What the server is (Active Directory, its schema), read once.
	void read_server_kind(const std::shared_ptr<tab> &t);

  private:
	void start(const std::shared_ptr<tab> &t, int index, const std::string &days);
};

}// namespace browser
