// The Deleted page, Active Directory's deleted objects.
#pragma once

#include "app_page.hpp"

namespace browser {

class recycle_page : public app_page
{
  public:
	explicit recycle_page(app &a) : app_page(a) {}
	void connect_callbacks();
	void push(const tab &t);

  private:
	// Lists them again (a listing running is dropped).
	void load(const std::shared_ptr<tab> &t);
	// The restore dialog for the deleted object `dn`.
	void open_restore(const std::shared_ptr<tab> &t, const std::string &dn);
	void push_restore(const tab &t);
	// Undeletes the dialog's object, then re-adds the memberships chosen.
	void restore(const std::shared_ptr<tab> &t);
};

}// namespace browser
