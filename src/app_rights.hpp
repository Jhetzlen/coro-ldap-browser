// What the bound identity may do on the entry shown.
// Read after the entry; unknown (and today's behaviour) without AD or the control.
#pragma once

#include "app_page.hpp"

namespace browser {

class rights_panel : public app_page
{
  public:
	explicit rights_panel(app &a) : app_page(a) {}
	void load(const std::shared_ptr<tab> &t);
	// The rights read of entry `dn`, shown if still selected.
	void show(const std::shared_ptr<tab> &t, const std::string &dn, ldap::result<entry_rights> read);
	void push(const tab &t);
	// The tab's edit locks what its rights refuse.
	static void attach(tab &t);
	// The new-entry dialog's classes of `kind` below `parent`: the schema's,
	// only those the rights allow as children when known.
	[[nodiscard]] static auto new_entry_classes(const tab &t, const std::string &parent, ldap::object_class_kind kind)
	  -> std::vector<std::string>;
	// Why `action` ("delete", "rename", "move", "create") on `dn` is refused; empty when not known to be.
	[[nodiscard]] static auto why_refused(const tab &t, const std::string &dn, std::string_view action) -> std::string;
	// The new-entry dialog's note when its classes may not be created below its parent.
	void check_new_entry(const tab &t, const std::vector<std::string> &classes);
};

}// namespace browser
