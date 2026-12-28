// Account state and actions (AD, AD LDS, ppolicy), AD passwords.
#pragma once

#include "app_page.hpp"

namespace browser {

class account_panel : public app_page
{
  public:
	explicit account_panel(app &a) : app_page(a) {}
	void connect_callbacks();
	// The selected entry's account state, read when it may be an account.
	void load(const std::shared_ptr<tab> &t);
	// The account read of entry `dn` (none: no account), shown if still selected.
	void show(const std::shared_ptr<tab> &t,
	  const std::string &dn,
	  ldap::result<std::optional<account_read>> read);
	void push(const tab &t);
	void open_password(const tab &t);
	void clear_dialog();

  private:
	void run_change(const std::shared_ptr<tab> &t, account_action action, account_change change);
	// The entry read again after an account change (only its state while edits are pending).
	void refresh(const std::shared_ptr<tab> &t);
	void submit_password(const std::shared_ptr<tab> &t);
	// The saved connection's remembered password replaced with the changed one.
	void update_saved_password(const std::shared_ptr<tab> &t);

	// The password dialog: the identity's changed password, until the user
	// says whether the saved connection keeps it.
	std::string saved_password_{};
};

}// namespace browser
