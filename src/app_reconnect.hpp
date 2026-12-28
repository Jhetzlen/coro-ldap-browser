// reconnector
#pragma once

#include "app_page.hpp"

namespace browser {

class reconnector : public app_page
{
  public:
	explicit reconnector(app &a) : app_page(a) {}
	// A plain ldap:// connection, encrypted in place: StartTLS, else LDAPS on
	// 636 when it uses the default port; a saved connection is updated.
	void upgrade_tls(const std::shared_ptr<tab> &t);
	// The tab's connection was lost: a new session after a backoff delay,
	// again until it works or is refused; then the view reloads.
	void schedule_reconnect(const std::shared_ptr<tab> &t, std::string why);
	void reconnect_tab(const std::shared_ptr<tab> &t);
	// The session pool's reconnection news, to the tab's status line.
	[[nodiscard]] auto notices_for(const std::shared_ptr<tab> &t) -> std::function<void(std::string)>;
};

}// namespace browser
