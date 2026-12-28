// A connection kept alive: plain LDAP encrypted in place (StartTLS or LDAPS),
// a lost connection reconnected after a backoff, the pool's notices.

#include "app_reconnect.hpp"
#include "app_connect.hpp"
#include "app_edit.hpp"
#include "app_nav.hpp"
#include <format>
#include <utility>

namespace browser {

namespace {


}// namespace

void reconnector::upgrade_tls(const std::shared_ptr<tab> &t)
{
	const auto &b = ui_->global<Browser>();
	if (t->params.security != transport::plain || b.get_upgrading()) {
		return;
	}
	auto base = t->params;
	base.password = t->password;
	auto start_tls = base;
	start_tls.security = transport::start_tls;
	std::optional<connect_params> ldaps;
	if (base.port.empty() || base.port == "389") {
		ldaps = base;
		ldaps->security = transport::ldaps;
		ldaps->port.clear();
	}
	b.set_upgrading(true);
	set_status(*t, "Encrypting the connection…");
	run(
	  t,
	  [start_tls, ldaps, notice = notices_for(t), log = t->log](
		std::unique_ptr<session> &s) -> task<std::expected<connect_params, std::string>> {
		  auto opened = co_await session::open(start_tls, notice);
		  if (opened) {
			  s = std::make_unique<session>(std::move(*opened));
			  s->record_in(log, identity(start_tls));
			  co_return start_tls;
		  }
		  std::string why = "StartTLS: " + explain(opened.error()).summary;
		  if (ldaps) {
			  auto secure = co_await session::open(*ldaps, notice);
			  if (secure) {
				  s = std::make_unique<session>(std::move(*secure));
				  s->record_in(log, identity(*ldaps));
				  co_return *ldaps;
			  }
			  why += "\nLDAPS (port 636): " + explain(secure.error()).summary;
		  }
		  co_return std::unexpected(why);
	  },
	  [this](const std::shared_ptr<tab> &t, std::expected<connect_params, std::string> used) {
		  const auto &b = ui_->global<Browser>();
		  b.set_upgrading(false);
		  if (!used) {
			  set_status(*t, std::format("Connected as {}", identity(t->params)));
			  set_status(*t, "Could not encrypt the connection: it stays as it was", true, used.error());
			  return;
		  }
		  const std::string how = used->security == transport::start_tls ? "StartTLS" : "LDAPS";
		  t->params = *used;
		  t->params.password.clear();
		  t->error.clear();
		  t->details.clear();
		  // A saved connection stays encrypted next time; a remembered
		  // password follows the new address.
		  bool saved = false;
		  if (const profile *saved_as = app_.nav().saved_profile(*t)) {
			  auto stored = app_.connections().store_profile(t->title, *used, t->title, saved_as->remember_password, {});
			  saved = stored.has_value();
		  }
		  set_status(*t, std::format("Connection encrypted with {}{}", how, saved ? "; the saved connection now uses it" : ""));
		  b.set_toast(slint::SharedString(std::format("Encrypted with {}", how)));
		  app_.refresh_tabs();
	  });
}

void reconnector::schedule_reconnect(const std::shared_ptr<tab> &t, std::string why)
{
	t->reconnecting = true;
	const auto delay = backoff_delay(t->reconnect_attempt);
	const int serial = ++t->reconnect_serial;
	set_status(*t,
	  std::format("Connection lost: reconnecting in {} s (attempt {}) — Refresh tries now",
		delay.count(),
		t->reconnect_attempt + 1),
	  true,
	  std::move(why));
	slint::Timer::single_shot(delay, [this, weak = std::weak_ptr<tab>(t), serial] {
		const auto t = weak.lock();
		if (t && t->reconnecting && t->reconnect_serial == serial && t->pending == 0) {
			reconnect_tab(t);
		}
	});
}

void reconnector::reconnect_tab(const std::shared_ptr<tab> &t)
{
	++t->reconnect_serial;// a scheduled attempt is no longer needed
	auto params = t->params;
	params.password = t->password;
	set_status(*t, "Reconnecting…");
	run(
	  t,
	  [params, notice = notices_for(t), log = t->log](std::unique_ptr<session> &s) -> task<ldap::result<void>> {
		  if (s) {
			  co_return co_await s->ping();// the pool connects again, binds, backs off
		  }
		  auto opened = co_await session::open(params, notice);
		  if (!opened) {
			  co_return std::unexpected(std::move(opened.error()));
		  }
		  s = std::make_unique<session>(std::move(*opened));
		  s->record_in(log, identity(params));
		  co_return ldap::result<void>{};
	  },
	  [this](const std::shared_ptr<tab> &t, ldap::result<void> r) {
		  if (!r) {
			  if (worth_retrying(r.error())) {
				  ++t->reconnect_attempt;
				  auto why = explain(r.error());
				  schedule_reconnect(t, why.summary + (why.details.empty() ? "" : "\n" + why.details));
				  return;
			  }
			  // Refused (credentials, certificate…): no point in retrying.
			  t->reconnecting = false;
			  t->reconnect_attempt = 0;
			  auto why = explain(r.error());
			  set_status(*t, "Could not reconnect: " + why.summary, true, std::move(why.details));
			  return;
		  }
		  t->reconnecting = false;
		  t->reconnect_attempt = 0;
		  t->error.clear();
		  t->details.clear();
		  set_status(*t, std::format("Reconnected as {}", identity(t->params)));
		  if (t->view != 0 || !t->has_current || !app_.editor().holds_entry(*t)) {
			  app_.refresh(t);
		  }
	  });
}

auto reconnector::notices_for(const std::shared_ptr<tab> &t) -> std::function<void(std::string)>
{
	return [this, weak = std::weak_ptr<tab>(t)](std::string text) {
		// On the pool's I/O thread: the status line is the UI thread's.
		(void)slint::invoke_from_event_loop([this, weak, text = std::move(text)] {
			if (const auto t = weak.lock()) {
				set_status(*t, text);
			}
		});
	};
}

}// namespace browser
