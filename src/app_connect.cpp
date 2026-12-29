// The connect form, the saved connections (profiles) and the sidebar: what
// is filled in, saved, opened and closed; the certificate pickers.
#include "app_connect.hpp"
#include "app_files.hpp"
#include "app_history.hpp"
#include "app_info.hpp"
#include "app_reconnect.hpp"
#include "values.hpp"

#include <algorithm>
#include <format>
#include <utility>

namespace browser {

namespace {

	using detail::assign;
	using detail::page_browse;
	using detail::page_form;
	using detail::page_welcome;
	using detail::to_string;

#ifdef _WIN32
	constexpr bool on_windows = true;
#else
	constexpr bool on_windows = false;
#endif

	// What connecting read, for the tab.
	struct opened_session
	{
		std::vector<std::string> roots{};
		std::shared_ptr<const directory_schema> schema{};
		server_kind server = server_kind::unknown;
		bool password_modify = false;
		bool live_changes = true;
		std::optional<server_info> info{};// vendor and version, for the header's badge
	};

	auto auth_label(auth_method a) -> std::string_view
	{
		switch (a) {
		case auth_method::anonymous:
			return "Anonymous";
		case auth_method::simple:
			return "Password";
		case auth_method::external:
			return "Certificate";
		case auth_method::scram:
			return "SCRAM";
		case auth_method::ntlm:
			return "NTLM";
		case auth_method::gssapi:
			return sso_label;
		}
		return {};
	}

	// The dropdowns' key for "from a file"; "" is the default (or none).
	constexpr std::string_view file_key = "file:";

}// namespace

void connection_manager::connect_callbacks()
{
	const auto &b = ui_->global<Browser>();
	b.set_windows(on_windows);
	push_profiles();

	b.on_disconnect_requested([this](int i) { app_.close_tab(static_cast<std::size_t>(i), true); });
	b.on_welcome_requested([this] { show_welcome(); });
	b.on_sidebar_selected([this](int row) { sidebar_selected(row); });
	b.on_sidebar_activated([this](int row) { sidebar_activated(row); });
	b.on_profile_saved([this] { save_form_profile(); });
	b.on_profile_delete_confirmed([this] { delete_form_profile(); });
	b.set_ca_choices(ca_choices_);
	b.set_cert_choices(cert_choices_);
	b.on_is_pkcs12([](const slint::SharedString &file) { return is_pkcs12(std::filesystem::path(to_string(file))); });
	b.on_ca_picked([this](const slint::SharedString &key) {
		const auto &b = ui_->global<Browser>();
		b.set_form_ca_key(key);
		if (std::string_view(key) != file_key) {
			b.set_form_ca_file("");
		}
		push_certificate_choices();
	});
	b.on_cert_picked([this](const slint::SharedString &key) {
		const auto &b = ui_->global<Browser>();
		b.set_form_cert_key(key);
		if (std::string_view(key) != file_key) {
			b.set_form_cert_file("");
			b.set_form_key_file("");
			b.set_form_cert_password("");
		}
		b.set_form_errors({});
		push_certificate_choices();
	});
	b.on_sidebar_closed([this](int row) { sidebar_closed(row); });
	b.on_new_connection([this] { new_connection(); });
	b.on_form_submit([this] { submit(); });
	b.on_form_test([this] { test_form(); });
	b.on_form_host_edited([this] {
		host_edited();
		forget_mechanisms();
	});
	b.on_form_server_changed([this] { forget_mechanisms(); });
	b.on_form_auth_detect([this] { detect_mechanisms(); });
	b.on_form_auth_all_toggled([this] {
		const auto &b = ui_->global<Browser>();
		b.set_form_auth_all(!b.get_form_auth_all());
		push_auth_choices();
	});
	b.on_form_auth_picked([this](int index) {
		if (index >= 0 && static_cast<std::size_t>(index) < form_auths_.size()) {
			ui_->global<Browser>().set_form_auth(form_auths_[static_cast<std::size_t>(index)]);
			push_auth_choices();
		}
	});
	b.on_form_cancel([this] { cancel_form(); });
	b.on_profile_opened([this](int i) { open_profile(i); });
}

auto connection_manager::read_form() const -> connect_params
{
	const auto &b = ui_->global<Browser>();
	const std::string ca_key = to_string(b.get_form_ca_key());
	const std::string cert_key = to_string(b.get_form_cert_key());
	return {
		.security = static_cast<transport>(std::clamp(b.get_form_security(), 0, 3)),
		.host = to_string(b.get_form_host()),
		.port = to_string(b.get_form_port()),
		.auth = static_cast<auth_method>(std::clamp(b.get_form_auth(), 0, static_cast<int>(auth_method::gssapi))),
		.bind_dn = to_string(b.get_form_bind_dn()),
		.username = to_string(b.get_form_username()),
		.authz_id = to_string(b.get_form_authz_id()),
		.password = to_string(b.get_form_password()),
		.channel_binding = b.get_form_ntlm_binding() == 1 ? ntlm_binding::none : ntlm_binding::automatic,
		.allow_cleartext_passwords = b.get_form_allow_cleartext(),
		.verify_certificate = b.get_form_verify(),
		.ca_file = ca_key == file_key ? to_string(b.get_form_ca_file()) : std::string(),
		.ca_store = ca_key == file_key ? std::string() : ca_key,
		.cert_file = cert_key == file_key ? to_string(b.get_form_cert_file()) : std::string(),
		.key_file = cert_key == file_key ? to_string(b.get_form_key_file()) : std::string(),
		.cert_password = cert_key == file_key ? to_string(b.get_form_cert_password()) : std::string(),
		.cert_store = cert_key == file_key ? std::string() : cert_key,
		.base_dn = to_string(b.get_form_base_dn()),
		.mechanisms = form_mechanisms_,
	};
}

// The sign-in methods to choose from: those the server takes, once it said
// so, or all of them on demand; the one chosen always.
void connection_manager::push_auth_choices()
{
	const auto &b = ui_->global<Browser>();
	const int chosen = b.get_form_auth();
	const bool all = b.get_form_auth_all();
	std::vector<slint::SharedString> names;
	form_auths_.clear();
	bool hidden = false;
	for (int i = 0; i <= static_cast<int>(auth_method::gssapi); ++i) {
		const auto method = static_cast<auth_method>(i);
		if (method == auth_method::gssapi && !gssapi_available()) {
			continue;
		}
		if (!auth_offered(method, form_mechanisms_)) {
			hidden = true;
			if (!all && i != chosen) {
				continue;
			}
		}
		form_auths_.push_back(i);
		names.emplace_back(auth_label(method));
	}
	const auto at = std::ranges::find(form_auths_, chosen);
	b.set_form_auth_names(std::make_shared<slint::VectorModel<slint::SharedString>>(std::move(names)));
	b.set_form_auth_index(at == form_auths_.end() ? 0 : static_cast<int>(at - form_auths_.begin()));
	b.set_form_auth_known(!form_mechanisms_.empty());
	b.set_form_auth_hidden(hidden);
	b.set_form_auth_refused(!auth_offered(static_cast<auth_method>(chosen), form_mechanisms_));
}

// Another server: what the last one said no longer holds.
void connection_manager::forget_mechanisms()
{
	form_mechanisms_.clear();
	const auto &b = ui_->global<Browser>();
	b.set_form_auth_all(false);
	b.set_form_auth_note("");
	push_auth_choices();
}

void connection_manager::learn_mechanisms(std::vector<std::string> mechanisms)
{
	const auto &b = ui_->global<Browser>();
	form_mechanisms_ = std::move(mechanisms);
	b.set_form_auth_all(false);
	b.set_form_auth_note(form_mechanisms_.empty() ? "This server does not say which methods it takes: all are shown." : "");
	push_auth_choices();
}

// Asks the server, before any sign-in, which methods it takes.
void connection_manager::detect_mechanisms()
{
	const auto &b = ui_->global<Browser>();
	if (connecting_) {
		return;
	}
	const auto p = read_form();
	// Only where the server is matters here.
	const auto errors = validate(p);
	b.set_form_errors({ .host = slint::SharedString(errors.host), .port = slint::SharedString(errors.port) });
	b.set_form_details("");
	b.set_form_message("");
	b.set_form_auth_note("");
	if (!errors.host.empty() || !errors.port.empty()) {
		b.set_form_auth_note("Enter the server's address first.");
		return;
	}
	auto t = std::make_shared<tab>();
	t->title = connection_title(p, {});
	connecting_ = t;
	b.set_form_busy(true);
	run(
	  t,
	  [p](std::unique_ptr<session> &) { return published_mechanisms(p); },
	  [this](const std::shared_ptr<tab> &t, ldap::result<std::vector<std::string>> found) {
		  const auto &b = ui_->global<Browser>();
		  connecting_.reset();
		  b.set_form_busy(false);
		  app_.retire(t);
		  if (!found) {
			  b.set_form_auth_note(slint::SharedString(std::format("Could not ask the server: {}", explain(found.error()).summary)));
			  return;
		  }
		  learn_mechanisms(std::move(*found));
	  });
}

void connection_manager::fill_form(const connect_params &p, std::string_view name)
{
	const auto &b = ui_->global<Browser>();
	++app_.files().picker_serial();// a file chosen for the last connection is not this one's
	b.set_form_name(slint::SharedString(name));
	b.set_form_auth_all(false);
	b.set_form_auth_note("");
	form_mechanisms_ = p.mechanisms;
	b.set_form_test_note("");
	b.set_form_roots(std::make_shared<slint::VectorModel<slint::SharedString>>());
	b.set_form_security(static_cast<int>(p.security));
	b.set_form_host(slint::SharedString(p.host));
	b.set_form_port(slint::SharedString(p.port));
	b.set_form_auth(static_cast<int>(p.auth));
	push_auth_choices();
	b.set_form_bind_dn(slint::SharedString(p.bind_dn));
	b.set_form_username(slint::SharedString(p.username));
	b.set_form_authz_id(slint::SharedString(p.authz_id));
	b.set_form_password(slint::SharedString(p.password));
	b.set_form_ntlm_binding(static_cast<int>(p.channel_binding));
	b.set_form_allow_cleartext(p.allow_cleartext_passwords);
	b.set_form_verify(p.verify_certificate);
	b.set_form_ca_file(slint::SharedString(p.ca_file));
	b.set_form_cert_file(slint::SharedString(p.cert_file));
	b.set_form_key_file(slint::SharedString(p.key_file));
	b.set_form_cert_password(slint::SharedString(p.cert_password));
	b.set_form_ca_key(slint::SharedString(
	  !p.ca_store.empty() ? p.ca_store : !p.ca_file.empty() ? std::string(file_key) : std::string()));
	b.set_form_cert_key(slint::SharedString(
	  !p.cert_store.empty() ? p.cert_store : !p.cert_file.empty() ? std::string(file_key) : std::string()));
	push_certificate_choices();
	b.set_form_base_dn(slint::SharedString(p.base_dn));
	b.set_form_errors({});
	b.set_form_message("");
	b.set_form_details("");
}

void connection_manager::reset_form()
{
	++form_generation_;
	// What most servers want: encrypted, with a name and a password.
	fill_form({ .security = transport::ldaps, .auth = auth_method::simple }, {});
	const auto &b = ui_->global<Browser>();
	b.set_profile_index(-1);
	b.set_form_save(true);
	b.set_form_remember_password(false);
}

void connection_manager::show_welcome()
{
	if (const auto a = active()) {
		app_.stash(*a);
	}
	const auto &b = ui_->global<Browser>();
	b.set_welcome_message("");
	b.set_welcome_details("");
	app_.set_page(app_.profiles().empty() ? page_form : page_welcome);
}

void connection_manager::new_connection()
{
	if (const auto a = active()) {
		app_.stash(*a);
	}
	if (!connecting_) {
		reset_form();
	}
	app_.set_page(page_form);
	app_.refresh_tabs();
}

void connection_manager::cancel_form()
{
	const auto &b = ui_->global<Browser>();
	if (connecting_) {
		app_.retire(connecting_);
		connecting_.reset();
		reconnecting_ = false;
		b.set_form_busy(false);
		b.set_form_message("");
		app_.refresh_tabs();
		return;
	}
	if (const auto a = active()) {
		app_.show(*a);
		return;
	}
	b.set_welcome_message("");
	b.set_welcome_details("");
	app_.set_page(page_welcome);
}

void connection_manager::host_edited()
{
	auto p = read_form();
	if (!apply_url(p, p.host)) {
		return;
	}
	const auto &b = ui_->global<Browser>();
	b.set_form_security(static_cast<int>(p.security));
	b.set_form_host(slint::SharedString(p.host));
	b.set_form_port(slint::SharedString(p.port));
	b.set_form_base_dn(slint::SharedString(p.base_dn));
}

auto connection_manager::check_form(const connect_params &p) -> bool
{
	const auto &b = ui_->global<Browser>();
	const auto errors = validate(p);
	b.set_form_errors({
	  .auth = slint::SharedString(errors.auth),
	  .base_dn = slint::SharedString(errors.base_dn),
	  .bind_dn = slint::SharedString(errors.bind_dn),
	  .host = slint::SharedString(errors.host),
	  .password = slint::SharedString(errors.password),
	  .port = slint::SharedString(errors.port),
	  .tls = slint::SharedString(errors.tls),
	  .username = slint::SharedString(errors.username),
	});
	b.set_form_details("");
	b.set_form_test_note("");
	b.set_form_message(errors.ok() ? "" : "Please fix the fields marked above.");
	return errors.ok();
}

// Signs in as Connect would, says what came of it and lists the server's
// base DNs; nothing is opened or saved.
void connection_manager::test_form()
{
	const auto &b = ui_->global<Browser>();
	if (connecting_) {
		return;
	}
	const auto p = read_form();
	if (!check_form(p)) {
		return;
	}
	auto t = std::make_shared<tab>();
	t->title = connection_title(p, {});
	connecting_ = t;
	b.set_form_busy(true);
	run(
	  t,
	  [p, notice = app_.reconnection().notices_for(t)](std::unique_ptr<session> &s) -> task<ldap::result<opened_session>> {
		  auto anywhere = p;
		  anywhere.base_dn.clear();// every base DN the server names
		  auto opened = co_await session::open(anywhere, notice);
		  if (!opened) {
			  co_return std::unexpected(std::move(opened.error()));
		  }
		  s = std::make_unique<session>(std::move(*opened));
		  co_return opened_session{ .roots = s->roots(), .server = s->kind(), .info = s->opened_server_info() };
	  },
	  [this, p](const std::shared_ptr<tab> &t, ldap::result<opened_session> opened) {
		  const auto &b = ui_->global<Browser>();
		  connecting_.reset();
		  b.set_form_busy(false);
		  app_.retire(t);
		  if (!opened) {
			  const auto why = explain(opened.error());
			  b.set_form_message(slint::SharedString(why.summary));
			  b.set_form_details(slint::SharedString(why.details));
			  return;
		  }
		  const auto kind = server_kind_name(opened->server);
		  std::string note = std::format("It works: signed in to {}{} as {}.",
			t->title,
			kind.empty() ? std::string() : std::format(" ({})", kind),
			identity(p));
		  if (!p.base_dn.empty() && !opened->roots.empty()
			  && std::ranges::none_of(opened->roots, [&p](const std::string &r) { return dn_within(p.base_dn, r); })) {
			  note += " But the base DN is in none of those this server holds.";
		  }
		  auto roots = std::make_shared<slint::VectorModel<slint::SharedString>>();
		  for (const auto &r : opened->roots) {
			  roots->push_back(slint::SharedString(r));
		  }
		  if (opened->info && !opened->info->sasl_mechanisms.empty()) {
			  learn_mechanisms(opened->info->sasl_mechanisms);
		  }
		  b.set_form_test_note(slint::SharedString(note));
		  b.set_form_roots(roots);
	  });
}

void connection_manager::submit()
{
	const auto &b = ui_->global<Browser>();
	if (connecting_) {
		return;
	}
	auto p = read_form();
	if (!check_form(p)) {
		return;
	}
	std::string name = to_string(b.get_form_name());
	const bool save = b.get_form_save();
	const int index = b.get_profile_index();
	const std::string previous =
	  index >= 0 && static_cast<std::size_t>(index) < app_.profiles().size() ? app_.profiles()[static_cast<std::size_t>(index)].name : std::string();
	const bool remember = save && b.get_form_remember_password() && needs_password(p.auth);

	if (previous.empty()) {
		// A new connection never takes a saved one's place, whose settings,
		// password and bookmarks would be lost; the same one again is that one.
		name = free_name(app_.profiles(), connection_title(p, name), p);
	}

	auto t = std::make_shared<tab>();
	t->title = connection_title(p, name);
	t->params = p;
	t->password = p.password;
	t->params.password.clear();
	t->log = app_.history().log_for(p);
	connecting_ = t;
	b.set_form_busy(true);
	app_.refresh_tabs();
	run(
	  t,
	  [p, notice = app_.reconnection().notices_for(t), log = t->log](std::unique_ptr<session> &s)
		-> task<ldap::result<opened_session>> {
		  auto opened = co_await session::open(p, notice);
		  if (!opened) {
			  co_return std::unexpected(std::move(opened.error()));
		  }
		  s = std::make_unique<session>(std::move(*opened));
		  s->record_in(log, identity(p));
		  (void)log->problem();// read here: the file may be long
		  // The header's badge from the root DSE open() read; cn=Monitor
		  // after, beside the tree's first level (connected()).
		  co_return opened_session{ .roots = s->roots(),
			  .schema = s->schema(),
			  .server = s->kind(),
			  .password_modify = s->password_modify(),
			  .live_changes = s->live_changes(),
			  .info = s->opened_server_info() };
	  },
	  [this, p, name, save, remember, previous](const std::shared_ptr<tab> &t,
		ldap::result<opened_session> roots) mutable {
		  const auto &b = ui_->global<Browser>();
		  connecting_.reset();
		  const bool from_sidebar = std::exchange(reconnecting_, false);
		  b.set_form_busy(false);
		  if (!roots) {
			  const auto why = explain(roots.error());
			  b.set_form_message(slint::SharedString(why.summary));
			  b.set_form_details(slint::SharedString(why.details));
			  app_.retire(t);
			  app_.refresh_tabs();
			  if (!from_sidebar && ui_->global<Browser>().get_page() != page_form) {
				  b.set_toast(slint::SharedString(std::format("Could not connect to {}: {}", t->title, why.summary)));
			  }
			  if (from_sidebar) {
				  // The form, filled in, says why; Connect tries again.
				  if (const auto a = active()) {
					  app_.stash(*a);
				  }
				  app_.set_page(page_form);
			  }
			  return;
		  }
		  t->schema = roots->schema;
		  t->server_type = roots->server;
		  t->password_modify = roots->password_modify;
		  t->live.available = roots->live_changes;
		  // A list already kept is brought up to date.
		  if (!p.mechanisms.empty() && roots->info && !roots->info->sasl_mechanisms.empty()) {
			  p.mechanisms = roots->info->sasl_mechanisms;
		  }
		  t->server = std::move(roots->info);
		  connected(t, roots->roots);
		  if (save) {
			  save_profile(t, previous, p, name.empty() ? t->title : name, remember);
		  }
	  });
}

void connection_manager::connected(const std::shared_ptr<tab> &t, const std::vector<std::string> &roots)
{
	t->roots = roots;
	t->live.base = roots.empty() ? std::string() : roots.front();
	t->tree.reset(roots);
	app_.push_tree(*t);
	app_.add_tab(t);
	const auto &b = ui_->global<Browser>();
	if (std::string_view(b.get_dialog()).empty()) {
		app_.activate(app_.tabs().size() - 1);
	} else {
		// The open dialog acts on the connection shown.
		b.set_toast(slint::SharedString(std::format("Connected to {}", t->title)));
	}
	set_status(*t, std::format("Connected as {}", identity(t->params)));
	if (roots.size() == 1) {
		app_.toggle(t, roots.front());
	}
	// The server page's monitor counters, read alongside the first level.
	t->server_loading = true;
	run(
	  t,
	  [](std::unique_ptr<session> &s) { return s->read_server_info(true); },
	  [this](const std::shared_ptr<tab> &t, ldap::result<server_info> info) {
		  t->server_loading = false;
		  if (info) {
			  t->server = std::move(*info);
		  }
		  app_.pages().push_server(*t);
	  },
	  { .read = true });
}

void connection_manager::push_profiles()
{
	std::vector<ProfileCard> cards;
	for (const auto &p : app_.profiles()) {
		cards.push_back({
		  .auth = slint::SharedString(auth_label(p.params.auth)),
		  .initials = slint::SharedString(initials(p.name)),
		  .name = slint::SharedString(p.name),
		  .server = slint::SharedString(server_url(p.params)),
		  .slot = avatar_slot(p.name),
		});
	}
	assign(*profile_model_, std::move(cards));
	app_.refresh_tabs();
}

void connection_manager::open_profile(int index)
{
	if (const auto a = active()) {
		app_.stash(*a);
	}
	select_profile(index);
	app_.set_page(page_form);
}

void connection_manager::select_profile(int index)
{
	if (index < 0 || static_cast<std::size_t>(index) >= app_.profiles().size()) {
		return;
	}
	const profile &p = app_.profiles()[static_cast<std::size_t>(index)];
	const int generation = fill_saved_form(index, p.params);
	if (!p.remember_password) {
		return;
	}
	app_.run_secret([id = secret_for(p.params)](secret_store &s) { return s.load(id); },
	  [this, generation](std::expected<std::optional<std::string>, std::string> password) {
		  if (generation != form_generation_) {
			  return;
		  }
		  const auto &b = ui_->global<Browser>();
		  if (!password) {
			  b.set_form_message(
				slint::SharedString(std::format("The saved password is not available: {}", password.error())));
		  } else if (*password) {
			  b.set_form_password(slint::SharedString(**password));
		  }
	  });
}

auto connection_manager::fill_saved_form(int index, const connect_params &params) -> int
{
	const profile &p = app_.profiles()[static_cast<std::size_t>(index)];
	fill_form(params, p.name);
	const auto &b = ui_->global<Browser>();
	b.set_profile_index(index);
	b.set_form_save(true);
	b.set_form_remember_password(p.remember_password);
	return ++form_generation_;
}

void connection_manager::delete_profile(int index)
{
	if (index < 0 || static_cast<std::size_t>(index) >= app_.profiles().size()) {
		return;
	}
	const profile gone = app_.profiles()[static_cast<std::size_t>(index)];
	app_.profiles().erase(app_.profiles().begin() + index);
	const auto &b = ui_->global<Browser>();
	if (auto saved = app_.save_profiles(); !saved) {
		b.set_form_message(slint::SharedString(saved.error()));
	}
	if (b.get_profile_index() == index) {
		b.set_profile_index(-1);
	} else if (b.get_profile_index() > index) {
		b.set_profile_index(b.get_profile_index() - 1);
	}
	push_profiles();
	if (gone.remember_password) {
		app_.run_secret([id = secret_for(gone.params)](secret_store &s) { return s.erase(id); },
		  [this, name = gone.name](const std::expected<void, std::string> &erased) {
			  if (!erased) {
				  report(std::format("\"{}\" was deleted, but its password could not be removed from the system's secret store", name), erased.error());
			  }
		  });
	}
}

auto connection_manager::describe(const secret_errors &e, std::string_view not_stored) -> std::string
{
	constexpr std::string_view kept = "could not be removed from the system's secret store";
	if (!e.erase) {
		return std::string(not_stored);
	}
	return e.store ? std::format("{}, and the old one {}", not_stored, kept) : std::format("the old password {}", kept);
}

auto connection_manager::details(const secret_errors &e) -> std::string
{
	if (e.store && e.erase && *e.store != *e.erase) {
		return std::format("New password: {}\nOld password: {}", *e.store, *e.erase);
	}
	return e.store ? *e.store : e.erase.value_or("");
}

void connection_manager::report(const std::string &text, const std::string &details)
{
	const auto &b = ui_->global<Browser>();
	const int page = b.get_page();
	if (const auto a = active(); a && page == page_browse) {
		set_status(*a, text, true, details);
	} else if (page == page_form) {
		b.set_form_message(slint::SharedString(text));
		b.set_form_details(slint::SharedString(details));
	} else {
		b.set_welcome_message(slint::SharedString(text));
		b.set_welcome_details(slint::SharedString(details));
	}
}

void connection_manager::save_profile(
  const std::shared_ptr<tab> &t, const std::string &previous, const connect_params &p, const std::string &name, bool remember)
{
	auto stored = write_profile(previous, p, name, remember, [this, name, weak = std::weak_ptr<tab>(t)](const secret_errors &e) {
		const std::string what = describe(e, "the password was not saved");
		if (const auto t = weak.lock()) {
			set_status(*t, std::format("Connected; {}", what), true, details(e));
		} else {
			report(std::format("\"{}\": {}", name, what), details(e));
		}
	});
	if (!stored) {
		set_status(*t, std::format("Connected, but the connection was not saved: {}", stored.error()), true);
	}
}

auto connection_manager::store_profile(const std::string &previous,
  const connect_params &p,
  const std::string &name,
  bool remember,
  std::function<void(std::string)> secret_failed) -> std::expected<void, std::string>
{
	return write_profile(previous, p, name, remember, [this, name, secret_failed = std::move(secret_failed)](const secret_errors &e) {
		if (e.store && secret_failed) {
			secret_failed(details(e));
		} else {
			report(std::format("\"{}\": {}", name, describe(e, "the password was not saved")), details(e));
		}
	});
}

auto connection_manager::write_profile(const std::string &previous,
  const connect_params &p,
  const std::string &name,
  bool remember,
  std::function<void(const secret_errors &)> failed) -> std::expected<void, std::string>
{
	auto slot = previous.empty() ? app_.profiles().end() : std::ranges::find(app_.profiles(), previous, &profile::name);
	const auto clash = std::ranges::find(app_.profiles(), name, &profile::name);
	if (slot == app_.profiles().end()) {
		slot = clash;
	} else if (clash != app_.profiles().end() && clash != slot) {
		return std::unexpected(std::format("Another saved connection is already named \"{}\"", name));
	}
	profile saved{ .name = name, .params = p, .remember_password = remember };
	if (slot != app_.profiles().end()) {
		// its bookmarks, saved searches and columns stay
		saved.bookmarks = slot->bookmarks;
		saved.search = slot->search;
	}
	saved.params.password.clear();
	saved.params.cert_password.clear();
	const auto id = secret_for(p);
	// Remembered but not typed again: the stored password stays, if it is
	// still this server's and identity's.
	const bool store = remember && !p.password.empty();
	std::optional<secret_id> stale;
	if (slot != app_.profiles().end() && slot->remember_password) {
		const auto old = secret_for(slot->params);
		if (!remember || old != id) {
			stale = old;
		}
	}
	const auto before = app_.profiles();
	if (slot != app_.profiles().end()) {
		*slot = std::move(saved);
	} else {
		app_.profiles().push_back(std::move(saved));
	}
	if (auto written = app_.save_profiles(); !written) {
		app_.profiles() = before;
		return std::unexpected(written.error());
	}
	push_profiles();
	if (!store && !stale) {
		return {};
	}
	app_.run_secret(
	  [id, password = p.password, store, stale](secret_store &s) {
		  secret_errors errors;
		  if (stale) {
			  if (auto erased = s.erase(*stale); !erased) {
				  errors.erase = std::move(erased.error());
			  }
		  }
		  if (store) {
			  if (auto stored = s.store(id, password); !stored) {
				  errors.store = std::move(stored.error());
			  }
		  }
		  return errors;
	  },
	  [failed = std::move(failed)](const secret_errors &e) {
		  if (e.store || e.erase) {
			  failed(e);
		  }
	  });
	return {};
}

void connection_manager::save_form_profile()
{
	const auto &b = ui_->global<Browser>();
	const int index = b.get_profile_index();
	if (connecting_ || index < 0 || static_cast<std::size_t>(index) >= app_.profiles().size()) {
		return;
	}
	const auto p = read_form();
	auto errors = validate(p);
	errors.password.clear();// saved without it, asked when connecting
	b.set_form_errors({
	  .auth = slint::SharedString(errors.auth),
	  .base_dn = slint::SharedString(errors.base_dn),
	  .bind_dn = slint::SharedString(errors.bind_dn),
	  .host = slint::SharedString(errors.host),
	  .password = "",
	  .port = slint::SharedString(errors.port),
	  .tls = slint::SharedString(errors.tls),
	  .username = slint::SharedString(errors.username),
	});
	b.set_form_details("");
	if (!errors.ok()) {
		b.set_form_message("Please fix the fields marked above.");
		return;
	}
	const std::string typed = to_string(b.get_form_name());
	const std::string name = typed.empty() ? connection_title(p, "") : typed;
	const bool remember = b.get_form_remember_password() && needs_password(p.auth);
	const std::string previous = app_.profiles()[static_cast<std::size_t>(index)].name;
	auto stored = write_profile(previous, p, name, remember, [this, name](const secret_errors &e) {
		report(std::format("\"{}\" was saved, but {}", name, describe(e, "the password was not")), details(e));
	});
	if (!stored) {
		b.set_form_message(slint::SharedString(stored.error()));
		return;
	}
	const auto at = std::ranges::find(app_.profiles(), name, &profile::name);
	b.set_profile_index(static_cast<int>(at - app_.profiles().begin()));
	b.set_form_name(slint::SharedString(name));
	b.set_form_message("");
	b.set_toast(slint::SharedString(std::format("\"{}\" saved", name)));
}

void connection_manager::delete_form_profile()
{
	const auto &b = ui_->global<Browser>();
	const int index = b.get_profile_index();
	if (connecting_ || index < 0 || static_cast<std::size_t>(index) >= app_.profiles().size()) {
		return;
	}
	const std::string name = app_.profiles()[static_cast<std::size_t>(index)].name;
	delete_profile(index);
	reset_form();
	b.set_toast(slint::SharedString(std::format("\"{}\" deleted", name)));
	if (const auto a = active()) {
		app_.show(*a);
	} else {
		show_welcome();
	}
}

void connection_manager::sidebar_selected(int row)
{
	if (row < 0 || static_cast<std::size_t>(row) >= sidebar_model_->row_count()) {
		return;
	}
	const auto info = *sidebar_model_->row_data(static_cast<std::size_t>(row));
	if (info.tab >= 0) {
		app_.activate(static_cast<std::size_t>(info.tab));
	} else if (info.offline && !info.busy && !connecting_) {
		open_profile(info.profile);// its settings, to change, save, delete or connect
	}
}

void connection_manager::sidebar_activated(int row)
{
	if (row < 0 || static_cast<std::size_t>(row) >= sidebar_model_->row_count()) {
		return;
	}
	const auto info = *sidebar_model_->row_data(static_cast<std::size_t>(row));
	if (info.offline && !info.busy) {
		reconnect(info.profile);
	}
}

void connection_manager::sidebar_closed(int row)
{
	if (row < 0 || static_cast<std::size_t>(row) >= sidebar_model_->row_count()) {
		return;
	}
	const auto info = *sidebar_model_->row_data(static_cast<std::size_t>(row));
	if (info.tab >= 0) {
		app_.close_tab(static_cast<std::size_t>(info.tab));
	}
}

void connection_manager::reconnect(int index)
{
	if (connecting_ || index < 0 || static_cast<std::size_t>(index) >= app_.profiles().size()) {
		return;
	}
	const profile &p = app_.profiles()[static_cast<std::size_t>(index)];
	if (!needs_password(p.params.auth)) {
		connect_saved(index, {});
		return;
	}
	if (!p.remember_password) {
		open_profile(index);// the password is asked
		return;
	}
	const int generation = ++form_generation_;
	app_.run_secret([id = secret_for(p.params)](secret_store &s) { return s.load(id); },
	  [this, index, generation](std::expected<std::optional<std::string>, std::string> password) {
		  if (generation != form_generation_ || connecting_) {
			  return;
		  }
		  if (!password || !*password) {
			  open_profile(index);
			  if (!password) {
				  ui_->global<Browser>().set_form_message(
					slint::SharedString(std::format("The saved password is not available: {}", password.error())));
			  }
			  return;
		  }
		  connect_saved(index, std::move(**password));
	  });
}

void connection_manager::connect_saved(int index, std::string password)
{
	if (index < 0 || static_cast<std::size_t>(index) >= app_.profiles().size()) {
		return;
	}
	auto params = app_.profiles()[static_cast<std::size_t>(index)].params;
	params.password = std::move(password);
	(void)fill_saved_form(index, params);
	reconnecting_ = true;
	submit();
	if (!connecting_) {
		// The saved fields did not validate: the form shows what to fix.
		reconnecting_ = false;
		if (const auto a = active()) {
			app_.stash(*a);
		}
		app_.set_page(page_form);
	}
}

void connection_manager::load_certificates()
{
	app_.run_secret([](secret_store & /*unused*/) { return std::pair{ trust_stores(), client_certificates() }; },
	  [this](std::pair<std::vector<trust_store>, std::vector<client_certificate>> found) {
		  trust_stores_ = std::move(found.first);
		  client_certificates_ = std::move(found.second);
		  certificates_loaded_ = true;
		  push_certificate_choices();
	  });
}

void connection_manager::push_certificate_choices()
{
	const auto &b = ui_->global<Browser>();
	const auto choice = [](std::string_view key, std::string_view label, std::string_view detail, bool enabled = true) {
		return DropChoice{
			.key = slint::SharedString(key),
			.label = slint::SharedString(label),
			.detail = slint::SharedString(detail),
			.enabled = enabled,
		};
	};

	std::vector<DropChoice> cas;
	cas.push_back(choice("",
	  on_windows ? "Windows default" : "System default",
	  on_windows ? "The authorities Windows trusts, checked as Windows does" : "The system's trusted certificates"));
	cas.push_back(choice(file_key, "A PEM file…", "CA certificates in a file"));
	for (const auto &store : trust_stores_) {
		cas.push_back(choice(store.name,
		  store.label,
		  std::format("Store \"{}\" · {} certificate{}", store.name, store.count, store.count == 1 ? "" : "s")));
	}

	std::vector<DropChoice> certs;
	certs.push_back(choice("", "None", ""));
	certs.push_back(choice(file_key, "A file…", "PEM certificate and key, or .pfx / .p12"));
	std::size_t protected_keys = 0;
	for (const auto &c : client_certificates_) {
		std::string detail = std::format("{} · expires {}", c.issuer, c.expires);
		if (c.expired) {
			detail += " (expired)";
		}
		if (!c.exportable) {
			detail += " · key protected, cannot be used";
			++protected_keys;
		}
		certs.push_back(choice(c.thumbprint, c.subject, detail, c.exportable));
	}

	// The labels shown for the current choices.
	const std::string ca_key = to_string(b.get_form_ca_key());
	const auto ca = std::ranges::find(cas, slint::SharedString(ca_key), &DropChoice::key);
	if (ca != cas.end()) {
		b.set_ca_label(ca->label);
		b.set_ca_detail(ca->detail);
	} else {
		b.set_ca_label(slint::SharedString(std::format("Store \"{}\"", ca_key)));
		b.set_ca_detail(certificates_loaded_ ? "Not found on this computer" : "");
	}
	const std::string cert_key = to_string(b.get_form_cert_key());
	const auto cert = std::ranges::find(certs, slint::SharedString(cert_key), &DropChoice::key);
	if (cert != certs.end()) {
		b.set_cert_label(cert->label);
		b.set_cert_detail(cert->detail);
	} else {
		b.set_cert_label("A personal certificate");
		b.set_cert_detail(
		  certificates_loaded_ ? slint::SharedString(std::format("{} · not in your personal store", cert_key)) : "");
	}
	if (protected_keys > 0) {
		certs.push_back(choice("-",
		  std::format("{} certificate{} with a protected key", protected_keys, protected_keys == 1 ? "" : "s"),
		  "Smart card, TPM or non-exportable keys: not supported yet",
		  false));
	}
	assign(*ca_choices_, std::move(cas));
	assign(*cert_choices_, std::move(certs));
}

}// namespace browser
