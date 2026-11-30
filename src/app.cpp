#include "app.hpp"
#include "app_detail.hpp"
#include "values.hpp"

#include <algorithm>
#include <cstdint>
#include <format>
#include <span>
#include <utility>

namespace browser {

namespace {

	using detail::assign;

	// What connecting read, for the tab.
	struct opened_session
	{
		std::vector<std::string> roots{};
		std::shared_ptr<const directory_schema> schema{};
		server_kind server = server_kind::unknown;
		bool password_modify = false;
		std::optional<server_info> info{};// vendor and version, for the header's badge
	};

	using detail::patch;
	using detail::to_string;

	// SASL GSSAPI: on Windows, SSPI's Kerberos with the Windows sign-in.
#ifdef _WIN32
	constexpr bool on_windows = true;
	constexpr std::string_view sso_label = "Windows";
#else
	constexpr bool on_windows = false;
	constexpr std::string_view sso_label = "Kerberos";
#endif

	auto identity(const connect_params &p) -> std::string
	{
		switch (p.auth) {
		case auth_method::anonymous:
			return "anonymous";
		case auth_method::simple:
			return p.bind_dn;
		case auth_method::external:
			return "SASL EXTERNAL";
		case auth_method::scram:
			return std::format("{} (SCRAM-SHA-256)", p.username);
		case auth_method::ntlm:
			return std::format("{} (NTLM)", p.username);
		case auth_method::gssapi:
			return p.username.empty() ? std::string(sso_label) : std::format("{} ({})", p.username, sso_label);
		}
		return {};
	}

	constexpr int page_welcome = 0;
	constexpr int page_form = 1;
	constexpr int page_browse = 2;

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

	// Typed searches start at this many code points.
	constexpr std::size_t min_search_letters = 2;

	auto fold_length(std::string_view word) -> std::size_t
	{
		return static_cast<std::size_t>(
		  std::ranges::count_if(word, [](char c) { return (static_cast<unsigned char>(c) & 0xC0U) != 0x80U; }));
	}

	auto children_status(const std::string &dn, std::size_t n, const page_token *next) -> std::string
	{
		if (next == nullptr) {
			return n == 0 ? std::format("No children under {}", dn) : std::format("{} children under {}", n, dn);
		}
		if (next->total >= 0) {
			return std::format("{} of {} children under {}", next->loaded, next->total, dn);
		}
		return std::format("{} children under {}, more to load", next->loaded, dn);
	}

	constexpr ldap::search_scope scopes[] = {
		ldap::search_scope::base_object,
		ldap::search_scope::single_level,
		ldap::search_scope::whole_subtree,
	};

}// namespace

app::app(slint::ComponentHandle<AppWindow> ui,
  std::filesystem::path profiles_file,
  std::unique_ptr<secret_store> secrets)
  : ui_(std::move(ui)), profiles_file_(std::move(profiles_file)), profiles_(load_profiles(profiles_file_)),
	tab_model_(std::make_shared<slint::VectorModel<ConnectionInfo>>()),
	profile_model_(std::make_shared<slint::VectorModel<ProfileCard>>()), secrets_(std::move(secrets))
{
	const auto &b = ui_->global<Browser>();
	b.set_connections(tab_model_);
	b.set_sidebar(sidebar_model_);
	b.set_profiles(profile_model_);
	b.set_gssapi_available(gssapi_available());
	b.set_windows(on_windows);
	push_profiles();

	b.on_connection_selected([this](int i) { activate(static_cast<std::size_t>(i)); });
	b.on_connection_closed([this](int i) { close_tab(static_cast<std::size_t>(i)); });
	b.on_disconnect_requested([this](int i) { close_tab(static_cast<std::size_t>(i), true); });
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
		if (key != file_key.data()) {
			b.set_form_ca_file("");
		}
		push_certificate_choices();
	});
	b.on_cert_picked([this](const slint::SharedString &key) {
		const auto &b = ui_->global<Browser>();
		b.set_form_cert_key(key);
		if (key != file_key.data()) {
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
	b.on_form_cancel([this] { cancel_form(); });
	b.on_profile_opened([this](int i) { open_profile(i); });
	b.on_profile_deleted([this](int i) { delete_profile(i); });

	const auto with_active = [this](auto f) {
		return [this, f](auto... args) {
			if (auto t = active()) {
				f(t, args...);
			}
		};
	};
	b.on_toggle_node(with_active([this](const auto &t, const slint::SharedString &dn) { toggle(t, to_string(dn)); }));
	b.on_load_more(with_active([this](const auto &t, const slint::SharedString &dn) { load_more(t, to_string(dn)); }));
	b.on_more_results(with_active([this](const auto &t) { more_results(t); }));
	b.on_open_dn(with_active([this](const auto &t, const slint::SharedString &dn) { open_entry(t, to_string(dn)); }));
	b.on_select_entry(with_active([this](const auto &t, const slint::SharedString &text) {
		const std::string dn = to_string(text);
		if (same_dn(dn, t->selected) && unsaved(*t)) {
			narrow_search(*t, dn);
			return;
		}
		leave_entry(t, [this, dn](const std::shared_ptr<tab> &t) {
			select(t, dn);
			narrow_search(*t, dn);
		});
	}));
	b.on_select_result(
	  with_active([this](const auto &t, const slint::SharedString &dn) { open_entry(t, to_string(dn)); }));
	b.on_scope_cleared(with_active([this](const auto &t) {
		t->scope_dn.clear();
		push_scope(*t);
		search(true);
	}));
	b.on_tree_key(with_active([this](const auto &t, const slint::SharedString &key) { tree_key(t, to_string(key)); }));
	b.on_filter_tree_toggled(with_active([this](const auto &t) { filter_toggled(t); }));
	b.on_refresh(with_active([this](const auto &t) { refresh(t); }));
	b.on_upgrade_tls(with_active([this](const auto &t) { upgrade_tls(t); }));
	b.on_reveal([this](const slint::SharedString &dn) { reveal(to_string(dn)); });
	b.on_run_search([this](bool typed) { search(typed); });
	b.on_attribute_filter_changed(with_active([this](const auto &t) {
		stash(*t);
		push_attributes(*t);
	}));
	b.on_section_toggled(with_active([this](const auto &t, const slint::SharedString &name) {
		if (std::string_view(name) == section_title(section::operational)) {
			t->operational_open = !t->operational_open;
			push_attributes(*t);
		}
	}));
	b.on_error_dismissed(with_active([this](const auto &t) {
		t->error.clear();
		t->details.clear();
		push_status(*t);
		refresh_tabs();
	}));
	b.on_entry_view_changed(with_active([this](const auto &t) {
		stash(*t);
		load_groups(t);
	}));
	connect_edit_callbacks();
	connect_account_callbacks();
	connect_live_callbacks();
	connect_io_callbacks();
	connect_info_callbacks();
	connect_compare_callbacks();
	connect_membership_callbacks();
	connect_nav_callbacks();
	connect_table_callbacks();
	connect_report_callbacks();
	ui_->window().on_close_requested([this] { return close_requested(); });
	reset_form();
	set_page(profiles_.empty() ? page_form : page_welcome);
}

app::~app()
{
	for (const auto &t : tabs_) {
		retire(t);
	}
	if (connecting_) {
		retire(connecting_);
	}
}

auto app::idle() const -> bool
{
	return connecting_ == nullptr && secret_jobs_ == 0
		   && std::ranges::all_of(tabs_, [](const auto &t) { return t->pending == 0; });
}


auto app::active() const -> std::shared_ptr<tab>
{
	if (active_ < 0 || static_cast<std::size_t>(active_) >= tabs_.size()) {
		return nullptr;
	}
	return tabs_[static_cast<std::size_t>(active_)];
}

auto app::shown(const tab &t) const -> bool
{
	const auto a = active();
	return a.get() == &t && ui_->global<Browser>().get_page() == page_browse;
}

void app::set_page(int page)
{
	ui_->global<Browser>().set_page(page);
	if (page == page_form) {
		load_certificates();
	}
}

void app::show(const tab &t)
{
	const auto &b = ui_->global<Browser>();
	b.set_tree(t.tree_model);
	b.set_attributes(t.attribute_model);
	b.set_results(t.result_model);
	b.set_entry_classes(t.class_model);
	b.set_search_text(slint::SharedString(t.search_text));
	b.set_search_mode(t.search_mode);
	b.set_result_cursor(t.result_cursor);
	b.set_search_scope(t.scope);
	b.set_left_tab(t.left_tab);
	b.set_attribute_filter(slint::SharedString(t.attribute_filter));
	b.set_entry_view(t.entry_view);
	b.set_group_rows(t.group_model);
	push_filter(t);
	set_page(page_browse);
	push_scope(t);
	push_entry(t);
	push_edit(t);
	push_groups(t);
	push_deleted(t);
	push_account(t);
	push_rights(t);
	push_view(t);
	push_live(t, true);
	push_table(const_cast<tab &>(t));// tabs are never const objects: its settings, read once
	push_status(t);
	push_nav(t);
}

void app::stash(tab &t)
{
	if (!shown(t)) {
		return;
	}
	const auto &b = ui_->global<Browser>();
	t.search_text = to_string(b.get_search_text());
	t.search_mode = std::clamp(b.get_search_mode(), 0, 1);
	t.result_cursor = b.get_result_cursor();
	t.scope = std::clamp(b.get_search_scope(), 0, 2);
	t.left_tab = b.get_left_tab();
	t.attribute_filter = to_string(b.get_attribute_filter());
	t.entry_view = std::clamp(b.get_entry_view(), 0, 1);
	t.filter_on = b.get_filter_tree();
	stash_live(t);
	stash_compare(t);
}

void app::push_status(const tab &t)
{
	if (active().get() != &t) {
		return;
	}
	const auto &b = ui_->global<Browser>();
	b.set_selected_dn(slint::SharedString(t.selected));
	b.set_busy(t.pending > 0);
	b.set_entry_loading(t.entry_loading);
	b.set_status(slint::SharedString(t.status));
	b.set_error(slint::SharedString(t.error));
	b.set_error_details(slint::SharedString(t.details));
	b.set_searched(t.searched);
	b.set_search_note(slint::SharedString(t.note));
	b.set_results_more(t.results.next.has_value());
	b.set_results_loading(t.results.loading);
	b.set_left_tab(t.left_tab);
	b.set_result_cursor(t.result_cursor);
}

void app::push_entry(const tab &t)
{
	if (active().get() != &t) {
		return;
	}
	const auto &b = ui_->global<Browser>();
	b.set_entry_title(slint::SharedString(t.entry_title));
	b.set_entry_initials(slint::SharedString(t.entry_initials));
	b.set_entry_slot(t.entry_slot);
	b.set_entry_kind(static_cast<int>(t.entry_kind_));
	b.set_entry_photo(t.entry_photo);
	b.set_entry_has_photo(t.entry_has_photo);
}

void app::push_tree(tab &t)
{
	std::vector<TreeRow> rows;
	for (auto &r : tree_rows(t)) {
		rows.push_back({
		  .depth = r.depth,
		  .dn = slint::SharedString(r.dn),
		  .expandable = r.expandable,
		  .expanded = r.expanded,
		  .flash = t.flashing.contains(r.dn),
		  .kind = static_cast<int>(r.kind),
		  .label = slint::SharedString(r.label),
		  .loading = r.loading,
		  .match = r.match,
		  .more = r.more,
		});
	}
	patch(*t.tree_model, std::move(rows));
}


void app::refresh_tabs()
{
	const auto info_for = [](const connect_params &params, const std::string &title) -> ConnectionInfo {
		return {
			.identity = slint::SharedString(identity(params)),
			.initials = slint::SharedString(initials(title)),
			.profile = -1,
			.security = params.security == transport::ldapi ? 2 : uses_tls(params.security) ? 1 : 0,
			.server = slint::SharedString(server_url(params)),
			.slot = avatar_slot(title),
			.tab = -1,
			.title = slint::SharedString(title),
		};
	};
	std::vector<ConnectionInfo> infos;
	std::vector<slint::SharedString> titles;
	for (const auto &t : tabs_) {
		titles.emplace_back(t->title);
		auto info = info_for(t->params, t->title);
		info.busy = t->pending > 0;
		info.error = !t->error.empty();
		// The header's server badge: "OpenLDAP 2.6.7"; vendorName and vendorVersion as its tooltip.
		const std::string kind(server_kind_name(t->server_type));
		const std::string vendor = t->server ? t->server->vendor : std::string();
		const std::string version = t->server ? t->server->version : std::string();
		const std::string name = kind.empty() ? vendor : kind;
		const bool short_version = !version.empty() && version.size() <= 12;// longer ones: the tooltip
		info.server_type = slint::SharedString(name.empty() || !short_version ? name : name + " " + version);
		info.server_vendor = slint::SharedString(version.empty() ? vendor : vendor + " " + version);
		infos.push_back(std::move(info));
	}

	// The sidebar: each saved connection where it is in the list, open (its
	// tabs, saved under the tab's title) or offline; then unsaved tabs.
	std::vector<ConnectionInfo> rows;
	std::vector<bool> listed(tabs_.size(), false);
	for (std::size_t p = 0; p < profiles_.size(); ++p) {
		const profile &saved = profiles_[p];
		bool open = false;
		for (std::size_t i = 0; i < tabs_.size(); ++i) {
			if (tabs_[i]->title != saved.name) {
				continue;
			}
			auto row = infos[i];
			row.profile = static_cast<int>(p);
			row.tab = static_cast<int>(i);
			rows.push_back(std::move(row));
			listed[i] = true;
			open = true;
		}
		if (!open) {
			auto row = info_for(saved.params, saved.name);
			row.offline = true;
			row.busy = connecting_ && reconnecting_ && connecting_->title == saved.name;
			row.profile = static_cast<int>(p);
			rows.push_back(std::move(row));
		}
	}
	for (std::size_t i = 0; i < tabs_.size(); ++i) {
		if (!listed[i]) {
			auto row = infos[i];
			row.tab = static_cast<int>(i);
			rows.push_back(std::move(row));
		}
	}
	assign(*sidebar_model_, std::move(rows));
	assign(*tab_model_, std::move(infos));
	detail::patch(*tab_titles_, std::move(titles));
	ui_->global<Browser>().set_compare_connections(tab_titles_);
	ui_->global<Browser>().set_active(active_);
}

void app::set_status(tab &t, std::string text, bool error, std::string details)
{
	if (error) {
		t.error = std::move(text);
		t.details = std::move(details);
	} else {
		t.status = std::move(text);
	}
	push_status(t);
	refresh_tabs();
}

void app::fail(tab &t, const ldap::error &e)
{
	// The connection itself is gone: reconnect rather than report each failure.
	const bool gone = e.code == ldap::cond::connection_lost || e.code == ldap::client_errc::not_connected
					  || e.code == ldap::client_errc::not_sent || e.code == std::errc::connection_refused
					  || (e.code == ldap::cond::timeout && e.code.category() != ldap::result_category());
	if (gone) {
		const auto it = std::ranges::find_if(tabs_, [&t](const auto &p) { return p.get() == &t; });
		if (it != tabs_.end()) {
			if (!t.reconnecting) {
				schedule_reconnect(*it, std::string(e.message()));
			}
			return;
		}
	}
	auto why = explain(e, ad_family(t.server_type));
	set_status(t, std::move(why.summary), true, std::move(why.details));
}

void app::activate(std::size_t index)
{
	if (index >= tabs_.size()) {
		return;
	}
	if (const auto a = active()) {
		stash(*a);
	}
	active_ = static_cast<int>(index);
	show(*tabs_[index]);
	refresh_tabs();
}

void app::toggle(const std::shared_ptr<tab> &t, const std::string &dn)
{
	if (t->filtered) {
		(void)t->filter.toggle(dn);
		push_tree(*t);
		return;
	}
	if (t->tree.toggle(dn) == toggle_result::needs_load) {
		load_children(t, dn);
		return;
	}
	push_tree(*t);
}

void app::load_children(const std::shared_ptr<tab> &t, const std::string &dn)
{
	push_tree(*t);
	run(
	  t,
	  [dn](std::unique_ptr<session> &s) { return s->children_page(dn); },
	  [this, dn](const std::shared_ptr<tab> &t, ldap::result<children_page> page) {
		  if (!page) {
			  t->tree.set_failed(dn);
			  t->reveal_target.clear();
			  fail(*t, page.error());
		  } else {
			  const std::size_t n = page->children.size();
			  const auto next = page->next;
			  t->tree.set_children(dn, std::move(page->children), std::move(page->next), page->sorted);
			  set_status(*t, children_status(dn, n, next ? &*next : nullptr));
		  }
		  push_tree(*t);
		  if (!t->reveal_target.empty()) {
			  continue_reveal(t);
		  }
	  });
}

void app::load_more(const std::shared_ptr<tab> &t, const std::string &dn)
{
	const page_token *more = t->tree.more(dn);
	if (more == nullptr) {
		return;
	}
	const page_token from = *more;
	if (!t->tree.load_more(dn)) {
		return;
	}
	push_tree(*t);
	run(
	  t,
	  [dn, from](std::unique_ptr<session> &s) { return s->children_page(dn, &from); },
	  [this, dn](const std::shared_ptr<tab> &t, ldap::result<children_page> page) {
		  if (!page) {
			  t->tree.more_failed(dn);
			  fail(*t, page.error());
		  } else {
			  const auto next = page->next;
			  const std::size_t n = next ? next->loaded : page->children.size();
			  t->tree.append_children(dn, std::move(page->children), std::move(page->next), page->sorted);
			  set_status(*t, children_status(dn, n, next ? &*next : nullptr));
		  }
		  push_tree(*t);
	  });
}

void app::select(const std::shared_ptr<tab> &t, const std::string &dn)
{
	stash(*t);
	t->selected = dn;
	visited(*t, dn);
	t->entry_loading = true;
	t->deleted.reset();
	push_deleted(*t);
	t->groups_for.clear();
	t->groups_loading = false;
	t->groups_summary.clear();
	t->groups_note.clear();
	assign(*t->group_model, {});
	push_status(*t);
	run(
	  t,
	  [dn](std::unique_ptr<session> &s) { return s->read(dn); },
	  [this, dn](const std::shared_ptr<tab> &t, ldap::result<entry_data> e) {
		  if (dn != t->selected) {
			  return;
		  }
		  t->entry_loading = false;
		  if (!e) {
			  t->has_current = false;
			  t->edit.reset();
			  push_edit(*t);
			  t->rows.clear();
			  t->entry_title = rdn_label(dn);
			  t->entry_initials = "?";
			  t->entry_has_photo = false;
			  assign(*t->class_model, {});
			  push_attributes(*t);
			  push_entry(*t);
			  load_account(t);
			  load_rights(t);
			  fail(*t, e.error());
			  return;
		  }
		  t->current = *e;
		  t->has_current = true;
		  if (t->editing) {
			  t->edit.emplace(e->user, t->schema);
			  attach_rights(*t);
			  t->edit_error.clear();
			  t->conflict = false;
		  }
		  t->rows = attribute_rows(e->user, &e->operational, value_describer(t->schema));
		  t->entry_title = display_name(e->user);
		  t->entry_initials = initials(t->entry_title);
		  t->entry_slot = avatar_slot(t->entry_title);
		  t->entry_kind_ = kind_of(e->user.find("objectClass"));
		  t->entry_has_photo = false;
		  if (const auto *photo = e->user.find("jpegPhoto"); photo != nullptr && !photo->empty()) {
			  const auto &bytes = photo->front();
			  t->entry_photo = slint::Image::load_from_data(
				std::span(reinterpret_cast<const std::uint8_t *>(bytes.data()), bytes.size()));
			  t->entry_has_photo = t->entry_photo.size().width > 0;
		  }
		  std::vector<slint::SharedString> classes;
		  if (const auto *oc = e->user.find("objectClass")) {
			  for (const auto &c : *oc) {
				  if (c != "top") {
					  classes.emplace_back(c);
				  }
			  }
		  }
		  assign(*t->class_model, std::move(classes));
		  push_attributes(*t);
		  push_entry(*t);
		  push_edit(*t);
		  load_groups(t);
		  load_account(t);
		  load_rights(t);
		  set_status(*t, std::format("{} attributes", std::ranges::count_if(t->rows, &attribute_row::first)));
	  });
}

void app::push_groups(const tab &t)
{
	if (active().get() != &t) {
		return;
	}
	const auto &b = ui_->global<Browser>();
	b.set_entry_is_group(t.has_current && is_group(t.current.user));
	b.set_groups_loading(t.groups_loading);
	b.set_groups_summary(slint::SharedString(t.groups_summary));
	b.set_groups_note(slint::SharedString(t.groups_note));
}

void app::load_groups(const std::shared_ptr<tab> &t)
{
	push_groups(*t);
	if (t->entry_view != 1 || !t->has_current || t->selected.empty() || t->groups_for == t->selected) {
		return;
	}
	const std::string dn = t->selected;
	const bool group = is_group(t->current.user);
	t->groups_for = dn;
	t->groups_loading = true;
	t->groups_summary.clear();
	t->groups_note.clear();
	assign(*t->group_model, {});
	push_groups(*t);
	run(
	  t,
	  [dn, group](std::unique_ptr<session> &s) { return group ? s->group_members(dn) : s->group_memberships(dn); },
	  [this, dn, group](const std::shared_ptr<tab> &t, ldap::result<group_listing> listing) {
		  if (t->groups_for != dn) {
			  return;
		  }
		  t->groups_loading = false;
		  if (!listing) {
			  t->groups_for.clear();
			  push_groups(*t);
			  fail(*t, listing.error());
			  return;
		  }
		  std::vector<GroupRow> rows;
		  for (const auto &r : listing->rows) {
			  rows.push_back({
				.depth = r.depth,
				.dn = slint::SharedString(r.dn),
				.group = r.group,
				.kind = static_cast<int>(r.kind),
				.missing = r.missing,
				.repeated = r.repeated,
				.title = slint::SharedString(r.title),
				.via = slint::SharedString(r.via),
			  });
		  }
		  assign(*t->group_model, std::move(rows));
		  const auto noun = group ? std::string_view("members") : std::string_view("groups");
		  t->groups_summary = listing->nested > 0
								? std::format("{} direct · {} nested", listing->direct, listing->nested)
								: std::format("{} {}", listing->direct, noun);
		  t->groups_note = listing->note;
		  push_groups(*t);
	  });
}

void app::continue_reveal(const std::shared_ptr<tab> &t)
{
	if (t->filtered && reveal_filtered(t)) {
		return;
	}
	const auto step = t->tree.reveal(t->reveal_target);
	push_tree(*t);
	if (step.visible) {
		t->reveal_target.clear();
		const std::string &dn = step.dn;
		t->left_tab = 0;
		if (dn != t->selected) {
			select(t, dn);
		}
		narrow_search(*t, dn);
		push_status(*t);
		return;
	}
	if (!step.load.empty()) {
		load_children(t, step.load);
		return;
	}
	set_status(*t, std::format("{} is not under this connection's tree", std::exchange(t->reveal_target, {})), true);
}

void app::reveal(std::string dn)
{
	const auto t = active();
	if (!t) {
		return;
	}
	const auto go = [this, dn = std::move(dn)](const std::shared_ptr<tab> &t) {
		t->reveal_target = dn;
		continue_reveal(t);
	};
	if (same_dn(dn, t->selected)) {
		go(t);
		return;
	}
	leave_entry(t, go);
}

void app::tree_key(const std::shared_ptr<tab> &t, std::string_view key)
{
	auto rows = tree_rows(*t);
	if (key == "down") {
		const auto here =
		  std::ranges::find_if(rows, [&t](const tree_row &r) { return !r.more && r.dn == t->selected; });
		if (here != rows.end() && here + 1 != rows.end() && (here + 1)->more && !(here + 1)->loading) {
			load_more(t, (here + 1)->dn);
			return;
		}
	}
	std::erase_if(rows, [](const tree_row &r) { return r.more; });
	if (rows.empty()) {
		return;
	}
	const auto it = std::ranges::find(rows, t->selected, &tree_row::dn);
	if (it == rows.end()) {
		open_entry(t, rows.front().dn);
		return;
	}
	const auto i = static_cast<std::size_t>(it - rows.begin());
	const tree_row &row = *it;
	if (key == "up" && i > 0) {
		open_entry(t, rows[i - 1].dn);
	} else if (key == "down" && i + 1 < rows.size()) {
		open_entry(t, rows[i + 1].dn);
	} else if (key == "right") {
		if (row.expandable && !row.expanded) {
			toggle(t, row.dn);
		} else if (row.expanded && i + 1 < rows.size()) {
			open_entry(t, rows[i + 1].dn);
		}
	} else if (key == "left") {
		if (row.expanded) {
			toggle(t, row.dn);
			return;
		}
		for (std::size_t j = i; j-- > 0;) {
			if (rows[j].depth < row.depth) {
				open_entry(t, rows[j].dn);
				return;
			}
		}
	} else if (key == "toggle") {
		toggle(t, row.dn);
	}
}

void app::refresh(const std::shared_ptr<tab> &t)
{
	if (t->reconnecting) {
		if (t->pending == 0) {
			reconnect_tab(t);// Refresh while waiting: try again now
		}
		return;
	}
	if (t->view != 0) {
		load_view(t, true);
		return;
	}
	if (unsaved(*t)) {
		leave_entry(t, [this](const std::shared_ptr<tab> &t) { refresh(t); });
		return;
	}
	if (t->selected.empty() || t->deleted) {
		t->tree.reset(t->roots);
		push_tree(*t);
		set_status(*t, "Tree reloaded");
		return;
	}
	if (t->tree.reload(t->selected)) {
		load_children(t, t->selected);
	}
	select(t, t->selected);
}

void app::search(bool typed)
{
	const auto t = active();
	if (!t) {
		return;
	}
	stash(*t);
	const auto words = split_words(t->search_text);
	const bool raw = !words.empty() && words.front().starts_with('(');
	std::size_t letters = 0;
	for (const auto &w : words) {
		letters += fold_length(w);
	}
	t->query_stop.request_stop();
	t->query_stop = {};
	const int query = ++t->query;
	if (typed && !raw && letters < min_search_letters) {
		if (words.empty()) {
			t->searched = false;
			t->note.clear();
			t->results.next.reset();
			t->result_cursor = -1;
			assign(*t->result_model, {});
			clear_table(*t);
			push_status(*t);
			leave_filter(t, true);
		}
		return;
	}
	const std::string base = !t->scope_dn.empty() ? t->scope_dn : t->roots.empty() ? std::string() : t->roots.front();
	t->results = { .base = base, .scope = t->scope, .text = t->search_text, .mode = t->search_mode };
	t->table.report.reset();// a search of the user's: no longer the report
	const auto columns = t->table.requested();
	run(
	  t,
	  [base,
		scope = scopes[t->scope],
		text = t->search_text,
		mode = static_cast<match_mode>(t->search_mode),
		stop = t->query_stop.get_token(),
		columns](std::unique_ptr<session> &s) {
		  return s->quick_search(base, scope, text, mode, stop, search_size_limit, nullptr, columns);
	  },
	  [this, query, columns](const std::shared_ptr<tab> &t, ldap::result<search_hits> hits) {
		  if (query != t->query) {
			  return;
		  }
		  t->left_tab = 1;
		  t->searched = true;
		  t->result_cursor = -1;
		  if (!hits) {
			  if (hits.error().code == ldap::cond::canceled) {
				  return;
			  }
			  assign(*t->result_model, {});
			  clear_table(*t);
			  t->note.clear();
			  t->results.next.reset();
			  push_status(*t);
			  leave_filter(t, true);
			  fail(*t, hits.error());
			  return;
		  }
		  prepare_hits(*t, hits->entries, columns);
		  t->note = hits->note;
		  t->results.next = hits->next;
		  set_status(*t,
			hits->entries.empty() ? std::string("No results") : std::format("{} entries found", hits->entries.size()));
		  push_results(*t, hits->entries, false);
		  filter_results(t, hits->entries, false);
	  });
}

void app::more_results(const std::shared_ptr<tab> &t)
{
	if (!t->results.next || t->results.loading) {
		return;
	}
	t->results.loading = true;
	push_status(*t);
	const int query = t->query;
	const auto columns = t->table.requested();
	run(
	  t,
	  [r = t->results, stop = t->query_stop.get_token(), columns](std::unique_ptr<session> &s) {
		  return s->quick_search(r.base,
			scopes[r.scope],
			r.text,
			static_cast<match_mode>(r.mode),
			stop,
			search_size_limit,
			&*r.next,
			columns);
	  },
	  [this, query, columns](const std::shared_ptr<tab> &t, ldap::result<search_hits> hits) {
		  if (query != t->query) {
			  return;
		  }
		  t->results.loading = false;
		  if (!hits) {
			  push_status(*t);
			  if (hits.error().code != ldap::cond::canceled) {
				  fail(*t, hits.error());
			  }
			  return;
		  }
		  prepare_hits(*t, hits->entries, columns);
		  t->note = hits->note;
		  t->results.next = hits->next;
		  push_results(*t, hits->entries, true);
		  filter_results(t, hits->entries, true);
		  set_status(*t, std::format("{} entries found", t->result_model->row_count()));
	  });
}

void app::push_results(tab &t, const std::vector<search_hit> &hits, bool append)
{
	std::vector<ResultRow> rows;
	for (const auto &e : hits) {
		std::string attribute;
		for (std::size_t i = 0; i < e.matched.size() && i < 2; ++i) {
			attribute += (i == 0 ? "" : ", ") + e.matched[i];
		}
		if (e.matched.size() > 2) {
			attribute += std::format(" +{}", e.matched.size() - 2);
		}
		rows.push_back({
		  .after = slint::SharedString(e.after),
		  .attribute = slint::SharedString(attribute),
		  .before = slint::SharedString(e.before),
		  .dn = slint::SharedString(e.dn),
		  .kind = static_cast<int>(e.kind),
		  .match = slint::SharedString(e.match),
		  .parent = slint::SharedString(parent_text(e.dn)),
		  .title = slint::SharedString(e.title),
		});
	}
	if (append) {
		for (auto &r : rows) {
			t.result_model->push_back(std::move(r));
		}
	} else {
		assign(*t.result_model, std::move(rows));
	}
	table_results(t, hits, append);
	push_status(t);
}

// The tree node, or the parent of a leaf, becomes the search base.
void app::narrow_search(tab &t, const std::string &dn)
{
	if (t.filtered) {
		return;// a result picked in the tree keeps the search where it is
	}
	const auto rows = t.tree.rows();
	const auto it = std::ranges::find(rows, dn, &tree_row::dn);
	if (it == rows.end()) {
		return;
	}
	t.scope_dn = it->expandable ? dn : parent_text(dn);
	if (!t.roots.empty() && same_dn(t.scope_dn, t.roots.front())) {
		t.scope_dn.clear();
	}
	push_scope(t);
}

void app::push_scope(const tab &t)
{
	if (active().get() == &t) {
		ui_->global<Browser>().set_scope_label(
		  slint::SharedString(t.scope_dn.empty() ? std::string() : rdn_label(t.scope_dn)));
	}
}

void app::set_search_text(std::string_view text) { ui_->global<Browser>().set_search_text(slint::SharedString(text)); }

void app::close_tab(std::size_t index, bool to_form)
{
	if (index >= tabs_.size()) {
		return;
	}
	const auto closing = tabs_[index];
	if (unsaved(*closing) && !shown(*closing)) {
		activate(index);
	}
	leave_entry(closing, [this, to_form](const std::shared_ptr<tab> &t) {
		// Looked up before the tab goes: a saved one by its name.
		const profile *p = saved_profile(*t);
		const int saved = p != nullptr ? static_cast<int>(p - profiles_.data()) : -1;
		close_tab_now(t);
		if (!to_form) {
			return;
		}
		if (saved >= 0 && !connecting_) {
			open_profile(saved);// its password only if remembered
			return;
		}
		new_connection();
		if (!connecting_) {
			fill_form(t->params, t->title);// no password: it is not kept
		}
	});
}

void app::close_tab_now(const std::shared_ptr<tab> &closing)
{
	const auto it = std::ranges::find(tabs_, closing);
	if (it == tabs_.end()) {
		return;
	}
	const auto index = static_cast<std::size_t>(it - tabs_.begin());
	if (const auto a = active()) {
		stash(*a);
	}
	const bool browsing = ui_->global<Browser>().get_page() == page_browse;
	tabs_.erase(it);
	retire(closing);
	compare_lost(closing);
	if (tabs_.empty()) {
		active_ = -1;
		refresh_tabs();
		if (browsing) {
			show_welcome();
		}
		return;
	}
	if (active_ >= static_cast<int>(index)) {
		active_ = std::max(0, active_ - 1);
	}
	if (browsing) {
		show(*tabs_[static_cast<std::size_t>(active_)]);
	}
	refresh_tabs();
}

// Cancels the tab's operations; its session ends on the I/O thread once the
// job running there, if any, has returned. Nothing waits here.
void app::retire(const std::shared_ptr<tab> &t)
{
	++t->generation;
	stop_live(*t);
	if (t->io) {
		t->io->stop.request_stop();
		backend::post(t->io, [io = t->io.get()]() -> task<void> {
			if (io->conn) {
				io->conn->close();
				io->conn.reset();
			}
			co_return;
		});
		t->io.reset();
	}
}

auto app::close_requested() -> slint::CloseRequestResponse
{
	for (std::size_t i = 0; i < tabs_.size(); ++i) {
		const auto t = tabs_[i];
		if (!unsaved(*t)) {
			continue;
		}
		if (!shown(*t)) {
			activate(i);
		}
		leave_entry(t, [this](const std::shared_ptr<tab> &) {
			if (close_requested() == slint::CloseRequestResponse::HideWindow) {
				(void)ui_->hide();
				slint::quit_event_loop();
			}
		});
		return slint::CloseRequestResponse::KeepWindowShown;
	}
	return slint::CloseRequestResponse::HideWindow;
}

auto app::read_form() const -> connect_params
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
	};
}

void app::fill_form(const connect_params &p, std::string_view name)
{
	const auto &b = ui_->global<Browser>();
	b.set_form_name(slint::SharedString(name));
	b.set_form_security(static_cast<int>(p.security));
	b.set_form_host(slint::SharedString(p.host));
	b.set_form_port(slint::SharedString(p.port));
	b.set_form_auth(static_cast<int>(p.auth));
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

void app::reset_form()
{
	++form_generation_;
	fill_form({}, {});
	const auto &b = ui_->global<Browser>();
	b.set_profile_index(-1);
	b.set_form_save(true);
	b.set_form_remember_password(false);
}

void app::show_welcome()
{
	if (const auto a = active()) {
		stash(*a);
	}
	set_page(profiles_.empty() ? page_form : page_welcome);
}

void app::new_connection()
{
	if (const auto a = active()) {
		stash(*a);
	}
	if (!connecting_) {
		reset_form();
	}
	set_page(page_form);
	refresh_tabs();
}

void app::cancel_form()
{
	const auto &b = ui_->global<Browser>();
	if (connecting_) {
		retire(connecting_);
		connecting_.reset();
		reconnecting_ = false;
		b.set_form_busy(false);
		b.set_form_message("");
		refresh_tabs();
		return;
	}
	if (const auto a = active()) {
		show(*a);
		return;
	}
	set_page(page_welcome);
}

void app::submit()
{
	const auto &b = ui_->global<Browser>();
	if (connecting_) {
		return;
	}
	auto p = read_form();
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
	if (!errors.ok()) {
		b.set_form_message("Please fix the fields marked above.");
		return;
	}
	b.set_form_message("");
	const std::string name = to_string(b.get_form_name());
	const bool save = b.get_form_save();
	const int index = b.get_profile_index();
	const std::string previous =
	  index >= 0 && static_cast<std::size_t>(index) < profiles_.size() ? profiles_[static_cast<std::size_t>(index)].name : std::string();
	const bool remember = save && b.get_form_remember_password() && needs_password(p.auth);

	auto t = std::make_shared<tab>();
	t->title = connection_title(p, name);
	t->params = p;
	t->password = p.password;
	t->params.password.clear();
	connecting_ = t;
	b.set_form_busy(true);
	refresh_tabs();
	run(
	  t,
	  [p, notice = notices_for(t)](std::unique_ptr<session> &s)
		-> task<ldap::result<opened_session>> {
		  auto opened = co_await session::open(p, notice);
		  if (!opened) {
			  co_return std::unexpected(std::move(opened.error()));
		  }
		  s = std::make_unique<session>(std::move(*opened));
		  auto info = co_await s->read_server_info();
		  co_return opened_session{ .roots = s->roots(), .schema = s->schema(), .server = s->kind(), .password_modify = s->password_modify(), .info = info ? std::optional(std::move(*info)) : std::nullopt };
	  },
	  [this, p, name, save, remember, previous](const std::shared_ptr<tab> &t,
		ldap::result<opened_session> roots) {
		  const auto &b = ui_->global<Browser>();
		  connecting_.reset();
		  const bool from_sidebar = std::exchange(reconnecting_, false);
		  b.set_form_busy(false);
		  if (!roots) {
			  const auto why = explain(roots.error());
			  b.set_form_message(slint::SharedString(why.summary));
			  b.set_form_details(slint::SharedString(why.details));
			  retire(t);
			  refresh_tabs();
			  if (from_sidebar) {
				  // The form, filled in, says why; Connect tries again.
				  if (const auto a = active()) {
					  stash(*a);
				  }
				  set_page(page_form);
			  }
			  return;
		  }
		  t->schema = roots->schema;
		  t->server_type = roots->server;
		  t->password_modify = roots->password_modify;
		  t->server = std::move(roots->info);
		  connected(t, roots->roots);
		  if (save) {
			  save_profile(t, previous, p, name.empty() ? t->title : name, remember);
		  }
	  });
}

void app::connected(const std::shared_ptr<tab> &t, const std::vector<std::string> &roots)
{
	t->roots = roots;
	t->live.base = roots.empty() ? std::string() : roots.front();
	t->tree.reset(roots);
	push_tree(*t);
	tabs_.push_back(t);
	activate(tabs_.size() - 1);
	set_status(*t, std::format("Connected as {}", identity(t->params)));
	if (roots.size() == 1) {
		toggle(t, roots.front());
	}
}

void app::push_profiles()
{
	std::vector<ProfileCard> cards;
	for (const auto &p : profiles_) {
		cards.push_back({
		  .auth = slint::SharedString(auth_label(p.params.auth)),
		  .initials = slint::SharedString(initials(p.name)),
		  .name = slint::SharedString(p.name),
		  .server = slint::SharedString(server_url(p.params)),
		  .slot = avatar_slot(p.name),
		});
	}
	assign(*profile_model_, std::move(cards));
	refresh_tabs();
}

void app::open_profile(int index)
{
	if (const auto a = active()) {
		stash(*a);
	}
	select_profile(index);
	set_page(page_form);
}

void app::select_profile(int index)
{
	if (index < 0 || static_cast<std::size_t>(index) >= profiles_.size()) {
		return;
	}
	const profile &p = profiles_[static_cast<std::size_t>(index)];
	fill_form(p.params, p.name);
	const auto &b = ui_->global<Browser>();
	b.set_profile_index(index);
	b.set_form_save(true);
	b.set_form_remember_password(p.remember_password);
	const int generation = ++form_generation_;
	if (!p.remember_password) {
		return;
	}
	++secret_jobs_;
	secrets_worker_.post([this, id = secret_for(p.params), generation] {
		auto password = secrets_->load(id);
		slint::invoke_from_event_loop([this, password = std::move(password), generation] {
			--secret_jobs_;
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
	});
}

void app::delete_profile(int index)
{
	if (index < 0 || static_cast<std::size_t>(index) >= profiles_.size()) {
		return;
	}
	const profile gone = profiles_[static_cast<std::size_t>(index)];
	profiles_.erase(profiles_.begin() + index);
	const auto &b = ui_->global<Browser>();
	if (auto saved = save_profiles(profiles_file_, profiles_); !saved) {
		b.set_form_message(slint::SharedString(saved.error()));
	}
	if (b.get_profile_index() == index) {
		b.set_profile_index(-1);
	} else if (b.get_profile_index() > index) {
		b.set_profile_index(b.get_profile_index() - 1);
	}
	push_profiles();
	if (gone.remember_password) {
		++secret_jobs_;
		secrets_worker_.post([this, id = secret_for(gone.params)] {
			(void)secrets_->erase(id);
			slint::invoke_from_event_loop([this] { --secret_jobs_; });
		});
	}
}

void app::save_profile(
  const std::shared_ptr<tab> &t, const std::string &previous, const connect_params &p, std::string name, bool remember)
{
	auto stored = store_profile(previous, p, name, remember, [this, weak = std::weak_ptr<tab>(t)](std::string error) {
		if (const auto t = weak.lock()) {
			set_status(*t, "Connected; the password was not saved", true, std::move(error));
		}
	});
	if (!stored) {
		set_status(*t, std::format("Connected, but the connection was not saved: {}", stored.error()), true);
	}
}

auto app::store_profile(const std::string &previous,
  const connect_params &p,
  const std::string &name,
  bool remember,
  std::function<void(std::string)> secret_failed) -> std::expected<void, std::string>
{
	auto slot = previous.empty() ? profiles_.end() : std::ranges::find(profiles_, previous, &profile::name);
	const auto clash = std::ranges::find(profiles_, name, &profile::name);
	if (slot == profiles_.end()) {
		slot = clash;
	} else if (clash != profiles_.end() && clash != slot) {
		return std::unexpected(std::format("Another saved connection is already named \"{}\"", name));
	}
	profile saved{ .name = name, .params = p, .remember_password = remember };
	if (slot != profiles_.end()) {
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
	if (slot != profiles_.end() && slot->remember_password) {
		const auto old = secret_for(slot->params);
		if (!remember || old != id) {
			stale = old;
		}
	}
	const auto before = profiles_;
	if (slot != profiles_.end()) {
		*slot = saved;
	} else {
		profiles_.push_back(saved);
	}
	if (auto written = save_profiles(profiles_file_, profiles_); !written) {
		profiles_ = before;
		return std::unexpected(written.error());
	}
	push_profiles();
	if (!store && !stale) {
		return {};
	}
	++secret_jobs_;
	secrets_worker_.post([this, id, password = p.password, store, stale, secret_failed = std::move(secret_failed)] {
		std::expected<void, std::string> done{};
		if (stale) {
			(void)secrets_->erase(*stale);
		}
		if (store) {
			done = secrets_->store(id, password);
		}
		slint::invoke_from_event_loop([this, done = std::move(done), secret_failed] {
			--secret_jobs_;
			if (!done && secret_failed) {
				secret_failed(done.error());
			}
		});
	});
	return {};
}

void app::save_form_profile()
{
	const auto &b = ui_->global<Browser>();
	const int index = b.get_profile_index();
	if (connecting_ || index < 0 || static_cast<std::size_t>(index) >= profiles_.size()) {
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
	const std::string previous = profiles_[static_cast<std::size_t>(index)].name;
	auto stored = store_profile(previous, p, name, remember, [this](std::string error) {
		const auto &b = ui_->global<Browser>();
		b.set_form_message("Saved, but the password was not");
		b.set_form_details(slint::SharedString(error));
	});
	if (!stored) {
		b.set_form_message(slint::SharedString(stored.error()));
		return;
	}
	const auto at = std::ranges::find(profiles_, name, &profile::name);
	b.set_profile_index(static_cast<int>(at - profiles_.begin()));
	b.set_form_name(slint::SharedString(name));
	b.set_form_message("");
	b.set_toast(slint::SharedString(std::format("\"{}\" saved", name)));
}

void app::delete_form_profile()
{
	const auto &b = ui_->global<Browser>();
	const int index = b.get_profile_index();
	if (connecting_ || index < 0 || static_cast<std::size_t>(index) >= profiles_.size()) {
		return;
	}
	const std::string name = profiles_[static_cast<std::size_t>(index)].name;
	delete_profile(index);
	reset_form();
	b.set_toast(slint::SharedString(std::format("\"{}\" deleted", name)));
	if (const auto a = active()) {
		show(*a);
	} else {
		show_welcome();
	}
}

void app::sidebar_selected(int row)
{
	if (row < 0 || static_cast<std::size_t>(row) >= sidebar_model_->row_count()) {
		return;
	}
	const auto info = *sidebar_model_->row_data(static_cast<std::size_t>(row));
	if (info.tab >= 0) {
		activate(static_cast<std::size_t>(info.tab));
	} else if (info.offline && !info.busy && !connecting_) {
		open_profile(info.profile);// its settings, to change, save, delete or connect
	}
}

void app::sidebar_activated(int row)
{
	if (row < 0 || static_cast<std::size_t>(row) >= sidebar_model_->row_count()) {
		return;
	}
	const auto info = *sidebar_model_->row_data(static_cast<std::size_t>(row));
	if (info.offline && !info.busy) {
		reconnect(info.profile);
	}
}

void app::sidebar_closed(int row)
{
	if (row < 0 || static_cast<std::size_t>(row) >= sidebar_model_->row_count()) {
		return;
	}
	const auto info = *sidebar_model_->row_data(static_cast<std::size_t>(row));
	if (info.tab >= 0) {
		close_tab(static_cast<std::size_t>(info.tab));
	}
}

void app::reconnect(int index)
{
	if (connecting_ || index < 0 || static_cast<std::size_t>(index) >= profiles_.size()) {
		return;
	}
	const profile &p = profiles_[static_cast<std::size_t>(index)];
	if (!needs_password(p.params.auth)) {
		connect_saved(index, {});
		return;
	}
	if (!p.remember_password) {
		open_profile(index);// the password is asked
		return;
	}
	const int generation = ++form_generation_;
	++secret_jobs_;
	secrets_worker_.post([this, id = secret_for(p.params), index, generation] {
		auto password = secrets_->load(id);
		slint::invoke_from_event_loop([this, password = std::move(password), index, generation] {
			--secret_jobs_;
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
	});
}

void app::connect_saved(int index, std::string password)
{
	if (index < 0 || static_cast<std::size_t>(index) >= profiles_.size()) {
		return;
	}
	const profile &p = profiles_[static_cast<std::size_t>(index)];
	auto params = p.params;
	params.password = std::move(password);
	++form_generation_;
	fill_form(params, p.name);
	const auto &b = ui_->global<Browser>();
	b.set_profile_index(index);
	b.set_form_save(true);
	b.set_form_remember_password(p.remember_password);
	reconnecting_ = true;
	submit();
	if (!connecting_) {
		// The saved fields did not validate: the form shows what to fix.
		reconnecting_ = false;
		if (const auto a = active()) {
			stash(*a);
		}
		set_page(page_form);
	}
}

void app::load_certificates()
{
	++secret_jobs_;
	secrets_worker_.post([this] {
		auto stores = trust_stores();
		auto certificates = client_certificates();
		slint::invoke_from_event_loop([this, stores = std::move(stores), certificates = std::move(certificates)] {
			--secret_jobs_;
			trust_stores_ = stores;
			client_certificates_ = certificates;
			certificates_loaded_ = true;
			push_certificate_choices();
		});
	});
}

void app::push_certificate_choices()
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

void app::upgrade_tls(const std::shared_ptr<tab> &t)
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
	  [start_tls, ldaps, notice = notices_for(t)](
		std::unique_ptr<session> &s) -> task<std::expected<connect_params, std::string>> {
		  auto opened = co_await session::open(start_tls, notice);
		  if (opened) {
			  s = std::make_unique<session>(std::move(*opened));
			  co_return start_tls;
		  }
		  std::string why = "StartTLS: " + explain(opened.error()).summary;
		  if (ldaps) {
			  auto secure = co_await session::open(*ldaps, notice);
			  if (secure) {
				  s = std::make_unique<session>(std::move(*secure));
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
		  if (const auto it = std::ranges::find(profiles_, t->title, &profile::name); it != profiles_.end()) {
			  auto stored = store_profile(t->title, *used, t->title, it->remember_password, {});
			  saved = stored.has_value();
		  }
		  set_status(*t, std::format("Connection encrypted with {}{}", how, saved ? "; the saved connection now uses it" : ""));
		  b.set_toast(slint::SharedString(std::format("Encrypted with {}", how)));
		  refresh_tabs();
	  });
}

void app::schedule_reconnect(const std::shared_ptr<tab> &t, std::string why)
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

void app::reconnect_tab(const std::shared_ptr<tab> &t)
{
	++t->reconnect_serial;// a scheduled attempt is no longer needed
	auto params = t->params;
	params.password = t->password;
	set_status(*t, "Reconnecting…");
	run(
	  t,
	  [params, notice = notices_for(t)](std::unique_ptr<session> &s) -> task<ldap::result<void>> {
		  if (s) {
			  co_return co_await s->ping();// the pool connects again, binds, backs off
		  }
		  auto opened = co_await session::open(params, notice);
		  if (!opened) {
			  co_return std::unexpected(std::move(opened.error()));
		  }
		  s = std::make_unique<session>(std::move(*opened));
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
		  refresh(t);
	  });
}

auto app::notices_for(const std::shared_ptr<tab> &t) -> std::function<void(std::string)>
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
