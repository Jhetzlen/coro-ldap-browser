#include "app.hpp"
#include "app_account.hpp"
#include "app_bulk.hpp"
#include "app_compare.hpp"
#include "app_connect.hpp"
#include "app_detail.hpp"
#include "app_edit.hpp"
#include "app_files.hpp"
#include "app_filter.hpp"
#include "app_history.hpp"
#include "app_info.hpp"
#include "app_io.hpp"
#include "app_live.hpp"
#include "app_membership.hpp"
#include "app_nav.hpp"
#include "app_photo.hpp"
#include "app_reconnect.hpp"
#include "app_recycle.hpp"
#include "app_reports.hpp"
#include "app_rights.hpp"
#include "app_table.hpp"
#include "fan_out.hpp"
#include "photo.hpp"
#include "text.hpp"
#include "values.hpp"

#include <algorithm>
#include <cstdint>
#include <format>
#include <span>
#include <utility>

namespace browser {

namespace {

	using detail::assign;
	using detail::page_browse;
	using detail::page_form;
	using detail::page_welcome;
	using detail::patch;
	using detail::to_string;

	// What selecting an entry reads, sent together: the entry (user and
	// operational attributes), its account state and, on AD or
	// without Get Effective Rights, its rights; GER asks about the entry's
	// attributes, so it follows the entry.
	struct entry_load
	{
		ldap::result<entry_data> entry{};
		ldap::result<std::optional<account_read>> account{};
		ldap::result<entry_rights> rights{};
	};

	// Named by a container's attribute (ou=, dc=, o=, c=, l=, st=): no account to read.
	auto container_name(std::string_view dn) -> bool
	{
		const auto eq = dn.find('=');
		if (eq == std::string_view::npos) {
			return false;
		}
		const auto type = dn.substr(0, eq);
		return std::ranges::any_of(std::array<std::string_view, 6>{ "ou", "dc", "o", "c", "l", "st" },
		  [type](std::string_view t) { return text::iequals(type, t); });
	}

	auto read_account_of(session &s, std::string dn) -> task<ldap::result<std::optional<account_read>>>
	{
		if (!s.accounts() || container_name(dn)) {
			co_return std::optional<account_read>{};
		}
		auto read = co_await s.read_account(dn, false);
		if (!read) {
			co_return std::unexpected(std::move(read.error()));
		}
		co_return std::optional<account_read>(std::move(*read));
	}

	auto rights_alone(const session &s) -> bool { return s.active_directory() || !s.support().effective_rights; }

	auto load_entry(session &s, std::string dn) -> task<entry_load>
	{
		const bool rights_now = rights_alone(s);
		auto [ec, entry, account, rights] = co_await boost::capy::when_all(settle(s.read(dn)),
		  settle(read_account_of(s, dn)),
		  settle(rights_now ? s.read_rights(dn, {})
							: []() -> task<ldap::result<entry_rights>> { co_return entry_rights{}; }()));
		entry_load out{ .entry = std::move(entry), .account = std::move(account), .rights = std::move(rights) };
		if (ec && out.entry) {
			out.entry = ldap::fail(ec, "reading the entry");
		}
		if (!rights_now && out.entry) {
			out.rights = co_await s.read_rights(dn, rights_request_attributes(out.entry->user, s.schema().get()));
		}
		co_return out;
	}

	// Typed searches start at this many code points.
	constexpr std::size_t min_search_letters = 2;

	auto fold_length(std::string_view word) -> std::size_t
	{
		return static_cast<std::size_t>(
		  std::ranges::count_if(word, [](char c) { return (static_cast<unsigned char>(c) & 0xC0U) != 0x80U; }));
	}

	auto children_status(const std::string &dn_text, std::size_t n, const page_token *next) -> std::string
	{
		const std::string dn = rdn_label(dn_text);// short: the status line is one line
		if (next == nullptr) {
			return n == 0 ? std::format("No children under {}", dn) : std::format("{} children under {}", n, dn);
		}
		if (next->total >= 0) {
			return std::format("{} of {} children under {}", next->loaded, next->total, dn);
		}
		return std::format("{} children under {}, more to load", next->loaded, dn);
	}

}// namespace

app::app(slint::ComponentHandle<AppWindow> ui,
  std::filesystem::path profiles_file,
  std::unique_ptr<secret_store> secrets)
  : ui_(std::move(ui)), profiles_file_(std::move(profiles_file)), profiles_(load_profiles(profiles_file_)),
	tab_model_(std::make_shared<slint::VectorModel<ConnectionInfo>>()),

	history_page_(std::make_unique<history_page>(*this)),
	recycle_page_(std::make_unique<recycle_page>(*this)),
	compare_page_(std::make_unique<compare_page>(*this)),
	live_page_(std::make_unique<live_page>(*this)),
	bulk_page_(std::make_unique<bulk_editor>(*this)),
	membership_page_(std::make_unique<membership_editor>(*this)),
	account_page_(std::make_unique<account_panel>(*this)),
	pages_page_(std::make_unique<server_pages>(*this)),
	results_page_(std::make_unique<results_view>(*this)),
	reports_page_(std::make_unique<reports_page>(*this)),
	filtering_page_(std::make_unique<tree_filtering>(*this)),
	ldif_page_(std::make_unique<ldif_dialogs>(*this)),
	files_page_(std::make_unique<file_paths>(*this)),
	photo_page_(std::make_unique<photo_editor>(*this)),
	rights_page_(std::make_unique<rights_panel>(*this)),
	nav_page_(std::make_unique<navigation>(*this)),
	editor_page_(std::make_unique<entry_editor>(*this)),
	reconnection_page_(std::make_unique<reconnector>(*this)),
	connections_page_(std::make_unique<connection_manager>(*this)), secrets_(std::move(secrets))
{
	const auto &b = ui_->global<Browser>();
	b.set_connections(tab_model_);
	b.set_sidebar(connections().sidebar_model());
	b.set_profiles(connections().profile_model());
	connections().connect_callbacks();

	b.on_toggle_node(with_active([this](const auto &t, const slint::SharedString &dn) { toggle(t, to_string(dn)); }));
	b.on_load_more(with_active([this](const auto &t, const slint::SharedString &dn) { load_more(t, to_string(dn)); }));
	b.on_more_results(with_active([this](const auto &t) { more_results(t); }));
	b.on_open_dn(with_active([this](const auto &t, const slint::SharedString &dn) { follow_link(t, to_string(dn)); }));
	b.on_select_entry(with_active([this](const auto &t, const slint::SharedString &text) {
		const std::string dn = to_string(text);
		if (same_dn(dn, t->selected) && unsaved(*t)) {
			return;
		}
		editor().leave_entry(t, [this, dn](const std::shared_ptr<tab> &t) { select(t, dn); });
	}));
	b.on_search_in(with_active([this](const auto &t, const slint::SharedString &dn) {
		t->scope_dn = to_string(dn);
		if (!t->roots.empty() && same_dn(t->scope_dn, t->roots.front())) {
			t->scope_dn.clear();// the whole directory already
		}
		push_scope(*t);
		if (!t->search_text.empty()) {
			search(true);
		}
	}));
	b.on_select_result(
	  with_active([this](const auto &t, const slint::SharedString &dn) { editor().open_entry(t, to_string(dn)); }));
	b.on_scope_cleared(with_active([this](const auto &t) {
		t->scope_dn.clear();
		push_scope(*t);
		search(true);
	}));
	b.on_tree_key(with_active([this](const auto &t, const slint::SharedString &key) { tree_key(t, to_string(key)); }));
	b.on_filter_tree_toggled(with_active([this](const auto &t) { filtering().toggled(t); }));
	b.on_refresh(with_active([this](const auto &t) { refresh(t); }));
	b.on_upgrade_tls(with_active([this](const auto &t) { reconnection().upgrade_tls(t); }));
	b.on_reveal([this](const slint::SharedString &dn) { reveal(to_string(dn)); });
	b.on_run_search([this](bool typed) { search(typed); });
	b.on_attribute_filter_changed(with_active([this](const auto &t) {
		stash(*t);
		editor().push_attributes(*t);
	}));
	b.on_section_toggled(with_active([this](const auto &t, const slint::SharedString &name) {
		if (std::string_view(name) == section_title(section::operational)) {
			t->operational_open = !t->operational_open;
			editor().push_attributes(*t);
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
		if (t->entry_view != 1 && t->groups_loading) {
			// Back to the attributes: the listing stops, and starts over when shown again.
			detail::restart(t->groups_stop);
			t->groups_loading = false;
			t->groups_for.clear();
		}
		load_groups(t);
	}));
	b.on_groups_paths_changed(with_active([this](const auto &t) {
		// Member of on Active Directory: tokenGroups, or the memberOf walk with its paths.
		t->groups_paths = ui_->global<Browser>().get_groups_paths();
		detail::restart(t->groups_stop);
		t->groups_loading = false;
		t->groups_for.clear();
		load_groups(t);
	}));
	editor().connect_callbacks();
	photo().connect_callbacks();
	account().connect_callbacks();
	live().connect_callbacks();
	ldif().connect_callbacks();
	files().connect_callbacks();
	pages().connect_callbacks();
	compare().connect_callbacks();
	membership().connect_callbacks();
	bulk().connect_callbacks();
	nav().connect_callbacks();
	results().connect_callbacks();
	reports().connect_callbacks();
	recycle().connect_callbacks();
	history().connect_callbacks();
	ui_->window().on_close_requested([this] { return close_requested(); });
	connections().reset_form();
	set_page(profiles_.empty() ? page_form : page_welcome);
}

app::~app()
{
	for (const auto &t : tabs_) {
		retire(t);
	}
	if (connections().connecting()) {
		retire(connections().connecting());
	}
}

auto app::idle() const -> bool
{
	return connections_page_->connecting() == nullptr && secret_jobs_ == 0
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
		connections().load_certificates();
	}
}

void app::show(tab &t)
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
	b.set_tree_scroll_row(t.tree_scroll_row);
	b.set_attribute_filter(slint::SharedString(t.attribute_filter));
	b.set_entry_view(t.entry_view);
	b.set_group_rows(t.group_model);
	filtering().push(t);
	set_page(page_browse);
	push_scope(t);
	push_entry(t);
	editor().push(t);
	push_groups(t);
	live().push_deleted(t);
	account().push(t);
	rights().push(t);
	pages().push(t);
	live().push(t, true);
		results().push(t);// its settings, read once
	push_status(t);
	nav().push(t);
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
	live().stash(t);
	compare().stash(t);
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
	for (auto &r : filtering().tree_rows(t)) {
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
		info.server_type = slint::SharedString(name.empty() || !short_version ? name : std::format("{} {}", name, version));
		info.server_vendor = slint::SharedString(version.empty() ? vendor : std::format("{} {}", vendor, version));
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
			row.busy = connections().connecting() && connections().reconnecting() && connections().connecting()->title == saved.name;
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
	assign(*connections().sidebar_model(), std::move(rows));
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
				reconnection().schedule_reconnect(*it, std::string(e.message()));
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
	  },
	  { .read = true });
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
	  },
	  { .read = true });
}

void app::select(const std::shared_ptr<tab> &t, const std::string &dn)
{
	stash(*t);
	// The previous entry's reads, queued or in flight, are of no use now.
	detail::restart(t->entry_stop);
	detail::restart(t->groups_stop);
	if (t->reveal_quiet && !same_dn(dn, t->reveal_target)) {
		t->reveal_target.clear();// another entry picked: the link's reveal is moot
		t->reveal_quiet = false;
	}
	if (!same_dn(dn, t->selected) && t->editing) {
		t->editing = false;// each entry opens to be read
		t->edit.reset();
		t->edit_error.clear();
		t->conflict = false;
		editor().push_attributes(*t);
		editor().push(*t);
	}
	t->selected = dn;
	nav().visited(*t, dn);
	scroll_tree_to(*t, dn);
	t->entry_loading = true;
	t->deleted.reset();
	live().push_deleted(*t);
	t->groups_for.clear();
	t->groups_loading = false;
	t->groups_summary.clear();
	t->groups_note.clear();
	assign(*t->group_model, {});
	push_status(*t);
	run(
	  t,
	  [dn](std::unique_ptr<session> &s) { return load_entry(*s, dn); },
	  [this, dn](const std::shared_ptr<tab> &t, entry_load loaded) {
		  if (dn != t->selected) {
			  return;
		  }
		  auto &e = loaded.entry;
		  t->entry_loading = false;
		  if (!e) {
			  t->has_current = false;
			  t->edit.reset();
			  editor().push(*t);
			  t->rows.clear();
			  t->entry_title = rdn_label(dn);
			  t->entry_initials = "?";
			  t->entry_has_photo = false;
			  assign(*t->class_model, {});
			  editor().push_attributes(*t);
			  push_entry(*t);
			  account().load(t);
			  rights().load(t);
			  fail(*t, e.error());
			  return;
		  }
		  t->current = *e;
		  t->has_current = true;
		  if (t->rights && !same_dn(t->rights->dn, dn)) {
			  t->rights.reset();// the previous entry's; this one's are read below (load_rights)
		  }
		  if (t->editing) {
			  t->edit.emplace(e->user, t->schema);
			  rights().attach(*t);
			  t->edit_error.clear();
			  t->conflict = false;
		  }
		  t->rows = attribute_rows(e->user, &e->operational, value_describer(t->schema));
		  t->entry_title = display_name(e->user);
		  t->entry_initials = initials(t->entry_title);
		  t->entry_slot = avatar_slot(t->entry_title);
		  t->entry_kind_ = kind_of(e->user.find("objectClass"));
		  t->entry_has_photo = false;
		  if (const auto bytes = photo_value(e->user); !bytes.empty()) {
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
		  editor().push_attributes(*t);
		  push_entry(*t);
		  editor().push(*t);
		  load_groups(t);
		  account().show(t, dn, std::move(loaded.account));
		  rights().show(t, dn, std::move(loaded.rights));
		  set_status(*t, std::format("{} attributes", std::ranges::count_if(t->rows, &attribute_row::first)));
	  },
	  { .read = true, .stop = t->entry_stop.get_token() });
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
	b.set_groups_pathable(t.groups_pathable);
	b.set_groups_paths(t.groups_paths);
}

void app::load_groups(const std::shared_ptr<tab> &t)
{
	push_groups(*t);
	if (t->entry_view != 1 || !t->has_current || t->selected.empty() || t->groups_for == t->selected) {
		return;
	}
	const std::string dn = t->selected;
	const bool group = is_group(t->current.user);
	const bool paths = t->groups_paths;
	detail::restart(t->groups_stop);// a listing still running for this entry: read again
	t->groups_for = dn;
	t->groups_loading = true;
	t->groups_summary.clear();
	t->groups_note.clear();
	assign(*t->group_model, {});
	push_groups(*t);
	run(
	  t,
	  [dn, group, paths](std::unique_ptr<session> &s) {
		  return group ? s->group_members(dn) : paths ? s->group_memberships(dn) : s->token_memberships(dn);
	  },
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
		  t->groups_pathable = t->groups_paths || listing->server_resolved;
		  push_groups(*t);
	  },
	  { .read = true, .stop = t->groups_stop.get_token() });
}

void app::continue_reveal(const std::shared_ptr<tab> &t)
{
	if (!same_dn(t->reveal_target, t->selected) && editor().holds_entry(*t)) {
		t->reveal_target.clear();
		t->reveal_quiet = false;
		push_tree(*t);
		return;
	}
	if (t->filtered && filtering().reveal(t)) {
		return;
	}
	const auto step = t->tree.reveal(t->reveal_target);
	push_tree(*t);
	const bool quiet = std::exchange(t->reveal_quiet, false);
	if (step.visible) {
		t->reveal_target.clear();
		const std::string dn = step.dn;
		if (!quiet) {
			t->left_tab = 0;
		}
		if (!same_dn(dn, t->selected)) {
			select(t, dn);
		}
		scroll_tree_to(*t, dn);
		push_status(*t);
		return;
	}
	if (!step.load.empty()) {
		t->reveal_quiet = quiet;
		load_children(t, step.load);
		return;
	}
	if (quiet) {
		t->reveal_target.clear();// not under the tree (another naming context): shown, not placed
		return;
	}
	set_status(*t, std::format("{} is not under this connection's tree", std::exchange(t->reveal_target, {})), true);
}

void app::follow_link(const std::shared_ptr<tab> &t, const std::string &dn)
{
	if (same_dn(dn, t->selected) && unsaved(*t)) {
		return;
	}
	editor().leave_entry(t, [this, dn](const std::shared_ptr<tab> &t) {
		select(t, dn);
		if (t->filtered) {
			return;// the filtered tree is left as it is (select placed a result there)
		}
		t->reveal_target = dn;
		t->reveal_quiet = true;
		continue_reveal(t);
	});
}

void app::scroll_tree_to(tab &t, const std::string &dn)
{
	const auto rows = filtering().tree_rows(t);
	const auto it = std::ranges::find_if(rows, [&dn](const tree_row &r) { return !r.more && same_dn(r.dn, dn); });
	if (it == rows.end()) {
		return;
	}
	t.tree_scroll_row = static_cast<int>(it - rows.begin());
	++t.tree_scroll_serial;
	if (shown(t)) {
		const auto &b = ui_->global<Browser>();
		b.set_tree_scroll_row(t.tree_scroll_row);
		b.set_tree_scroll_serial(t.tree_scroll_serial);
	}
}

void app::reveal(std::string dn)
{
	const auto t = active();
	if (!t) {
		return;
	}
	const bool here = same_dn(dn, t->selected);
	const auto go = [this, dn = std::move(dn)](const std::shared_ptr<tab> &t) {
		t->reveal_target = dn;
		continue_reveal(t);
	};
	if (here) {
		go(t);
		return;
	}
	editor().leave_entry(t, go);
}

void app::tree_key(const std::shared_ptr<tab> &t, std::string_view key)
{
	auto rows = filtering().tree_rows(*t);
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
		editor().open_entry(t, rows.front().dn);
		return;
	}
	const auto i = static_cast<std::size_t>(it - rows.begin());
	const tree_row &row = *it;
	if (key == "up" && i > 0) {
		editor().open_entry(t, rows[i - 1].dn);
	} else if (key == "down" && i + 1 < rows.size()) {
		editor().open_entry(t, rows[i + 1].dn);
	} else if (key == "right") {
		if (row.expandable && !row.expanded) {
			toggle(t, row.dn);
		} else if (row.expanded && i + 1 < rows.size()) {
			editor().open_entry(t, rows[i + 1].dn);
		}
	} else if (key == "left") {
		if (row.expanded) {
			toggle(t, row.dn);
			return;
		}
		for (std::size_t j = i; j-- > 0;) {
			if (rows[j].depth < row.depth) {
				editor().open_entry(t, rows[j].dn);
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
			reconnection().reconnect_tab(t);// Refresh while waiting: try again now
		}
		return;
	}
	if (t->view != 0) {
		pages().load(t, true);
		return;
	}
	if (unsaved(*t)) {
		editor().leave_entry(t, [this](const std::shared_ptr<tab> &t) { refresh(t); });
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
	const int query = results().new_query(*t);
	if (typed && !raw && letters < min_search_letters) {
		if (words.empty()) {
			results().clear(t);
		}
		return;
	}
	const std::string base = !t->scope_dn.empty() ? t->scope_dn : t->roots.empty() ? std::string() : t->roots.front();
	t->results = { .base = base, .scope = t->scope, .text = t->search_text, .mode = t->search_mode };
	if (t->table.report) {
		t->table.report.reset();// a search of the user's: no longer the report
		results().push(*t);// its title and columns gone
	}
	const auto columns = t->table.requested();
	run(t,
	  results_page(*t, false, columns),
	  [this, query, columns](const std::shared_ptr<tab> &t, ldap::result<search_hits> hits) {
		  results().show_query(t, query, std::move(hits), columns);
	  },
	  { .read = true });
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
	run(t,
	  results_page(*t, true, columns),
	  [this, query, columns](const std::shared_ptr<tab> &t, ldap::result<search_hits> hits) {
		  if (query != t->query) {
			  return;
		  }
		  t->results.loading = false;
		  const auto after = std::exchange(t->results.when_loaded, {});
		  if (!hits) {
			  push_status(*t);
			  if (after) {
				  after(t, explain(hits.error()).summary);
			  } else if (hits.error().code != ldap::cond::canceled) {
				  fail(*t, hits.error());
			  }
			  return;
		  }
		  results().prepare_hits(*t, hits->entries, columns);
		  // Counted after the report post-filter: the rows shown, not the entries read.
		  t->note = hits->note_for(t->result_model->row_count() + hits->entries.size());
		  t->results.next = hits->next;
		  push_results(*t, hits->entries, true);
		  filtering().show(t, hits->entries, true);
		  set_status(*t, std::format("{} found", t->result_model->row_count() == 1 ? std::string("1 entry") : std::format("{} entries", t->result_model->row_count())));
		  if (after) {
			  after(t, {});
		  }
	  },
	  { .read = true });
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
		for (const auto &r : rows) {
			t.result_model->push_back(r);
		}
	} else {
		assign(*t.result_model, std::move(rows));
	}
	results().show(t, hits, append);
	push_status(t);
}

// The entries again, from another page: a bookmark, Back or Ctrl+K opened one.
void app::show_browse(tab &t)
{
	if (t.view == 0) {
		return;
	}
	t.view = 0;
	if (shown(t)) {
		pages().push(t);
	}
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
	editor().leave_entry(closing, [this, to_form](const std::shared_ptr<tab> &t) {
		// Looked up before the tab goes: a saved one by its name.
		const profile *p = nav().saved_profile(*t);
		const int saved = p != nullptr ? static_cast<int>(p - profiles_.data()) : -1;
		close_tab_now(t);
		if (!to_form) {
			return;
		}
		if (saved >= 0 && !connections().connecting()) {
			connections().open_profile(saved);// its password only if remembered
			return;
		}
		connections().new_connection();
		if (!connections().connecting()) {
			connections().fill_form(t->params, t->title);// no password: it is not kept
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
	compare().connection_closed(closing);
	if (tabs_.empty()) {
		active_ = -1;
		ui_->global<Browser>().set_status("");// the closed tab's last message
		refresh_tabs();
		if (browsing) {
			connections().show_welcome();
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
	live().stop(*t);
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
		editor().leave_entry(t, [this](const std::shared_ptr<tab> &) {
			if (close_requested() == slint::CloseRequestResponse::HideWindow) {
				(void)ui_->hide();
				slint::quit_event_loop();
			}
		});
		return slint::CloseRequestResponse::KeepWindowShown;
	}
	if (closing_) {
		closing_();
	}
	return slint::CloseRequestResponse::HideWindow;
}

}// namespace browser
