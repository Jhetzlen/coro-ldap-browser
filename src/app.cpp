#include "app.hpp"

#include <algorithm>
#include <cstdint>
#include <format>
#include <span>
#include <utility>

namespace browser {

namespace {

	auto to_string(const slint::SharedString &s) -> std::string { return std::string(std::string_view(s)); }

	template<class T> void assign(slint::VectorModel<T> &model, std::vector<T> rows)
	{
		const std::size_t common = std::min(model.row_count(), rows.size());
		for (std::size_t i = 0; i < common; ++i) {
			model.set_row_data(i, std::move(rows[i]));
		}
		while (model.row_count() > rows.size()) {
			model.erase(model.row_count() - 1);
		}
		for (std::size_t i = common; i < rows.size(); ++i) {
			model.push_back(std::move(rows[i]));
		}
	}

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
		case auth_method::gssapi:
			return p.username.empty() ? std::string("Kerberos") : std::format("{} (Kerberos)", p.username);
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
		case auth_method::gssapi:
			return "Kerberos";
		}
		return {};
	}

	// Typed searches start at this many code points.
	constexpr std::size_t min_search_letters = 2;

	auto fold_length(std::string_view word) -> std::size_t
	{
		return static_cast<std::size_t>(
		  std::ranges::count_if(word, [](char c) { return (static_cast<unsigned char>(c) & 0xC0U) != 0x80U; }));
	}

	constexpr ldap::search_scope scopes[] = {
		ldap::search_scope::base_object,
		ldap::search_scope::single_level,
		ldap::search_scope::whole_subtree,
	};

}// namespace

struct app::backend
{
	// Touched only on the worker thread.
	std::unique_ptr<session> conn{};
	// Last: joined before the session goes.
	worker thread{};
};

struct app::tab
{
	std::string title{};
	connect_params params{};
	std::unique_ptr<backend> io = std::make_unique<backend>();
	int generation = 0;
	int pending = 0;

	std::vector<std::string> roots{};
	dit_tree tree{};
	std::vector<attribute_row> rows{};
	std::string selected{};
	std::string reveal_target{};
	bool entry_loading = false;
	bool operational_open = false;

	std::string entry_title{};
	std::string entry_initials{};
	int entry_slot = 0;
	entry_kind entry_kind_ = entry_kind::other;
	slint::Image entry_photo{};
	bool entry_has_photo = false;
	std::vector<std::string> entry_classes{};

	std::string status{};
	std::string error{};
	std::string details{};
	bool searched = false;
	std::string note{};

	std::string search_text{};
	int search_mode = 0;
	int scope = 2;
	std::string scope_dn{};// empty: the first root
	int result_cursor = -1;
	int query = 0;
	std::stop_source query_stop{};
	int left_tab = 0;
	std::string attribute_filter{};

	std::shared_ptr<slint::VectorModel<TreeRow>> tree_model = std::make_shared<slint::VectorModel<TreeRow>>();
	std::shared_ptr<slint::VectorModel<AttrRow>> attribute_model = std::make_shared<slint::VectorModel<AttrRow>>();
	std::shared_ptr<slint::VectorModel<ResultRow>> result_model = std::make_shared<slint::VectorModel<ResultRow>>();
	std::shared_ptr<slint::VectorModel<slint::SharedString>> class_model =
	  std::make_shared<slint::VectorModel<slint::SharedString>>();
};

app::app(slint::ComponentHandle<AppWindow> ui,
  std::filesystem::path profiles_file,
  std::unique_ptr<secret_store> secrets)
  : ui_(std::move(ui)), profiles_file_(std::move(profiles_file)), profiles_(load_profiles(profiles_file_)),
	tab_model_(std::make_shared<slint::VectorModel<ConnectionInfo>>()),
	profile_model_(std::make_shared<slint::VectorModel<ProfileCard>>()), secrets_(std::move(secrets))
{
	const auto &b = ui_->global<Browser>();
	b.set_connections(tab_model_);
	b.set_profiles(profile_model_);
	b.set_gssapi_available(gssapi_available());
	push_profiles();

	b.on_connection_selected([this](int i) { activate(static_cast<std::size_t>(i)); });
	b.on_connection_closed([this](int i) { close_tab(static_cast<std::size_t>(i)); });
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
	b.on_select_entry(with_active([this](const auto &t, const slint::SharedString &dn) {
		select(t, to_string(dn));
		narrow_search(*t, to_string(dn));
	}));
	b.on_select_result(with_active([this](const auto &t, const slint::SharedString &dn) { select(t, to_string(dn)); }));
	b.on_scope_cleared(with_active([this](const auto &t) {
		t->scope_dn.clear();
		push_scope(*t);
		search(true);
	}));
	b.on_tree_key(with_active([this](const auto &t, const slint::SharedString &key) { tree_key(t, to_string(key)); }));
	b.on_refresh(with_active([this](const auto &t) { refresh(t); }));
	b.on_reveal(with_active([this](const auto &t, const slint::SharedString &dn) {
		t->reveal_target = to_string(dn);
		continue_reveal(t);
	}));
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

// Runs work(session) on the tab's worker, then done(tab, result) on the UI
// thread if the tab still exists and was not reconnected in between.
template<class Work, class Done> void app::run(const std::shared_ptr<tab> &t, Work work, Done done)
{
	++t->pending;
	refresh_tabs();
	push_status(*t);
	backend *io = t->io.get();
	t->io->thread.post([this,
						 io,
						 weak = std::weak_ptr<tab>(t),
						 work = std::move(work),
						 done = std::move(done),
						 generation = t->generation]() mutable {
		auto r = work(io->conn);
		slint::invoke_from_event_loop([this, weak, r = std::move(r), done = std::move(done), generation]() mutable {
			const auto t = weak.lock();
			if (!t) {
				return;
			}
			--t->pending;
			if (generation == t->generation) {
				done(t, std::move(r));
			}
			refresh_tabs();
			push_status(*t);
		});
	});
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

void app::set_page(int page) { ui_->global<Browser>().set_page(page); }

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
	set_page(page_browse);
	push_scope(t);
	push_entry(t);
	push_status(t);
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
	for (auto &r : t.tree.rows()) {
		rows.push_back({
		  .depth = r.depth,
		  .dn = slint::SharedString(r.dn),
		  .expandable = r.expandable,
		  .expanded = r.expanded,
		  .kind = static_cast<int>(r.kind),
		  .label = slint::SharedString(r.label),
		  .loading = r.loading,
		});
	}
	assign(*t.tree_model, std::move(rows));
}

void app::push_attributes(tab &t)
{
	const auto shown_rows = filter_rows(t.rows, t.attribute_filter);
	std::vector<AttrRow> rows;
	for (std::size_t i = 0; i < shown_rows.size(); ++i) {
		const auto &r = shown_rows[i];
		if (i == 0 || shown_rows[i - 1].group != r.group) {
			const auto count =
			  std::ranges::count_if(shown_rows, [&r](const auto &o) { return o.group == r.group && o.first; });
			const bool collapsed = r.group == section::operational && !t.operational_open;
			rows.push_back({
			  .binary = false,
			  .collapsed = collapsed,
			  .count = static_cast<int>(count),
			  .first = false,
			  .full = {},
			  .header = true,
			  .name = slint::SharedString(section_title(r.group)),
			  .value = {},
			});
		}
		if (r.group == section::operational && !t.operational_open) {
			continue;
		}
		rows.push_back({
		  .binary = r.binary,
		  .collapsed = false,
		  .count = 0,
		  .first = r.first,
		  .full = slint::SharedString(r.full),
		  .header = false,
		  .name = slint::SharedString(r.name),
		  .value = slint::SharedString(r.value),
		});
	}
	assign(*t.attribute_model, std::move(rows));
}

void app::refresh_tabs()
{
	std::vector<ConnectionInfo> infos;
	for (const auto &t : tabs_) {
		const int security = t->params.security == transport::ldapi ? 2 : uses_tls(t->params.security) ? 1 : 0;
		infos.push_back({
		  .busy = t->pending > 0,
		  .error = !t->error.empty(),
		  .identity = slint::SharedString(identity(t->params)),
		  .initials = slint::SharedString(initials(t->title)),
		  .security = security,
		  .server = slint::SharedString(server_url(t->params)),
		  .slot = avatar_slot(t->title),
		  .title = slint::SharedString(t->title),
		});
	}
	assign(*tab_model_, std::move(infos));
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
	auto why = explain(e);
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
	  [dn](std::unique_ptr<session> &s) { return s->children(dn); },
	  [this, dn](const std::shared_ptr<tab> &t, ldap::result<std::vector<tree_child>> children) {
		  if (!children) {
			  t->tree.set_failed(dn);
			  t->reveal_target.clear();
			  fail(*t, children.error());
		  } else {
			  const std::size_t n = children->size();
			  t->tree.set_children(dn, std::move(*children));
			  set_status(
				*t, n == 0 ? std::format("No children under {}", dn) : std::format("{} children under {}", n, dn));
		  }
		  push_tree(*t);
		  if (!t->reveal_target.empty()) {
			  continue_reveal(t);
		  }
	  });
}

void app::select(const std::shared_ptr<tab> &t, const std::string &dn)
{
	stash(*t);
	t->selected = dn;
	t->entry_loading = true;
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
			  t->rows.clear();
			  t->entry_title = rdn_label(dn);
			  t->entry_initials = "?";
			  t->entry_has_photo = false;
			  assign(*t->class_model, {});
			  push_attributes(*t);
			  push_entry(*t);
			  fail(*t, e.error());
			  return;
		  }
		  t->rows = attribute_rows(e->user, &e->operational);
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
		  set_status(*t, std::format("{} attributes", std::ranges::count_if(t->rows, &attribute_row::first)));
	  });
}

void app::continue_reveal(const std::shared_ptr<tab> &t)
{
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
	if (const auto t = active()) {
		t->reveal_target = std::move(dn);
		continue_reveal(t);
	}
}

void app::tree_key(const std::shared_ptr<tab> &t, std::string_view key)
{
	const auto rows = t->tree.rows();
	if (rows.empty()) {
		return;
	}
	const auto it = std::ranges::find(rows, t->selected, &tree_row::dn);
	if (it == rows.end()) {
		select(t, rows.front().dn);
		return;
	}
	const auto i = static_cast<std::size_t>(it - rows.begin());
	const tree_row &row = *it;
	if (key == "up" && i > 0) {
		select(t, rows[i - 1].dn);
	} else if (key == "down" && i + 1 < rows.size()) {
		select(t, rows[i + 1].dn);
	} else if (key == "right") {
		if (row.expandable && !row.expanded) {
			toggle(t, row.dn);
		} else if (row.expanded && i + 1 < rows.size()) {
			select(t, rows[i + 1].dn);
		}
	} else if (key == "left") {
		if (row.expanded) {
			toggle(t, row.dn);
			return;
		}
		for (std::size_t j = i; j-- > 0;) {
			if (rows[j].depth < row.depth) {
				select(t, rows[j].dn);
				return;
			}
		}
	} else if (key == "toggle") {
		toggle(t, row.dn);
	}
}

void app::refresh(const std::shared_ptr<tab> &t)
{
	if (t->selected.empty()) {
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
			t->result_cursor = -1;
			assign(*t->result_model, {});
			push_status(*t);
		}
		return;
	}
	const std::string base = !t->scope_dn.empty() ? t->scope_dn : t->roots.empty() ? std::string() : t->roots.front();
	run(
	  t,
	  [base,
		scope = scopes[t->scope],
		text = t->search_text,
		mode = static_cast<match_mode>(t->search_mode),
		stop = t->query_stop.get_token()](
		std::unique_ptr<session> &s) { return s->quick_search(base, scope, text, mode, stop); },
	  [this, query](const std::shared_ptr<tab> &t, ldap::result<search_hits> hits) {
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
			  t->note.clear();
			  fail(*t, hits.error());
			  return;
		  }
		  t->note = hits->note;
		  set_status(*t,
			hits->entries.empty() ? std::string("No results") : std::format("{} entries found", hits->entries.size()));
		  std::vector<ResultRow> rows;
		  for (const auto &e : hits->entries) {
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
		  assign(*t->result_model, std::move(rows));
		  push_status(*t);
	  });
}

// The tree node, or the parent of a leaf, becomes the search base.
void app::narrow_search(tab &t, const std::string &dn)
{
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

void app::close_tab(std::size_t index)
{
	if (index >= tabs_.size()) {
		return;
	}
	if (const auto a = active()) {
		stash(*a);
	}
	const bool browsing = ui_->global<Browser>().get_page() == page_browse;
	const auto closing = tabs_[index];
	tabs_.erase(tabs_.begin() + static_cast<std::ptrdiff_t>(index));
	retire(closing);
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

// Its worker may be stuck on a slow server: join it on a thread of its own.
void app::retire(const std::shared_ptr<tab> &t)
{
	++t->generation;
	if (t->io) {
		closers_.emplace_back([io = std::move(t->io)]() mutable { io.reset(); });
	}
}

auto app::read_form() const -> connect_params
{
	const auto &b = ui_->global<Browser>();
	return {
		.security = static_cast<transport>(std::clamp(b.get_form_security(), 0, 3)),
		.host = to_string(b.get_form_host()),
		.port = to_string(b.get_form_port()),
		.auth = static_cast<auth_method>(std::clamp(b.get_form_auth(), 0, 4)),
		.bind_dn = to_string(b.get_form_bind_dn()),
		.username = to_string(b.get_form_username()),
		.authz_id = to_string(b.get_form_authz_id()),
		.password = to_string(b.get_form_password()),
		.allow_cleartext_passwords = b.get_form_allow_cleartext(),
		.verify_certificate = b.get_form_verify(),
		.ca_file = to_string(b.get_form_ca_file()),
		.cert_file = to_string(b.get_form_cert_file()),
		.key_file = to_string(b.get_form_key_file()),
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
	b.set_form_allow_cleartext(p.allow_cleartext_passwords);
	b.set_form_verify(p.verify_certificate);
	b.set_form_ca_file(slint::SharedString(p.ca_file));
	b.set_form_cert_file(slint::SharedString(p.cert_file));
	b.set_form_key_file(slint::SharedString(p.key_file));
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
		b.set_form_busy(false);
		b.set_form_message("");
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
	const bool remember = save && b.get_form_remember_password() && needs_password(p.auth);

	auto t = std::make_shared<tab>();
	t->title = connection_title(p, name);
	t->params = p;
	t->params.password.clear();
	connecting_ = t;
	b.set_form_busy(true);
	run(
	  t,
	  [p](std::unique_ptr<session> &s) -> ldap::result<std::vector<std::string>> {
		  auto opened = session::open(p);
		  if (!opened) {
			  return std::unexpected(std::move(opened.error()));
		  }
		  s = std::make_unique<session>(std::move(*opened));
		  return s->roots();
	  },
	  [this, p, name, save, remember](const std::shared_ptr<tab> &t, ldap::result<std::vector<std::string>> roots) {
		  const auto &b = ui_->global<Browser>();
		  connecting_.reset();
		  b.set_form_busy(false);
		  if (!roots) {
			  const auto why = explain(roots.error());
			  b.set_form_message(slint::SharedString(why.summary));
			  b.set_form_details(slint::SharedString(why.details));
			  retire(t);
			  return;
		  }
		  connected(t, *roots);
		  if (save) {
			  save_profile(t, p, name.empty() ? t->title : name, remember);
		  }
	  });
}

void app::connected(const std::shared_ptr<tab> &t, const std::vector<std::string> &roots)
{
	t->roots = roots;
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

void app::save_profile(const std::shared_ptr<tab> &t, const connect_params &p, std::string name, bool remember)
{
	profile saved{ .name = std::move(name), .params = p, .remember_password = remember };
	saved.params.password.clear();
	const auto same = std::ranges::find(profiles_, saved.name, &profile::name);
	std::optional<secret_id> stale;
	if (same != profiles_.end()) {
		if (same->remember_password && (!remember || secret_for(same->params) != secret_for(p))) {
			stale = secret_for(same->params);
		}
		*same = saved;
	} else {
		profiles_.push_back(saved);
	}
	if (auto written = save_profiles(profiles_file_, profiles_); !written) {
		set_status(*t, std::format("Connected, but the connection was not saved: {}", written.error()), true);
	}
	push_profiles();
	if (!remember && !stale) {
		return;
	}
	++secret_jobs_;
	secrets_worker_.post(
	  [this, weak = std::weak_ptr<tab>(t), id = secret_for(p), password = p.password, remember, stale] {
		  std::expected<void, std::string> done{};
		  if (stale) {
			  (void)secrets_->erase(*stale);
		  }
		  if (remember) {
			  done = secrets_->store(id, password);
		  }
		  slint::invoke_from_event_loop([this, weak, done = std::move(done)] {
			  --secret_jobs_;
			  const auto t = weak.lock();
			  if (t && !done) {
				  set_status(*t, "Connected; the password was not saved", true, done.error());
			  }
		  });
	  });
}

}// namespace browser
