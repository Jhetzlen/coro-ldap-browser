// The Results tab as a table (columns picked by the user, kept with the
// saved connection, sorted by a header click) and the saved searches.
#include "app.hpp"
#include "app_detail.hpp"
#include "ldif.hpp"

#include <algorithm>
#include <cctype>
#include <chrono>
#include <format>
#include <fstream>
#include <utility>

namespace browser {

namespace {

	using detail::assign;
	using detail::to_string;

	constexpr ldap::search_scope scopes[] = {
		ldap::search_scope::base_object,
		ldap::search_scope::single_level,
		ldap::search_scope::whole_subtree,
	};

	// What a new connection's table shows until the user picks.
	const std::vector<std::string> default_columns{ "mail", "telephoneNumber" };

	auto lower(std::string_view s) -> std::string
	{
		std::string out(s);
		std::ranges::transform(out, out.begin(), [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
		return out;
	}

	auto index_of(const std::vector<std::string> &names, std::string_view name) -> int
	{
		const auto key = lower(name);
		for (std::size_t i = 0; i < names.size(); ++i) {
			if (lower(names[i]) == key) {
				return static_cast<int>(i);
			}
		}
		return -1;
	}

	auto collator() -> const text_collator &
	{
		static const text_collator c;
		return c;
	}

	auto scope_name(int scope) -> std::string_view
	{
		return scope == 0 ? "base" : scope == 1 ? "one level" : "subtree";
	}

	auto write_file(const std::string &path, const std::string &bytes) -> bool
	{
		std::ofstream out(path, std::ios::binary | std::ios::trunc);
		out.write(bytes.data(), static_cast<std::streamsize>(bytes.size()));
		return static_cast<bool>(out.flush());
	}

}// namespace

void app::connect_table_callbacks()
{
	const auto &rt = ui_->global<ResultsTable>();
	const auto with_active = [this](auto f) {
		return [this, f](auto... args) {
			if (auto t = active()) {
				f(t, args...);
			}
		};
	};
	rt.on_view_toggled(with_active([this](const auto &t) {
		t->table.table = ui_->global<ResultsTable>().get_view() == 1;
		t->table.picker_open = false;
		save_table_settings(*t);
		push_table(*t);
	}));
	rt.on_sort_clicked(with_active([this](const auto &t, int column) {
		auto &v = t->table;
		if (v.sort == column) {
			if (v.ascending) {
				v.ascending = false;
			} else {
				v.sort = -2;// third click: the server's order
			}
		} else {
			v.sort = column;
			v.ascending = true;
		}
		push_table_columns(*t);
		push_table_rows(*t, true);
	}));
	rt.on_column_removed(with_active([this](const auto &t, int index) { remove_column(t, index); }));
	rt.on_report_closed(with_active([this](const auto &t) {
		t->query_stop.request_stop();
		t->query_stop = {};
		++t->query;
		t->searched = false;
		t->note.clear();
		t->results.next.reset();
		t->result_cursor = -1;
		assign(*t->result_model, {});
		clear_table(*t);
		push_status(*t);
		leave_filter(t, true);
	}));
	rt.on_picker_opened(with_active([this](const auto &t) {
		t->table.picker_open = true;
		t->table.picker_filter.clear();
		push_table(*t);
	}));
	rt.on_picker_filter_changed(with_active([this](const auto &t) {
		t->table.picker_filter = to_string(ui_->global<ResultsTable>().get_picker_filter());
		push_column_choices(*t);
	}));
	rt.on_column_toggled(
	  with_active([this](const auto &t, const slint::SharedString &name) { toggle_column(t, to_string(name)); }));

	const auto &ss = ui_->global<SavedSearches>();
	ss.on_save_clicked(with_active([this](const auto &t) {
		t->table.saved_editing = -1;
		t->table.saved_draft = suggested_search_name(t->results.text);
		t->table.saved_error.clear();
		push_saved_searches(*t);
	}));
	ss.on_rename(with_active([this](const auto &t, int index) {
		const profile *p = saved_profile(*t);
		if (p == nullptr || index < 0 || static_cast<std::size_t>(index) >= p->search.searches.size()) {
			return;
		}
		t->table.saved_editing = index;
		t->table.saved_draft = p->search.searches[static_cast<std::size_t>(index)].name;
		t->table.saved_error.clear();
		push_saved_searches(*t);
	}));
	ss.on_cancelled(with_active([this](const auto &t) {
		t->table.saved_editing = -2;
		t->table.saved_error.clear();
		push_saved_searches(*t);
	}));
	ss.on_confirmed(with_active([this](const auto &t) { confirm_saved_search(t); }));
	ss.on_run(with_active([this](const auto &t, int index) { run_saved_search(t, index); }));
	ss.on_remove(with_active([this](const auto &t, int index) { delete_saved_search(t, index); }));
}

auto app::saved_profile(const tab &t) -> profile *
{
	const auto it = std::ranges::find(profiles_, t.title, &profile::name);
	return it != profiles_.end() ? &*it : nullptr;
}

void app::push_table(tab &t)
{
	auto &v = t.table;
	if (!v.loaded) {
		v.loaded = true;
		if (const profile *p = saved_profile(t)) {
			v.columns = p->search.columns;
			v.table = p->search.table;
		}
		if (v.columns.empty()) {
			v.columns = default_columns;
		}
	}
	if (active().get() != &t) {
		return;
	}
	const auto &rt = ui_->global<ResultsTable>();
	rt.set_view(v.table ? 1 : 0);
	rt.set_rows(v.model);
	rt.set_columns(v.column_model);
	rt.set_picker_choices(v.choice_model);
	rt.set_picker_open(v.picker_open);
	rt.set_picker_filter(slint::SharedString(v.picker_filter));
	rt.set_report(slint::SharedString(v.report ? v.report->title : std::string()));
	rt.set_report_filter(slint::SharedString(v.report ? v.report->query.filter : std::string()));
	push_table_columns(t);
	if (v.picker_open) {
		push_column_choices(t);
	}
	push_saved_searches(t);
	push_reports(t);
}

void app::prepare_hits(tab &t, std::vector<search_hit> &hits, const std::vector<std::string> &requested)
{
	const auto &shown = t.table.shown();
	const auto *report = t.table.report ? &*t.table.report : nullptr;
	std::vector<search_hit> kept;
	kept.reserve(hits.size());
	for (auto &h : hits) {
		auto e = table_entry(h, requested);
		if (report != nullptr && report->query.post_filter
			&& !report_keeps(report->kind, report->days, report->context, e)) {
			continue;
		}
		h.cells.clear();
		for (const auto &c : shown) {
			auto &cell = h.cells.emplace_back();
			if (const auto *values = e.find(c)) {
				for (const auto &value : *values) {
					cell.emplace_back(std::string_view(value));
				}
			}
		}
		kept.push_back(std::move(h));
	}
	hits = std::move(kept);
}

void app::table_results(tab &t, const std::vector<search_hit> &hits, bool append)
{
	auto &v = t.table;
	if (!append) {
		v.hits.clear();
		v.texts.clear();
	}
	const auto schema = v.schema ? v.schema : t.schema;
	const auto now = std::chrono::system_clock::now();
	const auto &shown = v.shown();
	for (const auto &h : hits) {
		v.hits.push_back(h);
		auto &texts = v.texts.emplace_back();
		for (std::size_t c = 0; c < shown.size(); ++c) {
			texts.push_back(c < h.cells.size() ? cell_text(shown[c], h.cells[c], schema.get(), now) : std::string());
		}
	}
	push_table_rows(t, !append);
	push_saved_searches(t);
}

void app::clear_table(tab &t)
{
	t.table.report.reset();
	t.table.hits.clear();
	t.table.texts.clear();
	push_table(t);
	push_table_rows(t, true);
}

void app::push_table_rows(tab &t, bool reset)
{
	auto &v = t.table;
	const auto before = v.order;
	if (v.sort == -2) {
		v.order.resize(v.hits.size());
		for (std::size_t i = 0; i < v.order.size(); ++i) {
			v.order[i] = i;
		}
	} else {
		v.order = table_order(v.hits, v.texts, v.sort, v.ascending, collator());
	}
	const auto row = [&v](std::size_t i) {
		std::vector<slint::SharedString> cells;
		for (const auto &text : v.texts[i]) {
			cells.emplace_back(text);
		}
		const auto &h = v.hits[i];
		return TableRow{
			.cells = std::make_shared<slint::VectorModel<slint::SharedString>>(std::move(cells)),
			.dn = slint::SharedString(h.dn),
			.kind = static_cast<int>(h.kind),
			.title = slint::SharedString(h.title),
		};
	};
	// A page added: the rows already there keep their order (a stable sort of
	// more rows), so only the new ones are inserted, where they sort.
	const auto merge = [&]() -> bool {
		if (reset || before.size() > v.order.size() || v.model->row_count() != before.size()) {
			return false;
		}
		std::vector<std::pair<std::size_t, std::size_t>> inserts;// position, hit
		std::size_t i = 0;
		for (std::size_t j = 0; j < v.order.size(); ++j) {
			if (i < before.size() && v.order[j] == before[i]) {
				++i;
			} else if (v.order[j] >= before.size()) {
				inserts.emplace_back(j, v.order[j]);
			} else {
				return false;
			}
		}
		if (i != before.size()) {
			return false;
		}
		for (const auto &[at, hit] : inserts) {
			v.model->insert(at, row(hit));
		}
		return true;
	};
	if (merge()) {
		return;
	}
	std::vector<TableRow> rows;
	rows.reserve(v.order.size());
	for (const auto i : v.order) {
		rows.push_back(row(i));
	}
	v.model->set_vector(std::move(rows));
}

void app::push_table_columns(const tab &t)
{
	const auto &v = t.table;
	std::vector<TableColumn> columns;
	const auto &shown = v.shown();
	for (std::size_t i = 0; i < shown.size(); ++i) {
		const bool sorted = v.sort == static_cast<int>(i);
		columns.push_back({ .name = slint::SharedString(shown[i]), .sort = sorted ? (v.ascending ? 1 : 2) : 0 });
	}
	assign(*v.column_model, std::move(columns));
	if (active().get() == &t) {
		ui_->global<ResultsTable>().set_name_sort(v.sort == -1 ? (v.ascending ? 1 : 2) : 0);
	}
}

void app::push_column_choices(tab &t)
{
	std::vector<std::string> seen;
	const auto add = [&seen](const ldap::entry &e) {
		for (const auto &a : e.attributes) {
			std::string name(a.type.text());
			if (index_of(seen, name) < 0) {
				seen.push_back(std::move(name));
			}
		}
	};
	if (t.has_current) {
		add(t.current.user);
		add(t.current.operational);
	}
	const auto schema = t.table.schema ? t.table.schema : t.schema;
	std::vector<Choice> rows;
	for (auto &c : column_choices(t.table.shown(), seen, schema.get(), t.table.picker_filter)) {
		rows.push_back({ .checked = c.checked, .detail = slint::SharedString(c.detail), .name = slint::SharedString(c.name) });
	}
	assign(*t.table.choice_model, std::move(rows));
	if (!t.table.kind_known && !t.table.kind_loading) {
		if (const auto it = std::ranges::find_if(tabs_, [&t](const auto &p) { return p.get() == &t; }); it != tabs_.end()) {
			read_server_kind(*it);// for the schema's attributes
		}
	}
}

void app::toggle_column(const std::shared_ptr<tab> &t, const std::string &name)
{
	if (!valid_column_name(name)) {
		return;
	}
	auto &v = t->table;
	if (const int at = index_of(v.shown(), name); at >= 0) {
		remove_column(t, at);
		push_column_choices(*t);
		return;
	}
	v.shown().push_back(name);
	if (v.report) {
		v.report->query.attributes.push_back(name);
	}
	save_table_settings(*t);
	push_table_columns(*t);
	push_column_choices(*t);
	// The results shown were read without it: read again.
	for (auto &h : v.hits) {
		h.cells.emplace_back();
	}
	for (auto &texts : v.texts) {
		texts.emplace_back();
	}
	push_table_rows(*t, true);
	if (t->searched) {
		requery(t);
	}
}

void app::remove_column(const std::shared_ptr<tab> &t, int index)
{
	auto &v = t->table;
	auto &shown = v.shown();
	if (index < 0 || static_cast<std::size_t>(index) >= shown.size()) {
		return;
	}
	const auto at = static_cast<std::size_t>(index);
	if (v.report) {
		if (const int a = index_of(v.report->query.attributes, shown[at]); a >= 0) {
			v.report->query.attributes.erase(v.report->query.attributes.begin() + a);
		}
	}
	shown.erase(shown.begin() + index);
	for (auto &h : v.hits) {
		if (at < h.cells.size()) {
			h.cells.erase(h.cells.begin() + index);
		}
	}
	for (auto &texts : v.texts) {
		if (at < texts.size()) {
			texts.erase(texts.begin() + index);
		}
	}
	if (v.sort == index) {
		v.sort = -2;
	} else if (v.sort > index) {
		--v.sort;
	}
	save_table_settings(*t);
	push_table_columns(*t);
	push_table_rows(*t, true);
}

void app::save_table_settings(tab &t)
{
	profile *p = saved_profile(t);
	if (p == nullptr || (p->search.columns == t.table.columns && p->search.table == t.table.table)) {
		return;
	}
	const auto before = p->search;
	p->search.columns = t.table.columns;
	p->search.table = t.table.table;
	if (auto written = save_profiles(profiles_file_, profiles_); !written) {
		p->search = before;
		set_status(t, std::format("The columns were not saved: {}", written.error()), true);
	}
}

void app::requery(const std::shared_ptr<tab> &t)
{
	if (t->results.next) {
		t->results.next.reset();// read again from the first page
	}
	const int query = ++t->query;
	t->query_stop.request_stop();
	t->query_stop = {};
	const auto requested = t->table.requested();
	const auto r = t->results;
	run(
	  t,
	  [r, requested, stop = t->query_stop.get_token()](std::unique_ptr<session> &s) {
		  return s->quick_search(r.base,
			scopes[std::clamp(r.scope, 0, 2)],
			r.text,
			static_cast<match_mode>(r.mode),
			stop,
			search_size_limit,
			nullptr,
			requested);
	  },
	  [this, query, requested](const std::shared_ptr<tab> &t, ldap::result<search_hits> hits) {
		  show_query_results(t, query, std::move(hits), requested);
	  });
}

void app::show_query_results(const std::shared_ptr<tab> &t,
  int query,
  ldap::result<search_hits> hits,
  const std::vector<std::string> &requested)
{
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
		t->results.next.reset();
		t->table.hits.clear();
		t->table.texts.clear();
		push_table_rows(*t, true);
		push_status(*t);
		leave_filter(t, true);
		fail(*t, hits.error());
		return;
	}
	prepare_hits(*t, hits->entries, requested);
	t->note = hits->note;
	t->results.next = hits->next;
	set_status(*t,
	  hits->entries.empty() ? std::string("No results") : std::format("{} entries found", hits->entries.size()));
	push_results(*t, hits->entries, false);
	filter_results(t, hits->entries, false);
}

auto app::export_table(tab &t, const std::string &path, bool csv) -> bool
{
	const auto &v = t.table;
	if (!v.table || v.hits.empty()) {
		return false;
	}
	std::vector<ldap::entry> entries;
	entries.reserve(v.order.size());
	for (const auto i : v.order) {
		entries.push_back(table_entry(v.hits[i], v.shown()));
	}
	const auto &b = ui_->global<Browser>();
	if (!write_file(path, csv ? table_csv(entries, v.shown()) : to_ldif(std::span<const ldap::entry>(entries)))) {
		b.set_dialog_error(slint::SharedString(std::format("Could not write {}", path)));
		return true;
	}
	close_dialog();
	const std::string what = entries.size() == 1 ? std::string("1 entry") : std::format("{} entries", entries.size());
	b.set_toast(slint::SharedString(std::format("Exported {}, {} columns", what, v.shown().size())));
	set_status(t, std::format("Exported {} as the table shows them to {}", what, path));
	return true;
}

// ---- saved searches

void app::push_saved_searches(const tab &t)
{
	if (active().get() != &t) {
		return;
	}
	const auto &ss = ui_->global<SavedSearches>();
	const profile *p = saved_profile(t);
	std::vector<SavedSearchItem> items;
	if (p != nullptr) {
		for (const auto &s : p->search.searches) {
			items.push_back({
			  .detail = slint::SharedString(std::format("{} · {}{}", s.text, scope_name(s.scope), s.base.empty() ? "" : " in " + s.base)),
			  .name = slint::SharedString(s.name),
			});
		}
	}
	assign(*t.table.saved_model, std::move(items));
	ss.set_items(t.table.saved_model);
	ss.set_available(p != nullptr);
	ss.set_can_save(p != nullptr && t.searched && !t.table.report && !t.results.text.empty());
	ss.set_editing(p != nullptr ? t.table.saved_editing : -2);
	ss.set_draft(slint::SharedString(t.table.saved_draft));
	ss.set_error(slint::SharedString(t.table.saved_error));
}

void app::confirm_saved_search(const std::shared_ptr<tab> &t)
{
	profile *p = saved_profile(*t);
	auto &v = t->table;
	if (p == nullptr || v.saved_editing == -2) {
		return;
	}
	v.saved_draft = to_string(ui_->global<SavedSearches>().get_draft());
	auto &searches = p->search.searches;
	const auto before = p->search;
	const std::string name = unique_search_name(searches, v.saved_draft, v.saved_editing);
	if (v.saved_editing == -1) {
		const auto &r = t->results;
		const bool first_root = !t->roots.empty() && same_dn(r.base, t->roots.front());
		searches.push_back({ .name = name, .text = r.text, .mode = r.mode, .base = first_root ? std::string() : r.base, .scope = r.scope });
	} else if (static_cast<std::size_t>(v.saved_editing) < searches.size()) {
		searches[static_cast<std::size_t>(v.saved_editing)].name = name;
	}
	if (auto written = save_profiles(profiles_file_, profiles_); !written) {
		p->search = before;
		v.saved_error = written.error();
		push_saved_searches(*t);
		return;
	}
	ui_->global<Browser>().set_toast(
	  slint::SharedString(v.saved_editing == -1 ? std::format("Saved \"{}\"", name) : std::format("Renamed to \"{}\"", name)));
	v.saved_editing = -2;
	v.saved_error.clear();
	push_saved_searches(*t);
}

void app::run_saved_search(const std::shared_ptr<tab> &t, int index)
{
	const profile *p = saved_profile(*t);
	if (p == nullptr || index < 0 || static_cast<std::size_t>(index) >= p->search.searches.size()) {
		return;
	}
	const saved_search s = p->search.searches[static_cast<std::size_t>(index)];
	const auto &b = ui_->global<Browser>();
	b.set_search_text(slint::SharedString(s.text));
	b.set_search_mode(std::clamp(s.mode, 0, 1));
	b.set_search_scope(std::clamp(s.scope, 0, 2));
	b.set_result_cursor(-1);
	t->scope_dn = s.base;
	if (!t->roots.empty() && same_dn(t->scope_dn, t->roots.front())) {
		t->scope_dn.clear();
	}
	push_scope(*t);
	search(false);
}

void app::delete_saved_search(const std::shared_ptr<tab> &t, int index)
{
	profile *p = saved_profile(*t);
	if (p == nullptr || index < 0 || static_cast<std::size_t>(index) >= p->search.searches.size()) {
		return;
	}
	const auto before = p->search;
	const std::string name = p->search.searches[static_cast<std::size_t>(index)].name;
	p->search.searches.erase(p->search.searches.begin() + index);
	if (auto written = save_profiles(profiles_file_, profiles_); !written) {
		p->search = before;
		set_status(*t, std::format("The saved search was not deleted: {}", written.error()), true);
		return;
	}
	t->table.saved_editing = -2;
	ui_->global<Browser>().set_toast(slint::SharedString(std::format("Deleted \"{}\"", name)));
	push_saved_searches(*t);
}

}// namespace browser
