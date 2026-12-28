// Bulk edit of the search results: the dialog that chooses the results and
// the change, reads them, previews each entry's before and after (and
// exports it as LDIF), then sends the writes with Cancel stopping between
// requests and shows each entry's outcome. What to send is bulk_edit.hpp's.
#include "app_bulk.hpp"
#include "app_edit.hpp"
#include "app_files.hpp"
#include "file_io.hpp"
#include "results_table.hpp"
#include "text.hpp"

#include <algorithm>
#include <format>
#include <ranges>
#include <set>
#include <utility>

namespace browser {

// The bulk dialog's state.
struct bulk_editor::bulk_dialog
{
	std::vector<bulk_target> targets{};// the results, as listed
	std::vector<int> kinds{};
	std::vector<bool> chosen{};
	std::optional<bulk_plan> plan{};
	int group_query = 0;// one per search for a group
	int generation = 0;// one per dialog opened, or preview asked: older answers are dropped
};

namespace {

	using detail::expand_home;
	using detail::to_string;

	// The rest of a search read for a bulk edit: at most this many entries in all.
	constexpr std::size_t max_bulk_entries = 10'000;

	auto explain_summary(const ldap::error &e) -> std::string { return explain(e).summary; }
	auto explain_ad_summary(const ldap::error &e) -> std::string { return explain(e, true).summary; }

	auto rows_of(const std::vector<bulk_line> &lines) -> std::shared_ptr<slint::VectorModel<BulkLine>>
	{
		std::vector<BulkLine> rows;
		rows.reserve(lines.size());
		for (const auto &l : lines) {
			rows.push_back({ .dn = slint::SharedString(l.dn),
			  .kind = l.kind,
			  .text = slint::SharedString(l.text),
			  .title = slint::SharedString(l.title) });
		}
		return std::make_shared<slint::VectorModel<BulkLine>>(std::move(rows));
	}

	// The entries chosen, and with `rest` the search's later pages, read for the plan.
	struct bulk_read
	{
		std::vector<bulk_target> targets{};
		bulk_context context{};
	};

	auto request_of(const BulkEdit &g) -> bulk_request
	{
		return { .op = static_cast<bulk_op>(std::clamp(g.get_op(), 0, 5)),
			.attribute = to_string(g.get_attribute()),
			.values = { to_string(g.get_value()) },
			.group = to_string(g.get_group()) };
	}

	auto chosen_of(const std::vector<bulk_target> &targets, const std::vector<bool> &chosen) -> std::vector<bulk_target>
	{
		std::vector<bulk_target> out;
		for (std::size_t i = 0; i < targets.size(); ++i) {
			if (chosen[i]) {
				out.push_back(targets[i]);
			}
		}
		return out;
	}

	// The search's later pages, as "More results" would read them, added to `targets`.
	auto read_rest(session &s, const tab::result_pages &rest, std::vector<bulk_target> &targets)
	  -> task<ldap::result<void>>
	{
		std::set<std::string> seen;
		for (const auto &x : targets) {
			seen.insert(dn_key(x.dn));
		}
		std::optional<page_token> next = rest.next;
		while (next && targets.size() < max_bulk_entries) {
			auto page = co_await s.quick_search(rest.base,
			  detail::scope_of(rest.scope),
			  rest.text,
			  static_cast<match_mode>(rest.mode),
			  {},
			  search_size_limit,
			  &*next);
			if (!page) {
				co_return std::unexpected(std::move(page.error()));
			}
			for (auto &h : page->entries) {
				if (seen.insert(dn_key(h.dn)).second) {
					targets.push_back({ .dn = std::move(h.dn), .title = std::move(h.title) });
				}
			}
			next = std::move(page->next);
		}
		co_return ldap::result<void>{};
	}

	auto read_for_plan(session &s,
	  bulk_request request,
	  std::vector<bulk_target> targets,
	  std::optional<tab::result_pages> rest) -> task<ldap::result<bulk_read>>
	{
		bulk_read out{ .targets = std::move(targets) };
		if (rest) {
			if (auto done = co_await read_rest(s, *rest, out.targets); !done) {
				co_return std::unexpected(std::move(done.error()));
			}
		}
		std::vector<std::string> dns;
		dns.reserve(out.targets.size());
		for (const auto &x : out.targets) {
			dns.push_back(x.dn);
		}
		auto context = co_await s.bulk_state(std::move(request), std::move(dns));
		if (!context) {
			co_return std::unexpected(std::move(context.error()));
		}
		out.context = std::move(*context);
		co_return out;
	}

	void show_preview(const BulkEdit &g, const bulk_plan &plan)
	{
		const std::size_t changes = plan.changes();
		const std::size_t unchanged = plan.count(bulk_status::unchanged);
		const std::size_t blocked = plan.count(bulk_status::blocked);
		std::string headline = bulk_headline(plan) + (changes > 0 ? "?" : "");
		if (unchanged > 0 || blocked > 0) {
			headline += std::format(" ({} unchanged, {} skipped)", unchanged, blocked);
		}
		g.set_headline(slint::SharedString(headline));
		g.set_warning(slint::SharedString(text::joined(plan.warnings, " ")));
		g.set_lines(rows_of(preview_lines(plan)));
		g.set_can_apply(changes > 0);
		g.set_apply_label(slint::SharedString(changes > 0 ? bulk_headline(plan) : std::string("Nothing to change")));
		g.set_export_note("");
		g.set_finished(false);
		g.set_stage(1);
	}

}// namespace

void bulk_editor::connect_callbacks()
{
	bulk_ = std::make_shared<bulk_dialog>();
	const auto &g = ui_->global<BulkEdit>();
	g.on_opened(with_active([this](const auto &t) { open(t); }));
	g.on_toggled([this](int index) {
		const auto i = static_cast<std::size_t>(index);
		if (index < 0 || i >= bulk_->chosen.size()) {
			return;
		}
		bulk_->chosen[i] = !bulk_->chosen[i];
		// That row alone: the list keeps its scroll position.
		const auto &g = ui_->global<BulkEdit>();
		const auto model = g.get_entries();
		if (auto row = model->row_data(i)) {
			row->checked = bulk_->chosen[i];
			model->set_row_data(i, *row);
		}
		g.set_chosen(static_cast<int>(std::ranges::count(bulk_->chosen, true)));
	});
	g.on_all([this](bool all) {
		std::fill(bulk_->chosen.begin(), bulk_->chosen.end(), all);
		push_choices();
	});
	g.on_attribute_edited(with_active([this](const auto &t) { suggest_attributes(*t); }));
	g.on_attribute_picked([this](const slint::SharedString &name) {
		const auto &g = ui_->global<BulkEdit>();
		g.set_attribute(name);
		g.set_suggestions(std::make_shared<slint::VectorModel<Choice>>());
	});
	g.on_group_edited(with_active([this](const auto &t) { search_group(t); }));
	g.on_group_picked([this](const slint::SharedString &dn) {
		const auto &g = ui_->global<BulkEdit>();
		++bulk_->group_query;
		g.set_group(dn);
		g.set_group_note("");
		g.set_groups(std::make_shared<slint::VectorModel<BulkChoice>>());
	});
	g.on_review(with_active([this](const auto &t) { review(t); }));
	g.on_back([this] {
		++bulk_->generation;
		bulk_->plan.reset();
		ui_->global<Browser>().set_dialog_error("");
		ui_->global<BulkEdit>().set_stage(0);
	});
	g.on_export_ldif([this] { export_plan(); });
	g.on_apply(with_active([this](const auto &t) { apply(t); }));
}

void bulk_editor::open(const std::shared_ptr<tab> &t)
{
	auto &d = *bulk_;
	d = { .generation = d.generation + 1 };
	for (std::size_t i = 0; i < t->result_model->row_count(); ++i) {
		const auto row = t->result_model->row_data(i);
		if (!row) {
			continue;
		}
		d.targets.push_back({ .dn = to_string(row->dn), .title = to_string(row->title) });
		d.kinds.push_back(row->kind);
		d.chosen.push_back(true);
	}
	const bool ad = ad_family(t->server_type);
	const auto &g = ui_->global<BulkEdit>();
	app_.files().forget_replace();
	g.set_stage(0);
	g.set_active_directory(ad);
	// Never the last use's operation or target.
	g.set_op(0);
	g.set_attribute("");
	g.set_value("");
	g.set_group("");
	g.set_group_note("");
	g.set_groups(std::make_shared<slint::VectorModel<BulkChoice>>());
	g.set_suggestions(std::make_shared<slint::VectorModel<Choice>>());
	g.set_has_more(!t->table.report && t->results.next.has_value());
	g.set_whole_search(false);
	g.set_headline("");
	g.set_warning("");
	g.set_lines(std::make_shared<slint::VectorModel<BulkLine>>());
	g.set_finished(false);
	g.set_export_note("");
	g.set_sent(0);
	g.set_total(0);
	if (std::string_view(g.get_export_path()).empty()) {
		g.set_export_path("~/bulk-edit.ldif");
	}
	push_choices();
	const auto &b = ui_->global<Browser>();
	b.set_dialog_error("");
	b.set_dialog_busy(false);
	b.set_dialog_stopping(false);
	b.set_dialog("bulk");
}

void bulk_editor::suggest_attributes(const tab &t)
{
	constexpr std::size_t shown = 5;
	const auto &g = ui_->global<BulkEdit>();
	const std::string typed(text::trim(std::string_view(g.get_attribute())));
	std::vector<Choice> rows;
	if (!typed.empty()) {
		auto found = column_choices({}, {}, t.schema.get(), typed);
		// The names it starts come before those that hold it.
		std::ranges::stable_partition(found, [&typed](const column_choice &c) {
			return text::ascii_lower(c.name).starts_with(text::ascii_lower(typed));
		});
		for (const auto &c : found) {
			if (text::iequals(c.name, typed)) {
				if (t.schema && t.schema->attribute(typed) != nullptr) {
					rows.clear();// typed in full: nothing to suggest
					break;
				}
				continue;// the choice "as typed": no suggestion
			}
			if (rows.size() < shown) {
				rows.push_back({ .checked = false, .detail = slint::SharedString(c.detail), .name = slint::SharedString(c.name) });
			}
		}
	}
	g.set_suggestions(std::make_shared<slint::VectorModel<Choice>>(std::move(rows)));
}

void bulk_editor::search_group(const std::shared_ptr<tab> &t)
{
	const auto &g = ui_->global<BulkEdit>();
	const std::string typed = to_string(g.get_group());
	const int query = ++bulk_->group_query;
	g.set_group_note("");
	if (typed.contains('=') || !picker_ready(typed)) {
		g.set_groups(std::make_shared<slint::VectorModel<BulkChoice>>());
		return;
	}
	run(
	  t,
	  [typed](std::unique_ptr<session> &s) { return s->pick_entries(typed, true); },
	  [this, query, generation = bulk_->generation](const std::shared_ptr<tab> &, ldap::result<search_hits> hits) {
		  constexpr std::size_t shown = 6;
		  if (query != bulk_->group_query || generation != bulk_->generation) {
			  return;
		  }
		  const auto &g = ui_->global<BulkEdit>();
		  std::vector<BulkChoice> rows;
		  if (!hits) {
			  g.set_group_note(slint::SharedString(explain(hits.error()).summary));
		  } else {
			  for (const auto &h : hits->entries | std::views::take(shown)) {
				  rows.push_back({ .checked = false,
					.dn = slint::SharedString(h.dn),
					.kind = static_cast<int>(h.kind),
					.title = slint::SharedString(h.title.empty() ? rdn_label(h.dn) : h.title) });
			  }
			  g.set_group_note(rows.empty()					  ? "No group with that name"
							   : hits->entries.size() > shown ? "More groups match: type more of the name"
															  : "");
		  }
		  g.set_groups(std::make_shared<slint::VectorModel<BulkChoice>>(std::move(rows)));
	  },
	  { .read = true });
}

void bulk_editor::push_choices()
{
	const auto &d = *bulk_;
	std::vector<BulkChoice> rows;
	rows.reserve(d.targets.size());
	int chosen = 0;
	for (std::size_t i = 0; i < d.targets.size(); ++i) {
		chosen += d.chosen[i] ? 1 : 0;
		rows.push_back({ .checked = d.chosen[i],
		  .dn = slint::SharedString(d.targets[i].dn),
		  .kind = d.kinds[i],
		  .title = slint::SharedString(d.targets[i].title.empty() ? rdn_label(d.targets[i].dn) : d.targets[i].title) });
	}
	const auto &g = ui_->global<BulkEdit>();
	g.set_entries(std::make_shared<slint::VectorModel<BulkChoice>>(std::move(rows)));
	g.set_chosen(chosen);
}

void bulk_editor::review(const std::shared_ptr<tab> &t)
{
	const auto &g = ui_->global<BulkEdit>();
	const auto &b = ui_->global<Browser>();
	bulk_request request = request_of(g);
	if (const auto why = bulk_input_error(request); !why.empty()) {
		b.set_dialog_error(slint::SharedString(why));
		return;
	}
	auto &d = *bulk_;
	std::vector<bulk_target> targets = chosen_of(d.targets, d.chosen);
	std::optional<tab::result_pages> rest;
	if (g.get_whole_search() && t->results.next) {
		rest = t->results;
	}
	if (targets.empty() && !rest) {
		return;
	}
	b.set_dialog_busy(true);
	b.set_dialog_error("");
	const int generation = ++d.generation;
	run(
	  t,
	  [request, targets = std::move(targets), rest = std::move(rest)](std::unique_ptr<session> &s) mutable {
		  return read_for_plan(*s, std::move(request), std::move(targets), std::move(rest));
	  },
	  [this, generation, request](const std::shared_ptr<tab> &t, ldap::result<bulk_read> read) {
		  if (generation != bulk_->generation || ui_->global<Browser>().get_dialog() != "bulk") {
			  return;
		  }
		  if (!read) {
			  app_.editor().dialog_failed(read.error());
			  return;
		  }
		  ui_->global<Browser>().set_dialog_busy(false);
		  read->context.is_self = [params = t->params](
									std::string_view dn, const ldap::entry &e) { return bound_to(params, dn, e); };
		  auto plan = plan_bulk(request, read->targets, read->context);
		  show_preview(ui_->global<BulkEdit>(), plan);
		  bulk_->plan = std::move(plan);
	  },
	  { .read = true });
}

void bulk_editor::export_plan()
{
	if (!bulk_->plan) {
		return;
	}
	const auto &g = ui_->global<BulkEdit>();
	const std::string path = expand_home(to_string(g.get_export_path()));
	if (path.empty() || !app_.files().may_write(to_string(g.get_export_path()))) {
		return;
	}
	app_.files().forget_replace();
	if (write_file(path, bulk_ldif(*bulk_->plan))) {
		g.set_export_note(slint::SharedString(
		  std::format("Saved {} change records to {}: nothing has been sent yet", bulk_->plan->changes(), path)));
	} else {
		g.set_export_note(slint::SharedString(std::format("Could not write {}", path)));
	}
}

void bulk_editor::apply(const std::shared_ptr<tab> &t)
{
	if (!bulk_->plan || bulk_->plan->changes() == 0) {
		return;
	}
	const auto &b = ui_->global<Browser>();
	b.set_dialog_busy(true);
	b.set_dialog_stopping(false);
	b.set_dialog_error("");
	const auto &g = ui_->global<BulkEdit>();
	g.set_stage(2);
	g.set_finished(false);
	g.set_sent(0);
	g.set_total(static_cast<int>(bulk_->plan->changes()));
	const auto [stop, op] = app_.start_operation();
	const int generation = bulk_->generation;
	auto plan = std::make_shared<const bulk_plan>(std::move(*bulk_->plan));
	bulk_->plan.reset();
	run(
	  t,
	  [this, plan, stop, generation](std::unique_ptr<session> &s) -> task<std::vector<bulk_outcome>> {
		  std::function<void(std::size_t)> progress = [this, generation](std::size_t n) {
			  slint::invoke_from_event_loop([this, generation, n] {
				  if (generation == bulk_->generation) {
					  ui_->global<BulkEdit>().set_sent(static_cast<int>(n));
				  }
			  });
		  };
		  co_return co_await s->apply_bulk(*plan, stop, std::move(progress));
	  },
	  [this, plan, op, generation](const std::shared_ptr<tab> &t, std::vector<bulk_outcome> outcomes) {
		  const auto summary =
			summarize_bulk(*plan, outcomes, ad_family(t->server_type) ? &explain_ad_summary : &explain_summary);
		  set_status(*t, summary.headline, summary.failed > 0);
		  // The entry shown read again when it (or the group it was added to) changed.
		  const bool shown_changed = std::ranges::any_of(plan->items, [&t](const bulk_item &item) {
			  return item.status == bulk_status::change
					 && (same_dn(item.dn, t->selected) || same_dn(item.record.dn, t->selected));
		  });
		  if (shown_changed && !unsaved(*t)) {
			  select(t, t->selected);
		  }
		  if (op != app_.operation() || generation != bulk_->generation
			  || ui_->global<Browser>().get_dialog() != "bulk") {
			  return;
		  }
		  const auto &b = ui_->global<Browser>();
		  b.set_dialog_busy(false);
		  b.set_dialog_stopping(false);
		  const auto &g = ui_->global<BulkEdit>();
		  g.set_headline(slint::SharedString(summary.headline));
		  g.set_lines(rows_of(summary.lines));
		  g.set_sent(static_cast<int>(summary.done + summary.failed));
		  g.set_finished(true);
	  });
}

}// namespace browser
