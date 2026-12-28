// The History page: the changes made from the app on the tab's server
// (change_log.hpp), what each did, and their undo.
#include "app_history.hpp"
#include "app_edit.hpp"
#include "app_io.hpp"
#include "app_nav.hpp"
#include "text.hpp"
#include "time_format.hpp"
#include "values.hpp"

#include <algorithm>
#include <atomic>
#include <charconv>
#include <chrono>
#include <format>
#include <unordered_map>
#include <utility>

namespace browser {

namespace {

	using detail::to_string;
	using records = std::vector<change_log::record_ptr>;

	// What the user did at once: a record, or a batch of them, oldest first.
	struct change
	{
		std::uint64_t id = 0;// its first record's
		records parts{};
	};

	// Newest first.
	auto changes_of(const records &all) -> std::vector<change>
	{
		std::vector<change> out;
		std::unordered_map<std::uint64_t, std::size_t> groups;
		for (const auto &r : all) {
			if (r->group != 0) {
				const auto [it, fresh] = groups.emplace(r->group, out.size());
				if (!fresh) {
					out[it->second].parts.push_back(r);
					continue;
				}
			}
			out.push_back({ .id = r->id, .parts = { r } });
		}
		std::ranges::reverse(out);
		return out;
	}

	auto undone(const change &c) -> bool
	{
		return std::ranges::all_of(c.parts, [](const auto &r) { return r->state == change_state::undone; });
	}

	// The records an undo takes back, newest first.
	auto undoable(const change &c) -> std::vector<std::uint64_t>
	{
		std::vector<std::uint64_t> ids;
		for (const auto &r : c.parts) {
			if (r->state != change_state::undone && r->blocked.empty()) {
				ids.push_back(r->id);
			}
		}
		std::ranges::reverse(ids);
		return ids;
	}

	auto title(const change &c) -> std::string
	{
		const auto &first = *c.parts.front();
		if (c.parts.size() == 1) {
			const auto what = change_title(first);
			return first.label.empty() ? what : std::format("{}: {}", first.label, what);
		}
		return std::format("{}: {} changes", first.label, c.parts.size());
	}

	auto target(const change &c) -> std::string
	{
		const auto &first = *c.parts.front();
		const bool same = std::ranges::all_of(c.parts, [&first](const auto &r) { return r->dn == first.dn; });
		return same ? first.dn : std::format("{} and {} more", first.dn, c.parts.size() - 1);
	}

	auto matches(const change &c, const std::string &filter) -> bool
	{
		const auto has = [&filter](std::string_view s) { return text::ascii_lower(s).find(filter) != std::string::npos; };
		return filter.empty() || has(title(c)) || std::ranges::any_of(c.parts, [&has](const auto &r) {
			return has(r->dn) || has(r->new_dn) || has(r->who)
				   || std::ranges::any_of(r->values, [&has](const auto &d) { return has(d.attribute); });
		});
	}

	auto when(const change &c) -> std::chrono::sys_seconds
	{
		return std::chrono::sys_seconds(std::chrono::seconds(c.parts.front()->time));
	}

	auto row_of(const change &c, std::chrono::sys_seconds now) -> ChangeRow
	{
		return { .id = slint::SharedString(std::to_string(c.id)),
			.kind = static_cast<int>(c.parts.front()->kind),
			.title = slint::SharedString(title(c)),
			.target = slint::SharedString(target(c)),
			.who = slint::SharedString(c.parts.front()->who),
			.time = slint::SharedString(system_dates().date_time(when(c))),
			.age = slint::SharedString(relative_time(when(c), now)),
			.undone = undone(c) };
	}

	auto lines_of(const change &c) -> std::vector<DiffRow>
	{
		constexpr std::size_t limit = 200;
		std::vector<DiffRow> out;
		const auto put = [&out](std::string_view kind, std::string_view attribute, std::string_view text) {
			out.push_back({ .attribute = slint::SharedString(attribute),
			  .kind = slint::SharedString(kind),
			  .text = slint::SharedString(text) });
		};
		for (std::size_t i = 0; i < c.parts.size(); ++i) {
			const auto &r = *c.parts[i];
			if (out.size() >= limit) {
				put("~", "", std::format("and {} more changes", c.parts.size() - i));
				break;
			}
			if (c.parts.size() > 1) {
				put("~", change_title(r), r.dn);
			}
			for (const auto &l : change_lines(r, limit)) {
				put(std::string_view(&l.kind, 1), l.attribute, l.text);
			}
		}
		return out;
	}

	auto refusal(const change &c) -> std::string
	{
		if (undone(c)) {
			return "This change was undone.";
		}
		if (undoable(c).empty()) {
			return std::format("It cannot be undone: {}.", c.parts.front()->blocked);
		}
		const auto blocked = std::ranges::count_if(c.parts, [](const auto &r) { return !r->blocked.empty(); });
		if (blocked > 0) {
			return std::format("{} of its {} changes cannot be undone.", blocked, c.parts.size());
		}
		if (std::ranges::any_of(c.parts, [](const auto &r) { return r->state == change_state::started; })) {
			return "It stopped partway: undoing it brings back what is missing.";
		}
		return {};
	}

	auto to_id(std::string_view text) -> std::uint64_t
	{
		std::uint64_t id = 0;
		(void)std::from_chars(text.data(), text.data() + text.size(), id);
		return id;
	}

	auto result_text(const undo_report &r) -> std::string
	{
		std::string out;
		if (r.undone > 0) {
			out = r.total == 1 ? std::string("Undone") : std::format("Undid {} of {} changes", r.undone, r.total);
		} else if (r.failures.empty()) {
			out = r.stopped ? "Stopped" : "There was nothing left to undo";
		} else {
			out = "Not undone";
		}
		constexpr std::size_t shown = 5;
		std::size_t listed = 0;
		for (const auto *list : { &r.failures, &r.notes }) {
			for (const auto &line : *list) {
				if (listed++ < shown) {
					out += "\n" + line;
				}
			}
		}
		if (listed > shown) {
			out += std::format("\nand {} more", listed - shown);
		}
		return out;
	}

}// namespace

auto history_page::log_for(const connect_params &p) -> std::shared_ptr<change_log>
{
	// One history per server, however it is reached: LDAP and LDAPS on their
	// usual ports are the same directory.
	std::string server = text::ascii_lower(p.host);
	if (!p.port.empty() && p.port != "389" && p.port != "636") {
		server += ":" + p.port;
	}
	const auto file = change_log_file(app_.profiles_file().parent_path() / "history", server);
	auto &log = histories_[file];
	if (!log) {
		log = std::make_shared<change_log>(file);
		// A bulk edit records thousands at once: one refresh for those that
		// come before it runs.
		log->listen([this, queued = std::make_shared<std::atomic<bool>>(false)] {
			if (queued->exchange(true)) {
				return;
			}
			slint::invoke_from_event_loop([this, queued] {
				queued->store(false);
				if (const auto t = active()) {
					push(*t);
				}
			});
		});
	}
	return log;
}

void history_page::connect_callbacks()
{
	const auto &h = ui_->global<ChangeHistory>();
	h.on_opened(with_active([this](const auto &t) { push(*t); }));
	h.on_filter_changed(with_active([this](const auto &t) {
		t->changes.filter = to_string(ui_->global<ChangeHistory>().get_filter());
		push(*t);
	}));
	h.on_select(with_active([this](const auto &t, const slint::SharedString &id) {
		t->changes.selected = to_id(to_string(id));
		push(*t);
	}));
	h.on_undo(with_active([this](const auto &t) { undo(t, false); }));
	h.on_undo_last(with_active([this](const auto &t) { undo(t, true); }));
	h.on_open_entry(with_active([this](const auto &t) {
		const auto r = t->log ? t->log->find(t->changes.selected) : nullptr;
		if (!r) {
			return;
		}
		const auto dn = r->kind == write_kind::rename ? r->new_dn : r->dn;
		ui_->global<Browser>().set_view(0);
		ui_->global<Browser>().invoke_view_changed();
		app_.nav().go_to(t, t->log->current_dn(dn, r->id));
	}));
	h.on_clear(with_active([this](const auto &t) {
		if (t->log) {
			t->changes.selected = 0;
			t->changes.result.clear();
			t->log->clear();
		}
	}));
}

void history_page::push(const tab &t)
{
	constexpr int view_history = 6;
	if (active().get() != &t || t.view != view_history || !t.log) {
		return;
	}
	const auto &h = ui_->global<ChangeHistory>();
	const auto &v = t.changes;
	const auto now = std::chrono::floor<std::chrono::seconds>(std::chrono::system_clock::now());
	const auto all = changes_of(t.log->records());
	const auto filter = text::ascii_lower(text::trim(v.filter));
	std::vector<ChangeRow> rows;
	const change *shown = nullptr;
	const change *last = nullptr;
	for (const auto &c : all) {
		if (last == nullptr && c.parts.front()->undoes == 0 && !undoable(c).empty()) {
			last = &c;
		}
		if (c.id == v.selected) {
			shown = &c;
		}
		if (matches(c, filter)) {
			rows.push_back(row_of(c, now));
		}
	}
	h.set_rows(std::make_shared<slint::VectorModel<ChangeRow>>(std::move(rows)));
	h.set_total(static_cast<int>(all.size()));
	h.set_filter(slint::SharedString(v.filter));
	h.set_problem(slint::SharedString(t.log->problem()));
	h.set_selected(slint::SharedString(shown != nullptr ? std::to_string(shown->id) : std::string()));
	h.set_shown(shown != nullptr ? row_of(*shown, now) : ChangeRow{});
	h.set_lines(std::make_shared<slint::VectorModel<DiffRow>>(shown != nullptr ? lines_of(*shown) : std::vector<DiffRow>{}));
	h.set_refusal(slint::SharedString(shown != nullptr ? refusal(*shown) : std::string()));
	h.set_note(slint::SharedString(shown != nullptr ? shown->parts.front()->note : std::string()));
	const auto kind = shown != nullptr ? shown->parts.front()->kind : write_kind::remove;
	h.set_has_entry(shown != nullptr && (kind == write_kind::remove) == undone(*shown));
	h.set_can_undo(shown != nullptr && !undoable(*shown).empty());
	h.set_can_undo_last(last != nullptr);
	h.set_last_title(last != nullptr ? row_of(*last, now).title : slint::SharedString());
	h.set_busy(v.busy);
	h.set_result(slint::SharedString(v.result));
	h.set_failed(v.failed);
}

void history_page::undo(const std::shared_ptr<tab> &t, bool last)
{
	if (!t->log || t->changes.busy) {
		return;
	}
	std::vector<std::uint64_t> ids;
	for (const auto &c : changes_of(t->log->records())) {
		// "Last" goes further back each time: an undo is not itself undone by it.
		if (last ? c.parts.front()->undoes == 0 && !undoable(c).empty() : c.id == t->changes.selected) {
			ids = undoable(c);
			t->changes.selected = c.id;
			break;
		}
	}
	if (ids.empty()) {
		return;
	}
	app_.editor().leave_entry(t, [this, ids](const std::shared_ptr<tab> &t) {
		t->changes.busy = true;
		t->changes.result.clear();
		push(*t);
		const auto stop = app_.start_operation().first;
		run(
		  t,
		  [ids, stop](std::unique_ptr<session> &s) { return s->undo(ids, stop); },
		  [this](const std::shared_ptr<tab> &t, const undo_report &report) {
			  auto &v = t->changes;
			  v.busy = false;
			  v.result = result_text(report);
			  v.failed = !report.failures.empty();
			  push(*t);
			  set_status(*t, v.result.substr(0, v.result.find('\n')), v.failed);
			  // The entry shown, followed to where it is now.
			  auto touched = report.touched;
			  for (const auto &[from, to] : report.moved) {
				  touched.push_back(from);
				  if (same_dn(t->selected, from)) {
					  select(t, to);
				  }
			  }
			  for (const auto &dn : report.removed) {
				  touched.push_back(dn);
				  if (same_dn(t->selected, dn)) {
					  select(t, parent_text(dn));
				  }
			  }
			  app_.ldif().refresh_after(t, touched);
		  });
	});
}

}// namespace browser
