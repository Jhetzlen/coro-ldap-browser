#include "app.hpp"
#include "app_detail.hpp"
#include "values.hpp"

#include <algorithm>
#include <cstdlib>
#include <format>
#include <fstream>
#include <utility>

namespace browser {

namespace {

	using detail::assign;
	using detail::expand_home;
	using detail::to_string;

	// Events kept per tab, newest first.
	constexpr std::size_t live_limit = 5000;
	// Changed attributes and values shown in one timeline row.
	constexpr std::size_t row_changes = 4;
	constexpr std::size_t row_values = 3;
	constexpr std::chrono::milliseconds flash_time{ 1500 };

	constexpr ldap::search_scope scopes[] = {
		ldap::search_scope::base_object,
		ldap::search_scope::single_level,
		ldap::search_scope::whole_subtree,
	};

	auto values_text(std::string_view name, const std::vector<std::string> &values) -> std::string
	{
		std::string out;
		for (std::size_t i = 0; i < values.size() && i < row_values; ++i) {
			out += (i == 0 ? "" : ", ") + format_value(name, values[i]).text;
		}
		if (values.size() > row_values) {
			out += std::format(" +{}", values.size() - row_values);
		}
		return out;
	}

	auto live_row(const live_event &e) -> LiveRow
	{
		std::vector<LiveChange> changes;
		for (std::size_t i = 0; i < e.changes.size() && i < row_changes; ++i) {
			const auto &c = e.changes[i];
			changes.push_back({
			  .after = slint::SharedString(values_text(c.name, c.after)),
			  .before = slint::SharedString(values_text(c.name, c.before)),
			  .name = slint::SharedString(c.name),
			});
		}
		return {
			.changes = std::make_shared<slint::VectorModel<LiveChange>>(std::move(changes)),
			.dn = slint::SharedString(e.dn),
			.entry_kind = static_cast<int>(e.entry),
			.kind = static_cast<int>(e.kind),
			.more = static_cast<int>(e.changes.size() > row_changes ? e.changes.size() - row_changes : 0),
			.old_dn = slint::SharedString(e.old_dn),
			.serial = static_cast<int>(e.serial),
			.time = slint::SharedString(clock_time(e.time)),
			.title = slint::SharedString(rdn_label(e.dn)),
		};
	}

	auto state_index(const live_view &v) -> int
	{
		if (v.status.state == feed_state::failed) {
			return 5;
		}
		if (!v.running) {
			return 0;
		}
		switch (v.status.state) {
		case feed_state::connecting:
			return 1;
		case feed_state::loading:
			return 2;
		case feed_state::live:
			return 3;
		case feed_state::waiting:
			return 4;
		case feed_state::failed:
		case feed_state::stopped:
			break;
		}
		return 0;
	}

}// namespace

void app::connect_live_callbacks()
{
	const auto &b = ui_->global<Browser>();
	const auto with_active = [this](auto f) {
		return [this, f](auto... args) {
			if (auto t = active()) {
				f(t, args...);
			}
		};
	};
	b.on_live_start(with_active([this](const auto &t) { start_live(t); }));
	b.on_live_stop(with_active([this](const auto &t) {
		stop_live(*t);
		push_live(*t);
	}));
	b.on_live_search_changed(with_active([this](const auto &t) {
		stash_live(*t);
		rebuild_live(*t);
		push_live(*t);
	}));
	b.on_live_kind_toggled(with_active([this](const auto &t, int kind) {
		if (kind < 0 || static_cast<std::size_t>(kind) >= change_kinds) {
			return;
		}
		auto &shown = t->live.filter.kinds[static_cast<std::size_t>(kind)];
		shown = !shown;
		stash_live(*t);
		rebuild_live(*t);
		push_live(*t);
	}));
	b.on_live_pause_toggled(with_active([this](const auto &t) {
		stash_live(*t);
		t->live.paused = !t->live.paused;
		if (!t->live.paused) {
			rebuild_live(*t);
		}
		push_live(*t);
	}));
	b.on_live_clear(with_active([this](const auto &t) {
		stash_live(*t);
		t->live.events.clear();
		t->live.counts = {};
		rebuild_live(*t);
		push_live(*t);
	}));
	b.on_live_export(with_active([this](const auto &t) {
		stash_live(*t);
		export_live(*t);
	}));
	b.on_live_open(with_active(
	  [this](const auto &t, int serial) { open_live_event(t, static_cast<std::uint64_t>(serial), false); }));
	b.on_live_reveal(
	  with_active([this](const auto &t, int serial) { open_live_event(t, static_cast<std::uint64_t>(serial), true); }));
	b.on_restore_group_toggled([this](const slint::SharedString &name) {
		const std::string group = to_string(name);
		std::vector<Choice> rows;
		for (auto &[m, chosen] : restore_groups_) {
			if (m.group == group) {
				chosen = !chosen;
			}
			rows.push_back({ .checked = chosen,
			  .detail = slint::SharedString(std::format("{}: {}", m.attribute, m.value)),
			  .name = slint::SharedString(m.group) });
		}
		ui_->global<Browser>().set_restore_groups(std::make_shared<slint::VectorModel<Choice>>(std::move(rows)));
	});
	b.on_restore_entry(with_active([this](const auto &t) { restore_entry(t); }));
}

void app::push_live(const tab &t, bool fields)
{
	if (active().get() != &t) {
		return;
	}
	const auto &b = ui_->global<Browser>();
	const auto &v = t.live;
	b.set_live_events(v.model);
	b.set_live_state(state_index(v));
	b.set_live_message(slint::SharedString(v.status.message));
	b.set_live_details(slint::SharedString(v.status.details));
	b.set_live_mode(slint::SharedString(v.status.mode));
	b.set_live_counts(std::make_shared<slint::VectorModel<int>>(std::vector<int>(v.counts.begin(), v.counts.end())));
	b.set_live_shown(
	  std::make_shared<slint::VectorModel<bool>>(std::vector<bool>(v.filter.kinds.begin(), v.filter.kinds.end())));
	b.set_live_paused(v.paused);
	b.set_live_unseen(v.unseen);
	b.set_live_total(static_cast<int>(v.events.size()));
	if (!fields) {
		return;
	}
	b.set_live_base(slint::SharedString(v.base));
	b.set_live_scope(v.scope);
	b.set_live_filter(slint::SharedString(v.query_filter));
	b.set_live_search(slint::SharedString(v.filter.text));
	b.set_live_export_path(slint::SharedString(v.export_path));
}

void app::stash_live(tab &t)
{
	if (active().get() != &t || ui_->global<Browser>().get_page() != 2) {
		return;
	}
	const auto &b = ui_->global<Browser>();
	t.live.base = to_string(b.get_live_base());
	t.live.scope = std::clamp(b.get_live_scope(), 0, 2);
	t.live.query_filter = to_string(b.get_live_filter());
	t.live.filter.text = to_string(b.get_live_search());
	t.live.export_path = to_string(b.get_live_export_path());
}

void app::start_live(const std::shared_ptr<tab> &t)
{
	stash_live(*t);
	auto &v = t->live;
	if (v.running) {
		return;
	}
	live_query q{
		.base = v.base.empty() && !t->roots.empty() ? t->roots.front() : v.base,
		.scope = scopes[v.scope],
		.filter = v.query_filter,
	};
	v.base = q.base;
	if (!v.resume || v.resume->query != q) {
		v.resume = std::make_shared<feed_resume>(feed_resume{ .query = q });
	}
	const int generation = ++v.generation;
	v.running = true;
	v.status = { .state = feed_state::connecting, .message = "Connecting…" };
	auto params = t->params;
	params.password = t->password;
	const auto weak = std::weak_ptr<tab>(t);
	live_feed::sink out{
		.events =
		  [this, weak, generation](std::vector<live_event> events) {
			  slint::invoke_from_event_loop([this, weak, generation, events = std::move(events)]() mutable {
				  if (const auto t = weak.lock(); t && t->live.generation == generation) {
					  live_events(t, std::move(events));
				  }
			  });
		  },
		.status =
		  [this, weak, generation](feed_status s) {
			  slint::invoke_from_event_loop([this, weak, generation, s = std::move(s)]() mutable {
				  if (const auto t = weak.lock(); t && t->live.generation == generation) {
					  live_status(t, std::move(s));
				  }
			  });
		  },
	};
	v.feed = std::make_unique<live_feed>(std::move(params), v.resume, std::move(out));
	push_live(*t, true);
}

// It may be connecting: it ends on its own on the I/O thread, its last
// statuses dropped by the live view's generation once restarted.
void app::stop_live(tab &t)
{
	if (!t.live.feed) {
		return;
	}
	t.live.feed->stop();
	if (t.live.running) {
		t.live.status.message = "Stopping…";
	}
	t.live.feed->detach();
	t.live.feed.reset();
}

void app::live_status(const std::shared_ptr<tab> &t, feed_status s)
{
	auto &v = t->live;
	if (s.state == feed_state::stopped || s.state == feed_state::failed) {
		v.running = false;
		stop_live(*t);
	}
	v.status = std::move(s);
	push_live(*t);
}

void app::live_events(const std::shared_ptr<tab> &t, std::vector<live_event> events)
{
	auto &v = t->live;
	bool reload = false;
	for (auto &e : events) {
		e.serial = v.next_serial++;
		++v.counts[static_cast<std::size_t>(e.kind)];
		switch (e.kind) {
		case change_kind::added:
			t->tree.insert(e.dn, e.entry);
			flash(t, e.dn);
			break;
		case change_kind::deleted:
			t->tree.erase(e.dn);
			break;
		case change_kind::renamed:
			t->tree.erase(e.old_dn);
			t->tree.insert(e.dn, e.entry, std::nullopt);
			flash(t, e.dn);
			if (same_dn(t->selected, e.old_dn) && !t->editing) {
				t->selected = e.dn;
				reload = true;
			}
			break;
		case change_kind::modified:
			flash(t, e.dn);
			reload |= same_dn(t->selected, e.dn) && !t->editing && !t->applying;
			break;
		}
		if (matches(e, v.filter)) {
			if (v.paused) {
				++v.unseen;
			} else {
				v.model->insert(0, live_row(e));
			}
		}
		v.events.push_front(std::move(e));
	}
	while (v.events.size() > live_limit) {
		v.events.pop_back();
	}
	while (v.model->row_count() > live_limit) {
		v.model->erase(v.model->row_count() - 1);
	}
	push_tree(*t);
	if (reload) {
		select(t, t->selected);
	}
	push_live(*t);
}

void app::rebuild_live(tab &t)
{
	std::vector<LiveRow> rows;
	for (const auto &e : t.live.events) {
		if (matches(e, t.live.filter)) {
			rows.push_back(live_row(e));
		}
	}
	assign(*t.live.model, std::move(rows));
	t.live.unseen = 0;
}

void app::export_live(tab &t)
{
	if (t.live.export_path.empty()) {
		set_status(t, "Type the path of the JSON file to export to", true);
		return;
	}
	const auto path = expand_home(t.live.export_path);
	const std::vector<live_event> oldest_first(t.live.events.rbegin(), t.live.events.rend());
	std::ofstream file(path, std::ios::binary | std::ios::trunc);
	file << to_json(oldest_first);
	file.close();
	if (!file) {
		set_status(t, std::format("Could not write {}", path), true);
		return;
	}
	ui_->global<Browser>().set_toast(slint::SharedString(std::format("Exported {} events", oldest_first.size())));
	set_status(t, std::format("Exported {} events to {}", oldest_first.size(), path));
}

void app::flash(const std::shared_ptr<tab> &t, const std::string &dn)
{
	t->flashing.insert(dn);
	slint::Timer::single_shot(flash_time, [this, weak = std::weak_ptr<tab>(t), dn] {
		if (const auto t = weak.lock()) {
			t->flashing.erase(dn);
			push_tree(*t);
		}
	});
}

void app::open_live_event(const std::shared_ptr<tab> &t, std::uint64_t serial, bool reveal)
{
	const auto target = resolve_target(t->live.events, serial);
	if (!target) {
		return;
	}
	if (!target->deleted) {
		if (reveal) {
			this->reveal(target->dn);
		} else {
			open_entry(t, target->dn);
		}
		return;
	}
	const live_event deletion = *target->deletion;
	if (reveal) {
		set_status(*t,
		  std::format("{} was deleted at {}: it is not in the tree",
			rdn_label(deletion.dn),
			system_dates().date_time(std::chrono::floor<std::chrono::seconds>(deletion.time))));
		return;
	}
	auto lost = lost_memberships(t->live.events, deletion);
	leave_entry(t, [this, deletion, lost = std::move(lost)](const std::shared_ptr<tab> &t) mutable {
		show_deleted(t, deletion, std::move(lost));
	});
}

void app::show_deleted(const std::shared_ptr<tab> &t, const live_event &deletion, std::vector<lost_membership> lost)
{
	stash(*t);
	++t->query;
	t->selected = deletion.dn;
	t->entry_loading = false;
	t->has_current = false;
	t->edit.reset();
	t->groups_for.clear();
	t->groups_summary.clear();
	t->groups_note.clear();
	assign(*t->group_model, {});
	t->entry_view = 0;
	ui_->global<Browser>().set_entry_view(0);
	const std::string when = system_dates().date_time(std::chrono::floor<std::chrono::seconds>(deletion.time));
	t->deleted = tab::deleted_view{
		.dn = deletion.dn,
		.note = deletion.snapshot ? std::format("Deleted at {}: shown as the live feed last saw it", when)
								  : std::format("This entry was deleted at {}; the live feed had no copy of it", when),
		.copy = deletion.snapshot,
		.memberships = std::move(lost),
	};
	t->entry_has_photo = false;
	std::vector<slint::SharedString> classes;
	if (deletion.snapshot) {
		const auto e = to_entry(*deletion.snapshot);
		t->rows = attribute_rows(e, nullptr, value_describer(t->schema));
		t->entry_title = display_name(e);
		t->entry_kind_ = kind_of(e.find("objectClass"));
		if (const auto *oc = e.find("objectClass")) {
			for (const auto &c : *oc) {
				if (c != "top") {
					classes.emplace_back(c);
				}
			}
		}
	} else {
		t->rows.clear();
		t->entry_title = rdn_label(deletion.dn);
		t->entry_kind_ = deletion.entry;
	}
	t->entry_initials = initials(t->entry_title);
	t->entry_slot = avatar_slot(t->entry_title);
	assign(*t->class_model, std::move(classes));
	push_attributes(*t);
	push_entry(*t);
	push_edit(*t);
	push_groups(*t);
	push_deleted(*t);
	set_status(*t, t->deleted->note);
}

void app::push_deleted(const tab &t)
{
	if (active().get() != &t) {
		return;
	}
	const auto &b = ui_->global<Browser>();
	b.set_entry_deleted(t.deleted.has_value());
	b.set_entry_deleted_note(slint::SharedString(t.deleted ? t.deleted->note : std::string()));
	b.set_can_restore(t.editing && t.deleted && t.deleted->copy);
}

void app::restore_entry(const std::shared_ptr<tab> &t)
{
	if (!t->deleted || !t->deleted->copy) {
		return;
	}
	const auto &b = ui_->global<Browser>();
	std::vector<lost_membership> groups;
	for (const auto &[m, chosen] : restore_groups_) {
		if (chosen) {
			groups.push_back(m);
		}
	}
	const std::string dn = t->deleted->dn;
	auto attributes = restore_attributes(to_entry(*t->deleted->copy), t->schema.get());
	b.set_dialog_busy(true);
	b.set_dialog_error("");
	struct restored
	{
		ldap::result<void> added{};
		std::size_t regrouped = 0;
		std::vector<std::string> failures{};
	};
	run(
	  t,
	  [dn, attributes = std::move(attributes), groups = std::move(groups)](
		std::unique_ptr<session> &s) -> task<restored> {
		  restored out;
		  out.added = co_await s->add(dn, attributes);
		  if (!out.added) {
			  co_return out;
		  }
		  for (const auto &g : groups) {
			  std::vector<ldap::modify_change> change{ ldap::mod::add(g.attribute, std::vector<std::string>{ g.value }) };
			  auto done = co_await s->modify(g.group, std::move(change), std::nullopt);
			  if (done || done.error().code == ldap::errc::attribute_or_value_exists) {
				  ++out.regrouped;
			  } else {
				  out.failures.push_back(std::format("{}: {}", rdn_label(g.group), explain(done.error()).summary));
			  }
		  }
		  co_return out;
	  },
	  [this, dn](const std::shared_ptr<tab> &t, restored r) {
		  if (!r.added) {
			  dialog_failed(r.added.error());
			  return;
		  }
		  if (!r.failures.empty()) {
			  const auto &b = ui_->global<Browser>();
			  b.set_dialog_busy(false);
			  std::string text = std::format("Restored, but not re-added to {} group(s):", r.failures.size());
			  for (const auto &f : r.failures) {
				  text += "\n" + f;
			  }
			  b.set_dialog_error(slint::SharedString(text));
			  t->deleted.reset();
			  push_deleted(*t);
			  return;
		  }
		  close_dialog();
		  t->deleted.reset();
		  push_deleted(*t);
		  set_status(*t,
			r.regrouped > 0 ? std::format("Restored {} and re-added it to {} groups", rdn_label(dn), r.regrouped)
							: std::format("Restored {}", rdn_label(dn)));
		  refresh_and_reveal(t, parent_text(dn), dn);
	  });
}

}// namespace browser
