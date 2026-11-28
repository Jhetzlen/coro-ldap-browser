// Group membership changes, in edit mode: the pickers ("Add to group…",
// "Add members…"), removal from the groups view, the confirmation and the
// result. What to send is membership.hpp's; this is the dialog around it.
#include "app_detail.hpp"

#include <algorithm>
#include <format>
#include <utility>

namespace browser {

namespace {

	using detail::to_string;

	auto explain_summary(const ldap::error &e) -> std::string { return explain(e).summary; }
	auto explain_ad_summary(const ldap::error &e) -> std::string { return explain(e, true).summary; }

	auto plan_lines(const membership_plan &plan) -> std::vector<PlanLine>
	{
		std::vector<PlanLine> out;
		for (const auto &c : plan.changes) {
			out.push_back({ .group = slint::SharedString(c.group_title),
			  .kind = c.empties_required ? 2 : 0,
			  .text = slint::SharedString(describe_change(c, plan.op)) });
		}
		for (const auto &n : plan.notes) {
			out.push_back({ .group = slint::SharedString(n.group_title),
			  .kind = n.kind == note_kind::skipped ? 1 : n.kind == note_kind::warning ? 2 : 3,
			  .text = slint::SharedString(n.subject.empty() ? n.text : std::format("{}: {}", n.subject, n.text)) });
		}
		return out;
	}

	auto summary_lines(const membership_summary &s) -> std::vector<PlanLine>
	{
		std::vector<PlanLine> out;
		for (const auto &l : s.lines) {
			out.push_back({ .group = slint::SharedString(l.group_title),
			  .kind = l.kind == line_kind::done ? 0 : l.kind == line_kind::note ? 1 : 3,
			  .text = slint::SharedString(l.text) });
		}
		return out;
	}

}// namespace

void app::connect_membership_callbacks()
{
	const auto &m = ui_->global<Membership>();
	const auto with_active = [this](auto f) {
		return [this, f](auto... args) {
			if (auto t = active()) {
				f(t, args...);
			}
		};
	};
	m.on_add_clicked(with_active([this](const auto &t) { open_membership_picker(t); }));
	m.on_remove_clicked(with_active([this](const auto &t, const slint::SharedString &dn, const slint::SharedString &title) {
		open_membership_removal(t, to_string(dn), to_string(title));
	}));
	m.on_query_changed(with_active([this](const auto &t, bool typed) { search_membership(t, typed); }));
	m.on_toggled([this](const slint::SharedString &text) {
		const std::string dn = to_string(text);
		auto &chosen = membership_.chosen;
		const auto it = std::ranges::find_if(chosen, [&dn](const auto &c) { return same_dn(c.first, dn); });
		if (it != chosen.end()) {
			chosen.erase(it);
		} else if (const auto hit = std::ranges::find(membership_.results, dn, &search_hit::dn);
				   hit != membership_.results.end()) {
			chosen.emplace_back(hit->dn, hit->title);
		}
		push_membership_choices();
	});
	m.on_review(with_active([this](const auto &t) { review_membership(t); }));
	m.on_back([this] {
		membership_.plan.reset();
		ui_->global<Browser>().set_dialog_error("");
		ui_->global<Membership>().set_stage(0);
		push_membership_choices();
	});
	m.on_apply(with_active([this](const auto &t) { run_membership(t); }));
}

void app::open_membership_picker(const std::shared_ptr<tab> &t)
{
	if (!t->editing || !t->has_current || t->selected.empty()) {
		return;
	}
	const bool group = is_group(t->current.user);
	// Adding members changes this entry: its own pending edits first.
	if (group && unsaved(*t)) {
		leave_entry(t, [this](const std::shared_ptr<tab> &t) { open_membership_picker(t); });
		return;
	}
	membership_.stop.request_stop();
	membership_ = { .op = membership_op::add,
	  .side = group ? membership_side::group : membership_side::entry,
	  .entry = t->selected,
	  .entry_title = t->entry_title.empty() ? rdn_label(t->selected) : t->entry_title,
	  .generation = membership_.generation + 1 };
	if (group) {
		for (const auto &dn : member_dns(t->current.user)) {
			membership_.present.push_back(dn_key(dn));
		}
	} else if (same_dn(t->groups_for, t->selected)) {
		for (std::size_t i = 0; i < t->group_model->row_count(); ++i) {
			const auto row = t->group_model->row_data(i);
			if (row && row->depth == 0 && !std::string_view(row->dn).empty()) {
				membership_.present.push_back(dn_key(to_string(row->dn)));
			}
		}
	}
	const auto &m = ui_->global<Membership>();
	m.set_stage(0);
	m.set_remove(false);
	m.set_can_go_back(true);
	m.set_title(slint::SharedString(group ? std::format("Add members to {}", membership_.entry_title)
										  : std::format("Add {} to groups", membership_.entry_title)));
	m.set_subtitle(slint::SharedString(t->selected));
	m.set_placeholder(group ? "Search entries: name, uid, mail… or a (filter)" : "Search groups by name… or a (filter)");
	m.set_query("");
	m.set_searching(false);
	m.set_search_note("");
	m.set_headline("");
	m.set_lines(std::make_shared<slint::VectorModel<PlanLine>>());
	push_membership_choices();
	const auto &b = ui_->global<Browser>();
	b.set_dialog_error("");
	b.set_dialog_busy(false);
	b.set_dialog("membership");
}

void app::open_membership_removal(const std::shared_ptr<tab> &t, std::string dn, std::string title)
{
	if (!t->editing || !t->has_current || t->selected.empty()) {
		return;
	}
	const bool group = is_group(t->current.user);
	if (group && unsaved(*t)) {
		leave_entry(t, [this, dn = std::move(dn), title = std::move(title)](const std::shared_ptr<tab> &t) {
			open_membership_removal(t, dn, title);
		});
		return;
	}
	membership_.stop.request_stop();
	membership_ = { .op = membership_op::remove,
	  .side = group ? membership_side::group : membership_side::entry,
	  .entry = t->selected,
	  .entry_title = t->entry_title.empty() ? rdn_label(t->selected) : t->entry_title,
	  .chosen = { { dn, title } },
	  .generation = membership_.generation + 1 };
	const auto &m = ui_->global<Membership>();
	m.set_stage(1);
	m.set_remove(true);
	m.set_can_go_back(false);
	m.set_title(slint::SharedString(group ? std::format("Remove {} from {}", title, membership_.entry_title)
										  : std::format("Remove {} from {}", membership_.entry_title, title)));
	m.set_subtitle(slint::SharedString(group ? t->selected : dn));
	m.set_headline("Reading the group…");
	m.set_lines(std::make_shared<slint::VectorModel<PlanLine>>());
	m.set_can_apply(false);
	m.set_warns(false);
	const auto &b = ui_->global<Browser>();
	b.set_dialog_error("");
	b.set_dialog_busy(false);
	b.set_dialog("membership");
	review_membership(t);
}

void app::search_membership(const std::shared_ptr<tab> &t, bool typed)
{
	const auto &m = ui_->global<Membership>();
	const std::string text = to_string(m.get_query());
	membership_.stop.request_stop();
	membership_.stop = {};
	const int query = ++membership_.query;
	if (!picker_ready(text)) {
		if (!typed || text.find_first_not_of(" \t") == std::string::npos) {
			membership_.results.clear();
			m.set_search_note(typed ? "" : "Type two letters or more");
			m.set_searching(false);
			push_membership_choices();
		}
		return;
	}
	m.set_searching(true);
	run(
	  t,
	  [text, groups_only = membership_.side == membership_side::entry, stop = membership_.stop.get_token()](
		std::unique_ptr<session> &s) { return s->pick_entries(text, groups_only, stop); },
	  [this, query, generation = membership_.generation](const std::shared_ptr<tab> &, ldap::result<search_hits> hits) {
		  if (query != membership_.query || generation != membership_.generation
			  || ui_->global<Browser>().get_dialog() != "membership") {
			  return;
		  }
		  const auto &m = ui_->global<Membership>();
		  m.set_searching(false);
		  if (!hits) {
			  if (hits.error().code == ldap::cond::canceled) {
				  return;
			  }
			  membership_.results.clear();
			  m.set_search_note(slint::SharedString(explain(hits.error()).summary));
			  push_membership_choices();
			  return;
		  }
		  membership_.results = std::move(hits->entries);
		  m.set_search_note(slint::SharedString(hits->note));
		  push_membership_choices();
	  });
}

void app::push_membership_choices()
{
	const auto &d = membership_;
	const auto chosen = [&d](const std::string &dn) {
		return std::ranges::any_of(d.chosen, [&dn](const auto &c) { return same_dn(c.first, dn); });
	};
	std::vector<MemberChoice> rows;
	for (const auto &h : d.results) {
		const bool self = same_dn(h.dn, d.entry);
		const bool present = std::ranges::find(d.present, dn_key(h.dn)) != d.present.end();
		rows.push_back({ .checked = chosen(h.dn),
		  .detail = slint::SharedString(h.dn),
		  .disabled = self || present,
		  .dn = slint::SharedString(h.dn),
		  .kind = static_cast<int>(h.kind),
		  .note = slint::SharedString(self ? std::string("this entry")
								: present ? std::string(d.side == membership_side::entry ? "already in it" : "already a member")
										  : std::string()),
		  .title = slint::SharedString(h.title.empty() ? rdn_label(h.dn) : h.title) });
	}
	// The ones chosen from an earlier search stay listed, first.
	std::vector<MemberChoice> kept;
	for (const auto &[dn, title] : d.chosen) {
		if (std::ranges::none_of(d.results, [&dn](const search_hit &h) { return same_dn(h.dn, dn); })) {
			kept.push_back({ .checked = true,
			  .detail = slint::SharedString(dn),
			  .disabled = false,
			  .dn = slint::SharedString(dn),
			  .kind = static_cast<int>(kind_of_dn(dn)),
			  .note = "chosen earlier",
			  .title = slint::SharedString(title) });
		}
	}
	rows.insert(rows.begin(), kept.begin(), kept.end());
	std::string text;
	for (const auto &c : d.chosen) {
		text += text.empty() ? c.second : ", " + c.second;
	}
	const auto &m = ui_->global<Membership>();
	m.set_results(std::make_shared<slint::VectorModel<MemberChoice>>(std::move(rows)));
	m.set_chosen_count(static_cast<int>(d.chosen.size()));
	m.set_chosen_text(slint::SharedString(std::format("{} chosen: {}", d.chosen.size(), text)));
}

void app::review_membership(const std::shared_ptr<tab> &t)
{
	if (membership_.chosen.empty()) {
		return;
	}
	std::vector<std::string> groups;
	std::vector<member_subject> subjects;
	if (membership_.side == membership_side::entry) {
		for (const auto &c : membership_.chosen) {
			groups.push_back(c.first);
		}
		subjects.push_back({ .dn = membership_.entry, .title = membership_.entry_title });
	} else {
		groups.push_back(membership_.entry);
		for (const auto &[dn, title] : membership_.chosen) {
			subjects.push_back({ .dn = dn, .title = title, .uids = dn.empty() ? std::vector{ title } : std::vector<std::string>{} });
		}
	}
	const auto &b = ui_->global<Browser>();
	b.set_dialog_busy(true);
	b.set_dialog_error("");
	run(
	  t,
	  [groups = std::move(groups), subjects = std::move(subjects)](std::unique_ptr<session> &s) mutable {
		  return s->membership_state(std::move(groups), std::move(subjects));
	  },
	  [this, generation = membership_.generation](const std::shared_ptr<tab> &, ldap::result<membership_context> context) {
		  if (generation != membership_.generation || ui_->global<Browser>().get_dialog() != "membership") {
			  return;
		  }
		  if (!context) {
			  dialog_failed(context.error());
			  return;
		  }
		  ui_->global<Browser>().set_dialog_busy(false);
		  auto plan = plan_membership(membership_.op, membership_.side, context->groups, context->subjects);
		  const auto &m = ui_->global<Membership>();
		  m.set_headline(slint::SharedString(plan_headline(plan, membership_.entry_title)
											 + (plan.changes.empty() ? std::string() : std::string("?"))));
		  m.set_lines(std::make_shared<slint::VectorModel<PlanLine>>(plan_lines(plan)));
		  m.set_can_apply(!plan.changes.empty());
		  m.set_warns(plan.warns());
		  m.set_stage(1);
		  membership_.plan = std::move(plan);
	  });
}

void app::run_membership(const std::shared_ptr<tab> &t)
{
	if (!membership_.plan || membership_.plan->changes.empty()) {
		return;
	}
	const auto &b = ui_->global<Browser>();
	b.set_dialog_busy(true);
	b.set_dialog_error("");
	run(
	  t,
	  [plan = *membership_.plan](std::unique_ptr<session> &s) { return s->apply_membership(plan); },
	  [this, generation = membership_.generation, plan = *membership_.plan](
		const std::shared_ptr<tab> &t, std::vector<membership_outcome> outcomes) {
		  const auto summary = summarize(plan, outcomes, ad_family(t->server_type) ? &explain_ad_summary : &explain_summary);
		  set_status(*t, summary.headline, false);
		  // The views read again: this entry's groups, or the group's members.
		  if (!unsaved(*t)) {
			  select(t, t->selected);
		  } else {
			  t->groups_for.clear();
			  load_groups(t);
		  }
		  if (generation != membership_.generation || ui_->global<Browser>().get_dialog() != "membership") {
			  return;
		  }
		  ui_->global<Browser>().set_dialog_busy(false);
		  const auto &m = ui_->global<Membership>();
		  m.set_headline(slint::SharedString(summary.headline));
		  m.set_lines(std::make_shared<slint::VectorModel<PlanLine>>(summary_lines(summary)));
		  m.set_can_apply(false);
		  m.set_warns(false);
		  m.set_stage(2);
		  membership_.plan.reset();
	  });
}

}// namespace browser
