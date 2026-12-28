#include "membership.hpp"

#include "groups.hpp"
#include "text.hpp"

#include "jhetz/ldap/operations.hpp"

#include <algorithm>
#include <format>
#include <iterator>
#include <utility>

namespace browser {

namespace {

	auto has_class(std::span<const std::string> classes, std::string_view name) -> bool
	{
		return std::ranges::any_of(classes, [name](const std::string &c) { return text::iequals(c, name); });
	}

	auto plural(std::size_t n, std::string_view one, std::string_view many) -> std::string
	{
		return std::format("{} {}", n, n == 1 ? one : many);
	}

	// A member value found in a group, with the attribute it is in.
	struct found_value
	{
		std::string_view attribute;
		std::string value;
	};

	// Where `s` is listed in `g`: member and uniqueMember by DN, memberUid by uid.
	auto listed(const group_state &g, const member_subject &s) -> std::vector<found_value>
	{
		std::vector<found_value> out;
		if (!s.dn.empty()) {
			for (const auto &v : g.members) {
				if (same_dn(v, s.dn)) {
					out.push_back({ "member", v });
				}
			}
			for (const auto &v : g.unique_members) {
				if (same_dn(strip_unique_id(v), s.dn)) {
					out.push_back({ "uniqueMember", v });
				}
			}
		}
		for (const auto &v : g.member_uids) {
			if (std::ranges::find(s.uids, v) != s.uids.end()) {
				out.push_back({ "memberUid", v });
			}
		}
		return out;
	}

	auto subject_title(const member_subject &s) -> std::string
	{
		if (!s.title.empty()) {
			return s.title;
		}
		if (!s.dn.empty()) {
			return rdn_label(s.dn);
		}
		return s.uids.empty() ? std::string("?") : s.uids.front();
	}

	auto add_value(membership_change &c, std::string_view attribute, std::string value)
	{
		auto it = std::ranges::find_if(c.attributes, [attribute](const auto &a) { return a.attribute == attribute; });
		if (it == c.attributes.end()) {
			c.attributes.push_back({ .attribute = std::string(attribute), .values = {} });
			it = std::prev(c.attributes.end());
		}
		if (std::ranges::find(it->values, value) == it->values.end()) {
			it->values.push_back(std::move(value));
		}
	}

	auto removed_count(const membership_change &c, std::string_view attribute) -> std::size_t
	{
		const auto it = std::ranges::find_if(c.attributes, [attribute](const auto &a) { return a.attribute == attribute; });
		return it == c.attributes.end() ? 0 : it->values.size();
	}

	// Plans the change of one group, `g`: into plan.changes, or plan.notes for why not.
	class group_planner
	{
	  public:
		group_planner(membership_plan &plan, const group_state &g)
		  : plan_(plan), g_(g), style_(member_style_of(g.classes)),
			change_{ .group = g.dn, .group_title = g.title.empty() ? rdn_label(g.dn) : g.title }
		{}

		void run(std::span<const member_subject> subjects)
		{
			if (!g_.found) {
				note({}, note_kind::blocked, "not found, or not readable with this bind identity");
				return;
			}
			if (style_ == member_style::none && plan_.op == membership_op::add) {
				note({},
				  note_kind::blocked,
				  "not a group, groupOfNames, groupOfUniqueNames or posixGroup: no member attribute to add to");
				return;
			}
			for (const auto &s : subjects) {
				if (!s.dn.empty() && same_dn(s.dn, g_.dn)) {
					note(subject_title(s), note_kind::skipped, "a group cannot be a member of itself");
				} else if (plan_.op == membership_op::add) {
					add(s);
				} else {
					remove(s);
				}
			}
			if (change_.attributes.empty()) {
				return;
			}
			if (plan_.op == membership_op::remove) {
				warn_if_emptied();
			}
			plan_.changes.push_back(std::move(change_));
		}

	  private:
		void note(std::string subject, note_kind kind, std::string text)
		{
			plan_.notes.push_back({ .group_title = change_.group_title,
			  .subject = std::move(subject),
			  .kind = kind,
			  .text = std::move(text) });
		}

		[[nodiscard]] auto primary_group_of(const member_subject &s) const -> bool
		{
			return !g_.primary_token.empty() && s.primary_group_id == g_.primary_token;
		}

		void add(const member_subject &s)
		{
			const std::string who = subject_title(s);
			if (primary_group_of(s)) {
				note(who,
				  note_kind::skipped,
				  "already in it: it is the primary group (primaryGroupID), which Active Directory does not list in "
				  "member");
				return;
			}
			if (!listed(g_, s).empty()) {
				note(who, note_kind::skipped, "already a member");
				return;
			}
			if (style_ == member_style::member_uid) {
				if (s.uids.empty()) {
					note(who, note_kind::skipped, "has no uid: a posixGroup lists its members by uid (memberUid)");
					return;
				}
				add_value(change_, "memberUid", s.uids.front());
			} else {
				if (s.dn.empty()) {
					note(who, note_kind::skipped, "names no entry");
					return;
				}
				add_value(change_, member_attribute(style_), s.dn);
			}
			change_.subjects.push_back(who);
		}

		void remove(const member_subject &s)
		{
			const std::string who = subject_title(s);
			if (primary_group_of(s)) {
				note(who,
				  note_kind::blocked,
				  "it is the primary group (primaryGroupID): Active Directory keeps that membership outside member. "
				  "Make another group primary first");
				return;
			}
			const auto where = listed(g_, s);
			if (where.empty()) {
				note(who,
				  note_kind::skipped,
				  "not a direct member (nested memberships are changed in the group in between)");
				return;
			}
			for (const auto &f : where) {
				add_value(change_, f.attribute, f.value);
			}
			change_.subjects.push_back(who);
		}

		void warn_if_emptied()
		{
			const bool names = has_class(g_.classes, "groupOfNames");
			const bool unique = has_class(g_.classes, "groupOfUniqueNames");
			const bool last_member =
			  names && !g_.members.empty() && removed_count(change_, "member") == g_.members.size();
			const bool last_unique = unique && !g_.unique_members.empty()
									 && removed_count(change_, "uniqueMember") == g_.unique_members.size();
			if (last_member || last_unique) {
				change_.empties_required = true;
				note({},
				  note_kind::warning,
				  std::format("this removes its last member, and a {} must have at least one ({}): the server will "
							  "likely refuse it. Add another member first, or cancel",
					last_member ? "groupOfNames" : "groupOfUniqueNames",
					last_member ? "member" : "uniqueMember"));
			}
		}

		membership_plan &plan_;
		const group_state &g_;
		member_style style_;
		membership_change change_;
	};

}// namespace

auto member_style_of(std::span<const std::string> object_classes) -> member_style
{
	if (has_class(object_classes, "group") || has_class(object_classes, "groupOfNames")) {
		return member_style::member;
	}
	if (has_class(object_classes, "groupOfUniqueNames")) {
		return member_style::unique_member;
	}
	if (has_class(object_classes, "posixGroup")) {
		return member_style::member_uid;
	}
	return member_style::none;
}

auto member_attribute(member_style s) -> std::string_view
{
	switch (s) {
	case member_style::member:
		return "member";
	case member_style::unique_member:
		return "uniqueMember";
	case member_style::member_uid:
		return "memberUid";
	case member_style::none:
		break;
	}
	return {};
}

auto group_class_filter() -> std::string
{
	return "(|(objectClass=group)(objectClass=groupOfNames)(objectClass=groupOfUniqueNames)(objectClass=posixGroup))";
}

auto picker_filter(std::string_view quick, bool groups_only) -> std::string
{
	std::string base = quick.empty() ? std::string("(objectClass=*)") : std::string(quick);
	if (!groups_only) {
		return base;
	}
	if (base == "(objectClass=*)") {
		return group_class_filter();
	}
	return std::format("(&{}{})", group_class_filter(), base);
}

auto picker_ready(std::string_view text) -> bool
{
	const auto start = text.find_first_not_of(" \t");
	if (start == std::string_view::npos) {
		return false;
	}
	if (text[start] == '(') {
		return true;
	}
	const auto letters = std::ranges::count_if(text.substr(start), [](char c) {
		return c != ' ' && c != '\t' && (static_cast<unsigned char>(c) & 0xC0U) != 0x80U;
	});
	return letters >= 2;
}

auto membership_plan::warns() const -> bool
{
	return std::ranges::any_of(notes, [](const membership_note &n) { return n.kind == note_kind::warning; });
}

auto plan_membership(membership_op op,
  membership_side side,
  std::span<const group_state> groups,
  std::span<const member_subject> subjects) -> membership_plan
{
	membership_plan plan{ .op = op, .side = side };
	for (const auto &g : groups) {
		group_planner{ plan, g }.run(subjects);
	}
	return plan;
}

auto to_modify(const membership_change &c, membership_op op) -> std::vector<ldap::modify_change>
{
	std::vector<ldap::modify_change> out;
	for (const auto &a : c.attributes) {
		out.push_back(op == membership_op::add ? ldap::mod::add(a.attribute, a.values)
											   : ldap::mod::remove(a.attribute, a.values));
	}
	return out;
}

auto describe_change(const membership_change &c, membership_op op) -> std::string
{
	std::string out;
	for (const auto &a : c.attributes) {
		if (!out.empty()) {
			out += "; ";
		}
		out +=
		  std::format("{} {}: {}", op == membership_op::add ? "add" : "remove", a.attribute, text::joined(a.values));
	}
	return out;
}

auto plan_headline(const membership_plan &plan, std::string_view subject_or_group) -> std::string
{
	if (plan.changes.empty()) {
		return "Nothing to change";
	}
	const bool add = plan.op == membership_op::add;
	if (plan.side == membership_side::entry) {
		return std::format("{} {} {} {}",
		  add ? "Add" : "Remove",
		  subject_or_group,
		  add ? "to" : "from",
		  plan.changes.size() == 1 ? plan.changes.front().group_title : plural(plan.changes.size(), "group", "groups"));
	}
	std::size_t members = 0;
	for (const auto &c : plan.changes) {
		members += c.subjects.size();
	}
	return std::format("{} {} {} {}",
	  add ? "Add" : "Remove",
	  members == 1 ? plan.changes.front().subjects.front() : plural(members, "member", "members"),
	  add ? "to" : "from",
	  subject_or_group);
}

auto summarize(const membership_plan &plan,
  std::span<const membership_outcome> outcomes,
  std::string (*explain_error)(const ldap::error &)) -> membership_summary
{
	membership_summary out;
	const bool add = plan.op == membership_op::add;
	std::size_t notes = 0;
	for (const auto &c : plan.changes) {
		const auto it = std::ranges::find_if(outcomes, [&c](const membership_outcome &o) { return same_dn(o.group, c.group); });
		const std::string who = text::joined(c.subjects);
		if (it == outcomes.end()) {
			out.lines.push_back({ .group_title = c.group_title, .kind = line_kind::note, .text = "not sent" });
			++notes;
			continue;
		}
		if (!it->error) {
			out.done += c.subjects.size();
			out.lines.push_back({ .group_title = c.group_title,
			  .kind = line_kind::done,
			  .text = std::format("{} {}", add ? "added" : "removed", who) });
			continue;
		}
		const auto &e = *it->error;
		if (add && e.code == ldap::errc::attribute_or_value_exists) {
			out.lines.push_back({ .group_title = c.group_title,
			  .kind = line_kind::note,
			  .text = std::format("{}: already a member", who) });
			++notes;
			continue;
		}
		if (!add && e.code == ldap::errc::no_such_attribute) {
			out.lines.push_back({ .group_title = c.group_title,
			  .kind = line_kind::note,
			  .text = std::format("{}: no longer a member", who) });
			++notes;
			continue;
		}
		++out.failed;
		std::string why;
		if (e.code == ldap::errc::insufficient_access_rights) {
			why = "not allowed: your bind identity may not change this group's members (insufficient access rights)";
		} else if (!add && c.empties_required
				   && (e.code == ldap::errc::object_class_violation || e.code == ldap::errc::constraint_violation)) {
			why = "refused: the group must keep at least one member";
		} else if (e.code == ldap::errc::no_such_object) {
			why = add ? "the group or the member no longer exists" : "the group no longer exists";
		} else {
			why = explain_error != nullptr ? explain_error(e) : std::string(e.message());
		}
		out.lines.push_back({ .group_title = c.group_title, .kind = line_kind::failed, .text = std::move(why) });
	}
	for (const auto &n : plan.notes) {
		if (n.kind == note_kind::warning) {
			continue;// said before applying; the outcome tells the rest
		}
		out.lines.push_back({ .group_title = n.group_title,
		  .kind = n.kind == note_kind::blocked ? line_kind::failed : line_kind::note,
		  .text = n.subject.empty() ? n.text : std::format("{}: {}", n.subject, n.text) });
		++notes;
	}

	if (out.done == 0) {
		out.headline = out.failed > 0 || notes > 0 ? "Nothing changed" : "Nothing to change";
	} else if (plan.side == membership_side::entry) {
		std::size_t groups = 0;
		for (const auto &l : out.lines) {
			groups += l.kind == line_kind::done ? 1 : 0;
		}
		out.headline = std::format("{} {} {}", add ? "Added to" : "Removed from", groups, groups == 1 ? "group" : "groups");
	} else {
		out.headline = std::format("{} {}", add ? "Added" : "Removed", plural(out.done, "member", "members"));
	}
	if (out.failed > 0) {
		out.headline += std::format(" · {} failed", out.failed);
	}
	if (notes > 0) {
		out.headline += std::format(" · {}", plural(notes, "note", "notes"));
	}
	return out;
}

}// namespace browser
