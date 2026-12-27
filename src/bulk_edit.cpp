#include "bulk_edit.hpp"

#include "directory_schema.hpp"
#include "model.hpp"
#include "results_table.hpp"
#include "text.hpp"

#include "jhetz/ldap/dn.hpp"
#include "jhetz/ldap/operations.hpp"

#include <algorithm>
#include <chrono>
#include <format>

namespace browser {

namespace {

	auto plural(std::size_t n, std::string_view one, std::string_view many) -> std::string
	{
		return std::format("{} {}", n, n == 1 ? one : many);
	}

	auto values_text(const std::vector<std::string> &values) -> std::string
	{
		return values.empty() ? std::string("(none)") : text::joined(values, "; ");
	}

	// The same values, in any order.
	auto same_values(std::vector<std::string> a, std::vector<std::string> b) -> bool
	{
		std::ranges::sort(a);
		std::ranges::sort(b);
		return a == b;
	}

	auto account_text(const account_state &s) -> std::string
	{
		return std::format("{} ({})", s.disabled ? "Disabled" : "Enabled", s.control_value);
	}

	auto is_membership(bulk_op op) -> bool { return op == bulk_op::add_to_group || op == bulk_op::remove_from_group; }
	auto is_account(bulk_op op) -> bool { return op == bulk_op::enable || op == bulk_op::disable; }

	auto group_title(const bulk_plan &plan) -> std::string
	{
		if (!plan.group_title.empty()) {
			return plan.group_title;
		}
		return plan.request.group.empty() ? std::string("the group") : rdn_label(plan.request.group);
	}

	// The item of an entry joining or leaving the group, from membership.hpp's plan for it alone.
	void plan_member(bulk_item &item, const bulk_request &r, const group_state &g, const ldap::entry &e)
	{
		const bool add = r.op == bulk_op::add_to_group;
		const member_subject subject{ .dn = item.dn,
			.title = item.title,
			.uids = values_of(e, "uid"),
			.primary_group_id = first_of(e, "primaryGroupID").value_or(std::string()) };
		const auto plan = plan_membership(add ? membership_op::add : membership_op::remove,
		  membership_side::group,
		  std::span(&g, 1),
		  std::span(&subject, 1));
		const std::string in = std::format("member of {}", g.title.empty() ? rdn_label(g.dn) : g.title);
		const std::string out = std::format("not a member of {}", g.title.empty() ? rdn_label(g.dn) : g.title);
		item.before = add ? out : in;
		item.after = add ? in : out;
		if (plan.changes.empty()) {
			const auto note =
			  std::ranges::find_if(plan.notes, [](const membership_note &n) { return n.kind != note_kind::warning; });
			item.status = note != plan.notes.end() && note->kind == note_kind::blocked ? bulk_status::blocked
																					   : bulk_status::unchanged;
			item.note = note != plan.notes.end() ? note->text : std::string("nothing to do");
			// Unchanged: already where the change would put it (a member, or not a direct one).
			if (item.status == bulk_status::unchanged) {
				item.before = item.after;
			} else {
				item.after = item.before;
			}
			return;
		}
		item.record = { .dn = g.dn, .change = ldif_change::modify };
		for (const auto &a : plan.changes.front().attributes) {
			item.record.modifications.push_back({ .operation = add ? ldif_operation::add : ldif_operation::remove,
			  .attribute = a.attribute,
			  .values = a.values });
		}
	}

	void plan_attribute(bulk_item &item, const bulk_request &r, const ldap::entry &e)
	{
		const auto before = values_of(e, r.attribute);
		item.before = values_text(before);
		item.record = { .dn = item.dn, .change = ldif_change::modify };
		if (r.op == bulk_op::clear_attribute) {
			item.after = values_text({});
			if (before.empty()) {
				item.status = bulk_status::unchanged;
				item.note = "already empty";
				return;
			}
			item.record.modifications.push_back({ .operation = ldif_operation::remove, .attribute = r.attribute });
			return;
		}
		item.after = values_text(r.values);
		if (same_values(before, r.values)) {
			item.status = bulk_status::unchanged;
			item.note = "already set";
			return;
		}
		item.record.modifications.push_back(
		  { .operation = ldif_operation::replace, .attribute = r.attribute, .values = r.values });
	}

	void plan_account(bulk_item &item, const bulk_request &r, const ldap::entry &e, const bulk_context &read)
	{
		const bool disable = r.op == bulk_op::disable;
		const bool lds = read.accounts == account_kind::ad_lds;
		const auto now = std::chrono::system_clock::now();
		const auto state = lds ? lds_account_state_of(e, {}, now) : account_state_of(e, {}, {}, now);
		if (!state.applies) {
			item.status = bulk_status::blocked;
			item.note = lds ? "not an AD LDS user account" : "not an Active Directory account (no userAccountControl)";
			return;
		}
		item.before = account_text(state);
		if (state.disabled == disable) {
			item.after = item.before;
			item.status = bulk_status::unchanged;
			item.note = disable ? "already disabled" : "already enabled";
			return;
		}
		if (disable && read.is_self && read.is_self(item.dn, e)) {
			item.after = item.before;
			item.status = bulk_status::blocked;
			item.note = "the account this connection is bound as: not disabled in bulk";
			return;
		}
		const auto value = lds ? std::string(disable ? "TRUE" : "FALSE")
							   : account_control_text(with_disabled(state.control, disable));
		item.after = std::format("{} ({})", disable ? "Disabled" : "Enabled", value);
		item.record = { .dn = item.dn, .change = ldif_change::modify };
		item.record.modifications.push_back(
		  { .operation = ldif_operation::replace, .attribute = lds ? "msDS-UserAccountDisabled" : "userAccountControl", .values = { value } });
		item.guard = set_disabled_change(state, disable).guard;
	}

	// One line of the LDIF comments: no line breaks.
	auto comment(std::string_view text) -> std::string
	{
		std::string out = "# ";
		for (const char c : text) {
			out += c == '\n' || c == '\r' ? ' ' : c;
		}
		out += '\n';
		return out;
	}

	auto explain_for(const bulk_plan &plan, const ldap::error &e, std::string (*explain_error)(const ldap::error &))
	  -> std::string
	{
		switch (plan.request.op) {
		case bulk_op::enable:
			return explain_account_error(e, account_action::enable);
		case bulk_op::disable:
			return explain_account_error(e, account_action::disable);
		case bulk_op::add_to_group:
		case bulk_op::remove_from_group:
			if (e.code == ldap::errc::insufficient_access_rights) {
				return "Not allowed: your bind identity may not change this group's members (insufficient access "
					   "rights)";
			}
			if (e.code == ldap::errc::no_such_object) {
				return "The group or the entry no longer exists";
			}
			break;
		case bulk_op::set_attribute:
		case bulk_op::clear_attribute:
			if (e.code == ldap::errc::insufficient_access_rights) {
				return std::format("Not allowed: your bind identity may not write {} here", plan.request.attribute);
			}
			if (e.code == ldap::errc::no_such_object) {
				return "The entry no longer exists";
			}
			break;
		}
		return explain_error != nullptr ? explain_error(e) : std::string(e.message());
	}

}// namespace

auto bulk_input_error(const bulk_request &r) -> std::string
{
	switch (r.op) {
	case bulk_op::set_attribute:
	case bulk_op::clear_attribute:
		if (text::trim(r.attribute).empty()) {
			return "Type the attribute's name";
		}
		if (secret_attribute(text::trim(r.attribute))) {
			return "Passwords change one account at a time, with \"Set password…\"";
		}
		if (!valid_column_name(text::trim(r.attribute))) {
			return "Not an attribute name: letters, digits and '-', or an OID";
		}
		if (r.op == bulk_op::set_attribute
			&& std::ranges::all_of(r.values, [](const std::string &v) { return v.empty(); })) {
			return "Type the value to set, or choose Clear to remove the attribute";
		}
		return {};
	case bulk_op::add_to_group:
	case bulk_op::remove_from_group:
		if (text::trim(r.group).empty()) {
			return "Type the group's DN";
		}
		if (!ldap::dn::parse(text::trim(r.group))) {
			return "Not a DN: the group's distinguished name, e.g. cn=Admins,ou=Groups,dc=example,dc=com";
		}
		return {};
	case bulk_op::enable:
	case bulk_op::disable:
		return {};
	}
	return {};
}

auto bulk_read_attributes(const bulk_request &r, bool active_directory) -> std::vector<std::string>
{
	std::vector<std::string> out{ "objectClass", "cn", "displayName" };
	switch (r.op) {
	case bulk_op::set_attribute:
	case bulk_op::clear_attribute:
		out.push_back(std::string(text::trim(r.attribute)));
		break;
	case bulk_op::add_to_group:
	case bulk_op::remove_from_group:
		out.emplace_back("uid");
		if (active_directory) {
			out.emplace_back("primaryGroupID");
		}
		break;
	case bulk_op::enable:
	case bulk_op::disable:
		// What bound_to() compares with the connection's identity too.
		out.insert(out.end(), { "userAccountControl", "msDS-UserAccountDisabled", "sAMAccountName", "userPrincipalName" });
		break;
	}
	return out;
}

auto bulk_action_label(const bulk_request &r) -> std::string
{
	switch (r.op) {
	case bulk_op::set_attribute:
		return std::format("Set {}", r.attribute);
	case bulk_op::clear_attribute:
		return std::format("Clear {}", r.attribute);
	case bulk_op::add_to_group:
		return "Add";
	case bulk_op::remove_from_group:
		return "Remove";
	case bulk_op::enable:
		return "Enable";
	case bulk_op::disable:
		return "Disable";
	}
	return {};
}

auto bulk_plan::changes() const -> std::size_t { return count(bulk_status::change); }

auto bulk_plan::count(bulk_status s) const -> std::size_t
{
	return static_cast<std::size_t>(std::ranges::count(items, s, &bulk_item::status));
}

auto plan_bulk(const bulk_request &request, std::span<const bulk_target> targets, const bulk_context &read) -> bulk_plan
{
	bulk_plan plan{ .request = request };
	plan.request.attribute = std::string(text::trim(request.attribute));
	plan.request.group = std::string(text::trim(request.group));
	std::erase_if(plan.request.values, [](const std::string &v) { return v.empty(); });
	const auto &r = plan.request;
	const bool membership = is_membership(r.op);
	const bool group_found = read.group && read.group->found;
	if (membership && group_found) {
		plan.group_title = read.group->title;
	}
	for (const auto &t : targets) {
		bulk_item item{ .dn = t.dn, .title = t.title.empty() ? rdn_label(t.dn) : t.title };
		const auto key = dn_key(t.dn);
		const auto found = read.entries.find(key);
		if (found == read.entries.end()) {
			item.status = bulk_status::blocked;
			const auto why = read.unreadable.find(key);
			item.note = why != read.unreadable.end()
						  ? std::format("could not be read: {}", why->second)
						  : std::string("no longer exists, or not readable with this bind identity");
		} else if (membership && !group_found) {
			item.status = bulk_status::blocked;
			item.note = "the group was not found, or is not readable with this bind identity";
		} else if (membership) {
			plan_member(item, r, *read.group, found->second);
		} else if (is_account(r.op)) {
			plan_account(item, r, found->second, read);
		} else {
			plan_attribute(item, r, found->second);
		}
		plan.items.push_back(std::move(item));
	}
	// What membership.hpp warns of for the change as a whole (the last member of a groupOfNames).
	if (membership && group_found && plan.changes() > 0) {
		std::vector<member_subject> subjects;
		for (const auto &item : plan.items) {
			if (item.status == bulk_status::change) {
				const auto &e = read.entries.at(dn_key(item.dn));
				subjects.push_back({ .dn = item.dn,
				  .title = item.title,
				  .uids = values_of(e, "uid"),
				  .primary_group_id = first_of(e, "primaryGroupID").value_or(std::string()) });
			}
		}
		const auto whole = plan_membership(r.op == bulk_op::add_to_group ? membership_op::add : membership_op::remove,
		  membership_side::group,
		  std::span(&*read.group, 1),
		  subjects);
		for (const auto &n : whole.notes) {
			if (n.kind == note_kind::warning) {
				plan.warnings.push_back(sentence(n.text));
			}
		}
	}
	return plan;
}

auto bulk_headline(const bulk_plan &plan) -> std::string
{
	const std::size_t n = plan.changes();
	if (n == 0) {
		return "Nothing to change";
	}
	const auto &r = plan.request;
	const std::string entries = plural(n, "entry", "entries");
	switch (r.op) {
	case bulk_op::set_attribute:
		return std::format("Set {} on {}", r.attribute, entries);
	case bulk_op::clear_attribute:
		return std::format("Clear {} on {}", r.attribute, entries);
	case bulk_op::add_to_group:
		return std::format("Add {} to {}", entries, group_title(plan));
	case bulk_op::remove_from_group:
		return std::format("Remove {} from {}", entries, group_title(plan));
	case bulk_op::enable:
		return std::format("Enable {}", plural(n, "account", "accounts"));
	case bulk_op::disable:
		return std::format("Disable {}", plural(n, "account", "accounts"));
	}
	return {};
}

auto bulk_ldif(const bulk_plan &plan) -> std::string
{
	std::string out(ldif_version);
	out += comment(bulk_headline(plan));
	out += '\n';
	for (const auto &item : plan.items) {
		switch (item.status) {
		case bulk_status::change:
			out += comment(std::format("{}: {} -> {}", item.title, item.before, item.after));
			out += to_ldif(item.record);
			break;
		case bulk_status::unchanged:
		case bulk_status::blocked:
			out += comment(std::format("{} ({}): not changed, {}", item.title, item.dn, item.note));
			out += '\n';
			break;
		}
	}
	return out;
}

auto modify_changes(std::span<const ldif_modification> modifications) -> std::vector<ldap::modify_change>
{
	std::vector<ldap::modify_change> out;
	for (const auto &m : modifications) {
		switch (m.operation) {
		case ldif_operation::add:
			out.push_back(ldap::mod::add(m.attribute, m.values));
			break;
		case ldif_operation::remove:
			out.push_back(ldap::mod::remove(m.attribute, m.values));
			break;
		case ldif_operation::replace:
			out.push_back(ldap::mod::replace(m.attribute, m.values));
			break;
		case ldif_operation::increment:
			out.emplace_back(ldap::modify_operation::increment, ldap::partial_attribute(m.attribute, m.values));
			break;
		}
	}
	return out;
}

auto bulk_window(const bulk_request &r) -> std::size_t { return is_membership(r.op) ? 1 : request_window; }

auto preview_lines(const bulk_plan &plan) -> std::vector<bulk_line>
{
	std::vector<bulk_line> out;
	out.reserve(plan.items.size());
	for (const auto &item : plan.items) {
		bulk_line line{ .title = item.title, .dn = item.dn };
		switch (item.status) {
		case bulk_status::change:
			line.kind = 0;
			line.text = std::format("{} → {}", item.before, item.after);
			break;
		case bulk_status::unchanged:
			line.kind = 1;
			line.text = item.before.empty() ? item.note : std::format("{}: {}", item.note, item.before);
			break;
		case bulk_status::blocked:
			line.kind = 3;
			line.text = item.note;
			break;
		}
		out.push_back(std::move(line));
	}
	return out;
}

auto summarize_bulk(const bulk_plan &plan,
  std::span<const bulk_outcome> outcomes,
  std::string (*explain_error)(const ldap::error &)) -> bulk_summary
{
	bulk_summary out;
	const auto op = plan.request.op;
	for (std::size_t i = 0; i < plan.items.size(); ++i) {
		const auto &item = plan.items[i];
		const bulk_outcome none{};
		const auto &o = i < outcomes.size() ? outcomes[i] : none;
		bulk_line line{ .title = item.title, .dn = item.dn };
		switch (o.result) {
		case bulk_result::done:
			++out.done;
			line.kind = 0;
			line.text = item.after;
			break;
		case bulk_result::unchanged:
			++out.unchanged;
			line.kind = 1;
			line.text = item.note;
			break;
		case bulk_result::blocked:
			++out.blocked;
			line.kind = 3;
			line.text = item.note;
			break;
		case bulk_result::not_sent:
			++out.not_sent;
			line.kind = 2;
			line.text = "not sent";
			break;
		case bulk_result::failed: {
			const auto &e = o.error ? *o.error : ldap::make_error(ldap::client_errc::not_sent, "no answer");
			if (op == bulk_op::add_to_group && e.code == ldap::errc::attribute_or_value_exists) {
				++out.unchanged;
				line.kind = 1;
				line.text = "already a member";
			} else if (op == bulk_op::remove_from_group && e.code == ldap::errc::no_such_attribute) {
				++out.unchanged;
				line.kind = 1;
				line.text = "no longer a member";
			} else if (e.code == ldap::client_errc::not_sent) {
				++out.not_sent;
				line.kind = 2;
				line.text = "not sent: the connection was lost first";
			} else {
				++out.failed;
				line.kind = 3;
				line.text = explain_for(plan, e, explain_error);
			}
			break;
		}
		}
		out.lines.push_back(std::move(line));
	}

	const auto done_text = [&]() -> std::string {
		const auto &r = plan.request;
		const std::string entries = plural(out.done, "entry", "entries");
		switch (op) {
		case bulk_op::set_attribute:
			return std::format("Set {} on {}", r.attribute, entries);
		case bulk_op::clear_attribute:
			return std::format("Cleared {} on {}", r.attribute, entries);
		case bulk_op::add_to_group:
			return std::format("Added {} to {}", entries, group_title(plan));
		case bulk_op::remove_from_group:
			return std::format("Removed {} from {}", entries, group_title(plan));
		case bulk_op::enable:
			return std::format("Enabled {}", plural(out.done, "account", "accounts"));
		case bulk_op::disable:
			return std::format("Disabled {}", plural(out.done, "account", "accounts"));
		}
		return {};
	};
	out.headline = out.done == 0 ? std::string("Nothing changed") : done_text();
	if (out.failed > 0) {
		out.headline += std::format(" · {} failed", out.failed);
	}
	if (out.not_sent > 0) {
		out.headline += std::format(" · {} not sent", out.not_sent);
	}
	if (out.unchanged > 0) {
		out.headline += std::format(" · {} unchanged", out.unchanged);
	}
	if (out.blocked > 0) {
		out.headline += std::format(" · {} skipped", out.blocked);
	}
	return out;
}

}// namespace browser
