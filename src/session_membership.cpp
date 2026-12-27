// session's side of group membership changes: the pickers' search, the
// groups and members read before a change, the modify requests.
#include "session.hpp"

#include "fan_out.hpp"

#include <format>
#include <utility>

namespace browser {

auto session::pick_entries(std::string text, bool groups_only, std::stop_token stop, int size_limit)
  -> task<ldap::result<search_hits>>
{
	const std::string filter =
	  picker_filter(build_quick_filter(text, search_attributes_, match_mode::contains, active_directory()), groups_only);
	const auto start = text.find_first_not_of(" \t");
	const bool raw = start != std::string::npos && text[start] == '(';
	const auto words = raw ? std::vector<std::string>{} : split_words(text);
	search_hits out;
	for (const auto &root : roots_) {
		const int left = size_limit - static_cast<int>(out.entries.size());
		if (root.empty() || left <= 0) {
			continue;
		}
		auto hits = co_await run_search(
		  root, ldap::search_scope::whole_subtree, filter, words, match_mode::contains, stop, left, nullptr);
		if (!hits) {
			if (hits.error().code == ldap::errc::no_such_object) {
				continue;
			}
			co_return std::unexpected(std::move(hits.error()));
		}
		out.limited = out.limited || hits->limited;
		for (auto &h : hits->entries) {
			if (static_cast<int>(out.entries.size()) < size_limit) {
				out.entries.push_back(std::move(h));
			}
		}
	}
	if (out.limited) {
		out.note = std::format("Showing the first {}: type more to narrow it", out.entries.size());
	}
	co_return out;
}

auto session::membership_state(std::vector<std::string> groups, std::vector<member_subject> subjects)
  -> task<ldap::result<membership_context>>
{
	membership_context out;
	std::vector<std::string> attributes{ "objectClass", "cn", "displayName", "member", "uniqueMember", "memberUid" };
	if (active_directory()) {
		attributes.emplace_back("primaryGroupToken");
	}
	auto read = co_await read_entries(groups, std::move(attributes));
	if (!read) {
		co_return std::unexpected(std::move(read.error()));
	}
	for (auto &g : groups) {
		group_state state{ .dn = g, .title = rdn_label(g) };
		const auto found = read->find(dn_key(g));
		if (found == read->end()) {
			state.found = false;
		} else {
			auto &e = found->second;
			if (auto done = co_await complete_ranges(e); !done) {
				co_return std::unexpected(std::move(done.error()));
			}
			state.title = display_name(e);
			state.classes = values_of(e, "objectClass");
			state.members = values_of(e, "member");
			state.unique_members = values_of(e, "uniqueMember");
			state.member_uids = values_of(e, "memberUid");
			state.primary_token = first_of(e, "primaryGroupToken").value_or(std::string());
		}
		out.groups.push_back(std::move(state));
	}
	std::vector<std::string> subject_dns;
	for (const auto &s : subjects) {
		if (!s.dn.empty()) {
			subject_dns.push_back(s.dn);
		}
	}
	std::vector<std::string> subject_attributes{ "objectClass", "cn", "displayName", "uid" };
	if (active_directory()) {
		subject_attributes.emplace_back("primaryGroupID");
	}
	auto people = co_await read_entries(std::move(subject_dns), std::move(subject_attributes));
	if (!people) {
		co_return std::unexpected(std::move(people.error()));
	}
	for (auto &s : subjects) {
		if (!s.dn.empty()) {
			if (const auto found = people->find(dn_key(s.dn)); found != people->end()) {
				const auto &e = found->second;
				if (s.title.empty()) {
					s.title = display_name(e);
				}
				s.uids = values_of(e, "uid");
				s.primary_group_id = first_of(e, "primaryGroupID").value_or(std::string());
			}
		}
		out.subjects.push_back(std::move(s));
	}
	co_return out;
}

auto session::apply_membership(const membership_plan &plan) -> task<std::vector<membership_outcome>>
{
	const auto batch = together("Group membership");
	// Each group is an entry of its own: the modifies in flight together.
	// Each outcome kept as it comes: one whose request never left (the tab
	// closing) says so, whatever became of the others.
	std::vector<membership_outcome> out;
	out.reserve(plan.changes.size());
	for (const auto &c : plan.changes) {
		out.push_back({ .group = c.group,
		  .error = ldap::make_error(ldap::client_errc::not_sent, "the modify request was not sent") });
	}
	std::vector<std::size_t> order(plan.changes.size());
	for (std::size_t i = 0; i < order.size(); ++i) {
		order[i] = i;
	}
	(void)co_await fan_out<bool>(std::move(order), [this, &plan, &out](std::size_t i) -> task<ldap::result<bool>> {
		const auto &c = plan.changes[i];
		auto done = co_await modify(c.group, to_modify(c, plan.op), std::nullopt);
		out[i].error = done ? std::nullopt : std::optional<ldap::error>(std::move(done.error()));
		co_return true;
	});
	co_return out;
}

}// namespace browser
