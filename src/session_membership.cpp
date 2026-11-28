// session's side of group membership changes: the pickers' search, the
// groups and members read before a change, the modify requests.
#include "session.hpp"

#include <format>
#include <utility>

namespace browser {

namespace {

	auto values_of(const ldap::entry &e, std::string_view type) -> std::vector<std::string>
	{
		const auto *v = e.find(type);
		return v == nullptr ? std::vector<std::string>{} : std::vector<std::string>(v->begin(), v->end());
	}

	auto first_of(const ldap::entry &e, std::string_view type) -> std::string
	{
		const auto *v = e.find(type);
		return v == nullptr || v->empty() ? std::string() : std::string(v->front());
	}

	// Refused by the server (no such entry, access): not a failure of the whole read.
	auto unreadable(const ldap::error &e) -> bool { return e.code.category() == ldap::result_category(); }

}// namespace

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
	for (auto &g : groups) {
		group_state state{ .dn = g, .title = rdn_label(g) };
		auto base = ldap::dn::parse(g);
		if (!base) {
			state.found = false;
			out.groups.push_back(std::move(state));
			continue;
		}
		ldap::search_params request{
			.base = std::move(*base),
			.scope = ldap::search_scope::base_object,
			.attributes = { "objectClass", "cn", "displayName", "member", "uniqueMember", "memberUid" },
		};
		if (active_directory()) {
			request.attributes.emplace_back("primaryGroupToken");
		}
		auto found = co_await find(request);
		if (!found) {
			if (!unreadable(found.error())) {
				co_return std::unexpected(std::move(found.error()));
			}
			state.found = false;
		} else if (found->entries.empty()) {
			state.found = false;
		} else {
			auto &e = found->entries.front();
			if (auto done = co_await complete_ranges(e); !done) {
				co_return std::unexpected(std::move(done.error()));
			}
			state.title = display_name(e);
			state.classes = values_of(e, "objectClass");
			state.members = values_of(e, "member");
			state.unique_members = values_of(e, "uniqueMember");
			state.member_uids = values_of(e, "memberUid");
			state.primary_token = first_of(e, "primaryGroupToken");
		}
		out.groups.push_back(std::move(state));
	}
	for (auto &s : subjects) {
		auto base = ldap::dn::parse(s.dn);
		if (!s.dn.empty() && base) {
			ldap::search_params request{
				.base = std::move(*base),
				.scope = ldap::search_scope::base_object,
				.attributes = { "objectClass", "cn", "displayName", "uid" },
			};
			if (active_directory()) {
				request.attributes.emplace_back("primaryGroupID");
			}
			auto found = co_await find(request);
			if (!found && !unreadable(found.error())) {
				co_return std::unexpected(std::move(found.error()));
			}
			if (found && !found->entries.empty()) {
				const auto &e = found->entries.front();
				if (s.title.empty()) {
					s.title = display_name(e);
				}
				s.uids = values_of(e, "uid");
				s.primary_group_id = first_of(e, "primaryGroupID");
			}
		}
		out.subjects.push_back(std::move(s));
	}
	co_return out;
}

auto session::apply_membership(const membership_plan &plan) -> task<std::vector<membership_outcome>>
{
	std::vector<membership_outcome> out;
	for (const auto &c : plan.changes) {
		auto done = co_await modify(c.group, to_modify(c, plan.op), std::nullopt);
		membership_outcome o{ .group = c.group };
		if (!done) {
			o.error = std::move(done.error());
		}
		out.push_back(std::move(o));
	}
	co_return out;
}

}// namespace browser
