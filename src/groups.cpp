#include "groups.hpp"

#include <algorithm>
#include <format>
#include <unordered_set>
#include <utility>

namespace browser {

namespace {

	struct member_walk
	{
		const member_lookup &lookup;
		const group_limits &limits;
		group_listing out{};
		std::unordered_set<std::string> expanded{};
		std::size_t lookups = 0;
		bool rows_cut = false;
		bool lookups_cut = false;
		bool depth_cut = false;

		auto full() -> bool
		{
			if (out.rows.size() < limits.rows) {
				return false;
			}
			rows_cut = true;
			return true;
		}

		auto visit(const member_info &group, int depth, std::string via) -> task<ldap::result<void>>
		{
			for (const auto &m : group.members) {
				if (full()) {
					co_return ldap::result<void>{};
				}
				group_row row{ .dn = m, .title = rdn_label(m), .kind = kind_of_dn(m), .depth = depth, .via = via };
				std::optional<member_info> info;
				if (lookups < limits.lookups) {
					++lookups;
					auto found = co_await lookup(m);
					if (!found) {
						co_return std::unexpected(std::move(found.error()));
					}
					info = std::move(*found);
					row.missing = !info;
				} else {
					lookups_cut = true;
				}
				if (!info) {
					out.rows.push_back(std::move(row));
					continue;
				}
				row.title = info->title.empty() ? row.title : info->title;
				row.kind = info->kind;
				row.group = info->group;
				if (!row.group) {
					out.rows.push_back(std::move(row));
					continue;
				}
				if (!expanded.insert(dn_key(m)).second) {
					row.repeated = true;
					out.rows.push_back(std::move(row));
					continue;
				}
				const std::string title = row.title;
				out.rows.push_back(std::move(row));
				if (depth >= limits.depth) {
					depth_cut = depth_cut || !info->members.empty() || !info->unresolved.empty();
					continue;
				}
				auto done = co_await visit(*info, depth + 1, title);
				if (!done) {
					co_return std::move(done);
				}
			}
			for (const auto &uid : group.unresolved) {
				if (full()) {
					co_return ldap::result<void>{};
				}
				out.rows.push_back(
				  { .title = uid, .kind = entry_kind::person, .depth = depth, .via = via, .missing = true });
			}
			co_return ldap::result<void>{};
		}
	};

	auto note_for(bool rows_cut, bool lookups_cut, bool depth_cut, const group_limits &limits) -> std::string
	{
		if (rows_cut) {
			return std::format("Showing the first {} — the rest is not listed", limits.rows);
		}
		if (lookups_cut) {
			return std::format("Only {} entries were read: the others show their name alone", limits.lookups);
		}
		if (depth_cut) {
			return std::format("Nested more than {} levels deep: the deeper levels are not followed", limits.depth);
		}
		return {};
	}

	void count(group_listing &l)
	{
		for (const auto &r : l.rows) {
			if (r.depth == 0) {
				++l.direct;
			} else if (!r.repeated) {
				++l.nested;
			}
		}
	}

	auto iequals(std::string_view a, std::string_view b) noexcept -> bool
	{
		return a.size() == b.size()
			   && std::ranges::equal(a, b, [](char x, char y) { return (x | 0x20) == (y | 0x20); });
	}

}// namespace

auto expand_members(std::string group, member_lookup lookup, group_limits limits) -> task<ldap::result<group_listing>>
{
	auto root = co_await lookup(group);
	if (!root) {
		co_return std::unexpected(std::move(root.error()));
	}
	member_walk walk{ .lookup = lookup, .limits = limits };
	if (!*root) {
		co_return std::move(walk.out);
	}
	walk.expanded.insert(dn_key(group));
	auto done = co_await walk.visit(**root, 0, {});
	if (!done) {
		co_return std::unexpected(std::move(done.error()));
	}
	walk.out.note = note_for(walk.rows_cut, walk.lookups_cut, walk.depth_cut, limits);
	count(walk.out);
	if (const auto all = (*root)->members.size() + (*root)->unresolved.size(); walk.rows_cut && all > walk.out.direct) {
		walk.out.note = std::format("Showing the first {} rows of {} direct members — the rest is not listed", limits.rows, all);
	}
	co_return std::move(walk.out);
}

auto expand_memberships(std::string dn, parent_lookup parents, group_limits limits) -> task<ldap::result<group_listing>>
{
	group_listing out;
	std::unordered_set<std::string> seen{ dn_key(dn) };
	std::vector<std::pair<std::string, std::string>> frontier{ { dn, std::string() } };
	std::size_t lookups = 0;
	bool rows_cut = false;
	bool lookups_cut = false;
	for (int depth = 0; !frontier.empty() && !rows_cut && !lookups_cut; ++depth) {
		if (depth > limits.depth) {
			out.note = note_for(false, false, true, limits);
			break;
		}
		std::vector<std::pair<std::string, std::string>> next;
		for (const auto &[node, via] : frontier) {
			if (lookups >= limits.lookups) {
				lookups_cut = true;
				break;
			}
			++lookups;
			auto found = co_await parents(node);
			if (!found) {
				co_return std::unexpected(std::move(found.error()));
			}
			for (auto &g : *found) {
				if (!seen.insert(dn_key(g.dn)).second) {
					continue;
				}
				if (out.rows.size() >= limits.rows) {
					rows_cut = true;
					break;
				}
				next.emplace_back(g.dn, g.title);
				out.rows.push_back({ .dn = std::move(g.dn),
				  .title = std::move(g.title),
				  .kind = g.kind,
				  .depth = depth,
				  .via = via,
				  .group = true });
			}
			if (rows_cut) {
				break;
			}
		}
		frontier = std::move(next);
	}
	if (rows_cut || lookups_cut) {
		out.note = note_for(rows_cut, lookups_cut, false, limits);
	}
	count(out);
	co_return out;
}

auto strip_unique_id(std::string_view value) -> std::string_view
{
	const auto hash = value.rfind("#'");
	if (hash == std::string_view::npos || !value.ends_with("'B")) {
		return value;
	}
	const auto bits = value.substr(hash + 2, value.size() - hash - 4);
	if (!std::ranges::all_of(bits, [](char c) { return c == '0' || c == '1'; })) {
		return value;
	}
	return value.substr(0, hash);
}

auto member_dns(const ldap::entry &e) -> std::vector<std::string>
{
	std::vector<std::string> out;
	if (const auto *member = e.find("member")) {
		out.assign(member->begin(), member->end());
	}
	if (const auto *unique = e.find("uniqueMember")) {
		for (const auto &v : *unique) {
			out.emplace_back(strip_unique_id(v));
		}
	}
	return out;
}

auto is_group(const ldap::entry &e) -> bool
{
	if (kind_of(e.find("objectClass")) == entry_kind::group) {
		return true;
	}
	return std::ranges::any_of(e.attributes, [](const auto &a) {
		const auto n = a.type.text();
		return iequals(n, "member") || iequals(n, "uniqueMember") || iequals(n, "memberUid");
	});
}

}// namespace browser
