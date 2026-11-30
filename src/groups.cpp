#include "groups.hpp"

#include "text.hpp"

#include <algorithm>
#include <format>
#include <unordered_set>
#include <utility>

namespace browser {

namespace {

	// The entries read so far, by dn_key(), and the ones asked for: asked
	// but not read is missing, not asked is past the lookups cap.
	struct member_reads
	{
		std::unordered_map<std::string, member_info> read{};
		std::unordered_set<std::string> asked{};
		std::size_t lookups = 0;
		bool lookups_cut = false;

		// Every member of `level`'s groups not read yet, in one lookup; the
		// groups among them, for the next level.
		auto next(const member_lookup &lookup, const std::vector<const member_info *> &level, const group_limits &limits)
		  -> task<ldap::result<std::vector<const member_info *>>>
		{
			std::vector<std::string> wanted;
			for (const auto *g : level) {
				for (const auto &m : g->members) {
					if (asked.contains(dn_key(m))) {
						continue;
					}
					if (lookups >= limits.lookups) {
						lookups_cut = true;
						break;
					}
					asked.insert(dn_key(m));
					++lookups;
					wanted.push_back(m);
				}
			}
			if (wanted.empty()) {
				co_return std::vector<const member_info *>{};
			}
			auto found = co_await lookup(wanted);
			if (!found) {
				co_return std::unexpected(std::move(found.error()));
			}
			read.merge(*found);// node-based: the pointers below stay valid
			std::vector<const member_info *> groups;
			for (const auto &m : wanted) {
				if (const auto it = read.find(dn_key(m)); it != read.end() && it->second.group) {
					groups.push_back(&it->second);
				}
			}
			co_return groups;
		}
	};

	// Lays out what member_reads read, depth first.
	struct member_walk
	{
		const member_reads &reads;
		const group_limits &limits;
		group_listing out{};
		std::unordered_set<std::string> expanded{};
		bool rows_cut = false;
		bool depth_cut = false;

		auto full() -> bool
		{
			if (out.rows.size() < limits.rows) {
				return false;
			}
			rows_cut = true;
			return true;
		}

		void visit(const member_info &group, int depth, const std::string &via)
		{
			for (const auto &m : group.members) {
				if (full()) {
					return;
				}
				group_row row{ .dn = m, .title = rdn_label(m), .kind = kind_of_dn(m), .depth = depth, .via = via };
				const auto key = dn_key(m);
				const auto it = reads.read.find(key);
				if (it == reads.read.end()) {
					row.missing = reads.asked.contains(key);
					out.rows.push_back(std::move(row));
					continue;
				}
				const member_info &info = it->second;
				row.title = info.title.empty() ? row.title : info.title;
				row.kind = info.kind;
				row.group = info.group;
				if (!row.group) {
					out.rows.push_back(std::move(row));
					continue;
				}
				if (!expanded.insert(key).second) {
					row.repeated = true;
					out.rows.push_back(std::move(row));
					continue;
				}
				const std::string title = row.title;
				out.rows.push_back(std::move(row));
				if (depth >= limits.depth) {
					depth_cut = depth_cut || !info.members.empty() || !info.unresolved.empty();
					continue;
				}
				visit(info, depth + 1, title);
			}
			for (const auto &uid : group.unresolved) {
				if (full()) {
					return;
				}
				out.rows.push_back(
				  { .title = uid, .kind = entry_kind::person, .depth = depth, .via = via, .missing = true });
			}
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

}// namespace

auto expand_members(std::string group, member_lookup lookup, group_limits limits) -> task<ldap::result<group_listing>>
{
	const auto key = dn_key(group);
	auto found = co_await lookup({ group });
	if (!found) {
		co_return std::unexpected(std::move(found.error()));
	}
	const auto top = found->find(key);
	if (top == found->end()) {
		co_return group_listing{};
	}
	member_reads reads;
	reads.asked.insert(key);
	const member_info &root = reads.read.emplace(key, std::move(top->second)).first->second;
	std::vector<const member_info *> level{ &root };
	for (int depth = 0; !level.empty() && depth <= limits.depth; ++depth) {
		auto groups = co_await reads.next(lookup, level, limits);
		if (!groups) {
			co_return std::unexpected(std::move(groups.error()));
		}
		level = std::move(*groups);
	}
	member_walk walk{ .reads = reads, .limits = limits };
	walk.expanded.insert(key);
	walk.visit(root, 0, {});
	walk.out.note = note_for(walk.rows_cut, reads.lookups_cut, walk.depth_cut, limits);
	count(walk.out);
	if (const auto all = root.members.size() + root.unresolved.size(); walk.rows_cut && all > walk.out.direct) {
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
		if (lookups + frontier.size() > limits.lookups) {
			frontier.resize(limits.lookups - lookups);
			lookups_cut = true;
			if (frontier.empty()) {
				break;
			}
		}
		lookups += frontier.size();
		std::vector<std::string> nodes;
		for (const auto &f : frontier) {
			nodes.push_back(f.first);
		}
		auto found = co_await parents(std::move(nodes));
		if (!found) {
			co_return std::unexpected(std::move(found.error()));
		}
		std::vector<std::pair<std::string, std::string>> next;
		for (std::size_t i = 0; i < frontier.size() && i < found->size(); ++i) {
			const auto &via = frontier[i].second;
			for (auto &g : (*found)[i]) {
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
		return text::iequals(n, "member") || text::iequals(n, "uniqueMember") || text::iequals(n, "memberUid");
	});
}

}// namespace browser
