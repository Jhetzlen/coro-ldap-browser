// session's group lookups: members expanded, memberships found.
#include "session.hpp"

#include "jhetz/ldap/filter.hpp"

#include <format>
#include <unordered_map>
#include <utility>

namespace browser {

namespace {

	// LDAP_MATCHING_RULE_IN_CHAIN (Active Directory).
	constexpr std::string_view in_chain = "1.2.840.113556.1.4.1941";
	// memberUid values resolved per search.
	constexpr std::size_t uid_batch = 50;

	auto unreadable(const ldap::error &e) -> bool { return e.code.category() == ldap::result_category(); }

	auto values_of(const ldap::entry &e, std::string_view type) -> std::vector<std::string>
	{
		const auto *v = e.find(type);
		return v == nullptr ? std::vector<std::string>{} : std::vector<std::string>(v->begin(), v->end());
	}

	auto title_of(const ldap::entry &e) -> std::string
	{
		auto t = display_name(e);
		return t.empty() ? rdn_label(e.dn) : t;
	}

}// namespace

auto session::find_groups(std::string filter) -> task<ldap::result<std::vector<group_ref>>>
{
	auto f = ldap::filter::parse(filter);
	if (!f) {
		co_return std::unexpected(std::move(f.error()));
	}
	std::vector<group_ref> out;
	for (const auto &root : roots_) {
		auto base = ldap::dn::parse(root);
		if (!base || base->empty()) {
			continue;
		}
		const ldap::search_params request{
			.base = std::move(*base),
			.filter = *f,
			.attributes = { "objectClass", "cn", "displayName" },
		};
		auto found = co_await find_paged(request, tree_page_size);
		if (!found) {
			if (found.error().code == ldap::errc::no_such_object) {
				continue;
			}
			co_return std::unexpected(std::move(found.error()));
		}
		for (const auto &e : found->entries) {
			out.push_back({ .dn = std::string(e.dn), .title = title_of(e), .kind = kind_of(e.find("objectClass")) });
		}
	}
	co_return out;
}

auto session::resolve_uids(const std::vector<std::string> &uids, member_info &info) -> task<ldap::result<void>>
{
	std::unordered_map<std::string, std::string> found;
	for (std::size_t i = 0; i < uids.size(); i += uid_batch) {
		std::string filter = "(|";
		for (std::size_t k = i; k < uids.size() && k < i + uid_batch; ++k) {
			filter += std::format("(uid={})", ldap::escape_filter_value(uids[k]));
		}
		filter += ')';
		auto f = ldap::filter::parse(filter);
		if (!f) {
			co_return std::unexpected(std::move(f.error()));
		}
		for (const auto &root : roots_) {
			auto base = ldap::dn::parse(root);
			if (!base || base->empty()) {
				continue;
			}
			const ldap::search_params request{ .base = std::move(*base), .filter = *f, .attributes = { "uid" } };
			auto hits = co_await find_paged(request, tree_page_size);
			if (!hits) {
				if (unreadable(hits.error())) {
					continue;
				}
				co_return std::unexpected(std::move(hits.error()));
			}
			for (const auto &e : hits->entries) {
				for (const auto &u : values_of(e, "uid")) {
					found.emplace(u, std::string(e.dn));
				}
			}
		}
	}
	for (const auto &u : uids) {
		if (const auto it = found.find(u); it != found.end()) {
			info.members.push_back(it->second);
		} else {
			info.unresolved.push_back(u);
		}
	}
	co_return ldap::result<void>{};
}

auto session::group_members(std::string_view dn, const group_limits &limits) -> task<ldap::result<group_listing>>
{
	const member_lookup lookup = [this](const std::string &m) -> task<ldap::result<std::optional<member_info>>> {
		auto base = ldap::dn::parse(m);
		if (!base) {
			co_return std::optional<member_info>{};
		}
		const ldap::search_params request{
			.base = std::move(*base),
			.scope = ldap::search_scope::base_object,
			.attributes = { "objectClass", "cn", "displayName", "member", "uniqueMember", "memberUid" },
		};
		auto found = co_await find(request);
		if (!found) {
			if (unreadable(found.error())) {
				co_return std::optional<member_info>{};
			}
			co_return std::unexpected(std::move(found.error()));
		}
		if (found->entries.empty()) {
			co_return std::optional<member_info>{};
		}
		auto &e = found->entries.front();
		if (auto done = co_await complete_ranges(e); !done) {
			co_return std::unexpected(std::move(done.error()));
		}
		member_info info{
			.title = title_of(e),
			.kind = kind_of(e.find("objectClass")),
			.group = is_group(e),
			.members = member_dns(e),
		};
		if (const auto uids = values_of(e, "memberUid"); !uids.empty()) {
			auto done = co_await resolve_uids(uids, info);
			if (!done) {
				co_return std::unexpected(std::move(done.error()));
			}
		}
		co_return std::optional<member_info>(std::move(info));
	};
	co_return co_await expand_members(std::string(dn), lookup, limits);
}

auto session::group_memberships(std::string_view dn, const group_limits &limits)
  -> task<ldap::result<group_listing>>
{
	auto base = ldap::dn::parse(dn);
	if (!base) {
		co_return std::unexpected(std::move(base.error()));
	}
	const ldap::search_params first{
		.base = *base,
		.scope = ldap::search_scope::base_object,
		.attributes = { "memberOf", "uid" },
	};
	auto start = co_await find(first);
	if (!start) {
		co_return std::unexpected(std::move(start.error()));
	}
	if (start->entries.empty()) {
		co_return ldap::fail(ldap::errc::no_such_object, std::format("\"{}\" was not returned", dn));
	}
	const auto uids = values_of(start->entries.front(), "uid");
	const bool by_memberof = !active_directory() && start->entries.front().find("memberOf") != nullptr;
	const std::string self_key = dn_key(dn);

	if (active_directory()) {
		const std::string value(ldap::escape_filter_value(dn));
		auto direct = co_await find_groups(std::format("(member={})", value));
		if (!direct) {
			co_return std::unexpected(std::move(direct.error()));
		}
		auto all = co_await find_groups(std::format("(member:{}:={})", in_chain, value));
		if (!all) {
			co_return std::unexpected(std::move(all.error()));
		}
		group_listing out;
		std::unordered_map<std::string, bool> listed;
		for (auto &g : *direct) {
			if (listed.emplace(dn_key(g.dn), true).second) {
				out.rows.push_back(
				  { .dn = std::move(g.dn), .title = std::move(g.title), .kind = g.kind, .group = true });
			}
		}
		out.direct = out.rows.size();
		for (auto &g : *all) {
			if (out.rows.size() >= limits.rows) {
				out.note = std::format("Showing the first {} — the rest is not listed", limits.rows);
				break;
			}
			if (listed.emplace(dn_key(g.dn), true).second) {
				out.rows.push_back(
				  { .dn = std::move(g.dn), .title = std::move(g.title), .kind = g.kind, .depth = 1, .group = true });
			}
		}
		out.nested = out.rows.size() - out.direct;
		co_return out;
	}

	const parent_lookup parents = [&](const std::string &node) -> task<ldap::result<std::vector<group_ref>>> {
		if (!by_memberof) {
			const std::string value(ldap::escape_filter_value(node));
			std::string filter = std::format("(|(member={0})(uniqueMember={0})", value);
			if (dn_key(node) == self_key) {
				for (const auto &u : uids) {
					filter += std::format("(memberUid={})", ldap::escape_filter_value(u));
				}
			}
			co_return co_await find_groups(filter + ')');
		}
		auto node_dn = ldap::dn::parse(node);
		if (!node_dn) {
			co_return std::vector<group_ref>{};
		}
		const ldap::search_params request{
			.base = std::move(*node_dn),
			.scope = ldap::search_scope::base_object,
			.attributes = { "memberOf" },
		};
		auto read = co_await find(request);
		if (!read || read->entries.empty()) {
			co_return std::vector<group_ref>{};
		}
		std::vector<group_ref> out;
		for (const auto &g : values_of(read->entries.front(), "memberOf")) {
			group_ref ref{ .dn = g, .title = rdn_label(g) };
			if (auto gdn = ldap::dn::parse(g)) {
				const ldap::search_params about{
					.base = std::move(*gdn),
					.scope = ldap::search_scope::base_object,
					.attributes = { "objectClass", "cn", "displayName" },
				};
				auto info = co_await find(about);
				if (info && !info->entries.empty()) {
					ref.title = title_of(info->entries.front());
					ref.kind = kind_of(info->entries.front().find("objectClass"));
				}
			}
			out.push_back(std::move(ref));
		}
		co_return out;
	};
	co_return co_await expand_memberships(std::string(dn), parents, limits);
}

}// namespace browser
