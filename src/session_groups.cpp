// session's group lookups: members expanded, memberships found. Each level of
// a tree is read at once: on Active Directory one search per 50 DNs (its
// distinguishedName is indexed), elsewhere one base read per entry; either
// way many requests in flight on the one connection (fan_out.hpp).
#include "session.hpp"

#include "fan_out.hpp"

#include "jhetz/ldap/ad/sid.hpp"
#include "jhetz/ldap/filter.hpp"

#include <charconv>
#include <cstdint>
#include <format>
#include <unordered_map>
#include <unordered_set>
#include <utility>

namespace browser {

namespace {

	// memberUid values resolved per search.
	constexpr std::size_t uid_batch = 50;
	// DNs per search filter on Active Directory.
	constexpr std::size_t dn_batch = 50;

	auto unreadable(const ldap::error &e) -> bool { return e.code.category() == ldap::result_category(); }

	auto title_of(const ldap::entry &e) -> std::string
	{
		auto t = display_name(e);
		return t.empty() ? rdn_label(e.dn) : t;
	}

	// `key` is `root` or below it; both dn_key()s.
	auto under(std::string_view key, std::string_view root) -> bool
	{
		if (root.empty() || key == root) {
			return !root.empty();
		}
		if (key.size() <= root.size() || !key.ends_with(root) || key[key.size() - root.size() - 1] != ',') {
			return false;
		}
		// The comma ends an RDN unless escaped.
		std::size_t slashes = 0;
		for (auto i = key.size() - root.size() - 1; i > 0 && key[i - 1] == '\\'; --i) {
			++slashes;
		}
		return slashes % 2 == 0;
	}

	// The primary group's SID: the domain's (the user's, its RID dropped) and
	// primaryGroupID. Empty unless both are there.
	auto primary_group_sid(const ldap::entry &e) -> std::string
	{
		const auto sid = first_of(e, "objectSid");
		const auto rid = first_of(e, "primaryGroupID");
		std::uint32_t id = 0;
		if (!sid || !rid || std::from_chars(rid->data(), rid->data() + rid->size(), id).ec != std::errc{}) {
			return {};
		}
		auto user = ldap::ad::sid::from_binary(*sid);
		if (!user || user->sub_authorities().empty()) {
			return {};
		}
		std::vector<std::uint32_t> subs(user->sub_authorities().begin(), user->sub_authorities().end());
		subs.back() = id;
		auto group = ldap::ad::sid::make(user->identifier_authority(), subs);
		return group ? group->to_binary() : std::string();
	}

	struct dn_chunk
	{
		std::string base{};
		std::vector<std::string> dns{};
	};

}// namespace

auto session::find_groups(std::string filter) -> task<ldap::result<std::vector<group_ref>>>
{
	auto f = ldap::filter::parse(filter);
	if (!f) {
		co_return std::unexpected(std::move(f.error()));
	}
	co_return co_await find_groups(std::move(*f));
}

auto session::find_groups(ldap::filter filter) -> task<ldap::result<std::vector<group_ref>>>
{
	std::vector<group_ref> out;
	for (const auto &root : roots_) {
		auto base = ldap::dn::parse(root);
		if (!base || base->empty()) {
			continue;
		}
		const ldap::search_params request{
			.base = std::move(*base),
			.filter = filter,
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

auto session::read_entries(std::vector<std::string> dns,
  std::vector<std::string> attributes,
  std::unordered_map<std::string, ldap::error> *failed)
  -> task<ldap::result<std::unordered_map<std::string, ldap::entry>>>
{
	const auto refused = [failed](const std::string &dn, const ldap::error &e) {
		if (failed != nullptr && e.code != ldap::errc::no_such_object) {
			failed->insert_or_assign(dn_key(dn), e);
		}
	};
	std::unordered_map<std::string, ldap::entry> out;
	std::unordered_set<std::string> keys;
	std::vector<std::string> alone;// read one by one
	std::vector<dn_chunk> chunks;
	std::vector<std::string> root_keys;
	for (const auto &r : roots_) {
		root_keys.push_back(dn_key(r));
	}
	std::vector<std::vector<std::string>> by_root(roots_.size());
	for (auto &dn : dns) {
		auto key = dn_key(dn);
		if (!ldap::dn::parse(dn) || !keys.insert(key).second) {
			continue;
		}
		std::size_t best = roots_.size();
		if (active_directory()) {
			for (std::size_t i = 0; i < roots_.size(); ++i) {
				if (under(key, root_keys[i]) && (best == roots_.size() || root_keys[i].size() > root_keys[best].size())) {
					best = i;
				}
			}
		}
		if (best == roots_.size()) {
			alone.push_back(std::move(dn));
		} else {
			by_root[best].push_back(std::move(dn));
		}
	}
	for (std::size_t i = 0; i < by_root.size(); ++i) {
		for (std::size_t k = 0; k < by_root[i].size(); k += dn_batch) {
			dn_chunk c{ .base = roots_[i] };
			for (std::size_t j = k; j < by_root[i].size() && j < k + dn_batch; ++j) {
				c.dns.push_back(std::move(by_root[i][j]));
			}
			chunks.push_back(std::move(c));
		}
	}

	if (!chunks.empty()) {
		auto found = co_await fan_out<ldap::search_result>(std::move(chunks),
		  [this, &attributes, &refused](const dn_chunk &c) -> task<ldap::result<ldap::search_result>> {
			  auto base = ldap::dn::parse(c.base);
			  if (!base) {
				  co_return ldap::search_result{};
			  }
			  const ldap::filters::attr name("distinguishedName");
			  ldap::filter f = name == c.dns.front();
			  for (std::size_t i = 1; i < c.dns.size(); ++i) {
				  f = std::move(f) || name == c.dns[i];
			  }
			  ldap::search_params request{ .base = std::move(*base), .filter = std::move(f) };
			  for (const auto &a : attributes) {
				  request.attributes.emplace_back(a);
			  }
			  auto hits = co_await find(request);
			  if (!hits) {
				  if (unreadable(hits.error())) {
					  for (const auto &dn : c.dns) {
						  refused(dn, hits.error());// the whole chunk: unknown, not absent
					  }
					  co_return ldap::search_result{};
				  }
				  co_return std::unexpected(std::move(hits.error()));
			  }
			  if (!hits->is_success()) {
				  // A search that ended on a limit or an error: those not returned are unknown.
				  auto e = ldap::make_error(hits->code(), "search");
				  e.diagnostic_message = std::string(hits->diagnostic_message);
				  std::unordered_set<std::string> got;
				  for (const auto &e2 : hits->entries) {
					  got.insert(dn_key(e2.dn));
				  }
				  for (const auto &dn : c.dns) {
					  if (!got.contains(dn_key(dn))) {
						  refused(dn, e);
					  }
				  }
			  }
			  co_return std::move(*hits);
		  });
		if (!found) {
			co_return std::unexpected(std::move(found.error()));
		}
		for (auto &hits : *found) {
			for (auto &e : hits.entries) {
				auto key = dn_key(e.dn);
				out.insert_or_assign(std::move(key), std::move(e));
			}
		}
	}

	if (!alone.empty()) {
		auto found = co_await fan_out<std::optional<ldap::entry>>(alone,
		  [this, &attributes, &refused](const std::string &dn) -> task<ldap::result<std::optional<ldap::entry>>> {
			  auto one = co_await read_one(std::string_view(dn), attributes);
			  if (!one && unreadable(one.error())) {
				  refused(dn, one.error());
				  co_return std::optional<ldap::entry>{};
			  }
			  co_return std::move(one);
		  });
		if (!found) {
			co_return std::unexpected(std::move(found.error()));
		}
		for (std::size_t i = 0; i < alone.size(); ++i) {
			if ((*found)[i]) {
				out.insert_or_assign(dn_key(alone[i]), std::move(*(*found)[i]));
			}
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

auto session::group_members(std::string_view dn, group_limits limits) -> task<ldap::result<group_listing>>
{
	const member_lookup lookup =
	  [this](std::vector<std::string> dns) -> task<ldap::result<std::unordered_map<std::string, member_info>>> {
		auto read = co_await read_entries(
		  std::move(dns), { "objectClass", "cn", "displayName", "member", "uniqueMember", "memberUid" });
		if (!read) {
			co_return std::unexpected(std::move(read.error()));
		}
		std::vector<std::string> keys;
		keys.reserve(read->size());
		for (const auto &[key, e] : *read) {
			keys.push_back(key);
		}
		// Most entries are done as read; a large group's further windows of
		// member values and memberUid names take more requests, in flight together.
		auto infos = co_await fan_out<member_info>(
		  keys, [this, &read](const std::string &key) -> task<ldap::result<member_info>> {
			  auto &e = read->at(key);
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
				  if (auto done = co_await resolve_uids(uids, info); !done) {
					  co_return std::unexpected(std::move(done.error()));
				  }
			  }
			  co_return info;
		  });
		if (!infos) {
			co_return std::unexpected(std::move(infos.error()));
		}
		std::unordered_map<std::string, member_info> out;
		for (std::size_t i = 0; i < keys.size(); ++i) {
			out.emplace(std::move(keys[i]), std::move((*infos)[i]));
		}
		co_return out;
	};
	co_return co_await expand_members(std::string(dn), lookup, limits);
}

auto session::group_memberships(std::string_view dn, group_limits limits)
  -> task<ldap::result<group_listing>>
{
	const bool ad = active_directory();
	std::vector<std::string> wanted{ "memberOf", "uid" };
	if (ad) {
		wanted.emplace_back("objectSid");
		wanted.emplace_back("primaryGroupID");
	}
	auto start = co_await read_one(dn, std::move(wanted));
	if (!start) {
		co_return std::unexpected(std::move(start.error()));
	}
	if (!*start) {
		co_return ldap::fail(ldap::errc::no_such_object, std::format("\"{}\" was not returned", dn));
	}
	auto &self = **start;
	if (auto done = co_await complete_ranges(self); !done) {
		co_return std::unexpected(std::move(done.error()));
	}
	const auto uids = values_of(self, "uid");
	const std::string self_key = dn_key(dn);

	// By memberOf, where the server keeps it (always on Active Directory,
	// where it is absent when empty): a level is a read of the groups found,
	// whose memberOf is the next level.
	if (ad || self.find("memberOf") != nullptr) {
		std::unordered_map<std::string, std::vector<std::string>> parents_of{ { self_key, values_of(self, "memberOf") } };
		std::unordered_map<std::string, group_ref> refs;
		if (ad) {
			// The primary group (Domain Users, usually) is not in memberOf.
			if (const auto sid = primary_group_sid(self); !sid.empty()) {
				auto primary = co_await find_groups(ldap::filters::attr("objectSid") == sid);
				if (!primary) {
					co_return std::unexpected(std::move(primary.error()));
				}
				for (auto &g : *primary) {
					parents_of[self_key].push_back(g.dn);
					auto key = dn_key(g.dn);
					refs.insert_or_assign(std::move(key), std::move(g));
				}
			}
		}
		const parent_lookup parents =
		  [&](std::vector<std::string> nodes) -> task<ldap::result<std::vector<std::vector<group_ref>>>> {
			std::vector<std::string> unknown;
			for (const auto &n : nodes) {
				if (!parents_of.contains(dn_key(n))) {
					unknown.push_back(n);
				}
			}
			if (!unknown.empty()) {
				auto read = co_await read_entries(unknown, { "memberOf" });
				if (!read) {
					co_return std::unexpected(std::move(read.error()));
				}
				for (const auto &n : unknown) {
					const auto it = read->find(dn_key(n));
					parents_of[dn_key(n)] = it == read->end() ? std::vector<std::string>{} : values_of(it->second, "memberOf");
				}
			}
			// The groups' names and their own memberOf in one read: the next
			// level needs nothing more.
			std::vector<std::string> groups;
			std::unordered_set<std::string> listed;
			for (const auto &n : nodes) {
				for (const auto &g : parents_of[dn_key(n)]) {
					if (auto key = dn_key(g); !refs.contains(key) && listed.insert(key).second) {
						groups.push_back(g);
					}
				}
			}
			if (!groups.empty()) {
				auto read = co_await read_entries(groups, { "objectClass", "cn", "displayName", "memberOf" });
				if (!read) {
					co_return std::unexpected(std::move(read.error()));
				}
				for (const auto &g : groups) {
					const auto key = dn_key(g);
					group_ref ref{ .dn = g, .title = rdn_label(g) };
					if (const auto it = read->find(key); it != read->end()) {
						ref.title = title_of(it->second);
						ref.kind = kind_of(it->second.find("objectClass"));
						parents_of.try_emplace(key, values_of(it->second, "memberOf"));
					}
					refs.emplace(key, std::move(ref));
				}
			}
			std::vector<std::vector<group_ref>> out;
			for (const auto &n : nodes) {
				auto &row = out.emplace_back();
				for (const auto &g : parents_of[dn_key(n)]) {
					row.push_back(refs.at(dn_key(g)));
				}
			}
			co_return out;
		};
		co_return co_await expand_memberships(std::string(dn), parents, limits);
	}

	// Else the groups that list it: a search per entry, in flight together.
	const parent_lookup parents =
	  [&](std::vector<std::string> nodes) -> task<ldap::result<std::vector<std::vector<group_ref>>>> {
		co_return co_await fan_out<std::vector<group_ref>>(
		  std::move(nodes), [&](const std::string &node) -> task<ldap::result<std::vector<group_ref>>> {
			  const std::string value(ldap::escape_filter_value(node));
			  std::string filter = std::format("(|(member={0})(uniqueMember={0})", value);
			  if (dn_key(node) == self_key) {
				  for (const auto &u : uids) {
					  filter += std::format("(memberUid={})", ldap::escape_filter_value(u));
				  }
			  }
			  co_return co_await find_groups(filter + ')');
		  });
	};
	co_return co_await expand_memberships(std::string(dn), parents, limits);
}

}// namespace browser
