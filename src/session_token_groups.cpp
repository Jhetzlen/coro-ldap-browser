// session's Active Directory memberships resolved by the server: tokenGroups
// read with the entry, its SIDs named by objectSid searches in flight
// together (token_groups.hpp), and the in-chain test of one membership.
#include "session.hpp"

#include "fan_out.hpp"
#include "token_groups.hpp"

#include <format>
#include <utility>

namespace browser {

namespace {

	struct sid_search
	{
		std::string base{};
		ldap::filter filter{};
	};

}// namespace

auto session::token_memberships(std::string_view dn, group_limits limits) -> task<ldap::result<group_listing>>
{
	if (!active_directory()) {
		co_return co_await group_memberships(dn, limits);
	}
	auto start = co_await read_one(dn, { "tokenGroups", "memberOf", "objectSid", "primaryGroupID" });
	if (!start) {
		co_return std::unexpected(std::move(start.error()));
	}
	if (!*start) {
		co_return ldap::fail(ldap::errc::no_such_object, std::format("\"{}\" was not returned", dn));
	}
	auto &self = **start;
	if (self.find("tokenGroups") == nullptr) {
		// Not readable by this identity (or not a security principal): the walk.
		co_return co_await group_memberships(dn, limits);
	}
	if (auto done = co_await complete_ranges(self); !done) {
		co_return std::unexpected(std::move(done.error()));
	}
	token_reading reading{
		.token = token_group_sids(values_of(self, "tokenGroups")),
		.member_of = values_of(self, "memberOf"),
		.primary = primary_group_sid(self),
	};

	// Every SID under every root, the searches in flight together.
	std::vector<sid_search> searches;
	const auto filters = sid_filters(reading.token.sids);
	for (const auto &root : roots_) {
		if (root.empty()) {
			continue;
		}
		for (const auto &f : filters) {
			searches.push_back({ .base = root, .filter = f });
		}
	}
	auto found = co_await fan_out<ldap::search_result>(
	  std::move(searches), [this](const sid_search &s) -> task<ldap::result<ldap::search_result>> {
		  auto base = ldap::dn::parse(s.base);
		  if (!base) {
			  co_return ldap::search_result{};
		  }
		  const ldap::search_params request{
			  .base = std::move(*base),
			  .filter = s.filter,
			  .attributes = { "objectClass", "cn", "displayName", "objectSid" },
		  };
		  auto hits = co_await find_paged(request, tree_page_size);
		  if (!hits) {
			  // No such root, or not readable: its SIDs are left unnamed.
			  if (hits.error().code == ldap::errc::no_such_object
				  || hits.error().code == ldap::errc::insufficient_access_rights) {
				  co_return ldap::search_result{};
			  }
			  co_return std::unexpected(std::move(hits.error()));
		  }
		  co_return std::move(*hits);
	  });
	if (!found) {
		co_return std::unexpected(std::move(found.error()));
	}
	for (const auto &hits : *found) {
		for (const auto &e : hits.entries) {
			const auto raw = first_of(e, "objectSid");
			if (!raw) {
				continue;
			}
			const auto sid = ldap::ad::sid::from_binary(*raw);
			if (!sid) {
				continue;
			}
			const auto title = display_name(e);
			reading.by_sid.emplace_back(*sid,
			  group_ref{ .dn = std::string(e.dn),
				.title = title.empty() ? rdn_label(e.dn) : title,
				.kind = kind_of(e.find("objectClass")) });
		}
	}

	// Direct groups no SID named: distribution groups, read by DN (a third
	// request, only when there are some).
	if (auto rest = unmatched_direct(reading); !rest.empty()) {
		auto read = co_await read_entries(rest, { "objectClass", "cn", "displayName" });
		if (!read) {
			co_return std::unexpected(std::move(read.error()));
		}
		for (const auto &dn2 : rest) {
			if (const auto it = read->find(dn_key(dn2)); it != read->end()) {
				const auto title = display_name(it->second);
				reading.by_dn.push_back({ .dn = dn2,
				  .title = title.empty() ? rdn_label(dn2) : title,
				  .kind = kind_of(it->second.find("objectClass")) });
			}
		}
	}
	auto listing = token_listing(reading, limits);
	listing.server_resolved = true;
	co_return listing;
}

auto session::nested_member(std::string_view member, std::string_view group) -> task<ldap::result<bool>>
{
	auto base = ldap::dn::parse(group);
	if (!base) {
		co_return std::unexpected(std::move(base.error()));
	}
	const ldap::search_params request{
		.base = std::move(*base),
		.scope = ldap::search_scope::base_object,
		.filter = nested_member_filter(member),
		.attributes = { "1.1" },
	};
	auto found = co_await find(request);
	if (!found) {
		co_return std::unexpected(std::move(found.error()));
	}
	co_return !found->entries.empty();
}

}// namespace browser
