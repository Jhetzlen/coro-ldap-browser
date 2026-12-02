// Active Directory memberships by tokenGroups and the in-chain rule
// (token_groups.hpp): SIDs read, filters built and chunked, the flat listing.
#include "token_groups.hpp"

#include "model.hpp"

#include <catch2/catch_test_macros.hpp>

#include <algorithm>
#include <cstdint>
#include <format>
#include <string>
#include <vector>

using namespace browser;

namespace {

// S-1-5-21-1-2-3-rid
auto domain_sid(std::uint32_t rid) -> ldap::ad::sid
{
	const std::vector<std::uint32_t> subs{ 21, 1, 2, 3, rid };
	auto s = ldap::ad::sid::make(5, subs);
	REQUIRE(s);
	return *s;
}

auto occurrences(std::string_view text, std::string_view needle) -> std::size_t
{
	std::size_t n = 0;
	for (auto i = text.find(needle); i != std::string_view::npos; i = text.find(needle, i + 1)) {
		++n;
	}
	return n;
}

auto group_dn(std::size_t i) -> std::string { return std::format("CN=G{:02},OU=Groups,DC=corp,DC=example,DC=com", i); }

}// namespace

TEST_CASE("tokenGroups values come back as distinct SIDs, the malformed ones counted", "[token-groups]")
{
	const std::vector<std::string> values{
		domain_sid(513).to_binary(),
		domain_sid(1104).to_binary(),
		"not a SID",
		domain_sid(513).to_binary(),
		std::string("\x01\x02", 2),// a count of 2 sub-authorities, no octets for them
	};
	const auto t = token_group_sids(values);
	REQUIRE(t.sids.size() == 2);
	CHECK(t.sids[0].to_string() == "S-1-5-21-1-2-3-513");
	CHECK(t.sids[1].to_string() == "S-1-5-21-1-2-3-1104");
	CHECK(t.malformed == 2);
	CHECK(token_group_sids({}).sids.empty());
}

TEST_CASE("the primary group's SID is the account's domain with primaryGroupID", "[token-groups]")
{
	ldap::entry e;
	e.dn = "CN=Jane Doe,OU=Staff,DC=corp,DC=example,DC=com";
	e.attributes.emplace_back(ldap::attribute_description::unchecked("objectSid"),
	  std::initializer_list<std::string_view>{ domain_sid(1105).to_binary() });
	CHECK_FALSE(primary_group_sid(e));// no primaryGroupID
	e.attributes.emplace_back(
	  ldap::attribute_description::unchecked("primaryGroupID"), std::initializer_list<std::string_view>{ "513" });
	const auto primary = primary_group_sid(e);
	REQUIRE(primary);
	CHECK(primary->to_string() == "S-1-5-21-1-2-3-513");

	e.attributes.back().values.front() = "not a number";
	CHECK_FALSE(primary_group_sid(e));
}

TEST_CASE("objectSid filters hold the binary SIDs, escaped, in chunks", "[token-groups]")
{
	std::vector<ldap::ad::sid> sids;
	for (std::uint32_t i = 0; i < 250; ++i) {
		sids.push_back(domain_sid(1000 + i));
	}
	const auto filters = sid_filters(sids);
	REQUIRE(filters.size() == 3);// 100 + 100 + 50
	CHECK(occurrences(filters[0].to_string(), "(objectSid=") == sid_batch);
	CHECK(occurrences(filters[2].to_string(), "(objectSid=") == 50);
	CHECK(filters[0].to_string().starts_with("(|(objectSid="));
	// The NULs of the binary form, escaped.
	CHECK(filters[0].to_string().find(std::string_view("\0", 1)) == std::string::npos);
	CHECK(filters[0].to_string().find("\\00") != std::string::npos);
	for (const auto &f : filters) {
		CHECK_FALSE(f.build_error().has_value());
		// The text parses back to the same filter: the octets are escaped as RFC 4515 wants.
		const auto again = ldap::filter::parse(f.to_string());
		REQUIRE(again);
		CHECK(*again == f);
	}

	// One SID: an equality alone; none: no filter.
	const auto one = sid_filters(std::span(sids).first(1));
	REQUIRE(one.size() == 1);
	CHECK(one[0].to_string().starts_with("(objectSid="));
	CHECK(sid_filters({}).empty());
	CHECK(sid_filters(sids, 0).size() == 250);// at least one to a filter
}

TEST_CASE("in-chain filters name the matching rule and escape the DN", "[token-groups]")
{
	CHECK(nested_member_filter("CN=Jane Doe,OU=Staff,DC=corp,DC=example,DC=com").to_string()
		  == "(member:1.2.840.113556.1.4.1941:=CN=Jane Doe,OU=Staff,DC=corp,DC=example,DC=com)");
	CHECK(nested_member_of_filter("CN=Admins (all)\\, EU,DC=corp").to_string()
		  == "(memberOf:1.2.840.113556.1.4.1941:=CN=Admins \\28all\\29\\5c, EU,DC=corp)");
	CHECK_FALSE(nested_member_filter("CN=x").build_error().has_value());
}

TEST_CASE("a token listing puts the direct groups first, then the nested ones, each by title", "[token-groups]")
{
	token_reading r;
	r.token.sids = { domain_sid(513), domain_sid(1201), domain_sid(1202), domain_sid(1203), domain_sid(1299) };
	r.member_of = { "CN=Sales,OU=Groups,DC=corp", "CN=mail-all,OU=Lists,DC=corp", "CN=Gone,OU=Lists,DC=corp" };
	r.primary = domain_sid(513);
	r.by_sid = {
		{ domain_sid(1203), { .dn = "CN=Everyone EU,OU=Groups,DC=corp", .title = "Everyone EU" } },
		{ domain_sid(1201), { .dn = "CN=Sales,OU=Groups,DC=corp", .title = "Sales" } },
		{ domain_sid(513), { .dn = "CN=Domain Users,CN=Users,DC=corp", .title = "Domain Users" } },
		{ domain_sid(1202), { .dn = "CN=all staff,OU=Groups,DC=corp", .title = "all staff" } },
	};
	CHECK(
	  unmatched_direct(r) == std::vector<std::string>{ "CN=mail-all,OU=Lists,DC=corp", "CN=Gone,OU=Lists,DC=corp" });
	r.by_dn = { { .dn = "CN=mail-all,OU=Lists,DC=corp", .title = "Mail all" } };

	const auto l = token_listing(r);
	REQUIRE(l.rows.size() == 6);
	CHECK(l.direct == 4);
	CHECK(l.nested == 2);
	std::vector<std::string> titles;
	for (const auto &row : l.rows) {
		titles.push_back(row.title);
		CHECK(row.group);
		CHECK(row.via.empty());
		CHECK(row.depth == (row.title == "all staff" || row.title == "Everyone EU" ? 1 : 0));
	}
	CHECK(
	  titles == std::vector<std::string>{ "CN=Gone", "Domain Users", "Mail all", "Sales", "all staff", "Everyone EU" });
	CHECK(l.rows[0].missing);// in memberOf, not readable: its RDN
	CHECK(l.rows[0].dn == "CN=Gone,OU=Lists,DC=corp");
	CHECK_FALSE(l.rows[2].missing);
	// S-1-5-21-1-2-3-1299 named no group; distribution groups are said to be direct only.
	CHECK(l.note.starts_with("1 group SID of tokenGroups matched no group here"));
	CHECK(l.note.find("security groups only") != std::string::npos);
	CHECK_FALSE(l.server_resolved);// the session sets it

	const auto cut = token_listing(r, { .rows = 3 });
	CHECK(cut.rows.size() == 3);
	CHECK(cut.direct == 3);
	CHECK(cut.note.starts_with("Showing the first 3 of 6 groups"));
}

TEST_CASE("50 groups over 4 levels: one filter names them all", "[token-groups]")
{
	// 13 direct groups, the rest nested over three more levels: tokenGroups
	// has all 50 and the primary group, one search names them.
	token_reading r;
	r.primary = domain_sid(513);
	r.token.sids.push_back(domain_sid(513));
	r.by_sid.emplace_back(
	  domain_sid(513), group_ref{ .dn = "CN=Domain Users,CN=Users,DC=corp", .title = "Domain Users" });
	for (std::uint32_t i = 0; i < 50; ++i) {
		r.token.sids.push_back(domain_sid(2000 + i));
		if (i < 13) {
			r.member_of.push_back(group_dn(i));
		}
		r.by_sid.emplace_back(domain_sid(2000 + i), group_ref{ .dn = group_dn(i), .title = std::format("G{:02}", i) });
	}
	CHECK(sid_filters(r.token.sids).size() == 1);
	CHECK(unmatched_direct(r).empty());// no read by DN
	const auto l = token_listing(r);
	CHECK(l.rows.size() == 51);
	CHECK(l.direct == 14);
	CHECK(l.nested == 37);
	CHECK(std::ranges::none_of(l.rows, &group_row::missing));
	CHECK(l.note.starts_with("Nesting resolved by the server"));
}
