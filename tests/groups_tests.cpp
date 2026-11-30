#include "blocking_session.hpp"
#include "groups.hpp"
#include "session.hpp"

#include <catch2/catch_test_macros.hpp>

#include <algorithm>
#include <cstdlib>
#include <map>
#include <unordered_map>

using namespace browser;

namespace {

// A directory of groups: name -> members (a name without an entry is a person).
const std::map<std::string, std::vector<std::string>> directory{
	{ "cn=a", { "cn=b", "uid=x" } },
	{ "cn=b", { "cn=c", "uid=y" } },
	{ "cn=c", { "cn=a", "uid=x" } },// back to the top: a cycle
};

// Every lookup's size: each level is asked for at once.
std::vector<std::size_t> asked;

auto lookup(std::vector<std::string> dns) -> task<ldap::result<std::unordered_map<std::string, member_info>>>
{
	asked.push_back(dns.size());
	std::unordered_map<std::string, member_info> out;
	for (const auto &dn : dns) {
		if (dn == "uid=gone") {
			continue;
		}
		const auto it = directory.find(dn);
		out.emplace(dn_key(dn),
		  it == directory.end()
			? member_info{ .title = dn.substr(4), .kind = entry_kind::person }
			: member_info{ .title = dn.substr(3), .kind = entry_kind::group, .group = true, .members = it->second });
	}
	co_return out;
}

auto parents(std::vector<std::string> dns) -> task<ldap::result<std::vector<std::vector<group_ref>>>>
{
	asked.push_back(dns.size());
	std::vector<std::vector<group_ref>> out;
	for (const auto &dn : dns) {
		auto &row = out.emplace_back();
		for (const auto &[group, members] : directory) {
			if (std::ranges::find(members, dn) != members.end()) {
				row.push_back({ .dn = group, .title = group.substr(3) });
			}
		}
	}
	co_return out;
}

auto env(const char *name) -> std::string
{
	const char *v = std::getenv(name);// NOLINT(concurrency-mt-unsafe): read-only
	return v != nullptr ? v : "";
}

auto find_row(const group_listing &l, std::string_view dn) -> const group_row *
{
	const auto it = std::ranges::find_if(l.rows, [dn](const group_row &r) { return same_dn(r.dn, dn); });
	return it == l.rows.end() ? nullptr : &*it;
}

}// namespace

TEST_CASE("nested members are expanded once, a cycle stops")
{
	asked.clear();
	auto l = block_on([] { return expand_members("cn=a", lookup); });
	REQUIRE(l);
	// cn=a, then its two members, then cn=b's (uid=x read already), then cn=c's (all read).
	CHECK(asked == std::vector<std::size_t>{ 1, 2, 2 });
	REQUIRE(l->rows.size() == 6);
	CHECK(l->rows[0].dn == "cn=b");
	CHECK(l->rows[0].depth == 0);
	CHECK(l->rows[1].dn == "cn=c");
	CHECK(l->rows[1].depth == 1);
	CHECK(l->rows[1].via == "b");
	CHECK(l->rows[2].dn == "cn=a");
	CHECK(l->rows[2].repeated);
	CHECK(l->direct == 2);
	CHECK(l->note.empty());
}

TEST_CASE("member expansion stops at its caps with a note")
{
	auto shallow = block_on([] { return expand_members("cn=a", lookup, { .depth = 0 }); });
	REQUIRE(shallow);
	CHECK(shallow->rows.size() == 2);
	CHECK_FALSE(shallow->note.empty());
	auto few = block_on([] { return expand_members("cn=a", lookup, { .rows = 3 }); });
	REQUIRE(few);
	CHECK(few->rows.size() == 3);
	CHECK(few->note.starts_with("Showing the first 3"));
	CHECK(few->note.contains("of 2 direct members"));// cn=a's own count, though one is not listed
}

TEST_CASE("memberships come breadth first through nested groups, cycle-safe")
{
	auto l = block_on([] { return expand_memberships("uid=y", parents); });
	REQUIRE(l);
	REQUIRE(l->rows.size() == 3);
	CHECK(l->rows[0].dn == "cn=b");
	CHECK(l->rows[0].depth == 0);
	CHECK(l->rows[1].dn == "cn=a");
	CHECK(l->rows[1].via == "b");
	CHECK(l->rows[2].dn == "cn=c");
	CHECK(l->rows[2].depth == 2);
	CHECK(l->direct == 1);
	CHECK(l->nested == 2);
}

TEST_CASE("uniqueMember values lose their UID")
{
	CHECK(strip_unique_id("uid=x,dc=org#'0101'B") == "uid=x,dc=org");
	CHECK(strip_unique_id("cn=a\\#'b'B") == "cn=a\\#'b'B");
	CHECK(strip_unique_id("uid=x") == "uid=x");
}

TEST_CASE("DN keys ignore case beyond ASCII and AVA order")
{
	CHECK(dn_key("CN=JÜRGEN Müller,OU=People") == dn_key("cn=jürgen müller,ou=people"));
	CHECK(dn_key("cn=a+uid=b,dc=org") == dn_key("uid=b+cn=a,dc=org"));
	CHECK(dn_key("cn=a,dc=org") != dn_key("cn=b,dc=org"));
}

TEST_CASE("session resolves the fixture's nested groups")
{
	connect_params p{ .host = env("BROWSER_TEST_HOST"), .port = env("BROWSER_TEST_PORT") };
	if (p.host.empty()) {
		SKIP("BROWSER_TEST_HOST not set: run under tests/run_test_server.sh");
	}
	auto s = blocking_session::open(p);
	REQUIRE(s);
	const std::string groups = "ou=groups,dc=example,dc=org";

	auto members = s->group_members("cn=engineering," + groups);
	REQUIRE(members);
	const auto *platform = find_row(*members, "cn=platform," + groups);
	REQUIRE(platform != nullptr);
	CHECK(platform->group);
	const auto *anne = find_row(*members, "cn=Anne Martin,ou=people,dc=example,dc=org");
	REQUIRE(anne != nullptr);
	CHECK(anne->depth == 1);
	CHECK(anne->title == "Anne Martin");
	CHECK(std::ranges::any_of(members->rows, &group_row::repeated));// ring-a <-> ring-b

	auto staff = s->group_members("cn=staff," + groups);
	REQUIRE(staff);
	CHECK(find_row(*staff, "uid=jdoe,ou=people,dc=example,dc=org") != nullptr);

	auto jdoe = s->group_memberships("uid=jdoe,ou=people,dc=example,dc=org");
	REQUIRE(jdoe);
	for (const auto *direct : { "cn=admins", "cn=engineering", "cn=staff", "cn=auditors" }) {
		const auto *row = find_row(*jdoe, std::string(direct) + "," + groups);
		REQUIRE(row != nullptr);
		CHECK(row->depth == 0);
	}
	auto paul = s->group_memberships("cn=Paul Bernard,ou=people,dc=example,dc=org");
	REQUIRE(paul);
	const auto *engineering = find_row(*paul, "cn=engineering," + groups);
	REQUIRE(engineering != nullptr);
	CHECK(engineering->depth > 0);
	CHECK(find_row(*paul, "cn=ring-a," + groups) != nullptr);
}
