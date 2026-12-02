// Memberships by tokenGroups and the in-chain rule against
// tests/fake_ranged_ad.py; skipped unless BROWSER_TEST_RANGED_HOST is set
// (and BROWSER_TEST_RANGED_PORT).
#include "blocking_session.hpp"
#include "model.hpp"
#include "session.hpp"

#include <catch2/catch_test_macros.hpp>

#include <algorithm>
#include <cstdlib>
#include <format>
#include <string>

using namespace browser;

namespace {

auto env(const char *name) -> std::string
{
	const char *v = std::getenv(name);// NOLINT(concurrency-mt-unsafe): read-only
	return v != nullptr ? v : "";
}

auto fake_ad() -> blocking_session
{
	const connect_params p{ .host = env("BROWSER_TEST_RANGED_HOST"), .port = env("BROWSER_TEST_RANGED_PORT") };
	if (p.host.empty()) {
		SKIP("BROWSER_TEST_RANGED_HOST not set: run tests/fake_ranged_ad.py");
	}
	auto s = blocking_session::open(p);
	REQUIRE(s);
	return std::move(*s);
}

const std::string base = "DC=corp,DC=example,DC=com";
const std::string deep_user = "CN=Deep User,OU=Deep," + base;

auto user(std::size_t i) -> std::string { return std::format("CN=User {:04},OU=Staff,{}", i, base); }
auto group(std::string_view cn) -> std::string { return std::format("CN={},OU=Groups,{}", cn, base); }
auto tier(int level, int i) -> std::string { return std::format("CN=Tier {}-{:02},OU=Deep,{}", level, i, base); }

// The searches the fake server has answered (root DSE reads left out).
auto searches(blocking_session &s) -> int
{
	auto dse = s.read_entries({ std::string() }, { "fakeSearches" });
	REQUIRE(dse);
	REQUIRE(dse->size() == 1);
	const auto n = first_of(dse->begin()->second, "fakeSearches");
	REQUIRE(n);
	return std::stoi(*n);
}

auto row(const group_listing &l, std::string_view title) -> const group_row *
{
	const auto it = std::ranges::find_if(l.rows, [title](const group_row &r) { return r.title == title; });
	return it == l.rows.end() ? nullptr : &*it;
}

}// namespace

TEST_CASE("50 groups over 4 levels come in two requests by tokenGroups", "[ranged-server][token-groups]")
{
	auto s = fake_ad();
	const auto before = searches(s);
	auto l = s.run([](session &x) { return x.token_memberships(deep_user); });
	const auto after = searches(s);
	REQUIRE(l);
	CHECK(after - before == 2);// the base read of tokenGroups, one objectSid search
	CHECK(l->server_resolved);
	CHECK(l->rows.size() == 51);// the 50 and Domain Users, the primary group
	CHECK(l->direct == 14);
	CHECK(l->nested == 37);
	CHECK(std::ranges::none_of(l->rows, &group_row::missing));
	CHECK(std::ranges::all_of(l->rows, [](const group_row &r) { return r.via.empty(); }));
	REQUIRE(row(*l, "Domain Users") != nullptr);
	CHECK(row(*l, "Domain Users")->depth == 0);
	REQUIRE(row(*l, "Tier 3-11") != nullptr);
	CHECK(row(*l, "Tier 3-11")->depth == 1);
	CHECK(l->note.starts_with("Nesting resolved by the server"));

	// The paths: the memberOf walk, a request per level and more.
	const auto walk_before = searches(s);
	auto paths = s.group_memberships(deep_user);
	REQUIRE(paths);
	CHECK(searches(s) - walk_before > 2);
	CHECK(paths->rows.size() == 51);
	CHECK(paths->direct == 14);
	CHECK(paths->nested == 37);
	REQUIRE(row(*paths, "Tier 3-11") != nullptr);
	CHECK(row(*paths, "Tier 3-11")->depth == 3);
	CHECK_FALSE(row(*paths, "Tier 3-11")->via.empty());
}

TEST_CASE("distribution groups are listed when direct, by DN", "[ranged-server][token-groups]")
{
	auto s = fake_ad();
	const auto before = searches(s);
	const auto two = user(2);// outlives the coroutine
	auto l = s.run([&two](session &x) { return x.token_memberships(two); });
	REQUIRE(l);
	CHECK(searches(s) - before == 3);// and a read of the direct group no SID named
	for (const auto *direct : { "Everyone", "Few", "Domain Users", "Deep Mail" }) {
		const auto *r = row(*l, direct);
		REQUIRE(r != nullptr);
		CHECK(r->depth == 0);
		CHECK_FALSE(r->missing);
	}
	REQUIRE(row(*l, "Nested") != nullptr);
	CHECK(row(*l, "Nested")->depth == 1);
	CHECK(row(*l, "Deep Mail All") == nullptr);// nested distribution: not in tokenGroups
	CHECK(l->direct == 4);
	CHECK(l->nested == 1);
	CHECK(l->note.find("security groups only") != std::string::npos);

	auto paths = s.group_memberships(user(2));
	REQUIRE(paths);
	REQUIRE(row(*paths, "Deep Mail All") != nullptr);
	CHECK(row(*paths, "Deep Mail All")->via == "Deep Mail");
}

TEST_CASE("nested membership is one in-chain search of the group", "[ranged-server][token-groups]")
{
	auto s = fake_ad();
	const auto in = [&s](std::string member, std::string g) {
		auto r = s.run([&](session &x) { return x.nested_member(member, g); });
		REQUIRE(r);
		return *r;
	};
	const auto before = searches(s);
	CHECK(in(user(1), group("Nested")));// through Few
	CHECK(searches(s) - before == 1);
	CHECK(in(user(1), group("Few")));
	CHECK_FALSE(in(user(5), group("Nested")));
	CHECK(in(deep_user, tier(3, 5)));
	CHECK_FALSE(in(user(1), tier(0, 0)));
	const auto one = user(1);
	const auto nowhere = "CN=Nowhere," + base;
	CHECK_FALSE(s.run([&](session &x) { return x.nested_member(one, nowhere); }));
}
