// Ranged retrieval against tests/fake_ranged_ad.py (a fake Active Directory
// with MaxValRange 1500 and a group of 3200 members); skipped unless
// BROWSER_TEST_RANGED_HOST is set (and BROWSER_TEST_RANGED_PORT).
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

const std::string everyone = "CN=Everyone,OU=Groups,DC=corp,DC=example,DC=com";
const std::string few = "CN=Few,OU=Groups,DC=corp,DC=example,DC=com";
constexpr std::size_t big = 3200;

auto user(std::size_t i) -> std::string
{
	return std::format("CN=User {:04},OU=Staff,DC=corp,DC=example,DC=com", i);
}

}// namespace

TEST_CASE("an entry read completes AD's ranged attributes", "[ranged-server]")
{
	auto s = fake_ad();
	CHECK(s.active_directory());
	auto e = s.read(everyone);
	REQUIRE(e);
	const auto *members = e->user.find("member");
	REQUIRE(members != nullptr);
	REQUIRE(members->size() == big);
	CHECK(std::string_view(members->front()) == user(0));
	CHECK(std::string_view(members->back()) == user(big - 1));
	CHECK(ranged_attributes(e->user).empty());
	CHECK(e->user.find("cn") != nullptr);

	// The attribute list: one attribute, every value, its count on each row.
	const auto rows = attribute_rows(e->user, &e->operational);
	const auto count = std::ranges::count_if(rows, [](const attribute_row &r) { return r.name == "member"; });
	CHECK(count == static_cast<std::ptrdiff_t>(big));
	const auto first = std::ranges::find_if(rows, [](const attribute_row &r) { return r.name == "member"; });
	REQUIRE(first != rows.end());
	CHECK(first->first);
	CHECK(first->count == big);

	auto small = s.read(few);
	REQUIRE(small);
	CHECK(small->user.find("member")->size() == 3);

	auto exported = s.entries(everyone, ldap::search_scope::base_object);
	REQUIRE(exported);
	REQUIRE(exported->size() == 1);
	CHECK(exported->front().find("member")->size() == big);
}

TEST_CASE("a large group's members and membership state see every member", "[ranged-server]")
{
	auto s = fake_ad();
	auto listing = s.group_members(everyone, { .rows = 5000, .lookups = 10 });
	REQUIRE(listing);
	CHECK(listing->direct == big);
	CHECK(listing->rows.size() == big);
	CHECK(listing->rows.back().dn == user(big - 1));
	CHECK(listing->note.starts_with("Only 10 entries were read"));

	auto cut = s.group_members(everyone, { .rows = 2000, .lookups = 10 });
	REQUIRE(cut);
	CHECK(cut->note == "Showing the first 2000 rows of 3200 direct members — the rest is not listed");

	auto state = s.membership_state({ everyone, few });
	REQUIRE(state);
	REQUIRE(state->groups.size() == 2);
	CHECK(state->groups[0].members.size() == big);
	CHECK(state->groups[1].members.size() == 3);
}

TEST_CASE("AD passwords are refused before sending on an unencrypted connection", "[ranged-server]")
{
	auto s = fake_ad();
	auto reset = s.reset_password(user(1), "Secret1!");
	REQUIRE_FALSE(reset);
	CHECK(reset.error().code == ldap::client_errc::tls_required);
	CHECK(explain_account_error(reset.error(), account_action::reset_password).contains("encrypted connection"));
}
