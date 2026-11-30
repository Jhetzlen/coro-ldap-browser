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

	// Every member read, 50 to a search: their names, none missing.
	auto all = s.group_members(everyone, { .rows = 5000, .lookups = 5000 });
	REQUIRE(all);
	REQUIRE(all->rows.size() == big);
	CHECK(all->note.empty());
	CHECK(std::ranges::none_of(all->rows, &group_row::missing));
	CHECK(all->rows[1].title == "User 0001");
	CHECK(all->rows.back().kind == entry_kind::person);

	// A small group with the default limits: its members read, by name.
	auto small = s.group_members(few);
	REQUIRE(small);
	REQUIRE(small->rows.size() == 3);
	CHECK(small->rows[0].title == "User 0000");
	CHECK(small->rows[0].kind == entry_kind::person);
	CHECK_FALSE(small->rows[0].missing);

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

TEST_CASE("AD memberships come from memberOf, a level at a time, with the primary group", "[ranged-server]")
{
	auto s = fake_ad();
	auto l = s.group_memberships(user(1));
	REQUIRE(l);
	const auto row = [&](std::string_view cn) -> const group_row * {
		const auto it = std::ranges::find_if(l->rows, [cn](const group_row &r) { return r.title == cn; });
		return it == l->rows.end() ? nullptr : &*it;
	};
	for (const auto *direct : { "Everyone", "Few", "Domain Users" }) {
		const auto *r = row(direct);
		REQUIRE(r != nullptr);
		CHECK(r->depth == 0);
	}
	const auto *nested = row("Nested");
	REQUIRE(nested != nullptr);
	CHECK(nested->depth == 1);
	CHECK(nested->via == "Few");
	CHECK(l->direct == 3);
	CHECK(l->nested == 1);
	CHECK(l->note.empty());
}
