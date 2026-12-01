// Ranged retrieval against tests/fake_ranged_ad.py (a fake Active Directory
// with MaxValRange 1500 and a group of 3200 members); skipped unless
// BROWSER_TEST_RANGED_HOST is set (and BROWSER_TEST_RANGED_PORT).
#include "blocking_session.hpp"
#include "fan_out.hpp"
#include "model.hpp"
#include "session.hpp"

#include <catch2/catch_test_macros.hpp>

#include <algorithm>
#include <chrono>
#include <cstdlib>
#include <format>
#include <span>
#include <stop_token>
#include <string>
#include <unordered_map>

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

// An OU of this run's own under the base: the fake server keeps its changes.
auto scratch_ou(blocking_session &s, std::string_view what) -> std::string
{
	const auto dn = std::format(
	  "OU={} {},DC=corp,DC=example,DC=com", what, std::chrono::steady_clock::now().time_since_epoch().count());
	REQUIRE(s.add(dn, { { .name = "objectClass", .values = { "top", "organizationalUnit" } } }));
	return dn;
}

void add_entry(blocking_session &s, const std::string &dn, std::vector<std::string> classes = { "top", "container" })
{
	REQUIRE(s.add(dn, { { .name = "objectClass", .values = std::move(classes) } }));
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

TEST_CASE("entries of several DNs come batched, in order, ranges completed", "[ranged-server]")
{
	auto s = fake_ad();
	const std::vector<std::string> dns{ few, everyone, user(5), few };
	auto e = s.entries(std::span<const std::string>(dns));
	REQUIRE(e);
	REQUIRE(e->size() == 4);
	CHECK(std::string_view((*e)[0].dn) == few);
	CHECK(std::string_view((*e)[1].dn) == everyone);
	CHECK(std::string_view((*e)[2].dn) == user(5));
	CHECK(std::string_view((*e)[3].dn) == few);
	CHECK((*e)[1].find("member")->size() == big);
	CHECK((*e)[3].find("member")->size() == 3);
	CHECK((*e)[2].find("sAMAccountName") != nullptr);

	const std::vector<std::string> missing{ few, "CN=Nobody,OU=Staff,DC=corp,DC=example,DC=com" };
	auto none = s.entries(std::span<const std::string>(missing));
	REQUIRE_FALSE(none);
	CHECK(none.error().code == ldap::errc::no_such_object);
}

TEST_CASE("membership modifies go together, outcomes per group in order", "[ranged-server]")
{
	auto s = fake_ad();
	const auto ou = scratch_ou(s, "Membership");
	const std::vector<std::string> groups{ "CN=G1," + ou, "CN=Locked G2," + ou, "CN=G3," + ou, "CN=G4," + ou };
	for (const auto &g : groups) {
		add_entry(s, g, { "top", "group" });
	}
	membership_plan plan{ .op = membership_op::add };
	for (const auto &g : groups) {
		plan.changes.push_back({ .group = g, .attributes = { { .attribute = "member", .values = { user(7) } } } });
	}
	const auto outcomes = s.apply_membership(plan);
	REQUIRE(outcomes.size() == groups.size());
	for (std::size_t i = 0; i < groups.size(); ++i) {
		CHECK(outcomes[i].group == groups[i]);
		CHECK(outcomes[i].error.has_value() == (i == 1));
	}
	CHECK(outcomes[1].error->code == ldap::errc::insufficient_access_rights);
	auto g3 = s.read(groups[2]);
	REQUIRE(g3);
	REQUIRE(g3->user.find("member") != nullptr);
	CHECK(std::string_view(g3->user.find("member")->front()) == user(7));
}

TEST_CASE("a subtree is deleted a level at a time, deepest first", "[ranged-server]")
{
	auto s = fake_ad();
	const auto ou = scratch_ou(s, "Tree");
	for (const auto *rdn : { "CN=A", "CN=B", "CN=C" }) {
		add_entry(s, std::format("{},{}", rdn, ou));
	}
	for (const auto *rdn : { "CN=A1,CN=A", "CN=A2,CN=A", "CN=B1,CN=B" }) {
		add_entry(s, std::format("{},{}", rdn, ou));
	}
	auto all = s.subtree(ou);
	REQUIRE(all);
	REQUIRE(all->size() == 7);
	std::size_t seen = 0;
	const auto report = s.remove(*all, [&seen](std::size_t n) { seen = n; });
	CHECK_FALSE(report.failure);
	CHECK(report.deleted == 7);
	CHECK(seen == 7);
	auto gone = s.subtree(ou);
	REQUIRE_FALSE(gone);
	CHECK(gone.error().code == ldap::errc::no_such_object);

	// A refused delete: its level is tried to the end, the levels above are not.
	const auto stuck = scratch_ou(s, "Stuck");
	add_entry(s, "CN=A," + stuck);
	add_entry(s, "CN=B," + stuck);
	for (const auto *rdn : { "CN=A1,CN=A", "CN=Locked A2,CN=A", "CN=B1,CN=B" }) {
		add_entry(s, std::format("{},{}", rdn, stuck));
	}
	auto list = s.subtree(stuck);
	REQUIRE(list);
	const auto partial = s.remove(*list);
	REQUIRE(partial.failure);
	CHECK(partial.failure->code == ldap::errc::insufficient_access_rights);
	CHECK(partial.failed_dn == "CN=Locked A2,CN=A," + stuck);
	CHECK(partial.deleted == 2);// A1 and B1
	CHECK(partial.total == 6);
	auto left = s.subtree(stuck);
	REQUIRE(left);
	CHECK(left->size() == 4);// the locked leaf, A, B and the OU
}

TEST_CASE("a cancelled subtree delete sends no further level", "[ranged-server]")
{
	auto s = fake_ad();
	const auto ou = scratch_ou(s, "Cancelled");
	for (const auto *rdn : { "CN=A", "CN=B", "CN=C" }) {
		add_entry(s, std::format("{},{}", rdn, ou));
	}
	auto list = s.subtree(ou);
	REQUIRE(list);
	REQUIRE(list->size() == 4);
	// Cancel as soon as the first delete is done: the level's were all sent, they finish.
	std::stop_source stop;
	const auto report = s.remove(*list, [&stop](std::size_t) { stop.request_stop(); }, stop.get_token());
	CHECK(report.stopped);
	CHECK_FALSE(report.failure);
	CHECK(report.deleted == 3);
	auto left = s.subtree(ou);
	REQUIRE(left);
	CHECK(left->size() == 1);// the OU itself, never sent

	std::stop_source before;
	before.request_stop();
	const auto none = s.remove(*left, {}, before.get_token());
	CHECK(none.stopped);
	CHECK(none.deleted == 0);
}

TEST_CASE("an LDIF dry run reads every DN up front, the earlier records counted", "[ranged-server]")
{
	auto s = fake_ad();
	const std::string staff = "OU=Staff,DC=corp,DC=example,DC=com";
	const std::string fresh = "CN=Fresh," + staff;
	const std::vector<ldif_record> records{
		{ .dn = user(1), .change = ldif_change::add },
		{ .dn = fresh, .change = ldif_change::add },
		{ .dn = "CN=Child,CN=Fresh," + staff, .change = ldif_change::add },
		{ .dn = "CN=Orphan,CN=Nowhere," + staff, .change = ldif_change::add },
		{ .dn = user(2), .change = ldif_change::remove },
		{ .dn = user(2), .change = ldif_change::modify },
		{ .dn = user(3), .change = ldif_change::modrdn, .new_rdn = "CN=User 0004" },
		{ .dn = "CN=Ghost," + staff, .change = ldif_change::modify },
	};
	dry_run state;
	s.prefetch(records, state);
	CHECK(state.known.at(dn_key(user(1))));
	CHECK_FALSE(state.known.at(dn_key(fresh)));
	CHECK(state.known.at(dn_key(staff)));
	std::vector<std::string> problems;
	for (const auto &r : records) {
		problems.push_back(s.check(r, state));
	}
	CHECK(problems[0] == "An entry with this name already exists");
	CHECK(problems[1].empty());
	CHECK(problems[2].empty());// its parent added by the record before
	CHECK(problems[3].starts_with("Its parent"));
	CHECK(problems[4].empty());
	CHECK(problems[5] == "No such entry");// removed by the record before
	CHECK(problems[6] == "An entry with the new name already exists");
	CHECK(problems[7] == "No such entry");
}

TEST_CASE("a stopped group listing sends no further requests", "[ranged-server]")
{
	auto s = fake_ad();
	std::stop_source stop;
	stop.request_stop();
	auto listing = s.with_stop(stop.get_token(), [](session &x) { return x.group_members(everyone); });
	REQUIRE_FALSE(listing);
	CHECK(listing.error().code == ldap::cond::canceled);
	CHECK(s.read(few));// the session stays usable
}

TEST_CASE("paged searches at once on the connection all complete", "[ranged-server]")
{
	auto s = fake_ad();
	// Small ones (the large-search case is its own test below).
	const auto sizes = s.run([](session &x) -> task<std::vector<std::size_t>> {
		static const std::string groups = "OU=Groups,DC=corp,DC=example,DC=com";
		static const std::string base = "DC=corp,DC=example,DC=com";
		auto [ec, a, b, c, d] = co_await boost::capy::when_all(settle(x.subtree(groups)),
		  settle(x.entries(groups, ldap::search_scope::whole_subtree)),
		  settle(x.children_page(groups)),
		  settle(x.children_page(base)));
		if (ec || !a || !b || !c || !d) {
			co_return std::vector<std::size_t>{};
		}
		co_return std::vector<std::size_t>{ a->size(), b->size(), c->children.size(), d->children.size() };
	});
	REQUIRE(sizes.size() == 4);
	CHECK(sizes[0] == 5);// the OU and its four groups
	CHECK(sizes[1] == 5);
	CHECK(sizes[2] == 4);
	CHECK(sizes[3] >= 2);
}

TEST_CASE("read_entries tells a refused read from a missing entry", "[ranged-server]")
{
	auto s = fake_ad();
	const std::string busy = "CN=Busy One,OU=Staff,DC=corp,DC=example,DC=com";
	std::unordered_map<std::string, ldap::error> failed;
	auto read = s.read_entries({ user(1), busy }, { "cn" }, &failed);
	REQUIRE(read);
	CHECK(read->empty());// one search for both: refused as a whole
	CHECK(failed.contains(dn_key(user(1))));
	CHECK(failed.contains(dn_key(busy)));
	CHECK(failed.at(dn_key(busy)).code == ldap::errc::busy);

	failed.clear();
	auto fine = s.read_entries({ user(1), "CN=Nobody,OU=Staff,DC=corp,DC=example,DC=com" }, { "cn" }, &failed);
	REQUIRE(fine);
	CHECK(fine->size() == 1);
	CHECK(failed.empty());// missing is not refused

	const std::vector<std::string> dns{ user(1), busy };
	auto e = s.entries(std::span<const std::string>(dns));
	REQUIRE_FALSE(e);
	CHECK(e.error().code == ldap::errc::busy);

	// The dry run leaves them to check(), which reads each and says why.
	const std::vector<ldif_record> records{ { .dn = busy, .change = ldif_change::add } };
	dry_run state;
	s.prefetch(records, state);
	CHECK_FALSE(state.known.contains(dn_key(busy)));
	CHECK(s.check(records[0], state).starts_with("The server is busy"));
}

TEST_CASE("membership outcomes say which modifies a stop kept from going", "[ranged-server]")
{
	auto s = fake_ad();
	const auto ou = scratch_ou(s, "Unsent");
	const std::vector<std::string> groups{ "CN=G1," + ou, "CN=G2," + ou };
	for (const auto &g : groups) {
		add_entry(s, g, { "top", "group" });
	}
	membership_plan plan{ .op = membership_op::add };
	for (const auto &g : groups) {
		plan.changes.push_back({ .group = g, .attributes = { { .attribute = "member", .values = { user(8) } } } });
	}
	std::stop_source stop;
	stop.request_stop();
	const auto outcomes = s.with_stop(stop.get_token(), [&plan](session &x) { return x.apply_membership(plan); });
	REQUIRE(outcomes.size() == 2);
	for (std::size_t i = 0; i < groups.size(); ++i) {
		CHECK(outcomes[i].group == groups[i]);
		REQUIRE(outcomes[i].error);
		CHECK(outcomes[i].error->code == ldap::cond::canceled);
	}
	auto g1 = s.read(groups[0]);
	REQUIRE(g1);
	CHECK(g1->user.find("member") == nullptr);// not sent
}

TEST_CASE("a large search inside when_all completes", "[ranged-server]")
{
	auto s = fake_ad();
	const auto size = s.run([](session &x) -> task<std::size_t> {
		static const std::string staff = "OU=Staff,DC=corp,DC=example,DC=com";
		auto [ec, all] = co_await boost::capy::when_all(settle(x.subtree(staff)));
		co_return ec || !all ? 0 : all->size();
	});
	CHECK(size == big + 1);// the OU and every user
}
