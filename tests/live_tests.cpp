// The live feed's pure logic: diffs, the syncrepl and DirSync trackers, the
// timeline filter and the JSON export.
#include "live.hpp"
#include "live_feed.hpp"

#include <catch2/catch_test_macros.hpp>

#include <algorithm>
#include <format>
#include <string>
#include <vector>

using namespace browser;

namespace {

auto uuid(int n) -> ldap::sync_uuid
{
	ldap::sync_uuid u;
	u.bytes[15] = static_cast<std::byte>(n);
	return u;
}

auto entry(std::string dn, std::vector<cached_attribute> attributes) -> cached_entry
{
	cached_entry e{ .dn = std::move(dn), .attributes = std::move(attributes) };
	std::ranges::sort(e.attributes, {}, &cached_attribute::name);
	return e;
}

auto person(std::string_view cn, std::string_view mail) -> cached_entry
{
	return entry(std::format("cn={},ou=people,dc=example,dc=org", cn),
	  { { .name = "cn", .values = { std::string(cn) } },
		{ .name = "mail", .values = { std::string(mail) } },
		{ .name = "objectClass", .values = { "inetOrgPerson" } } });
}

auto state(ldap::sync_state_type t, int n, std::optional<std::string_view> cookie = std::nullopt) -> ldap::sync_state
{
	return { t, uuid(n), cookie };
}

auto ad_object(std::string_view dn, char guid, std::vector<std::pair<std::string, std::vector<std::string>>> attrs)
  -> ldap::entry
{
	ldap::entry e;
	e.dn = dn;
	ldap::attribute g(ldap::attribute_description::unchecked("objectGUID"), {});
	g.values.emplace_back(std::string(16, guid));
	e.attributes.push_back(std::move(g));
	for (auto &[name, values] : attrs) {
		ldap::attribute a(ldap::attribute_description::unchecked(name), {});
		for (auto &v : values) {
			a.values.emplace_back(v);
		}
		e.attributes.push_back(std::move(a));
	}
	return e;
}

auto loaded_tracker() -> sync_tracker
{
	sync_tracker t;
	t.begin_refresh();
	CHECK_FALSE(t.on_entry(state(ldap::sync_state_type::add, 1), person("Ana", "ana@example.org")));
	CHECK_FALSE(t.on_entry(state(ldap::sync_state_type::add, 2), person("Bo", "bo@example.org")));
	CHECK(t.on_info(ldap::sync_info(ldap::sync_info_type::refresh_present, "c1")).empty());
	return t;
}

}// namespace

TEST_CASE("diff_entries: values gone and come per attribute, names ignoring case")
{
	const auto before = entry("cn=a,dc=x",
	  { { .name = "cn", .values = { "a" } },
		{ .name = "mail", .values = { "old@x" } },
		{ .name = "member", .values = { "cn=1", "cn=2" } },
		{ .name = "description", .values = { "gone" } } });
	const auto after = entry("cn=a,dc=x",
	  { { .name = "CN", .values = { "a" } },
		{ .name = "mail", .values = { "new@x" } },
		{ .name = "member", .values = { "cn=2", "cn=3" } },
		{ .name = "telephoneNumber", .values = { "+33 1 23" } } });
	const auto d = diff_entries(before, after);
	REQUIRE(d.size() == 4);
	CHECK(d[0].name == "description");
	CHECK(d[0].before == std::vector<std::string>{ "gone" });
	CHECK(d[0].after.empty());
	CHECK(d[1].name == "mail");
	CHECK(d[1].before == std::vector<std::string>{ "old@x" });
	CHECK(d[1].after == std::vector<std::string>{ "new@x" });
	CHECK(d[2].name == "member");
	CHECK(d[2].before == std::vector<std::string>{ "cn=1" });
	CHECK(d[2].after == std::vector<std::string>{ "cn=3" });
	CHECK(d[3].name == "telephoneNumber");
	CHECK(d[3].before.empty());
	CHECK(diff_entries(after, after).empty());
}

TEST_CASE("sync_tracker: a first refresh only fills the cache, then the persist stage makes events")
{
	auto t = loaded_tracker();
	CHECK_FALSE(t.refreshing());
	CHECK(t.size() == 2);
	CHECK(t.cookie() == "c1");

	auto added = t.on_entry(state(ldap::sync_state_type::add, 3, "c2"), person("Çé", "ce@example.org"));
	REQUIRE(added);
	CHECK(added->kind == change_kind::added);
	CHECK(added->dn == "cn=Çé,ou=people,dc=example,dc=org");
	CHECK(added->entry == entry_kind::person);
	CHECK(added->changes.size() == 3);
	CHECK(t.cookie() == "c2");

	auto modified = t.on_entry(state(ldap::sync_state_type::modify, 1), person("Ana", "ana@new.example.org"));
	REQUIRE(modified);
	CHECK(modified->kind == change_kind::modified);
	REQUIRE(modified->changes.size() == 1);
	CHECK(modified->changes[0].name == "mail");
	CHECK(modified->changes[0].before == std::vector<std::string>{ "ana@example.org" });
	CHECK(modified->changes[0].after == std::vector<std::string>{ "ana@new.example.org" });

	// The same content again: nothing changed.
	CHECK_FALSE(t.on_entry(state(ldap::sync_state_type::modify, 1), person("Ana", "ana@new.example.org")));

	auto moved = person("Bo", "bo@example.org");
	moved.dn = "cn=Bo,ou=staff,dc=example,dc=org";
	auto renamed = t.on_entry(state(ldap::sync_state_type::modify, 2), moved);
	REQUIRE(renamed);
	CHECK(renamed->kind == change_kind::renamed);
	CHECK(renamed->old_dn == "cn=Bo,ou=people,dc=example,dc=org");
	CHECK(renamed->dn == "cn=Bo,ou=staff,dc=example,dc=org");
	CHECK(renamed->changes.empty());

	auto deleted = t.on_entry(state(ldap::sync_state_type::del, 2), {});
	REQUIRE(deleted);
	CHECK(deleted->kind == change_kind::deleted);
	CHECK(deleted->dn == "cn=Bo,ou=staff,dc=example,dc=org");
	CHECK(t.size() == 2);
}

TEST_CASE("sync_tracker: resuming in present mode diffs and finds what went while away")
{
	auto t = loaded_tracker();
	t.begin_refresh();
	CHECK(t.refreshing());
	// 1 unchanged, 2 not reported (deleted), 4 new.
	CHECK_FALSE(t.on_entry(state(ldap::sync_state_type::present, 1), {}));
	auto added = t.on_entry(state(ldap::sync_state_type::add, 4), person("Dee", "dee@example.org"));
	REQUIRE(added);
	CHECK(added->kind == change_kind::added);
	ldap::sync_info done(ldap::sync_info_type::refresh_present, "c9");
	done.refresh_done = true;
	const auto gone = t.on_info(done);
	REQUIRE(gone.size() == 1);
	CHECK(gone[0].kind == change_kind::deleted);
	CHECK(gone[0].dn == "cn=Bo,ou=people,dc=example,dc=org");
	CHECK_FALSE(t.refreshing());
	CHECK(t.cookie() == "c9");
}

TEST_CASE("sync_tracker: syncIdSet deletes, refresh-required reloads against the cache")
{
	auto t = loaded_tracker();
	ldap::sync_info ids(ldap::sync_info_type::sync_id_set);
	ids.refresh_deletes = true;
	ids.sync_uuids.push_back(uuid(1));
	const auto deleted = t.on_info(ids);
	REQUIRE(deleted.size() == 1);
	CHECK(deleted[0].dn == "cn=Ana,ou=people,dc=example,dc=org");

	t.refresh_required(std::nullopt);
	CHECK_FALSE(t.cookie());
	t.begin_refresh();
	// A full reload: the cached entry comes back changed, a new one comes.
	auto changed = t.on_entry(state(ldap::sync_state_type::add, 2), person("Bo", "bo@else.org"));
	REQUIRE(changed);
	CHECK(changed->kind == change_kind::modified);
	auto added = t.on_entry(state(ldap::sync_state_type::add, 1), person("Ana", "ana@example.org"));
	REQUIRE(added);
	CHECK(added->kind == change_kind::added);
	CHECK(t.on_info(ldap::sync_info(ldap::sync_info_type::refresh_present, "c3")).empty());
}

TEST_CASE("dirsync_tracker: the first poll fills the cache, later results hold only what changed")
{
	dirsync_tracker t;
	CHECK_FALSE(t.apply(ad_object("CN=Ana,CN=Users,DC=ad,DC=example",
	  'a',
	  { { "cn", { "Ana" } }, { "mail", { "ana@ad.example" } }, { "objectClass", { "top", "user" } } })));
	CHECK_FALSE(t.loaded());
	t.finish_poll("cookie-1", false);
	CHECK(t.loaded());
	CHECK(t.cookie() == "cookie-1");

	auto modified = t.apply(ad_object("CN=Ana,CN=Users,DC=ad,DC=example", 'a', { { "mail", { "ana@new.example" } } }));
	REQUIRE(modified);
	CHECK(modified->kind == change_kind::modified);
	CHECK(modified->entry == entry_kind::person);
	REQUIRE(modified->changes.size() == 1);
	CHECK(modified->changes[0].before == std::vector<std::string>{ "ana@ad.example" });
	CHECK(modified->changes[0].after == std::vector<std::string>{ "ana@new.example" });

	auto cleared = t.apply(ad_object("CN=Ana,CN=Users,DC=ad,DC=example", 'a', { { "mail", {} } }));
	REQUIRE(cleared);
	REQUIRE(cleared->changes.size() == 1);
	CHECK(cleared->changes[0].after.empty());

	auto renamed = t.apply(ad_object("CN=Ana B,CN=Users,DC=ad,DC=example", 'a', { { "name", { "Ana B" } } }));
	REQUIRE(renamed);
	CHECK(renamed->kind == change_kind::renamed);
	CHECK(renamed->old_dn == "CN=Ana,CN=Users,DC=ad,DC=example");

	auto added = t.apply(ad_object("CN=Bo,CN=Users,DC=ad,DC=example", 'b', { { "cn", { "Bo" } } }));
	REQUIRE(added);
	CHECK(added->kind == change_kind::added);

	auto deleted =
	  t.apply(ad_object("CN=Bo\\0ADEL:62,CN=Deleted Objects,DC=ad,DC=example", 'b', { { "isDeleted", { "TRUE" } } }));
	REQUIRE(deleted);
	CHECK(deleted->kind == change_kind::deleted);
	CHECK(deleted->dn == "CN=Bo,CN=Users,DC=ad,DC=example");
	CHECK(t.size() == 1);
}

TEST_CASE("dirsync_tracker: a watched base under the naming context, and deletions found by listing")
{
	dirsync_tracker t;
	t.watch("OU=Sales,DC=ad,DC=example");
	// DirSync reads the whole naming context: only what is under the base counts.
	CHECK_FALSE(t.apply(ad_object("CN=Ana,OU=Sales,DC=ad,DC=example", 'a', { { "cn", { "Ana" } } })));
	CHECK_FALSE(t.apply(ad_object("CN=Bo,OU=Sales,DC=ad,DC=example", 'b', { { "cn", { "Bo" } } })));
	CHECK_FALSE(t.apply(ad_object("CN=Out,CN=Users,DC=ad,DC=example", 'o', { { "cn", { "Out" } } })));
	t.finish_poll("cookie-1", false);
	CHECK(t.size() == 2);
	CHECK_FALSE(t.apply(ad_object("CN=Other,CN=Users,DC=ad,DC=example", 'x', { { "cn", { "Other" } } })));
	// Known objects are followed out of the base.
	auto moved = t.apply(ad_object("CN=Bo,CN=Users,DC=ad,DC=example", 'b', { { "name", { "Bo" } } }));
	REQUIRE(moved);
	CHECK(moved->kind == change_kind::renamed);

	// Object security: no deleted objects in the results; a listing of the base
	// without Ana (Bo moved away) reports both gone.
	const std::vector<ldap::entry> listed;
	const auto gone = t.vanished(listed);
	REQUIRE(gone.size() == 2);
	CHECK(std::ranges::all_of(gone, [](const live_event &e) { return e.kind == change_kind::deleted && e.snapshot; }));
	CHECK(t.size() == 0);
}

TEST_CASE("DirSync deletions: only a complete listing reports them")
{
	dirsync_tracker t;
	const auto ana = ad_object("CN=Ana,DC=ad,DC=example", 'a', { { "cn", { "Ana" } } });
	CHECK_FALSE(t.apply(ana));
	CHECK_FALSE(t.apply(ad_object("CN=Bo,DC=ad,DC=example", 'b', { { "cn", { "Bo" } } })));
	t.finish_poll("cookie-1", false);

	std::vector<live_event> events;
	ldap::search_result listed;
	listed.entries.push_back(ana);
	for (const auto limit :
	  { ldap::errc::size_limit_exceeded, ldap::errc::time_limit_exceeded, ldap::errc::admin_limit_exceeded }) {
		listed.result_code = static_cast<std::int32_t>(limit);
		CHECK(take_deletions(t, listed, events) == deletion_check::failed);
	}
	listed.result_code = 0;
	listed.references.emplace_back("ldap://other.example/DC=other,DC=example");
	CHECK(take_deletions(t, listed, events) == deletion_check::failed);
	CHECK(take_deletions(t, ldap::fail(ldap::errc::busy, "search"), events) == deletion_check::failed);
	CHECK(events.empty());
	CHECK(t.size() == 2);

	listed.references.clear();
	CHECK(take_deletions(t, listed, events) == deletion_check::done);
	REQUIRE(events.size() == 1);
	CHECK(events.front().kind == change_kind::deleted);
	CHECK(events.front().dn == "CN=Bo,DC=ad,DC=example");
	CHECK(t.size() == 1);
}

TEST_CASE("DirSync's live status says what the feed cannot see")
{
	CHECK(dirsync_message(3, false, deletion_check::done, false) == "Watching 3 objects");
	CHECK(dirsync_message(3, false, deletion_check::done, true) == "Watching 3 objects, polled every 30 s");
	CHECK(dirsync_message(3, true, deletion_check::done, true)
		  == "Watching 3 objects, only what this account may read, polled every 30 s");
	CHECK(dirsync_message(1001, true, deletion_check::too_many, true)
		  == "Watching 1001 objects, only what this account may read; deletions are not reported above 1000 objects, "
			 "polled every 30 s");
	CHECK(dirsync_message(3, true, deletion_check::failed, true)
		  == "Watching 3 objects, only what this account may read; deletions could not be checked, polled every 30 s");
}

TEST_CASE("DirSync's missing right, retries and backoff")
{
	auto refused = ldap::fail(ldap::errc::insufficient_access_rights, "dirsync").error();
	CHECK(missing_replication_right(refused));
	CHECK_FALSE(worth_retrying(refused));
	auto unwilling = ldap::fail(ldap::errc::unwilling_to_perform, "dirsync").error();
	CHECK_FALSE(missing_replication_right(unwilling));
	unwilling.diagnostic_message = "00000005: SecErr: DSID-03152E29, problem 4003 (INSUFF_ACCESS_RIGHTS), data 0";
	CHECK(missing_replication_right(unwilling));
	CHECK(worth_retrying(ldap::fail(std::make_error_code(std::errc::connection_refused), "connect").error()));
	CHECK(worth_retrying(ldap::fail(ldap::errc::unavailable, "busy").error()));
	CHECK_FALSE(worth_retrying(ldap::fail(ldap::errc::invalid_credentials, "bind").error()));
	CHECK(backoff_delay(0) == std::chrono::seconds(1));
	CHECK(backoff_delay(1) == std::chrono::seconds(2));
	CHECK(backoff_delay(3) == std::chrono::seconds(8));
	CHECK(backoff_delay(20) == std::chrono::seconds(60));
}

TEST_CASE("the timeline filter: kinds, and words in the DN, names or values, case folded")
{
	const live_event e{
		.kind = change_kind::modified,
		.dn = "cn=Jürgen Müller,ou=people,dc=example,dc=org",
		.changes = { { .name = "telephoneNumber", .before = { "+49 1" }, .after = { "+49 2" } } },
	};
	CHECK(matches(e, {}));
	CHECK(matches(e, { .text = "MÜLLER" }));
	CHECK(matches(e, { .text = "telephone +49" }));
	CHECK_FALSE(matches(e, { .text = "mail" }));
	live_filter no_modify;
	no_modify.kinds[static_cast<std::size_t>(change_kind::modified)] = false;
	CHECK_FALSE(matches(e, no_modify));
}

TEST_CASE("to_json: escaped UTF-8 text, binary as base64")
{
	const std::vector<live_event> events{
		{ .kind = change_kind::renamed,
		  .time = std::chrono::sys_days{ std::chrono::year{ 2026 } / 11 / 26 } + std::chrono::hours{ 10 },
		  .dn = "cn=\"Zoë\",dc=x",
		  .old_dn = "cn=Zoe,dc=x",
		  .changes = { { .name = "jpegPhoto", .after = { std::string("\xff\xd8\x00", 3) } },
			{ .name = "description", .before = { "a\nb" } } } },
	};
	const auto json = to_json(events);
	CHECK(json.find(R"("type": "rename")") != std::string::npos);
	CHECK(json.find(R"("time": "2026-11-26T10:00:00.000Z")") != std::string::npos);
	CHECK(json.find(R"("dn": "cn=\"Zoë\",dc=x")") != std::string::npos);
	CHECK(json.find(R"("oldDn": "cn=Zoe,dc=x")") != std::string::npos);
	CHECK(json.find(R"({"base64": "/9gA"})") != std::string::npos);
	CHECK(json.find(R"("before": ["a\nb"])") != std::string::npos);
	CHECK(to_json({}) == "[]\n");
}

TEST_CASE("dit_tree: live inserts and erases")
{
	dit_tree tree;
	tree.reset({ "dc=example,dc=org" });
	CHECK(tree.toggle("dc=example,dc=org") == toggle_result::needs_load);
	tree.set_children("dc=example,dc=org",
	  { { .dn = "ou=people,dc=example,dc=org", .has_children = true, .kind = entry_kind::unit },
		{ .dn = "ou=groups,dc=example,dc=org", .has_children = false, .kind = entry_kind::unit } });
	CHECK(tree.insert("ou=apps,dc=example,dc=org", entry_kind::unit));
	auto rows = tree.rows();
	REQUIRE(rows.size() == 4);
	CHECK(rows[1].dn == "ou=apps,dc=example,dc=org");
	// ou=groups is not loaded: it only becomes expandable.
	CHECK_FALSE(rows[2].expandable);
	CHECK(tree.insert("cn=x,ou=groups,dc=example,dc=org", entry_kind::group));
	CHECK(tree.rows()[2].expandable);
	CHECK(tree.rows().size() == 4);
	CHECK_FALSE(tree.insert("ou=apps,dc=example,dc=org", entry_kind::unit));
	CHECK(tree.erase("OU=Apps,dc=example,dc=org"));
	CHECK(tree.rows().size() == 3);
	CHECK_FALSE(tree.erase("ou=nowhere,dc=example,dc=org"));
}

TEST_CASE("an event's entry is followed through renames to its delete")
{
	const auto t0 = std::chrono::system_clock::now();
	std::deque<live_event> events;// newest first
	const auto push = [&](live_event e) {
		e.serial = events.size() + 1;
		events.push_front(std::move(e));
	};
	push({ .kind = change_kind::added, .time = t0, .dn = "cn=a,dc=org" });
	push({ .kind = change_kind::modified, .time = t0, .dn = "cn=a,dc=org" });
	push({ .kind = change_kind::renamed, .time = t0, .dn = "cn=b,dc=org", .old_dn = "CN=A,dc=org" });
	push({ .kind = change_kind::added, .time = t0, .dn = "cn=other,dc=org" });

	auto moved = resolve_target(events, 1);
	REQUIRE(moved);
	CHECK(moved->dn == "cn=b,dc=org");
	CHECK_FALSE(moved->deleted);
	CHECK_FALSE(resolve_target(events, 99));

	live_event gone{ .kind = change_kind::deleted, .time = t0, .dn = "cn=b,dc=org" };
	gone.snapshot =
	  entry("cn=b,dc=org", { { .name = "cn", .values = { "b" } }, { .name = "uid", .values = { "bee" } } });
	push(gone);
	push({ .kind = change_kind::modified,
	  .time = t0 + std::chrono::seconds(1),
	  .dn = "cn=g,dc=org",
	  .changes = { { .name = "member", .before = { "CN=B,DC=org" } } } });
	push({ .kind = change_kind::modified,
	  .time = t0 + std::chrono::seconds(2),
	  .dn = "cn=posix,dc=org",
	  .changes = { { .name = "memberUid", .before = { "bee" } } } });
	push({ .kind = change_kind::modified,
	  .time = t0 + std::chrono::hours(1),
	  .dn = "cn=late,dc=org",
	  .changes = { { .name = "member", .before = { "cn=b,dc=org" } } } });

	for (const std::uint64_t serial : { 1U, 2U, 3U, 5U }) {
		auto target = resolve_target(events, serial);
		REQUIRE(target);
		CHECK(target->deleted);
		REQUIRE(target->deletion != nullptr);
		CHECK(target->deletion->snapshot);
	}
	auto other = resolve_target(events, 4);
	REQUIRE(other);
	CHECK_FALSE(other->deleted);

	const auto lost = lost_memberships(events, *resolve_target(events, 5)->deletion);
	REQUIRE(lost.size() == 2);
	CHECK(std::ranges::any_of(
	  lost, [](const lost_membership &m) { return m.group == "cn=g,dc=org" && m.attribute == "member"; }));
	CHECK(std::ranges::any_of(
	  lost, [](const lost_membership &m) { return m.attribute == "memberUid" && m.value == "bee"; }));
	CHECK(to_entry(*gone.snapshot).find("uid")->front() == "bee");
}
