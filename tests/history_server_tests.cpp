// The change history and its undo against the slapd of tests/run_test_server.sh, each test in a
// sandbox OU it removes; skipped without the server.
#include "edit.hpp"
#include "server_support.hpp"
#include "session.hpp"

#include <catch2/catch_test_macros.hpp>

#include <algorithm>
#include <filesystem>
#include <format>
#include <memory>
#include <string>
#include <vector>

using namespace browser;

namespace {

// The ids of the changes recorded, newest first.
auto newest(change_log &log) -> std::vector<std::uint64_t>
{
	std::vector<std::uint64_t> ids;
	for (const auto &r : log.records()) {
		ids.insert(ids.begin(), r->id);
	}
	return ids;
}

auto values(blocking_session &s, const std::string &dn, const char *name) -> std::vector<std::string>
{
	auto e = s.read(dn);
	if (!e) {
		return { "(no entry)" };
	}
	const auto *v = e->user.find(name);
	return v != nullptr ? std::vector<std::string>(v->begin(), v->end()) : std::vector<std::string>{};
}

using strings = std::vector<std::string>;

}// namespace

TEST_CASE("undo a modify, then undo the undo; refused once changed again")
{
	auto s = blocking_session::open(admin());
	REQUIRE(s);
	sandbox box(*s, "history-modify");
	const auto dn = box.person("Ann");
	auto log = std::make_shared<change_log>(std::filesystem::path());
	s->record_in(log);
	REQUIRE(s->modify(dn,
	  { ldap::mod::replace("sn", strings{ "Changed" }), ldap::mod::add("mail", strings{ "a@x.org", "b@x.org" }) },
	  std::nullopt));
	const auto id = newest(*log).at(0);
	CHECK(log->find(id)->who == "tester");

	auto r = s->undo({ id });
	CHECK(r.undone == 1);
	CHECK(r.failures.empty());
	CHECK(values(*s, dn, "sn") == strings{ "Test" });
	CHECK(values(*s, dn, "mail").empty());
	CHECK(log->find(id)->state == change_state::undone);

	const auto back = newest(*log).at(0);
	CHECK(log->find(back)->undoes == id);
	CHECK(s->undo({ back }).undone == 1);
	CHECK(values(*s, dn, "sn") == strings{ "Changed" });
	CHECK(log->find(id)->state == change_state::done);

	auto other = blocking_session::open(admin());
	REQUIRE(other);
	REQUIRE(other->modify(dn, { ldap::mod::replace("sn", strings{ "Someone" }) }, std::nullopt));
	r = s->undo({ id });
	CHECK(r.undone == 0);
	REQUIRE(r.failures.size() == 1);
	CHECK(r.failures[0].find("sn was changed again since") != std::string::npos);
	CHECK(values(*s, dn, "sn") == strings{ "Someone" });
	CHECK(values(*s, dn, "mail").size() == 2);
}

TEST_CASE("undo a delete: the subtree, its password and its groups come back")
{
	auto s = blocking_session::open(admin());
	REQUIRE(s);
	sandbox box(*s, "history-delete");
	const auto keeper = box.person("Keeper");
	const auto unit = std::format("ou=team,{}", box.dn());
	REQUIRE(s->add(unit,
	  add_attributes(template_classes(entry_template::unit), { { .name = "ou", .values = { "team" } } })));
	const auto dn = std::format("cn=Bob,{}", unit);
	REQUIRE(s->add(dn,
	  { { .name = "objectClass", .values = { "inetOrgPerson" } },
		{ .name = "cn", .values = { "Bob" } },
		{ .name = "sn", .values = { "B" } },
		{ .name = "userPassword", .values = { "secret-bob" } },
		{ .name = "jpegPhoto", .values = { std::string("\xff\xd8\0\n", 4) } } }));
	const auto group = std::format("cn=staff,{}", box.dn());
	REQUIRE(s->add(group,
	  { { .name = "objectClass", .values = { "groupOfNames" } },
		{ .name = "cn", .values = { "staff" } },
		{ .name = "member", .values = { keeper, dn } } }));
	const auto before = s->read(dn);
	REQUIRE(before);

	auto log = std::make_shared<change_log>(std::filesystem::path());
	s->record_in(log);
	auto all = s->subtree(unit);
	REQUIRE(all);
	REQUIRE(s->remove(*all).deleted == 2);
	const auto id = newest(*log).at(0);
	const auto record = log->find(id);
	CHECK(record->state == change_state::done);
	CHECK(record->entries.size() == 2);
	REQUIRE(record->memberships.size() == 1);
	CHECK(same_dn(record->memberships[0].group, group));
	// As a server that cleans up references does.
	(void)s->modify(group, { ldap::mod::remove("member", strings{ dn }) }, std::nullopt);

	const auto r = s->undo({ id });
	CHECK(r.failures.empty());
	CHECK(r.notes.empty());
	const auto after = s->read(dn);
	REQUIRE(after);
	CHECK(*after->user.find("jpegPhoto") == *before->user.find("jpegPhoto"));
	CHECK(values(*s, group, "member").size() == 2);
	// Never its password: not in the record, nor set again.
	CHECK(to_text(*record).find("secret-bob") == std::string::npos);
	CHECK(to_text(*record).find("userPassword") == std::string::npos);
	CHECK(before->has_password);
	CHECK_FALSE(after->has_password);
	CHECK_FALSE(blocking_session::open(as(dn, "secret-bob")));
}

TEST_CASE("undo a delete: only entries that exist again rejoin their groups")
{
	auto s = blocking_session::open(admin());
	REQUIRE(s);
	sandbox box(*s, "history-rejoin");
	const auto keeper = box.person("Keeper");
	const auto unit = child_dn("ou", "team", box.dn());
	const auto unit_attributes =
	  add_attributes(template_classes(entry_template::unit), { { .name = "ou", .values = { "team" } } });
	REQUIRE(s->add(unit, unit_attributes));
	const auto ann = box.person("Ann");
	const auto bob = add_person(*s, "Bob", unit);
	const auto group = child_dn("cn", "staff", box.dn());
	REQUIRE(s->add(group,
	  { { .name = "objectClass", .values = { "groupOfNames" } },
		{ .name = "cn", .values = { "staff" } },
		{ .name = "member", .values = { keeper, ann, bob } } }));

	auto log = std::make_shared<change_log>(std::filesystem::path());
	s->record_in(log);
	REQUIRE(s->remove({ ann, bob }).deleted == 2);
	const auto id = newest(*log).at(0);
	REQUIRE(log->find(id)->memberships.size() == 2);

	// Ann is created again by someone else, Bob's parent is gone.
	auto other = blocking_session::open(admin());
	REQUIRE(other);
	REQUIRE(other->modify(group, { ldap::mod::remove("member", strings{ ann, bob }) }, std::nullopt));
	REQUIRE(other->remove({ unit }).deleted == 1);
	(void)add_person(*other, "Ann", box.dn());

	auto r = s->undo({ id });
	CHECK(r.undone == 0);
	CHECK(r.failures.size() == 1);
	REQUIRE(r.notes.size() == 1);
	CHECK(r.notes[0].find("Bob was not added back to") != std::string::npos);
	auto members = values(*s, group, "member");
	CHECK(members.size() == 2);
	CHECK(std::ranges::any_of(members, [&ann](const auto &m) { return same_dn(m, ann); }));
	CHECK(std::ranges::none_of(members, [&bob](const auto &m) { return same_dn(m, bob); }));

	REQUIRE(other->add(unit, unit_attributes));
	r = s->undo({ id });
	CHECK(r.undone == 1);
	CHECK(r.notes.empty());
	CHECK(s->read(bob));
	members = values(*s, group, "member");
	CHECK(members.size() == 3);
	CHECK(std::ranges::any_of(members, [&bob](const auto &m) { return same_dn(m, bob); }));
}

TEST_CASE("undo renames, moves and creations")
{
	auto s = blocking_session::open(admin());
	REQUIRE(s);
	sandbox box(*s, "history-rename");
	const auto dn = box.person("Cat");
	const auto unit = std::format("ou=other,{}", box.dn());
	auto log = std::make_shared<change_log>(std::filesystem::path());
	s->record_in(log);
	REQUIRE(s->add(unit,
	  add_attributes(template_classes(entry_template::unit), { { .name = "ou", .values = { "other" } } })));
	auto moved = s->rename(dn, "cn=Catherine", true, unit);
	REQUIRE(moved);
	REQUIRE(s->modify(*moved, { ldap::mod::add("mail", strings{ "c@x.org" }) }, std::nullopt));
	const auto ids = newest(*log);
	REQUIRE(ids.size() == 3);

	// The unit is not empty: its creation is not undone.
	auto r = s->undo({ ids[2] });
	REQUIRE(r.failures.size() == 1);
	CHECK(s->read(*moved));

	r = s->undo({ ids[1] });
	CHECK(r.failures.empty());
	CHECK(values(*s, dn, "cn") == strings{ "Cat" });
	CHECK_FALSE(s->read(*moved));

	// The change made at the new place, undone at the old one.
	r = s->undo({ ids[0] });
	CHECK(r.failures.empty());
	CHECK(values(*s, dn, "mail").empty());

	r = s->undo({ ids[2] });
	CHECK(r.failures.empty());
	CHECK_FALSE(s->read(unit));

	// A naming value that was there before the rename is kept.
	REQUIRE(s->modify(dn, { ldap::mod::add("cn", strings{ "Kitty" }) }, std::nullopt));
	REQUIRE(s->rename(dn, "cn=Kitty", false, ""));
	CHECK(s->undo({ newest(*log).at(0) }).failures.empty());
	auto names = values(*s, dn, "cn");
	std::ranges::sort(names);
	CHECK(names == strings{ "Cat", "Kitty" });
}

TEST_CASE("a batch undone as one; a creation changed since is kept")
{
	auto s = blocking_session::open(admin());
	REQUIRE(s);
	sandbox box(*s, "history-batch");
	auto log = std::make_shared<change_log>(std::filesystem::path());
	s->record_in(log);
	const auto dn = std::format("cn=Dan,{}", box.dn());
	const std::vector<ldif_record> import{ { .dn = dn,
											 .attributes = { { .name = "objectClass", .values = { "inetOrgPerson" } },
											   { .name = "cn", .values = { "Dan" } },
											   { .name = "sn", .values = { "D" } } } },
		{ .dn = dn,
		  .change = ldif_change::modify,
		  .modifications = { { .operation = ldif_operation::replace, .attribute = "sn", .values = { "E" } } } } };
	REQUIRE(s->apply_together(import));
	auto ids = newest(*log);
	REQUIRE(ids.size() == 2);
	CHECK(log->find(ids[0])->group == log->find(ids[1])->group);
	const auto r = s->undo(ids);
	CHECK(r.undone == 2);
	CHECK_FALSE(s->read(dn));

	REQUIRE(s->apply_together({ import[0] }));
	const auto created = newest(*log).at(0);
	REQUIRE(s->modify(dn, { ldap::mod::add("title", strings{ "Boss" }) }, std::nullopt));
	const auto kept = s->undo({ created });
	REQUIRE(kept.failures.size() == 1);
	CHECK(kept.failures[0].find("title") != std::string::npos);
	CHECK(s->read(dn));
}

TEST_CASE("nothing recorded for what failed, nor any password set")
{
	auto s = blocking_session::open(admin());
	REQUIRE(s);
	sandbox box(*s, "history-secret");
	const auto dn = box.person("Eve");
	auto log = std::make_shared<change_log>(std::filesystem::path());
	s->record_in(log);
	CHECK_FALSE(s->modify(dn, { ldap::mod::remove("mail", strings{ "none@x.org" }) }, std::nullopt));
	CHECK(s->remove({ std::format("cn=Nobody,{}", box.dn()) }).failure);
	CHECK(log->records().empty());
	REQUIRE(s->set_password(dn, "very-secret-1"));
	REQUIRE(s->modify(dn, { ldap::mod::replace("userPassword", strings{ "very-secret-2" }) }, std::nullopt));
	REQUIRE(log->records().size() == 2);
	for (const auto &r : log->records()) {
		CHECK(r->kind == write_kind::password);
		CHECK_FALSE(r->blocked.empty());
		CHECK(to_text(*r).find("secret") == std::string::npos);
		CHECK(r->values.size() <= 1);
	}
}
