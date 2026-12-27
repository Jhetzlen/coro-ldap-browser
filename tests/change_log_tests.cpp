#include "change_log.hpp"

#include "jhetz/ldap/operations.hpp"

#include <catch2/catch_test_macros.hpp>

#include <algorithm>
#include <filesystem>
#include <format>
#include <fstream>
#include <random>
#include <string>
#include <vector>

using namespace browser;

namespace {

using strings = std::vector<std::string>;

auto entry_with(std::string_view name, std::initializer_list<std::string_view> values) -> ldap::entry
{
	ldap::entry e;
	e.dn = "cn=x,dc=example,dc=org";
	if (values.size() > 0) {
		e.attributes.emplace_back(ldap::attribute_description::unchecked(name), values);
	}
	return e;
}

class folder
{
  public:
	folder() : path_(std::filesystem::temp_directory_path() / std::format("change-log-{:08x}", std::random_device{}())) {}
	folder(const folder &) = delete;
	auto operator=(const folder &) -> folder & = delete;
	~folder()
	{
		std::error_code ec;
		std::filesystem::remove_all(path_, ec);
	}
	[[nodiscard]] auto path() const -> const std::filesystem::path & { return path_; }

  private:
	std::filesystem::path path_;
};

}// namespace

TEST_CASE("deltas_of: what a modify takes and gives")
{
	const auto before = entry_with("mail", { "A@x.org", "b@x.org" });
	SECTION("add and delete values, as the server spells them")
	{
		const std::vector<ldap::modify_change> c{ ldap::mod::remove("mail", strings{ "a@x.org" }),
			ldap::mod::add("mail", strings{ "c@x.org" }) };
		CHECK_FALSE(needs_before(c));
		const auto d = deltas_of(c, &before);
		REQUIRE(d);
		CHECK(*d == std::vector<value_delta>{ { .attribute = "mail", .removed = { "A@x.org" }, .added = { "c@x.org" } } });
	}
	SECTION("a replace needs what was there")
	{
		const std::vector<ldap::modify_change> c{ ldap::mod::replace("mail", strings{ "b@x.org", "d@x.org" }) };
		CHECK(needs_before(c));
		CHECK_FALSE(deltas_of(c, nullptr));
		const auto d = deltas_of(c, &before);
		REQUIRE(d);
		CHECK((*d)[0].removed == strings{ "A@x.org" });
		CHECK((*d)[0].added == strings{ "d@x.org" });
	}
	SECTION("a whole attribute deleted, then set in one request")
	{
		const std::vector<ldap::modify_change> c{ ldap::mod::remove("mail", strings{}),
			ldap::mod::add("mail", strings{ "b@x.org" }) };
		const auto d = deltas_of(c, &before);
		REQUIRE(d);
		CHECK((*d)[0].removed == strings{ "A@x.org" });
		CHECK((*d)[0].added.empty());
	}
	SECTION("passwords never")
	{
		const std::vector<ldap::modify_change> c{ ldap::mod::replace("userPassword", strings{ "hunter2" }) };
		CHECK_FALSE(needs_before(c));
		CHECK_FALSE(deltas_of(c, &before));
	}
	SECTION("nothing changed")
	{
		const std::vector<ldap::modify_change> c{ ldap::mod::replace("mail", strings{ "b@x.org", "A@x.org" }) };
		REQUIRE(deltas_of(c, &before));
		CHECK(deltas_of(c, &before)->empty());
	}
}

TEST_CASE("undo_changes: only what the change did, and only if it is still there")
{
	const std::vector<value_delta> d{ { .attribute = "mail", .removed = { "old" }, .added = { "new" } } };
	SECTION("alone in the attribute: a replace")
	{
		const auto c = undo_changes(d, entry_with("mail", { "new" }));
		REQUIRE(c);
		REQUIRE(c->size() == 1);
		CHECK((*c)[0] == ldap::mod::replace("mail", strings{ "old" }));
	}
	SECTION("later values stay")
	{
		const auto c = undo_changes(d, entry_with("mail", { "new", "later" }));
		REQUIRE(c);
		REQUIRE(c->size() == 2);
		CHECK((*c)[0] == ldap::mod::remove("mail", strings{ "new" }));
		CHECK((*c)[1] == ldap::mod::add("mail", strings{ "old" }));
	}
	SECTION("changed again: refused, naming it")
	{
		const auto c = undo_changes(d, entry_with("mail", { "later" }));
		REQUIRE_FALSE(c);
		CHECK(c.error() == "mail was changed again since");
	}
	SECTION("as before already")
	{
		const auto c = undo_changes(d, entry_with("mail", { "old" }));
		REQUIRE(c);
		CHECK(c->empty());
	}
	SECTION("a new attribute goes, a deleted one comes back")
	{
		const auto added = undo_changes(
		  std::vector<value_delta>{ { .attribute = "mail", .added = { "new" } } }, entry_with("mail", { "new" }));
		REQUIRE(added);
		CHECK((*added)[0] == ldap::mod::remove("mail", strings{}));
		const auto gone =
		  undo_changes(std::vector<value_delta>{ { .attribute = "mail", .removed = { "old" } } }, entry_with("mail", {}));
		REQUIRE(gone);
		CHECK((*gone)[0] == ldap::mod::replace("mail", strings{ "old" }));
	}
	SECTION("only the case changed")
	{
		const std::vector<value_delta> respelled{ { .attribute = "sn", .removed = { "doe" }, .added = { "Doe" } } };
		const auto c = undo_changes(respelled, entry_with("sn", { "Doe" }));
		REQUIRE(c);
		REQUIRE(c->size() == 1);
		CHECK((*c)[0] == ldap::mod::replace("sn", strings{ "doe" }));
		const auto already = undo_changes(respelled, entry_with("sn", { "doe" }));
		REQUIRE(already);
		CHECK(already->empty());
	}
}

TEST_CASE("the log's text: any bytes, both ways, a cut end left out")
{
	const std::string bytes("\0\n \xff" "end\n", 8);
	const change_record r{ .id = 7,
		.time = 1700000000,
		.who = "cn=é",
		.kind = write_kind::remove,
		.state = change_state::started,
		.dn = "cn=a\nb",
		.group = 3,
		.label = "Bulk edit",
		.undoes = 2,
		.blocked = "why",
		.values = { { .attribute = "a", .removed = { "" }, .added = { bytes, "x" } } },
		.new_dn = "cn=c",
		.keep_new_rdn = true,
		.note = "note",
		.entries = { { .dn = "cn=e", .attributes = { { .name = "jpegPhoto", .values = { bytes } } } } },
		.memberships = { { .group = "cn=g", .attribute = "member", .value = "cn=e" } } };
	const auto text = to_text(r);
	const auto read = parse_changes(text + to_text(7, change_state::undone) + text.substr(0, text.size() - 5));
	REQUIRE(read.size() == 1);
	CHECK(read[0].state == change_state::undone);
	CHECK(to_text(change_record{ read[0] }).size() == to_text(r).size() - 1);// "undone", not "started"
	CHECK(read[0].values == r.values);
	CHECK(read[0].entries == r.entries);
	CHECK(read[0].memberships.at(0).value == "cn=e");
	CHECK(read[0].dn == r.dn);
	CHECK(read[0].keep_new_rdn);
	CHECK(read[0].undoes == 2);
}

TEST_CASE("change_log outlives the app, private, and follows renames")
{
	const folder dir;
	const auto file = change_log_file(dir.path() / "history", "LDAP.example.org:3389");
	CHECK(file == change_log_file(dir.path() / "history", "ldap.example.org:3389"));
	CHECK(file != change_log_file(dir.path() / "history", "ldap.example.org_3389"));
	std::uint64_t first = 0;
	{
		change_log log(file);
		int calls = 0;
		log.listen([&calls] { ++calls; });
		first = log.add({ .dn = "cn=a,ou=x", .values = { { .attribute = "mail", .added = { "m" } } } });
		log.add({ .kind = write_kind::rename, .dn = "ou=x", .new_dn = "ou=y" });
		const auto dropped = log.add({ .kind = write_kind::remove, .dn = "cn=b" });
		log.set_state(dropped, change_state::dropped);
		log.set_state(first, change_state::undone);
		CHECK(calls == 5);
		CHECK(log.problem().empty());
	}
#ifndef _WIN32
	CHECK((std::filesystem::status(file).permissions() & std::filesystem::perms::all)
		  == (std::filesystem::perms::owner_read | std::filesystem::perms::owner_write));
#endif
	change_log again(file);
	REQUIRE(again.records().size() == 2);
	CHECK(again.find(first)->state == change_state::undone);
	CHECK(again.current_dn("cn=a,ou=x", first) == "cn=a,ou=y");
	CHECK(again.current_dn("cn=a,ou=z", first) == "cn=a,ou=z");
	CHECK(again.next_id() > again.records().back()->id);
	again.clear();
	CHECK_FALSE(std::filesystem::exists(file));
	CHECK(again.records().empty());
}

TEST_CASE("change titles and lines; no password shown")
{
	const change_record gone{ .kind = write_kind::remove,
		.dn = "cn=a",
		.entries = { { .dn = "cn=a",
		  .attributes = { { .name = "cn", .values = { "a" } }, { .name = "userPassword", .values = { "{SSHA}x" } } } } } };
	CHECK(change_title(gone) == "Deleted");
	const auto lines = change_lines(gone);
	REQUIRE(lines.size() == 2);
	CHECK(lines[1].text.find("SSHA") == std::string::npos);
	CHECK(change_title({ .kind = write_kind::rename, .dn = "cn=a,ou=x", .new_dn = "cn=b,ou=x" }) == "Renamed to cn=b");
	CHECK(change_title({ .kind = write_kind::rename, .dn = "cn=a,ou=x", .new_dn = "cn=a,ou=y" }) == "Moved to ou=y");
	CHECK(change_title({ .values = { { .attribute = "mail" }, { .attribute = "sn" } } }) == "Changed mail, sn");
}
