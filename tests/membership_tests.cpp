#include "membership.hpp"

#include <catch2/catch_test_macros.hpp>

#include <algorithm>
#include <string>
#include <vector>

using namespace browser;

namespace {

const std::string alice = "uid=alice,ou=people,dc=example,dc=org";
const std::string bob = "uid=bob,ou=people,dc=example,dc=org";

auto names_group(std::string dn, std::vector<std::string> members) -> group_state
{
	return { .dn = std::move(dn), .title = "Admins", .classes = { "top", "groupOfNames" }, .members = std::move(members) };
}

auto alice_subject() -> member_subject { return { .dn = alice, .title = "Alice", .uids = { "alice" } }; }

auto strings(const ldap::string_list &l) -> std::vector<std::string> { return { l.begin(), l.end() }; }

auto plain(const ldap::error &e) -> std::string { return std::string(e.message()); }

auto has_note(const membership_plan &p, note_kind kind, std::string_view text) -> bool
{
	return std::ranges::any_of(
	  p.notes, [&](const membership_note &n) { return n.kind == kind && n.text.find(text) != std::string::npos; });
}

}// namespace

TEST_CASE("a group class says which attribute lists its members")
{
	CHECK(member_style_of(std::vector<std::string>{ "top", "group" }) == member_style::member);
	CHECK(member_style_of(std::vector<std::string>{ "groupofnames" }) == member_style::member);
	CHECK(member_style_of(std::vector<std::string>{ "groupOfUniqueNames" }) == member_style::unique_member);
	CHECK(member_style_of(std::vector<std::string>{ "posixGroup" }) == member_style::member_uid);
	// RFC 2307bis: a posixGroup that is a groupOfNames too lists DNs.
	CHECK(member_style_of(std::vector<std::string>{ "posixGroup", "groupOfNames" }) == member_style::member);
	CHECK(member_style_of(std::vector<std::string>{ "person" }) == member_style::none);
	CHECK(member_attribute(member_style::unique_member) == "uniqueMember");
	CHECK(member_attribute(member_style::none).empty());
}

TEST_CASE("the group picker narrows the quick filter to group classes")
{
	CHECK(picker_filter("(cn=*adm*)", false) == "(cn=*adm*)");
	CHECK(picker_filter("(cn=*adm*)", true) == "(&" + group_class_filter() + "(cn=*adm*))");
	CHECK(picker_filter("", true) == group_class_filter());
	CHECK(picker_filter("(objectClass=*)", true) == group_class_filter());
	CHECK(picker_filter("", false) == "(objectClass=*)");
	CHECK(group_class_filter().find("(objectClass=posixGroup)") != std::string::npos);

	CHECK_FALSE(picker_ready(""));
	CHECK_FALSE(picker_ready("  a "));
	CHECK(picker_ready("ad"));
	CHECK(picker_ready("é\xc3\xa9"));// two code points
	CHECK_FALSE(picker_ready("\xc3\xa9"));// one, two bytes
	CHECK(picker_ready("(cn=x)"));
}

TEST_CASE("adding an entry to groups of each class: one modify per group")
{
	const std::vector<group_state> groups{
		names_group("cn=admins,ou=groups,dc=example,dc=org", { bob }),
		{ .dn = "cn=staff,ou=groups,dc=example,dc=org", .title = "Staff", .classes = { "groupOfUniqueNames" } },
		{ .dn = "cn=unix,ou=groups,dc=example,dc=org", .title = "Unix", .classes = { "posixGroup" }, .member_uids = { "bob" } },
	};
	const std::vector<member_subject> subjects{ alice_subject() };
	const auto plan = plan_membership(membership_op::add, membership_side::entry, groups, subjects);
	REQUIRE(plan.changes.size() == 3);
	CHECK(plan.notes.empty());
	CHECK_FALSE(plan.warns());

	const auto first = to_modify(plan.changes[0], plan.op);
	REQUIRE(first.size() == 1);
	CHECK(first[0].operation == ldap::modify_operation::add);
	CHECK(first[0].modification.type == "member");
	CHECK(strings(first[0].modification.values) == std::vector<std::string>{ alice });

	const auto second = to_modify(plan.changes[1], plan.op);
	REQUIRE(second.size() == 1);
	CHECK(second[0].modification.type == "uniqueMember");
	CHECK(strings(second[0].modification.values) == std::vector<std::string>{ alice });

	const auto third = to_modify(plan.changes[2], plan.op);
	REQUIRE(third.size() == 1);
	CHECK(third[0].modification.type == "memberUid");
	CHECK(third[0].modification.values == ldap::string_list{ "alice" });

	CHECK(describe_change(plan.changes[2], plan.op) == "add memberUid: alice");
	CHECK(plan_headline(plan, "Alice") == "Add Alice to 3 groups");
}

TEST_CASE("already a member, no uid, itself: skipped with a note")
{
	const std::vector<group_state> groups{
		// The same DN, written differently.
		names_group("cn=admins,ou=groups,dc=example,dc=org", { "UID=Alice,ou=People,dc=example,dc=org" }),
		{ .dn = "cn=unix,ou=groups,dc=example,dc=org", .title = "Unix", .classes = { "posixGroup" } },
		{ .dn = "cn=staff,ou=groups,dc=example,dc=org",
		  .title = "Staff",
		  .classes = { "groupOfUniqueNames" },
		  .unique_members = { alice + "#'0101'B" } },
	};
	const std::vector<member_subject> subjects{ { .dn = alice, .title = "Alice" } };// no uid
	const auto plan = plan_membership(membership_op::add, membership_side::entry, groups, subjects);
	CHECK(plan.changes.empty());
	CHECK(plan.notes.size() == 3);
	CHECK(has_note(plan, note_kind::skipped, "already a member"));
	CHECK(has_note(plan, note_kind::skipped, "has no uid"));
	CHECK(plan_headline(plan, "Alice") == "Nothing to change");

	const std::vector<group_state> self{ names_group("cn=admins,ou=groups,dc=example,dc=org", { bob }) };
	const std::vector<member_subject> group_itself{ { .dn = "cn=Admins,ou=groups,dc=example,dc=org" } };
	const auto loop = plan_membership(membership_op::add, membership_side::group, self, group_itself);
	CHECK(loop.changes.empty());
	CHECK(has_note(loop, note_kind::skipped, "itself"));
}

TEST_CASE("adding members to one group: one modify with every value")
{
	const std::vector<group_state> groups{ names_group("cn=admins,ou=groups,dc=example,dc=org", { bob }) };
	const std::vector<member_subject> subjects{
		alice_subject(),
		{ .dn = "uid=carol,ou=people,dc=example,dc=org", .title = "Carol" },
		{ .dn = bob, .title = "Bob" },
	};
	const auto plan = plan_membership(membership_op::add, membership_side::group, groups, subjects);
	REQUIRE(plan.changes.size() == 1);
	const auto mods = to_modify(plan.changes[0], plan.op);
	REQUIRE(mods.size() == 1);
	CHECK(strings(mods[0].modification.values) == std::vector<std::string>{ alice, "uid=carol,ou=people,dc=example,dc=org" });
	CHECK(plan.changes[0].subjects == std::vector<std::string>{ "Alice", "Carol" });
	CHECK(has_note(plan, note_kind::skipped, "already a member"));
	CHECK(plan_headline(plan, "Admins") == "Add 2 members to Admins");
}

TEST_CASE("removing takes the values as stored, wherever they are")
{
	const std::vector<group_state> groups{
		{ .dn = "cn=staff,ou=groups,dc=example,dc=org",
		  .title = "Staff",
		  .classes = { "groupOfUniqueNames" },
		  .unique_members = { alice + "#'0101'B", bob } },
		// RFC 2307bis, listed by both DN and uid.
		{ .dn = "cn=unix,ou=groups,dc=example,dc=org",
		  .title = "Unix",
		  .classes = { "posixGroup", "groupOfNames" },
		  .members = { alice, bob },
		  .member_uids = { "alice" } },
	};
	const std::vector<member_subject> subjects{ alice_subject() };
	const auto plan = plan_membership(membership_op::remove, membership_side::entry, groups, subjects);
	REQUIRE(plan.changes.size() == 2);
	CHECK_FALSE(plan.warns());
	const auto staff = to_modify(plan.changes[0], plan.op);
	REQUIRE(staff.size() == 1);
	CHECK(staff[0].operation == ldap::modify_operation::delete_);
	CHECK(strings(staff[0].modification.values) == std::vector<std::string>{ alice + "#'0101'B" });
	const auto unix_group = to_modify(plan.changes[1], plan.op);
	REQUIRE(unix_group.size() == 2);
	CHECK(unix_group[0].modification.type == "member");
	CHECK(unix_group[1].modification.type == "memberUid");
	CHECK(unix_group[1].modification.values == ldap::string_list{ "alice" });
	CHECK(plan_headline(plan, "Alice") == "Remove Alice from 2 groups");

	// Not a direct member: nothing sent.
	const std::vector<group_state> other{ names_group("cn=admins,ou=groups,dc=example,dc=org", { bob }) };
	const auto none = plan_membership(membership_op::remove, membership_side::entry, other, subjects);
	CHECK(none.changes.empty());
	CHECK(has_note(none, note_kind::skipped, "not a direct member"));

	// A memberUid naming no entry, removed by its value.
	const std::vector<group_state> posix{
		{ .dn = "cn=unix,ou=groups,dc=example,dc=org", .classes = { "posixGroup" }, .member_uids = { "ghost", "bob" } }
	};
	const std::vector<member_subject> ghost{ { .title = "ghost", .uids = { "ghost" } } };
	const auto gone = plan_membership(membership_op::remove, membership_side::group, posix, ghost);
	REQUIRE(gone.changes.size() == 1);
	CHECK(describe_change(gone.changes[0], gone.op) == "remove memberUid: ghost");
}

TEST_CASE("the last member of a groupOfNames: a warning before sending")
{
	const std::vector<group_state> groups{ names_group("cn=admins,ou=groups,dc=example,dc=org", { alice }) };
	const std::vector<member_subject> subjects{ alice_subject() };
	const auto plan = plan_membership(membership_op::remove, membership_side::entry, groups, subjects);
	REQUIRE(plan.changes.size() == 1);
	CHECK(plan.changes[0].empties_required);
	CHECK(plan.warns());
	CHECK(has_note(plan, note_kind::warning, "last member"));

	// Active Directory's group and a posixGroup may be empty.
	const std::vector<group_state> ad{
		{ .dn = "CN=Admins,CN=Users,DC=corp,DC=example", .classes = { "top", "group" }, .members = { alice } },
		{ .dn = "cn=unix,ou=groups,dc=example,dc=org", .classes = { "posixGroup" }, .member_uids = { "alice" } },
	};
	const auto fine = plan_membership(membership_op::remove, membership_side::entry, ad, subjects);
	CHECK(fine.changes.size() == 2);
	CHECK_FALSE(fine.warns());
}

TEST_CASE("an Active Directory primary group is not changed through member")
{
	const std::vector<group_state> groups{ { .dn = "CN=Domain Users,CN=Users,DC=corp,DC=example",
	  .title = "Domain Users",
	  .classes = { "top", "group" },
	  .primary_token = "513" } };
	const std::vector<member_subject> subjects{ { .dn = "CN=Alice,CN=Users,DC=corp,DC=example",
	  .title = "Alice",
	  .primary_group_id = "513" } };
	const auto add = plan_membership(membership_op::add, membership_side::entry, groups, subjects);
	CHECK(add.changes.empty());
	CHECK(has_note(add, note_kind::skipped, "primary group"));
	const auto remove = plan_membership(membership_op::remove, membership_side::entry, groups, subjects);
	CHECK(remove.changes.empty());
	CHECK(has_note(remove, note_kind::blocked, "primaryGroupID"));

	// Another primary group: an ordinary member value.
	const std::vector<member_subject> other{ { .dn = "CN=Bob,CN=Users,DC=corp,DC=example", .primary_group_id = "1105" } };
	CHECK(plan_membership(membership_op::add, membership_side::entry, groups, other).changes.size() == 1);
}

TEST_CASE("a group not read, or of no group class, is not sent")
{
	const std::vector<group_state> groups{
		{ .dn = "cn=gone,ou=groups,dc=example,dc=org", .found = false },
		{ .dn = "cn=unit,dc=example,dc=org", .classes = { "organizationalUnit" } },
	};
	const std::vector<member_subject> subjects{ alice_subject() };
	const auto plan = plan_membership(membership_op::add, membership_side::entry, groups, subjects);
	CHECK(plan.changes.empty());
	CHECK(plan.notes.size() == 2);
	CHECK(has_note(plan, note_kind::blocked, "not found"));
	CHECK(has_note(plan, note_kind::blocked, "no member attribute"));
}

TEST_CASE("the result: done, notes for already / no longer a member, failures in words")
{
	const std::vector<group_state> groups{
		names_group("cn=a,dc=example,dc=org", { bob }),
		names_group("cn=b,dc=example,dc=org", { bob }),
		names_group("cn=c,dc=example,dc=org", { bob }),
		{ .dn = "cn=d,dc=example,dc=org", .found = false },
	};
	const std::vector<member_subject> subjects{ alice_subject() };
	const auto plan = plan_membership(membership_op::add, membership_side::entry, groups, subjects);
	REQUIRE(plan.changes.size() == 3);
	const std::vector<membership_outcome> outcomes{
		{ .group = "cn=a,dc=example,dc=org" },
		{ .group = "cn=b,dc=example,dc=org", .error = ldap::fail(ldap::errc::attribute_or_value_exists, "modify").error() },
		{ .group = "cn=c,dc=example,dc=org", .error = ldap::fail(ldap::errc::insufficient_access_rights, "modify").error() },
	};
	const auto s = summarize(plan, outcomes, &plain);
	CHECK(s.done == 1);
	CHECK(s.failed == 1);
	CHECK(s.headline == "Added to 1 group · 1 failed · 2 notes");
	REQUIRE(s.lines.size() == 4);
	CHECK(s.lines[0].kind == line_kind::done);
	CHECK(s.lines[1].kind == line_kind::note);
	CHECK(s.lines[1].text.find("already a member") != std::string::npos);
	CHECK(s.lines[2].kind == line_kind::failed);
	CHECK(s.lines[2].text.find("insufficient access rights") != std::string::npos);
	CHECK(s.lines[3].kind == line_kind::failed);// the group not read

	// Removing the last member, refused.
	const std::vector<group_state> last{ names_group("cn=a,dc=example,dc=org", { alice }) };
	const auto removal = plan_membership(membership_op::remove, membership_side::group, last, subjects);
	const std::vector<membership_outcome> refused{
		{ .group = "cn=a,dc=example,dc=org", .error = ldap::fail(ldap::errc::object_class_violation, "modify").error() },
	};
	const auto r = summarize(removal, refused, &plain);
	CHECK(r.headline == "Nothing changed · 1 failed");
	REQUIRE(r.lines.size() == 1);// the warning was shown before
	CHECK(r.lines[0].text.find("at least one member") != std::string::npos);

	const std::vector<membership_outcome> gone{
		{ .group = "cn=a,dc=example,dc=org", .error = ldap::fail(ldap::errc::no_such_attribute, "modify").error() },
	};
	const auto g = summarize(removal, gone, &plain);
	CHECK(g.failed == 0);
	CHECK(g.headline == "Nothing changed · 1 note");

	const std::vector<membership_outcome> ok{ { .group = "cn=a,dc=example,dc=org" } };
	CHECK(summarize(removal, ok, &plain).headline == "Removed 1 member");
}
