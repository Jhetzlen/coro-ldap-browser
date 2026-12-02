#include "recycle_bin.hpp"

#include "jhetz/ldap/ad/controls.hpp"
#include "jhetz/ldap/dn.hpp"

#include <catch2/catch_test_macros.hpp>

#include <chrono>
#include <deque>
#include <string>
#include <variant>
#include <vector>

using namespace browser;

namespace {

auto entry(std::string_view dn, std::initializer_list<std::pair<std::string_view, std::vector<std::string_view>>> attrs)
  -> ldap::entry
{
	ldap::entry e;
	e.dn = dn;
	for (const auto &[name, values] : attrs) {
		auto &a = e.attributes.emplace_back();
		a.type = ldap::attribute_description::unchecked(name);
		for (const auto v : values) {
			a.values.emplace_back(v);
		}
	}
	return e;
}

constexpr std::string_view jane_dn =
  "CN=Jane Doe\\0ADEL:4b5c3a1e-1f2d-4c3b-9a8e-7d6c5b4a3f2e,CN=Deleted Objects,DC=corp,DC=example";

auto jane() -> ldap::entry
{
	return entry(jane_dn,
	  { { "objectClass", { "top", "person", "organizationalPerson", "user" } },
		{ "lastKnownParent", { "OU=Staff,DC=corp,DC=example" } },
		{ "whenChanged", { "20261201103000.0Z" } },
		{ "isRecycled", { "FALSE" } } });
}

auto object(std::string name, std::string parent, std::string object_class, std::chrono::sys_seconds at)
  -> deleted_object
{
	return { .dn = "CN=" + name + "\\0ADEL:x,CN=Deleted Objects,DC=corp,DC=example",
		.rdn_type = "CN",
		.name = std::move(name),
		.last_known_parent = std::move(parent),
		.object_class = std::move(object_class),
		.deleted_at = at };
}

}// namespace

TEST_CASE("A deleted object's name drops AD's delete mangling", "[recycle]")
{
	CHECK(deleted_name("Jane Doe\nDEL:4b5c3a1e-1f2d-4c3b-9a8e-7d6c5b4a3f2e") == "Jane Doe");
	CHECK(deleted_name("Jane Doe") == "Jane Doe");
	CHECK(deleted_name("\nDEL:4b5c") == "");
}

TEST_CASE("A DN under a deleted object is recognised", "[recycle]")
{
	CHECK(is_deleted_dn(jane_dn));
	CHECK(is_deleted_dn("OU=Staff\\0ADEL:1234,CN=Deleted Objects,DC=corp,DC=example"));
	CHECK_FALSE(is_deleted_dn("OU=Staff,DC=corp,DC=example"));
	CHECK_FALSE(is_deleted_dn("CN=Deleted Objects,DC=corp,DC=example"));
	CHECK_FALSE(is_deleted_dn("not a dn"));
}

TEST_CASE("A deleted object is read from its tombstone's attributes", "[recycle]")
{
	const auto o = read_deleted_object(jane());
	REQUIRE(o);
	CHECK(o->dn == jane_dn);
	CHECK(o->rdn_type == "CN");
	CHECK(o->name == "Jane Doe");
	CHECK(o->last_known_parent == "OU=Staff,DC=corp,DC=example");
	CHECK(o->object_class == "user");
	CHECK(o->kind == entry_kind::person);
	CHECK_FALSE(o->recycled);
	REQUIRE(o->deleted_at);
	using namespace std::chrono;
	CHECK(*o->deleted_at == sys_days{ year{ 2026 } / 12 / 1 } + hours{ 10 } + minutes{ 30 });

	SECTION("msDS-LastKnownRDN, kept by the Recycle Bin, is its name")
	{
		auto e = jane();
		auto &a = e.attributes.emplace_back();
		a.type = ldap::attribute_description::unchecked("msDS-LastKnownRDN");
		a.values.emplace_back("Jane Doe-Smith");
		const auto renamed = read_deleted_object(e);
		REQUIRE(renamed);
		CHECK(renamed->name == "Jane Doe-Smith");
	}
	SECTION("isRecycled")
	{
		auto e = entry(jane_dn, { { "objectClass", { "top", "group" } }, { "isRecycled", { "TRUE" } } });
		const auto recycled = read_deleted_object(e);
		REQUIRE(recycled);
		CHECK(recycled->recycled);
		CHECK(recycled->kind == entry_kind::group);
		CHECK_FALSE(recycled->deleted_at);
	}
	SECTION("the container itself is not a deleted object")
	{
		CHECK_FALSE(read_deleted_object(entry("CN=Deleted Objects,DC=corp,DC=example", {})));
		CHECK_FALSE(read_deleted_object(entry("not a dn", {})));
	}
}

TEST_CASE("The Deleted Objects container comes from wellKnownObjects", "[recycle]")
{
	const std::vector<std::string> values{
		"B:32:A9D1CA15768811D1ADED00C04FD8D5CD:CN=Users,DC=corp,DC=example",
		"B:32:18E2EA80684F11D2B9AA00C04F79F805:CN=Deleted Objects,DC=corp,DC=example",
	};
	CHECK(deleted_objects_container(values, "DC=corp,DC=example") == "CN=Deleted Objects,DC=corp,DC=example");
	CHECK(deleted_objects_container(
			{ "B:32:18e2ea80684f11d2b9aa00c04f79f805:CN=Trash,DC=corp,DC=example" }, "DC=corp,DC=example")
		  == "CN=Trash,DC=corp,DC=example");
	CHECK(deleted_objects_container({ values[0], "B:32:18E2EA80" }, "DC=corp,DC=example")
		  == "CN=Deleted Objects,DC=corp,DC=example");
}

TEST_CASE("The Recycle Bin feature is found in msDS-EnabledFeature", "[recycle]")
{
	CHECK(
	  recycle_bin_enabled({ "CN=Recycle Bin Feature,CN=Optional Features,CN=Directory Service,CN=Windows "
							"NT,CN=Services,CN=Configuration,DC=corp,DC=example" }));
	CHECK(recycle_bin_enabled({ "cn=recycle bin feature,CN=Optional Features,CN=Configuration,DC=corp,DC=example" }));
	CHECK_FALSE(recycle_bin_enabled({}));
	CHECK_FALSE(
	  recycle_bin_enabled({ "CN=Privileged Access Management Feature,CN=Optional "
							"Features,CN=Configuration,DC=corp,DC=example" }));
}

TEST_CASE("The restored DN is the old RDN below the parent chosen", "[recycle]")
{
	const auto o = read_deleted_object(jane());
	REQUIRE(o);
	CHECK(restore_dn(*o, o->last_known_parent) == "CN=Jane Doe,OU=Staff,DC=corp,DC=example");
	CHECK(restore_dn(*o, "OU=Alumni,DC=corp,DC=example") == "CN=Jane Doe,OU=Alumni,DC=corp,DC=example");

	auto comma = *o;
	comma.name = "Doe, Jane";
	CHECK(restore_dn(comma, "OU=Staff,DC=corp,DC=example") == "CN=Doe\\, Jane,OU=Staff,DC=corp,DC=example");

	auto unit = *o;
	unit.rdn_type = "OU";
	unit.name = "Staff";
	CHECK(restore_dn(unit, "DC=corp,DC=example") == "OU=Staff,DC=corp,DC=example");

	CHECK_FALSE(restore_dn(*o, "not a dn"));
	auto nameless = *o;
	nameless.name.clear();
	CHECK_FALSE(restore_dn(nameless, "OU=Staff,DC=corp,DC=example"));
}

TEST_CASE("The undelete removes isDeleted and sets the new DN, Show Deleted on", "[recycle]")
{
	const auto request = undelete_request(jane_dn, "CN=Jane Doe,OU=Staff,DC=corp,DC=example");
	REQUIRE(request);
	CHECK(request->object == *ldap::dn::parse(jane_dn));
	REQUIRE(request->changes.size() == 2);
	CHECK(request->changes[0].operation == ldap::modify_operation::delete_);
	CHECK(request->changes[0].modification.type == "isDeleted");
	CHECK(request->changes[0].modification.values.empty());
	CHECK(request->changes[1].operation == ldap::modify_operation::replace);
	CHECK(request->changes[1].modification.type == "distinguishedName");
	REQUIRE(request->changes[1].modification.values.size() == 1);
	CHECK(request->changes[1].modification.values[0] == "CN=Jane Doe,OU=Staff,DC=corp,DC=example");
	REQUIRE(request->controls.size() == 1);
	const auto *c = std::get_if<ldap::control>(&request->controls[0]);
	REQUIRE(c);
	CHECK(c->type == ldap::ad::show_deleted_oid);
	CHECK(c->criticality);

	// The deleted DN keeps its mangled RDN through the round trip.
	CHECK(is_deleted_dn(request->object.to_string()));

	CHECK_FALSE(undelete_request("not a dn", "CN=Jane Doe,OU=Staff,DC=corp,DC=example"));
	CHECK_FALSE(undelete_request(jane_dn, ""));
	CHECK_FALSE(undelete_request(jane_dn, "not a dn"));
}

TEST_CASE("The deleted objects are filtered and newest first", "[recycle]")
{
	using namespace std::chrono;
	const sys_seconds day{ sys_days{ year{ 2026 } / 11 / 30 } };
	const std::vector<deleted_object> all{
		object("Jane Doe", "OU=Staff,DC=corp,DC=example", "user", day),
		object("Admins", "OU=Groups,DC=corp,DC=example", "group", day + hours{ 2 }),
		object("John Roe", "OU=Staff,DC=corp,DC=example", "user", day + hours{ 1 }),
	};
	auto names = [](const std::vector<const deleted_object *> &shown) {
		std::vector<std::string> out;
		for (const auto *o : shown) {
			out.push_back(o->name);
		}
		return out;
	};
	CHECK(names(filter_deleted(all, "")) == std::vector<std::string>{ "Admins", "John Roe", "Jane Doe" });
	CHECK(names(filter_deleted(all, "staff")) == std::vector<std::string>{ "John Roe", "Jane Doe" });
	CHECK(names(filter_deleted(all, "GROUP")) == std::vector<std::string>{ "Admins" });
	CHECK(names(filter_deleted(all, "jane")) == std::vector<std::string>{ "Jane Doe" });
	CHECK(filter_deleted(all, "nobody").empty());
}

TEST_CASE("The live feed's delete of the original DN is found", "[recycle]")
{
	std::deque<live_event> events;
	events.push_back({ .kind = change_kind::modified, .dn = "CN=Admins,OU=Groups,DC=corp,DC=example", .serial = 3 });
	events.push_back({ .kind = change_kind::deleted, .dn = "cn=jane doe,ou=staff,dc=corp,dc=example", .serial = 2 });
	events.push_back({ .kind = change_kind::added, .dn = "CN=Jane Doe,OU=Staff,DC=corp,DC=example", .serial = 1 });
	const auto *found = find_deletion(events, "CN=Jane Doe,OU=Staff,DC=corp,DC=example");
	REQUIRE(found);
	CHECK(found->serial == 2);
	CHECK(find_deletion(events, "CN=John Roe,OU=Staff,DC=corp,DC=example") == nullptr);
}
