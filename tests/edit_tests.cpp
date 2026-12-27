#include "edit.hpp"

#include "jhetz/ldap/operations.hpp"

#include <catch2/catch_test_macros.hpp>

#include <algorithm>
#include <memory>
#include <string>
#include <vector>

using namespace browser;

namespace {

const std::vector<std::pmr::string> attribute_types{
	"( 2.5.4.0 NAME 'objectClass' EQUALITY objectIdentifierMatch SYNTAX 1.3.6.1.4.1.1466.115.121.1.38 )",
	"( 2.5.4.41 NAME 'name' EQUALITY caseIgnoreMatch SUBSTR caseIgnoreSubstringsMatch "
	"SYNTAX 1.3.6.1.4.1.1466.115.121.1.15{32768} )",
	"( 2.5.4.3 NAME ( 'cn' 'commonName' ) SUP name )",
	"( 2.5.4.4 NAME ( 'sn' 'surname' ) SUP name )",
	"( 2.5.4.42 NAME ( 'givenName' 'gn' ) SUP name )",
	"( 2.16.840.1.113730.3.1.241 NAME 'displayName' EQUALITY caseIgnoreMatch SUBSTR caseIgnoreSubstringsMatch "
	"SYNTAX 1.3.6.1.4.1.1466.115.121.1.15 SINGLE-VALUE )",
	"( 0.9.2342.19200300.100.1.3 NAME ( 'mail' 'rfc822Mailbox' ) EQUALITY caseIgnoreIA5Match "
	"SYNTAX 1.3.6.1.4.1.1466.115.121.1.26{256} )",
	"( 2.5.4.13 NAME 'description' EQUALITY caseIgnoreMatch SYNTAX 1.3.6.1.4.1.1466.115.121.1.15{1024} )",
	"( 2.5.4.20 NAME 'telephoneNumber' EQUALITY telephoneNumberMatch SYNTAX 1.3.6.1.4.1.1466.115.121.1.50{32} )",
	"( 2.5.4.35 NAME 'userPassword' EQUALITY octetStringMatch SYNTAX 1.3.6.1.4.1.1466.115.121.1.40{128} )",
	"( 0.9.2342.19200300.100.1.60 NAME 'jpegPhoto' SYNTAX 1.3.6.1.4.1.1466.115.121.1.28 )",
	"( 2.5.4.49 NAME 'distinguishedName' EQUALITY distinguishedNameMatch SYNTAX 1.3.6.1.4.1.1466.115.121.1.12 )",
	"( 2.5.4.31 NAME 'member' SUP distinguishedName )",
	"( 2.5.4.11 NAME ( 'ou' 'organizationalUnitName' ) SUP name )",
	"( 1.2.3.200 NAME 'mailAlias' SYNTAX 1.3.6.1.4.1.1466.115.121.1.26 )",
	"( 2.5.18.1 NAME 'createTimestamp' EQUALITY generalizedTimeMatch SYNTAX 1.3.6.1.4.1.1466.115.121.1.24 "
	"SINGLE-VALUE NO-USER-MODIFICATION USAGE directoryOperation )",
};

const std::vector<std::pmr::string> object_classes{
	"( 2.5.6.0 NAME 'top' ABSTRACT MUST objectClass )",
	"( 2.5.6.6 NAME 'person' SUP top STRUCTURAL MUST ( sn $ cn ) MAY ( userPassword $ telephoneNumber $ "
	"description ) )",
	"( 2.5.6.7 NAME 'organizationalPerson' SUP person STRUCTURAL MAY ( ou ) )",
	"( 2.16.840.1.113730.3.2.2 NAME 'inetOrgPerson' SUP organizationalPerson STRUCTURAL MAY ( displayName $ "
	"givenName $ jpegPhoto $ mail ) )",
	"( 2.5.6.9 NAME 'groupOfNames' SUP top STRUCTURAL MUST ( member $ cn ) MAY description )",
	"( 2.5.6.5 NAME 'organizationalUnit' SUP top STRUCTURAL MUST ou MAY description )",
	"( 1.2.3.100 NAME 'mailExtra' AUXILIARY MAY mailAlias )",
};

auto schema() -> std::shared_ptr<const directory_schema>
{
	return std::make_shared<const directory_schema>(ldap::server_schema::parse(attribute_types, object_classes));
}

auto person() -> ldap::entry
{
	ldap::entry e;
	e.dn = "cn=John Doe,ou=people,dc=example,dc=org";
	const auto add = [&e](const char *type, std::initializer_list<std::string_view> values) {
		e.attributes.emplace_back(ldap::attribute_description::unchecked(type), values);
	};
	add("objectClass", { "top", "person", "organizationalPerson", "inetOrgPerson" });
	add("cn", { "John Doe", "Johnny" });
	add("sn", { "Doe" });
	add("displayName", { "John" });
	add("mail", { "a@example.org" });
	add("description", { "first", "second" });
	add("userPassword", { "{SSHA}x" });
	return e;
}

auto has(const std::vector<std::string> &list, std::string_view name) -> bool
{
	return std::ranges::find(list, name) != list.end();
}

}// namespace

TEST_CASE("directory_schema resolves MUST and MAY through SUP chains and auxiliaries")
{
	const auto s = schema();
	const std::vector<std::string> classes{ "inetOrgPerson" };
	const auto allowed = s->allowed(classes);
	CHECK(allowed.must == std::vector<std::string>{ "sn", "cn" });
	CHECK(has(allowed.may, "mail"));
	CHECK(has(allowed.may, "ou"));
	CHECK(has(allowed.may, "telephoneNumber"));
	CHECK_FALSE(has(allowed.may, "objectClass"));
	CHECK_FALSE(has(allowed.may, "member"));

	const std::vector<std::string> with_aux{ "person", "mailExtra" };
	CHECK(has(s->allowed(with_aux).may, "mailAlias"));
	const std::vector<std::string> group{ "groupOfNames" };
	CHECK(s->allowed(group).must == std::vector<std::string>{ "member", "cn" });

	CHECK(s->single_value("displayName"));
	CHECK_FALSE(s->single_value("cn"));
	CHECK(s->binary("jpegPhoto"));
	CHECK(s->binary("userCertificate;binary"));
	CHECK_FALSE(s->binary("cn"));
	CHECK(s->syntax_hint("commonName") == "Text");
	CHECK(s->syntax_hint("member").starts_with("DN"));
	CHECK(s->syntax_hint("telephoneNumber") == "Telephone number");
	CHECK(s->canonical("surname") == "sn");
	CHECK(s->classes_of(ldap::object_class_kind::auxiliary) == std::vector<std::string>{ "mailExtra" });
}

TEST_CASE("entry_edit enforces RDN, MUST and SINGLE-VALUE")
{
	entry_edit e(person(), schema());
	CHECK(e.remove_value("sn", 0) == "sn is required: it must keep a value");
	CHECK(e.remove_value("cn", 0) == "This value names the entry: use Rename to change it");
	CHECK(e.set_value("cn", 0, "Jo") == "This value names the entry: use Rename to change it");
	CHECK(e.remove_value("cn", 1).empty());// not the RDN's value
	CHECK(e.add_value("displayName", "Again") == "displayName holds a single value: edit it instead");
	CHECK(e.add_value("member", "cn=x") == "member is not allowed by this entry's object classes");
	CHECK(e.add_value("userPassword", "x") == "userPassword cannot be edited here");
	CHECK_FALSE(e.editable("objectClass"));
	CHECK(e.required("cn"));
	CHECK_FALSE(e.required("mail"));
	CHECK(has(e.addable(), "telephoneNumber"));
	CHECK_FALSE(has(e.addable(), "mail"));
	CHECK_FALSE(has(e.addable(), "userPassword"));
}

TEST_CASE("entry_edit refuses to save a required attribute emptied by typing")
{
	entry_edit e(person(), schema());
	CHECK(e.missing().empty());
	REQUIRE(e.set_value("sn", 0, "").empty());
	CHECK(e.missing() == "sn is required: give it a value");
	REQUIRE(e.set_value("sn", 0, "Smith").empty());
	CHECK(e.missing().empty());
	// An optional one may go; the naming value is a rename's.
	REQUIRE(e.set_value("displayName", 0, "").empty());
	CHECK(e.missing().empty());
	CHECK(e.names_entry("cn", "John Doe"));
	CHECK_FALSE(e.names_entry("cn", "Johnny"));
}

TEST_CASE("entry_edit keeps attribute options apart (description;lang-fr is not description)")
{
	auto entry = person();
	entry.attributes.emplace_back(ldap::attribute_description::unchecked("description;lang-fr"),
	  std::initializer_list<std::string_view>{ "premier" });
	entry.attributes.emplace_back(
	  ldap::attribute_description::unchecked("cn;lang-fr"), std::initializer_list<std::string_view>{ "Jean" });
	entry_edit e(entry, schema());
	REQUIRE(e.set_value("description;lang-fr", 0, "un").empty());
	CHECK_FALSE(e.required("cn;lang-fr"));// MUST cn is the untagged type
	CHECK(e.required("commonName"));
	CHECK(e.remove_value("cn;lang-fr", 0).empty());
	REQUIRE(e.add_value("DESCRIPTION;lang-de", "eins").empty());
	CHECK(std::ranges::any_of(e.attributes(), [](const edit_attribute &a) { return a.name == "description;lang-de"; }));

	const auto changes = e.changes();
	REQUIRE(changes.size() == 4);
	CHECK(changes[0].modification.type == "description;lang-fr");
	CHECK(changes[0].operation == ldap::modify_operation::delete_);
	CHECK(changes[0].modification.values == ldap::string_list{ "premier" });
	CHECK(changes[1].modification.type == "description;lang-fr");
	CHECK(changes[1].modification.values == ldap::string_list{ "un" });
	CHECK(changes[2].modification.type == "cn;lang-fr");
	CHECK(changes[2].modification.values.empty());
	CHECK(changes[3].modification.type == "description;lang-de");
	// Plain description is untouched.
	CHECK(std::ranges::none_of(changes, [](const auto &c) { return c.modification.type == "description"; }));
}

TEST_CASE("entry_edit turns edits into one set of modify changes and a diff")
{
	entry_edit e(person(), schema());
	CHECK_FALSE(e.dirty());
	REQUIRE(e.set_value("displayName", 0, "Johnny D.").empty());
	REQUIRE(e.add_value("mail", "b@example.org").empty());
	REQUIRE(e.remove_value("mail", 0).empty());
	REQUIRE(e.add_value("telephoneNumber", "+33 1 23").empty());
	REQUIRE(e.remove_value("description", 0).empty());
	REQUIRE(e.remove_value("description", 0).empty());
	REQUIRE(e.add_value("jpegPhoto", std::string("\xFF\xD8\xFF\0", 4)).empty());
	REQUIRE(e.add_value("mail").empty());// still being typed: ignored

	const auto changes = e.changes();
	REQUIRE(changes.size() == 6);
	CHECK(changes[0].operation == ldap::modify_operation::replace);
	CHECK(changes[0].modification.type == "displayName");
	CHECK(changes[0].modification.values == ldap::string_list{ "Johnny D." });
	CHECK(changes[1].operation == ldap::modify_operation::delete_);
	CHECK(changes[1].modification.values == ldap::string_list{ "a@example.org" });
	CHECK(changes[2].operation == ldap::modify_operation::add);
	CHECK(changes[2].modification.values == ldap::string_list{ "b@example.org" });
	CHECK(changes[3].operation == ldap::modify_operation::delete_);
	CHECK(changes[3].modification.type == "description");
	CHECK(changes[3].modification.values.empty());
	CHECK(changes[4].modification.type == "telephoneNumber");
	CHECK(changes[5].modification.type == "jpegPhoto");
	CHECK(changes[5].modification.values.front().size() == 4);

	const auto diff = e.diff();
	REQUIRE(diff.size() == 6);
	CHECK(diff[0].kind == '~');
	CHECK(diff[0].text == "John → Johnny D.");
	CHECK(diff[1].kind == '~');
	CHECK(diff[1].text == "a@example.org → b@example.org");
	CHECK(diff[2].kind == '-');
	CHECK(diff[3].kind == '-');
	CHECK(diff[4].kind == '+');
	CHECK(diff[5].text == "image/jpeg · 4 bytes");

	e.discard();
	CHECK_FALSE(e.dirty());
	CHECK(e.diff().empty());
}

TEST_CASE("new entries: DN, templates, attributes")
{
	CHECK(child_dn("cn", "Zoë, the second", "ou=people,dc=org") == "cn=Zoë\\, the second,ou=people,dc=org");
	CHECK(child_dn("cn", "", "dc=org").empty());
	CHECK(template_classes(entry_template::person).back() == "inetOrgPerson");
	CHECK(template_rdn_choices(entry_template::unit) == std::vector<std::string>{ "ou" });
	const auto attrs = add_attributes({ "top", "organizationalUnit" },
	  { { .name = "ou", .values = { "Équipe" } },
		{ .name = "description", .values = { "" } },
		{ .name = "ou", .values = { "Équipe", "Team" } } });
	REQUIRE(attrs.size() == 2);
	CHECK(attrs[0].name == "objectClass");
	CHECK(attrs[1].values == std::vector<std::string>{ "Équipe", "Team" });
}

TEST_CASE("entry_edit is dirty until its edits are discarded or committed")
{
	entry_edit e(person(), schema());
	CHECK_FALSE(e.dirty());
	CHECK(e.set_value("mail", 0, "b@example.org").empty());
	CHECK(e.dirty());
	e.discard();
	CHECK_FALSE(e.dirty());
	CHECK(e.set_value("mail", 0, "b@example.org").empty());
	e.committed();
	CHECK_FALSE(e.dirty());
	CHECK(e.attributes().size() == entry_edit(person(), schema()).attributes().size());
}

TEST_CASE("a restored entry leaves operational attributes to the server")
{
	ldap::entry copy;
	copy.dn = "cn=x,dc=org";
	for (const auto *name : { "objectClass", "cn", "entryUUID", "createTimestamp", "sn" }) {
		copy.attributes.emplace_back(ldap::attribute_description::unchecked(name), std::initializer_list<std::string_view>{ "v" });
	}
	const auto attrs = restore_attributes(copy, nullptr);
	REQUIRE(attrs.size() == 3);
	CHECK(attrs[0].name == "objectClass");
	CHECK(attrs[1].name == "cn");
	CHECK(attrs[2].name == "sn");
}

namespace {
// The values as edited; empty for an attribute the entry does not have.
auto values_in(const entry_edit &e, std::string_view name) -> std::vector<std::string>
{
	for (const auto &a : e.attributes()) {
		if (a.name == name) {
			return a.values;
		}
	}
	return {};
}
}// namespace

TEST_CASE("auxiliary classes: added with their MUST, removed once unused")
{
	auto classes = object_classes;
	classes.emplace_back("( 1.2.3.101 NAME 'mailBox' AUXILIARY MUST mailAlias )");
	const auto s = std::make_shared<const directory_schema>(ldap::server_schema::parse(attribute_types, classes));
	entry_edit e(person(), s);
	CHECK(e.auxiliary_classes().size() == 2);
	CHECK(e.missing().empty());

	CHECK_FALSE(e.add_class("groupOfNames").empty());// structural
	CHECK_FALSE(e.add_class("nothing").empty());
	CHECK(e.add_class("MAILBOX").empty());
	CHECK_FALSE(e.add_class("mailBox").empty());// has it
	CHECK(e.dirty());
	CHECK(e.missing().find("mailAlias") != std::string::npos);
	CHECK(e.set_value("mailAlias", 0, "x@example.org").empty());
	CHECK(e.missing().empty());

	const auto changes = e.changes();
	REQUIRE(changes.size() == 2);
	CHECK(changes[0] == ldap::mod::add("objectClass", std::vector<std::string>{ "mailBox" }));
	CHECK(std::string_view(changes[1].modification.type) == "mailAlias");
	CHECK(e.diff().front().attribute == "objectClass");

	// In use: refused; emptied: allowed, and nothing is left to change.
	CHECK(e.remove_class("mailBox").find("mailAlias") != std::string::npos);
	CHECK(e.set_value("mailAlias", 0, "").empty());
	CHECK(e.remove_class("mailBox").empty());
	CHECK_FALSE(e.dirty());

	auto with = person();
	for (auto &a : with.attributes) {
		if (a.type.text() == "objectClass") {
			a.values.emplace_back("mailBox");
		}
	}
	with.attributes.emplace_back(ldap::attribute_description::unchecked("mailAlias"),
	  std::initializer_list<std::string_view>{ "x@example.org" });
	entry_edit had(with, s);
	CHECK_FALSE(had.remove_class("mailBox").empty());
	CHECK(had.set_value("mailAlias", 0, "").empty());
	CHECK(had.remove_class("mailBox").empty());
	REQUIRE(had.changes().size() == 2);// the values first, then the class
	CHECK(had.changes().back() == ldap::mod::remove("objectClass", std::vector<std::string>{ "mailBox" }));
	had.discard();
	CHECK_FALSE(had.dirty());
}

TEST_CASE("rebase: edits merged with someone else's, true conflicts left to the user")
{
	const auto set = [](ldap::entry &e, std::string_view name, std::initializer_list<std::string_view> values) {
		std::erase_if(e.attributes, [&](const auto &a) { return a.type.text() == name; });
		if (values.size() > 0) {
			e.attributes.emplace_back(ldap::attribute_description::unchecked(name), values);
		}
	};
	const auto edited = [] {
		entry_edit e(person(), schema());
		CHECK(e.set_value("displayName", 0, "Mine").empty());
		CHECK(e.add_value("mail").empty());
		CHECK(e.set_value("mail", 1, "mine@example.org").empty());
		return e;
	};
	SECTION("different attributes, different values: no conflict")
	{
		auto theirs = person();
		set(theirs, "mail", { "a@example.org", "theirs@example.org" });
		set(theirs, "description", { "first" });
		auto e = edited();
		e.rebase(theirs);
		CHECK(e.conflicts().empty());
		CHECK(values_in(e, "mail") == std::vector<std::string>{ "a@example.org", "theirs@example.org", "mine@example.org" });
		CHECK(values_in(e, "description") == std::vector<std::string>{ "first" });
		CHECK(e.changes().size() == 2);// displayName, mail
	}
	SECTION("the same single value: mine, theirs")
	{
		auto theirs = person();
		set(theirs, "displayName", { "Theirs" });
		auto e = edited();
		e.rebase(theirs);
		REQUIRE(e.conflicts().size() == 1);
		CHECK(e.conflicts()[0].attribute == "displayName");
		CHECK_FALSE(e.conflicts()[0].both);
		auto other = e;
		e.resolve("displayName", conflict_choice::theirs);
		CHECK(e.conflicts().empty());
		CHECK(values_in(e, "displayName") == std::vector<std::string>{ "Theirs" });
		CHECK(e.changes().size() == 1);
		other.resolve("displayName", conflict_choice::mine);
		CHECK(values_in(other, "displayName") == std::vector<std::string>{ "Mine" });
		CHECK(other.changes().size() == 2);
	}
	SECTION("the same value replaced by both: both can stay")
	{
		entry_edit e(person(), schema());
		CHECK(e.set_value("description", 0, "mine").empty());
		auto theirs = person();
		set(theirs, "description", { "theirs", "second" });
		e.rebase(theirs);
		REQUIRE(e.conflicts().size() == 1);
		CHECK(e.conflicts()[0].both);
		e.resolve("description", conflict_choice::both);
		CHECK(values_in(e, "description") == std::vector<std::string>{ "theirs", "second", "mine" });
	}
	SECTION("the attribute deleted meanwhile while it was edited")
	{
		entry_edit e(person(), schema());
		CHECK(e.set_value("mail", 0, "new@example.org").empty());
		auto theirs = person();
		set(theirs, "mail", {});
		e.rebase(theirs);
		REQUIRE(e.conflicts().size() == 1);
		e.resolve("mail", conflict_choice::theirs);
		CHECK_FALSE(e.dirty());
	}
	SECTION("the same edit by both: nothing left")
	{
		entry_edit e(person(), schema());
		CHECK(e.set_value("displayName", 0, "Same").empty());
		auto theirs = person();
		set(theirs, "displayName", { "Same" });
		e.rebase(theirs);
		CHECK(e.conflicts().empty());
		CHECK_FALSE(e.dirty());
	}
	SECTION("classes")
	{
		entry_edit e(person(), schema());
		CHECK(e.add_class("mailExtra").empty());
		auto theirs = person();
		set(theirs, "mail", {});
		e.rebase(theirs);
		REQUIRE(e.changes().size() == 1);
		CHECK(e.changes()[0] == ldap::mod::add("objectClass", std::vector<std::string>{ "mailExtra" }));
	}
}
