#include "edit.hpp"
#include "rights.hpp"

#include <catch2/catch_test_macros.hpp>

#include <algorithm>
#include <memory>
#include <string>
#include <vector>

using namespace browser;

namespace {

const std::vector<std::pmr::string> attribute_types{
	"( 2.5.4.0 NAME 'objectClass' EQUALITY objectIdentifierMatch SYNTAX 1.3.6.1.4.1.1466.115.121.1.38 )",
	"( 2.5.4.41 NAME 'name' EQUALITY caseIgnoreMatch SYNTAX 1.3.6.1.4.1.1466.115.121.1.15 )",
	"( 2.5.4.3 NAME ( 'cn' 'commonName' ) SUP name )",
	"( 2.5.4.4 NAME ( 'sn' 'surname' ) SUP name )",
	"( 0.9.2342.19200300.100.1.3 NAME ( 'mail' 'rfc822Mailbox' ) SYNTAX 1.3.6.1.4.1.1466.115.121.1.26 )",
	"( 2.5.4.13 NAME 'description' SYNTAX 1.3.6.1.4.1.1466.115.121.1.15 )",
	"( 2.5.4.20 NAME 'telephoneNumber' SYNTAX 1.3.6.1.4.1.1466.115.121.1.50 )",
	"( 2.5.4.12 NAME 'title' SUP name )",
};

const std::vector<std::pmr::string> object_classes{
	"( 2.5.6.0 NAME 'top' ABSTRACT MUST objectClass )",
	"( 2.5.6.6 NAME 'person' SUP top STRUCTURAL MUST ( sn $ cn ) MAY ( telephoneNumber $ description ) )",
	"( 2.5.6.7 NAME 'organizationalPerson' SUP person STRUCTURAL MAY ( title $ mail ) )",
	"( 1.2.3.100 NAME 'extra' AUXILIARY MAY description )",
};

auto schema() -> std::shared_ptr<const directory_schema>
{
	return std::make_shared<const directory_schema>(ldap::server_schema::parse(attribute_types, object_classes));
}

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

auto person() -> ldap::entry
{
	return entry("cn=Jane Doe,ou=people,dc=example,dc=org",
	  { { "objectClass", { "top", "person", "organizationalPerson" } },
		{ "cn", { "Jane Doe" } },
		{ "sn", { "Doe" } },
		{ "mail", { "jane@example.org" } } });
}

}// namespace

TEST_CASE("attributeLevelRights is split into attributes and letters", "[rights]")
{
	const auto parsed = parse_attribute_level_rights("cn:rscwo, sn:rsc ,telephoneNumber:none,  , mail:rscWO");
	REQUIRE(parsed.size() == 4);
	CHECK(parsed[0] == std::pair<std::string, std::string>{ "cn", "rscwo" });
	CHECK(parsed[1] == std::pair<std::string, std::string>{ "sn", "rsc" });
	CHECK(parsed[2] == std::pair<std::string, std::string>{ "telephoneNumber", "" });
	CHECK(parsed[3] == std::pair<std::string, std::string>{ "mail", "rscWO" });
	CHECK(parse_attribute_level_rights("").empty());
}

TEST_CASE("Get Effective Rights: entry and attribute levels", "[rights]")
{
	const auto r = effective_rights(entry("cn=Jane Doe,ou=people,dc=example,dc=org",
	  { { "entryLevelRights", { "vn" } }, { "attributeLevelRights", { "cn:rscwo, sn:rsc, mail:rscwo, title:rsc" } } }));
	CHECK(r.source == rights_source::effective_rights);
	CHECK(r.create_children == allowance::refused);
	CHECK(r.remove == allowance::refused);
	CHECK(r.rename == allowance::allowed);
	CHECK_FALSE(r.child_classes_known);
	const auto s = schema();
	CHECK(r.write("commonName", s.get()) == allowance::allowed);// an alias
	CHECK(r.write("SN", s.get()) == allowance::refused);
	CHECK(r.write("description", s.get()) == allowance::unknown);// not rated
	CHECK(r.write("rfc822Mailbox", s.get()) == allowance::allowed);
	CHECK(r.write("rfc822Mailbox") == allowance::unknown);// no schema: no alias

	const auto full = effective_rights(entry("ou=x,dc=example,dc=org", { { "entryLevelRights", { "vadn" } } }));
	CHECK(full.create_children == allowance::allowed);
	CHECK(full.remove == allowance::allowed);
	CHECK(full.rename == allowance::allowed);
}

TEST_CASE("A server that ignored the control: rights unknown", "[rights]")
{
	const auto r = effective_rights(person());
	CHECK_FALSE(r.known());
	CHECK(r.write("cn") == allowance::unknown);
	const auto s = summarize(r, {});
	CHECK(s.tone == 0);
	CHECK(s.label == "Rights unknown");
	CHECK(refusal(r, "delete").empty());
}

TEST_CASE("Active Directory's constructed attributes", "[rights]")
{
	const auto r = ad_rights(entry("CN=Jane Doe,OU=Staff,DC=corp,DC=example,DC=com",
	  { { "allowedAttributesEffective", { "telephoneNumber", "description", "mail", "title" } },
		{ "allowedChildClassesEffective", { "contact", "user" } },
		{ "sDRightsEffective", { "4" } } }));
	CHECK(r.source == rights_source::active_directory);
	CHECK(r.write("telephoneNumber") == allowance::allowed);
	CHECK(r.write("MAIL") == allowance::allowed);
	CHECK(r.write("sAMAccountName") == allowance::refused);// left out: refused
	CHECK(r.child_classes_known);
	CHECK(r.create_children == allowance::allowed);
	CHECK(r.rename == allowance::refused);// neither name nor cn writable
	CHECK(r.remove == allowance::unknown);
	REQUIRE(r.security_descriptor);
	CHECK(*r.security_descriptor == sd_dacl);

	const auto renamable = ad_rights(entry("CN=x,DC=corp", { { "allowedAttributesEffective", { "name", "cn" } } }));
	CHECK(renamable.rename == allowance::unknown);// the parents' rights are not known
	CHECK(renamable.create_children == allowance::refused);
	CHECK_FALSE(renamable.security_descriptor);

	const auto nothing = ad_rights(entry("CN=x,DC=corp", {}));
	const auto s = summarize(nothing, {});
	CHECK(s.tone == 1);
	CHECK(s.label == "Read only");
}

TEST_CASE("Writable attributes, intersected with the classes' MUST/MAY", "[rights]")
{
	const auto s = schema();
	const auto allowed = s->allowed(std::vector<std::string>{ "top", "person", "organizationalPerson" });
	const auto r = effective_rights(entry("cn=Jane Doe,ou=people,dc=example,dc=org",
	  { { "entryLevelRights", { "vd" } },
		{ "attributeLevelRights", { "commonName:rscwo, mail:rscwo, telephoneNumber:rscw, seeAlso:rscwo, sn:rsc" } } }));
	const auto writable = writable_attributes(r, allowed, s.get());
	CHECK(writable == std::vector<std::string>{ "cn", "mail", "telephoneNumber" });// seeAlso: not allowed here
	const auto summary = summarize(r, allowed, s.get());
	CHECK(summary.tone == 2);
	CHECK(summary.label == "Can edit 3 attributes · delete");
	CHECK(summary.writable == writable);
	REQUIRE(summary.actions.size() == 3);
	CHECK(summary.actions[1] == std::pair<std::string, allowance>{ "Delete", allowance::allowed });

	// Without a schema, as the server names them.
	const auto ad = ad_rights(entry("CN=x,DC=corp", { { "allowedAttributesEffective", { "title", "Mail", "mail" } } }));
	CHECK(writable_attributes(ad, {}) == std::vector<std::string>{ "Mail", "title" });
	CHECK(summarize(ad, {}).label == "Can edit 2 attributes");
}

TEST_CASE("Add attribute offers only writable ones", "[rights]")
{
	const auto s = schema();
	const std::vector<std::string> addable{ "telephoneNumber", "description", "title" };
	const std::vector<std::string> present{ "objectClass", "cn", "sn", "mail" };
	const auto ger = effective_rights(entry("cn=x", { { "attributeLevelRights", { "telephoneNumber:rscw, title:rsc" } } }));
	// description is not rated: kept (today's behaviour).
	CHECK(addable_with_rights(ger, addable, present, s.get()) == std::vector<std::string>{ "telephoneNumber", "description" });
	CHECK(addable_with_rights(entry_rights{}, addable, present, s.get()) == addable);

	// Active Directory, no schema read: the writable attributes not present.
	const auto ad = ad_rights(entry("CN=x,DC=corp",
	  { { "allowedAttributesEffective", { "objectClass", "mail", "info", "Description", "cn" } } }));
	CHECK(addable_with_rights(ad, {}, present, nullptr) == std::vector<std::string>{ "Description", "info" });
}

TEST_CASE("Creatable child classes and templates", "[rights]")
{
	const auto s = schema();
	const auto ad = ad_rights(entry("OU=Staff,DC=corp",
	  { { "allowedChildClassesEffective", { "person", "extra", "organizationalPerson", "contact" } } }));
	// extra is auxiliary; contact is unknown to this schema, kept.
	CHECK(creatable_classes(ad, s.get()) == std::vector<std::string>{ "contact", "organizationalPerson", "person" });
	CHECK(may_create(ad, std::vector<std::string>{ "top", "person" }) == allowance::allowed);
	CHECK(may_create(ad, std::vector<std::string>{ "top", "groupOfNames" }) == allowance::refused);
	CHECK(may_create(ad, std::vector<std::string>{ "top" }) == allowance::refused);

	const auto ger = effective_rights(entry("ou=x", { { "entryLevelRights", { "v" } } }));
	CHECK(creatable_classes(ger, s.get()).empty());
	CHECK(may_create(ger, std::vector<std::string>{ "person" }) == allowance::refused);
	CHECK(refusal(ger, "create") == "Your rights don't allow creating entries here");
	CHECK(refusal(ger, "delete") == "Your rights don't allow deleting this entry");
	CHECK(refusal(ger, "move") == "Your rights don't allow renaming or moving this entry");
	CHECK(may_create(entry_rights{}, std::vector<std::string>{ "person" }) == allowance::unknown);
}

TEST_CASE("The request: the entry's attributes and the allowed ones, once", "[rights]")
{
	const auto s = schema();
	auto names = rights_request_attributes(person(), s.get());
	REQUIRE(names.size() == 7);
	CHECK(names[0] == "objectClass");// the entry's first, in its order
	CHECK(names[3] == "mail");
	std::ranges::sort(names);
	CHECK(names == std::vector<std::string>{ "cn", "description", "mail", "objectClass", "sn", "telephoneNumber", "title" });
	CHECK(rights_request_attributes(person(), nullptr).size() == 4);
	CHECK(rights_authz_id(" cn=admin,dc=example,dc=org ") == "dn:cn=admin,dc=example,dc=org");
	CHECK(rights_authz_id("", "dn:uid=jdoe,ou=people,dc=example,dc=org") == "dn:uid=jdoe,ou=people,dc=example,dc=org");
	CHECK(rights_authz_id("", "u:jdoe") == "dn:");
	CHECK(rights_authz_id("", "") == "dn:");
}

TEST_CASE("Edit mode locks the attributes the rights refuse", "[rights]")
{
	const auto s = schema();
	entry_edit e(person(), s);
	CHECK(e.editable("sn"));
	auto r = std::make_shared<entry_rights>(
	  effective_rights(entry("cn=Jane Doe", { { "attributeLevelRights", { "cn:rscwo, sn:rsc, mail:rscwo, title:rsc" } } })));
	e.set_rights(r);
	CHECK(e.locked("surname"));
	CHECK_FALSE(e.editable("sn"));
	CHECK(e.editable("mail"));
	CHECK(e.editable("description"));// not rated
	CHECK_FALSE(e.set_value("sn", 0, "Smith").empty());
	CHECK(e.set_value("mail", 0, "j.doe@example.org").empty());
	const auto offered = e.addable();
	CHECK(std::ranges::find(offered, "title") == offered.end());
	CHECK(std::ranges::find(offered, "telephoneNumber") != offered.end());

	// Active Directory: no schema, the writable attributes offered.
	entry_edit ad(entry("CN=Jane Doe,OU=Staff,DC=corp", { { "objectClass", { "top", "user" } }, { "cn", { "Jane Doe" } } }), nullptr);
	CHECK(ad.addable().empty());
	ad.set_rights(std::make_shared<entry_rights>(
	  ad_rights(entry("CN=Jane Doe,OU=Staff,DC=corp", { { "allowedAttributesEffective", { "mail", "info" } } }))));
	CHECK(ad.addable() == std::vector<std::string>{ "info", "mail" });
	CHECK(ad.locked("cn"));
	CHECK_FALSE(ad.locked("mail"));
}
