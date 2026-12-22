// Active Directory's subschema (quoted SYNTAX, auxiliary classes in
// dITContentRules) and what "Add attribute" offers from schema, classes and
// rights.
#include "edit.hpp"
#include "rights.hpp"

#include <catch2/catch_test_macros.hpp>

#include <algorithm>
#include <format>
#include <memory>
#include <string>
#include <vector>

using namespace browser;

namespace {

const std::vector<std::pmr::string> ad_attribute_types{
	"( 2.5.4.0 NAME 'objectClass' SYNTAX '1.3.6.1.4.1.1466.115.121.1.38' NO-USER-MODIFICATION )",
	"( 2.5.4.3 NAME 'cn' SYNTAX '1.3.6.1.4.1.1466.115.121.1.15' SINGLE-VALUE )",
	"( 2.5.4.4 NAME 'sn' SYNTAX '1.3.6.1.4.1.1466.115.121.1.15' SINGLE-VALUE )",
	"( 2.5.4.13 NAME 'description' SYNTAX '1.3.6.1.4.1.1466.115.121.1.15' )",
	"( 2.5.4.20 NAME 'telephoneNumber' SYNTAX '1.3.6.1.4.1.1466.115.121.1.15' SINGLE-VALUE )",
	"( 1.2.840.113556.1.2.13 NAME 'displayName' SYNTAX '1.3.6.1.4.1.1466.115.121.1.15' SINGLE-VALUE )",
	"( 1.2.840.113556.1.2.146 NAME 'company' SYNTAX '1.3.6.1.4.1.1466.115.121.1.15' SINGLE-VALUE )",
	"( 1.2.840.113556.1.2.617 NAME 'homePostalAddress' SYNTAX '1.3.6.1.4.1.1466.115.121.1.15' SINGLE-VALUE )",
	"( 1.2.840.113556.1.4.221 NAME 'sAMAccountName' SYNTAX '1.3.6.1.4.1.1466.115.121.1.15' SINGLE-VALUE )",
	"( 1.2.840.113556.1.4.146 NAME 'objectSid' SYNTAX '1.3.6.1.4.1.1466.115.121.1.40' SINGLE-VALUE )",
	"( 1.2.840.113556.1.4.96 NAME 'pwdLastSet' SYNTAX '1.2.840.113556.1.4.906' SINGLE-VALUE )",
	"( 1.2.840.113556.1.4.656 NAME 'userPrincipalName' SYNTAX '1.3.6.1.4.1.1466.115.121.1.15' SINGLE-VALUE )",
	"( 0.9.2342.19200300.100.1.3 NAME 'mail' SYNTAX '1.3.6.1.4.1.1466.115.121.1.15' SINGLE-VALUE )",
	"( 1.2.840.113556.1.2.3 NAME 'whenChanged' SYNTAX '1.3.6.1.4.1.1466.115.121.1.24' SINGLE-VALUE "
	"NO-USER-MODIFICATION )",
};

const std::vector<std::pmr::string> ad_object_classes{
	"( 2.5.6.0 NAME 'top' ABSTRACT MUST (objectClass ) MAY (description $ whenChanged ) )",
	"( 2.5.6.6 NAME 'person' SUP top STRUCTURAL MUST (cn ) MAY (sn $ telephoneNumber ) )",
	"( 2.5.6.7 NAME 'organizationalPerson' SUP person STRUCTURAL MAY (company $ displayName $ homePostalAddress ) )",
	"( 1.2.840.113556.1.5.9 NAME 'user' SUP organizationalPerson STRUCTURAL MAY (pwdLastSet $ userPrincipalName ) )",
	"( 1.2.840.113556.1.5.6 NAME 'securityPrincipal' SUP top AUXILIARY MUST (objectSid $ sAMAccountName ) )",
	"( 1.2.840.113556.1.3.46 NAME 'mailRecipient' SUP top AUXILIARY MUST (cn ) MAY (mail ) )",
};

// The entry lists neither auxiliary class: only the content rule names them.
const std::vector<std::pmr::string> ad_content_rules{
	"( 1.2.840.113556.1.5.9 NAME 'user' AUX (mailRecipient $ securityPrincipal ) NOT (homePostalAddress ) )",
};

auto ad_schema(bool with_rules = true) -> std::shared_ptr<const directory_schema>
{
	return std::make_shared<const directory_schema>(ldap::server_schema::parse(
	  ad_attribute_types, ad_object_classes, with_rules ? ad_content_rules : std::vector<std::pmr::string>{}));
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

auto ad_user() -> ldap::entry
{
	return entry("CN=Jane Doe,OU=Staff,DC=corp,DC=example,DC=com",
	  { { "objectClass", { "top", "person", "organizationalPerson", "user" } },
		{ "cn", { "Jane Doe" } },
		{ "sAMAccountName", { "jdoe" } },
		{ "objectSid", { "S" } },
		{ "description", { "Engineering" } },
		{ "whenChanged", { "20261127101500.0Z" } } });
}

auto sorted(std::vector<std::string> v) -> std::vector<std::string>
{
	std::ranges::sort(v);
	return v;
}

}// namespace

TEST_CASE("Active Directory: the content rule's auxiliary classes are allowed", "[schema]")
{
	const auto s = ad_schema();
	const std::vector<std::string> classes{ "top", "person", "organizationalPerson", "user" };
	const auto allowed = s->allowed(classes);
	CHECK(sorted(allowed.must) == std::vector<std::string>{ "cn", "objectSid", "sAMAccountName" });
	CHECK(allowed.may
		  == std::vector<std::string>{ "company",
			"description",
			"displayName",
			"mail",
			"pwdLastSet",
			"sn",
			"telephoneNumber",
			"userPrincipalName",
			"whenChanged" });// homePostalAddress: NOT in the rule
	CHECK(s->syntax_hint("pwdLastSet") == "Large integer");
	CHECK(s->binary("objectSid"));
	CHECK(s->single_value("mail"));// SYNTAX quoted, as Active Directory writes it

	const auto without_rules = ad_schema(false)->allowed(classes);
	CHECK(std::ranges::find(without_rules.may, "mail") == without_rules.may.end());
	CHECK(std::ranges::find(without_rules.may, "homePostalAddress") != without_rules.may.end());
}

TEST_CASE("Add attribute on Active Directory: schema, classes and rights", "[rights][edit]")
{
	// No rights read: all the classes allow, not set yet, user-modifiable.
	entry_edit e(ad_user(), ad_schema());
	CHECK(e.addable()
		  == std::vector<std::string>{
			"company", "displayName", "mail", "pwdLastSet", "sn", "telephoneNumber", "userPrincipalName" });
	CHECK(e.syntax_hint("pwdLastSet") == "Large integer");

	// allowedAttributesEffective known: only the writable ones.
	e.set_rights(std::make_shared<entry_rights>(ad_rights(entry("CN=Jane Doe,OU=Staff,DC=corp,DC=example,DC=com",
	  { { "allowedAttributesEffective",
		  { "displayName", "Mail", "telephoneNumber", "description", "homePostalAddress" } },
		{ "allowedAttributes", { "cn", "mail" } } }))));
	CHECK(e.addable() == std::vector<std::string>{ "displayName", "mail", "telephoneNumber" });
	CHECK(e.add_value("mail").empty());
	CHECK(e.addable() == std::vector<std::string>{ "displayName", "telephoneNumber" });

	// The MUST ones first when missing.
	auto bare = ad_user();
	std::erase_if(bare.attributes, [](const auto &a) { return a.type.text() == "sAMAccountName"; });
	const entry_edit missing(bare, ad_schema());
	const auto offered = missing.addable();
	REQUIRE_FALSE(offered.empty());
	CHECK(offered.front() == "sAMAccountName");
	CHECK(missing.required("sAMAccountName"));
}

TEST_CASE("Add attribute without a schema: allowedAttributes, else the writable ones", "[rights][edit]")
{
	const auto r = ad_rights(entry("CN=Jane Doe,OU=Staff,DC=corp",
	  { { "allowedAttributesEffective", { "mail", "displayName", "sn", "info" } },
		{ "allowedAttributes", { "cn", "sn", "mail", "company", "objectClass", "displayName" } } }));
	CHECK(r.class_allowed_known);
	const auto user = entry("CN=Jane Doe,OU=Staff,DC=corp", { { "objectClass", { "top", "user" } }, { "cn", { "Jane Doe" } } });
	entry_edit e(user, nullptr);
	e.set_rights(std::make_shared<entry_rights>(r));
	// info is writable but no class allows it; company is allowed but not writable.
	CHECK(e.addable() == std::vector<std::string>{ "displayName", "mail", "sn" });

	// Without allowedAttributes: the writable ones.
	auto writable_only = r;
	writable_only.class_allowed_known = false;
	writable_only.class_allowed.clear();
	e.set_rights(std::make_shared<entry_rights>(writable_only));
	CHECK(e.addable() == std::vector<std::string>{ "displayName", "info", "mail", "sn" });

	// A schema that knows none of the classes: the same fallback, and adding works.
	entry_edit unknown(
	  entry("CN=Jane Doe,OU=Staff,DC=corp", { { "objectClass", { "msExotic" } }, { "cn", { "Jane Doe" } } }), ad_schema());
	unknown.set_rights(std::make_shared<entry_rights>(r));
	CHECK(unknown.addable() == std::vector<std::string>{ "displayName", "mail", "sn" });
	CHECK(unknown.add_value("sn", "Doe").empty());
}

TEST_CASE("Add attribute with an Active Directory sized schema", "[rights][edit]")
{
	// 1500 attribute types, a class allowing all of them, 700 writable.
	constexpr int count = 1500;
	std::vector<std::pmr::string> types{ "( 2.5.4.0 NAME 'objectClass' SYNTAX '1.3.6.1.4.1.1466.115.121.1.38' )" };
	std::string may;
	std::vector<std::string> writable;
	for (int i = 0; i < count; ++i) {
		types.emplace_back(
		  std::format("( 1.2.3.4.{} NAME 'attribute{:04}' SYNTAX '1.3.6.1.4.1.1466.115.121.1.15' )", i, i));
		may += std::format("{}attribute{:04}", i == 0 ? "" : " $ ", i);
		if (i % 2 == 0 && writable.size() < 700) {
			writable.push_back(std::format("attribute{:04}", i));
		}
	}
	const std::vector<std::pmr::string> classes{ "( 2.5.6.0 NAME 'top' ABSTRACT MUST objectClass )",
		std::pmr::string(std::format("( 1.2.3.5 NAME 'big' SUP top STRUCTURAL MAY ( {} ) )", may)) };
	const auto s = std::make_shared<const directory_schema>(ldap::server_schema::parse(types, classes));
	entry_edit e(entry("CN=x,DC=corp", { { "objectClass", { "top", "big" } }, { "attribute0000", { "a" } } }), s);
	CHECK(e.addable().size() == count - 1);
	entry_rights r;
	r.source = rights_source::active_directory;
	r.writable = writable;
	e.set_rights(std::make_shared<entry_rights>(std::move(r)));
	const auto offered = e.addable();
	CHECK(offered.size() == 699);// attribute0000 is set
	CHECK(offered.front() == "attribute0002");
	CHECK(offered.back() == "attribute1398");
}
