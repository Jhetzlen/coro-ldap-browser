#include "search.hpp"

#include <catch2/catch_test_macros.hpp>

#include <string>
#include <vector>

using namespace browser;

TEST_CASE("quick filters escape values with coro-ldap's escape_filter_value")
{
	const std::vector<std::string> cn{ "cn" };
	CHECK(build_quick_filter("a*b(c)d\\e", cn, match_mode::starts_with) == "(cn=a\\2ab\\28c\\29d\\5ce*)");
	CHECK(build_quick_filter(std::string("nul\0x", 5), cn, match_mode::starts_with) == "(cn=nul\\00x*)");
	CHECK(build_quick_filter("Michèle Müller 日本", cn, match_mode::starts_with)
		  == "(&(cn=Michèle*)(cn=Müller*)(cn=日本*))");
	// An octet that is not UTF-8 is escaped too.
	CHECK(build_quick_filter("caf\xE9", cn, match_mode::starts_with) == "(cn=caf\\e9*)");
}

TEST_CASE("the old model quick_filter cases, through build_quick_filter")
{
	const std::vector<std::string> attrs{ "cn", "sn" };
	CHECK(build_quick_filter("  (sn=x) ", attrs, match_mode::contains) == "(sn=x)");
	CHECK(build_quick_filter("", attrs, match_mode::contains) == "(objectClass=*)");
	CHECK(build_quick_filter("a*(b)", attrs, match_mode::contains) == "(|(cn=*a\\2a\\28b\\29*)(sn=*a\\2a\\28b\\29*))");
}

TEST_CASE("split_words splits on whitespace")
{
	CHECK(split_words("  michel\tdupont \n") == std::vector<std::string>{ "michel", "dupont" });
	CHECK(split_words("   ").empty());
}

TEST_CASE("build_quick_filter: one word, several, modes, raw and Active Directory")
{
	const std::vector<std::string> attrs{ "cn", "mail" };
	CHECK(build_quick_filter("michel", attrs, match_mode::contains) == "(|(cn=*michel*)(mail=*michel*))");
	CHECK(build_quick_filter("michel", attrs, match_mode::starts_with) == "(|(cn=michel*)(mail=michel*))");
	CHECK(build_quick_filter("michel dupont", attrs, match_mode::contains)
		  == "(&(|(cn=*michel*)(mail=*michel*))(|(cn=*dupont*)(mail=*dupont*)))");
	CHECK(
	  build_quick_filter("a*(b)", std::vector<std::string>{ "cn" }, match_mode::contains) == "(cn=*a\\2a\\28b\\29*)");
	CHECK(build_quick_filter("Michèle", std::vector<std::string>{ "cn" }, match_mode::contains) == "(cn=*Michèle*)");
	CHECK(build_quick_filter("  (sn=x) ", attrs, match_mode::contains) == "(sn=x)");
	CHECK(build_quick_filter("", attrs, match_mode::contains) == "(objectClass=*)");
	CHECK(build_quick_filter("jean dupont", attrs, match_mode::contains, true) == "(&(anr=jean)(anr=dupont))");
	CHECK(build_quick_filter("x)y", attrs, match_mode::contains, true) == "(anr=x\\29y)");
}

TEST_CASE("searchable_attributes picks text attributes with a substring rule")
{
	const std::vector<std::string> schema{
		"( 2.5.4.41 NAME 'name' DESC 'RFC4519: common supertype of name attributes' EQUALITY caseIgnoreMatch "
		"SUBSTR caseIgnoreSubstringsMatch SYNTAX 1.3.6.1.4.1.1466.115.121.1.15{32768} )",
		"( 2.5.4.3 NAME ( 'cn' 'commonName' ) DESC 'RFC4519: common name(s)' SUP name )",
		"( 2.5.4.4 NAME ( 'sn' 'surname' ) SUP name )",
		"( 0.9.2342.19200300.100.1.3 NAME ( 'mail' 'rfc822Mailbox' ) EQUALITY caseIgnoreIA5Match "
		"SUBSTR caseIgnoreIA5SubstringsMatch SYNTAX 1.3.6.1.4.1.1466.115.121.1.26{256} )",
		"( 2.5.4.13 NAME 'description' EQUALITY caseIgnoreMatch SUBSTR caseIgnoreSubstringsMatch "
		"SYNTAX 1.3.6.1.4.1.1466.115.121.1.15{1024} )",
		"( 2.5.4.20 NAME 'telephoneNumber' EQUALITY telephoneNumberMatch SUBSTR telephoneNumberSubstringsMatch "
		"SYNTAX 1.3.6.1.4.1.1466.115.121.1.50{32} )",
		"( 2.5.4.35 NAME 'userPassword' EQUALITY octetStringMatch SYNTAX 1.3.6.1.4.1.1466.115.121.1.40{128} )",
		"( 2.5.4.31 NAME 'member' SUP distinguishedName )",
		"( 2.5.4.49 NAME 'distinguishedName' EQUALITY distinguishedNameMatch SYNTAX 1.3.6.1.4.1.1466.115.121.1.12 )",
		"( 2.5.18.1 NAME 'createTimestamp' EQUALITY generalizedTimeMatch SYNTAX 1.3.6.1.4.1.1466.115.121.1.24 "
		"SINGLE-VALUE NO-USER-MODIFICATION USAGE directoryOperation )",
		"( 1.3.6.1.1.20 NAME 'entryDN' EQUALITY distinguishedNameMatch SYNTAX 1.3.6.1.4.1.1466.115.121.1.12 "
		"SINGLE-VALUE NO-USER-MODIFICATION USAGE directoryOperation )",
		"( 1.2.3.4 NAME 'oldName' OBSOLETE SUP name )",
		"( 1.2.3.5 NAME 'labelX' SUBSTR caseIgnoreSubstringsMatch SYNTAX 1.3.6.1.4.1.1466.115.121.1.15 "
		"USAGE dSAOperation )",
		"( 1.2.3.6 NAME 'zeta' DESC 'with ( parens ) and $ in DESC' SUP name X-ORIGIN ( 'a' 'b' ) )",
		"( 1.2.3.7 NAME 'eqOnly' EQUALITY caseIgnoreMatch SYNTAX 1.3.6.1.4.1.1466.115.121.1.15 )",
	};
	const auto picked = searchable_attributes(schema);
	CHECK(picked == std::vector<std::string>{ "cn", "sn", "mail", "description", "telephoneNumber", "name", "zeta" });
	CHECK(searchable_attributes(schema, 3) == std::vector<std::string>{ "cn", "sn", "mail" });

	const auto cn = parse_schema_attribute(schema[1]);
	REQUIRE(cn);
	CHECK(cn->oid == "2.5.4.3");
	CHECK(cn->names == std::vector<std::string>{ "cn", "commonName" });
	CHECK(cn->sup == "name");
	CHECK(parse_schema_attribute("garbage") == std::nullopt);
}

TEST_CASE("find_folded matches case-insensitively over Unicode")
{
	const auto r = find_folded("Contact: MICHEL Martin", "michel");
	REQUIRE(r);
	CHECK(r->begin == 9);
	CHECK(r->end == 15);
	const std::string michele = "Mme Michèle Legrand";
	const auto m = find_folded(michele, "MICHÈLE");
	REQUIRE(m);
	CHECK(michele.substr(m->begin, m->end - m->begin) == "Michèle");
	CHECK_FALSE(find_folded(michele, "michel e"));
	CHECK(find_folded("ΣΩΚΡΆΤΗΣ", "σωκ"));
	CHECK(find_folded("Michel", "mich", match_mode::starts_with));
	CHECK_FALSE(find_folded("Jean-Michel", "mich", match_mode::starts_with));
	CHECK_FALSE(find_folded("abc", ""));
}

TEST_CASE("describe_hit reports the matched attributes and highlights the first match")
{
	ldap::entry e;
	e.dn = "cn=Anne Martin,ou=people,dc=example,dc=org";
	e.attributes.emplace_back(
	  ldap::attribute_description::unchecked("objectClass"), std::initializer_list<std::string_view>{ "inetOrgPerson" });
	e.attributes.emplace_back(
	  ldap::attribute_description::unchecked("cn"), std::initializer_list<std::string_view>{ "Anne Martin" });
	e.attributes.emplace_back(
	  ldap::attribute_description::unchecked("mail"), std::initializer_list<std::string_view>{ "anne.michel@example.org" });
	e.attributes.emplace_back(ldap::attribute_description::unchecked("description"),
	  std::initializer_list<std::string_view>{ "A very long description that mentions Michel only near its end" });
	const std::vector<std::string> attrs{ "cn", "mail", "description" };
	const std::vector<std::string> words{ "MICHEL" };
	const auto hit = describe_hit(e, words, attrs, match_mode::contains);
	CHECK(hit.title == "Anne Martin");
	CHECK(hit.kind == entry_kind::person);
	CHECK(hit.matched == std::vector<std::string>{ "mail", "description" });
	CHECK(hit.before == "anne.");
	CHECK(hit.match == "michel");
	CHECK(hit.after == "@example.org");

	const std::vector<std::string> only_description{ "description" };
	const auto cut = describe_hit(e, words, only_description, match_mode::contains);
	CHECK(cut.before.starts_with("…"));
	CHECK(cut.match == "Michel");
}
