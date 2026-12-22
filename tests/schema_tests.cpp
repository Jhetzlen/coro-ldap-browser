#include "blocking_session.hpp"
#include "schema_catalog.hpp"
#include "server_info.hpp"
#include "session.hpp"

#include <catch2/catch_test_macros.hpp>

#include <algorithm>
#include <cstdlib>

using namespace browser;

namespace {

const std::vector<std::pmr::string> attribute_types{
	"( 2.5.4.41 NAME 'name' DESC 'naming' EQUALITY caseIgnoreMatch SUBSTR caseIgnoreSubstringsMatch "
	"SYNTAX 1.3.6.1.4.1.1466.115.121.1.15{32768} )",
	"( 2.5.4.3 NAME ( 'cn' 'commonName' ) DESC 'RFC4519: common name(s)' SUP name )",
	"( 2.5.4.4 NAME ( 'sn' 'surname' ) SUP name )",
	"( 2.5.4.20 NAME 'telephoneNumber' EQUALITY telephoneNumberMatch ORDERING caseIgnoreOrderingMatch "
	"SYNTAX 1.3.6.1.4.1.1466.115.121.1.50 )",
	"( 2.5.18.1 NAME 'createTimestamp' EQUALITY generalizedTimeMatch SYNTAX 1.3.6.1.4.1.1466.115.121.1.24 "
	"SINGLE-VALUE NO-USER-MODIFICATION USAGE directoryOperation )",
};
const std::vector<std::pmr::string> object_classes{
	"( 2.5.6.0 NAME 'top' ABSTRACT MUST objectClass )",
	"( 2.5.6.6 NAME 'person' DESC 'RFC2256: a person' SUP top STRUCTURAL MUST ( sn $ cn ) MAY telephoneNumber )",
	"( 2.5.6.7 NAME 'organizationalPerson' SUP person STRUCTURAL MAY ( title $ commonName ) )",
	"( 9.9.9 NAME 'oldThing' OBSOLETE SUP top AUXILIARY )",
	"( 9.9.10 NAME 'loopA' SUP loopB )",
	"( 9.9.11 NAME 'loopB' SUP loopA )",
};
const std::vector<std::pmr::string> rules{
	"( 2.5.13.2 NAME 'caseIgnoreMatch' SYNTAX 1.3.6.1.4.1.1466.115.121.1.15 )",
};
const std::vector<std::pmr::string> syntaxes{
	"( 1.3.6.1.4.1.1466.115.121.1.15 DESC 'Directory String' )",
};

auto field(const schema_details &d, std::string_view label) -> const schema_field *
{
	const auto it = std::ranges::find(d.fields, label, &schema_field::label);
	return it == d.fields.end() ? nullptr : &*it;
}

auto names(const schema_field &f) -> std::vector<std::string>
{
	std::vector<std::string> out;
	for (const auto &l : f.links) {
		out.push_back(l.name);
	}
	return out;
}

}// namespace

TEST_CASE("details keep DESC, OBSOLETE, ORDERING, USAGE, the class kind and the server's text")
{
	// Neither is a definition: skipped, the texts after them still found.
	auto types = attribute_types;
	types.insert(types.begin(), { "garbage", "( 9.9.1 NAME 'badSyntax' SYNTAX DirectoryString )" });
	const auto c = schema_catalog::parse(types, object_classes, rules, syntaxes);
	CHECK(c.count(schema_kind::attribute) == attribute_types.size());
	CHECK(!c.details(schema_kind::attribute, "badSyntax"));

	const auto tel = c.details(schema_kind::attribute, "telephoneNumber");
	REQUIRE(tel);
	CHECK(field(*tel, "Ordering")->links.front().name == "caseIgnoreOrderingMatch");
	CHECK(std::string_view(tel->definition) == attribute_types[3]);
	const auto created = c.details(schema_kind::attribute, "createTimestamp");
	REQUIRE(created);
	CHECK(field(*created, "Use")->text
		  == "single-valued, read only (NO-USER-MODIFICATION), operational (directoryOperation)");
	const auto person = c.details(schema_kind::object_class, "person");
	REQUIRE(person);
	CHECK(person->desc == "RFC2256: a person");
	CHECK(person->kind == "Structural object class");
	CHECK(std::string_view(person->definition) == object_classes[1]);
	const auto old = c.details(schema_kind::object_class, "oldThing");
	REQUIRE(old);
	CHECK(old->obsolete);
	CHECK(old->kind == "Auxiliary object class");
	const auto rule = c.details(schema_kind::matching_rule, "2.5.13.2");
	REQUIRE(rule);
	CHECK(field(*rule, "Syntax")->text == "Directory String · 1.3.6.1.4.1.1466.115.121.1.15");
	CHECK(std::string_view(rule->definition) == rules[0]);
	// A syntax by its OID or by the description it is listed under.
	for (const auto *name : { "1.3.6.1.4.1.1466.115.121.1.15", "Directory String" }) {
		const auto syntax = c.details(schema_kind::syntax, name);
		REQUIRE(syntax);
		CHECK(syntax->oid == "1.3.6.1.4.1.1466.115.121.1.15");
		CHECK(names(*field(*syntax, "Used by")) == std::vector<std::string>{ "name" });
		CHECK(std::string_view(syntax->definition) == syntaxes[0]);
	}
}

TEST_CASE("a class shows its inherited MUST and MAY, a type its rules through SUP")
{
	const auto c = schema_catalog::parse(attribute_types, object_classes, rules, syntaxes);
	const auto d = c.details(schema_kind::object_class, "organizationalperson");
	REQUIRE(d);
	REQUIRE(field(*d, "Superclasses") != nullptr);
	CHECK(names(*field(*d, "Superclasses")) == std::vector<std::string>{ "person", "top" });
	REQUIRE(field(*d, "Required (MUST)") != nullptr);
	CHECK(names(*field(*d, "Required (MUST)")) == std::vector<std::string>{ "sn", "cn" });
	CHECK(field(*d, "Required (MUST)")->links.front().note == "from person");
	// commonName is cn, already required: not optional too.
	CHECK(names(*field(*d, "Optional (MAY)")) == std::vector<std::string>{ "title", "telephoneNumber" });

	const auto cn = c.details(schema_kind::attribute, "commonName");
	REQUIRE(cn);
	CHECK(cn->name == "cn");
	CHECK(field(*cn, "Syntax")->text == "Directory String · 1.3.6.1.4.1.1466.115.121.1.15 (from name)");
	CHECK(field(*cn, "Equality")->links.front().name == "caseIgnoreMatch");
	CHECK(names(*field(*cn, "Required by")) == std::vector<std::string>{ "person" });

	CHECK(c.class_chain("loopA").size() == 2);
	CHECK(c.list(schema_kind::object_class, "PERSON").size() == 2);
	CHECK(c.list(schema_kind::attribute, "2.5.4.").size() == 4);
	const auto rule = c.details(schema_kind::matching_rule, "caseIgnoreMatch");
	REQUIRE(rule);
	CHECK(names(*field(*rule, "Used by")) == std::vector<std::string>{ "name" });
}

TEST_CASE("root DSE OIDs get friendly names")
{
	CHECK(oid_name("1.2.840.113556.1.4.319") == "Simple Paged Results (RFC 2696)");
	CHECK(oid_name("1.3.6.1.4.1.1466.20037") == "StartTLS (RFC 4511)");
	CHECK(oid_name("1.2.3.4").empty());

	ldap::entry root;
	const auto add = [&root](std::string_view type, std::initializer_list<std::string_view> values) {
		root.attributes.emplace_back(ldap::attribute_description::unchecked(type), values);
	};
	add("objectClass", { "top", "OpenLDAProotDSE" });
	add("supportedControl", { "1.2.3.4", "1.2.840.113556.1.4.319" });
	add("namingContexts", { "dc=example,dc=org" });
	add("configContext", { "cn=config" });
	const auto info = describe_root_dse(root);
	CHECK(info.vendor == "OpenLDAP");
	REQUIRE(info.controls.size() == 2);
	CHECK(info.controls.front().name == "Simple Paged Results (RFC 2696)");
	CHECK(info.controls.back().name.empty());
	REQUIRE(info.other.size() == 1);
	CHECK(info.other.front().first == "configContext");

	std::vector<ldap::entry> monitor(1);
	monitor[0].dn = "cn=Total,cn=Connections,cn=Monitor";
	monitor[0].attributes.emplace_back(
	  ldap::attribute_description::unchecked("monitorCounter"), std::initializer_list<std::string_view>{ "42" });
	const auto values = monitor_values("cn=Monitor", monitor);
	REQUIRE(values.size() == 1);
	CHECK(values.front().name == "Connections › Total");
	CHECK(values.front().value == "42");
}

TEST_CASE("the server's kind from its root DSE")
{
	const auto dse = [](std::initializer_list<std::pair<std::string_view, std::initializer_list<std::string_view>>> attributes) {
		ldap::entry root;
		for (const auto &[type, values] : attributes) {
			root.attributes.emplace_back(ldap::attribute_description::unchecked(type), values);
		}
		return root;
	};
	const auto ad = dse({ { "supportedCapabilities",
							{ "1.2.840.113556.1.4.800", "1.2.840.113556.1.4.1670", "1.2.840.113556.1.4.1791" } },
	  { "dsServiceName", { "CN=NTDS Settings,CN=DC1,CN=Servers,CN=Default-First-Site-Name,CN=Sites,CN=Configuration,DC=corp,DC=example,DC=com" } } });
	CHECK(detect_server(ad) == server_kind::active_directory);
	CHECK(describe_root_dse(ad).vendor == "Microsoft Active Directory");
	CHECK(describe_root_dse(ad).kind == server_kind::active_directory);

	const auto lds = dse({ { "supportedCapabilities",
		{ "1.2.840.113556.1.4.1851", "1.2.840.113556.1.4.1670", "1.2.840.113556.1.4.1791" } } });
	CHECK(detect_server(lds) == server_kind::ad_lds);
	CHECK(server_kind_name(server_kind::ad_lds) == "Microsoft AD LDS");

	const auto samba = dse({ { "supportedCapabilities", { "1.2.840.113556.1.4.800" } }, { "vendorName", { "Samba Team (https://www.samba.org)" } } });
	CHECK(detect_server(samba) == server_kind::samba_ad);
	CHECK(describe_root_dse(samba).vendor == "Samba Team (https://www.samba.org)");// vendorName first

	CHECK(detect_server(dse({ { "objectClass", { "top", "OpenLDAProotDSE" } } })) == server_kind::openldap);
	CHECK(detect_server(dse({ { "vendorName", { "389 Project" } }, { "vendorVersion", { "389-Directory/2.4.5" } } }))
		  == server_kind::ds389);
	CHECK(detect_server(dse({ { "vendorName", { "Red Hat, Inc." } } })) == server_kind::ds389);
	const auto other = dse({ { "vendorName", { "ForgeRock AS." } } });
	CHECK(detect_server(other) == server_kind::unknown);
	CHECK(describe_root_dse(other).vendor == "ForgeRock AS.");
	CHECK(server_kind_name(server_kind::unknown).empty());
	CHECK(detect_server(ldap::entry{}) == server_kind::unknown);

	CHECK(domain_controller(server_kind::active_directory));
	CHECK(domain_controller(server_kind::samba_ad));
	CHECK_FALSE(domain_controller(server_kind::ad_lds));
	CHECK(ad_family(server_kind::ad_lds));
	// The syncprov hint is for OpenLDAP only.
	CHECK(no_content_sync_message(server_kind::openldap).contains("syncprov"));
	for (const auto kind : { server_kind::ad_lds, server_kind::ds389, server_kind::unknown }) {
		CHECK_FALSE(no_content_sync_message(kind).contains("OpenLDAP"));
		CHECK_FALSE(no_content_sync_message(kind).contains("syncprov"));
	}
	CHECK(no_content_sync_message(server_kind::ad_lds).contains("Microsoft AD LDS"));
	CHECK_FALSE(ad_family(server_kind::openldap));

	// The Live tab: DirSync on domain controllers, RFC 4533 elsewhere.
	const std::string sync(ldap::sync_request_oid);
	CHECK(live_changes_available(ad));
	CHECK(live_changes_available(samba));
	CHECK_FALSE(live_changes_available(lds));
	CHECK_FALSE(live_changes_available(ldap::entry{}));
	CHECK_FALSE(live_changes_available(dse({ { "objectClass", { "top", "OpenLDAProotDSE" } } })));
	CHECK(live_changes_available(
	  dse({ { "objectClass", { "top", "OpenLDAProotDSE" } }, { "supportedControl", { "1.2.840.113556.1.4.319", sync } } })));
}
TEST_CASE("session reads the server's schema and root DSE")
{
	const char *host = std::getenv("BROWSER_TEST_HOST");// NOLINT(concurrency-mt-unsafe): read-only
	if (host == nullptr) {
		SKIP("BROWSER_TEST_HOST not set: run under tests/run_test_server.sh");
	}
	connect_params p{ .host = host,
		.port = std::getenv("BROWSER_TEST_PORT"),// NOLINT(concurrency-mt-unsafe): read-only
		.auth = auth_method::simple,
		.bind_dn = std::getenv("BROWSER_TEST_BIND_DN"),// NOLINT(concurrency-mt-unsafe): read-only
		.password = std::getenv("BROWSER_TEST_PASSWORD"),// NOLINT(concurrency-mt-unsafe): read-only
		.allow_cleartext_passwords = true };
	auto s = blocking_session::open(p);
	REQUIRE(s);
	auto schema = s->read_schema();
	REQUIRE(schema);
	const auto person = schema->details(schema_kind::object_class, "inetOrgPerson");
	REQUIRE(person);
	CHECK(person->kind == "Structural object class");
	CHECK(schema->count(schema_kind::matching_rule) > 0);

	auto info = s->read_server_info();
	REQUIRE(info);
	CHECK(info->vendor == "OpenLDAP");
	CHECK(std::ranges::any_of(info->controls, [](const named_oid &c) { return c.oid == "1.2.840.113556.1.4.319"; }));
	CHECK(std::ranges::any_of(info->extensions, [](const named_oid &c) { return c.name == "Who am I? (RFC 4532)"; }));
	if (info->monitor.empty()) {
		WARN("cn=Monitor not readable: " << info->monitor_note);
	}
}
