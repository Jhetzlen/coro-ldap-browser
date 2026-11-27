// LDIF export and import against the slapd of tests/run_test_server.sh, in
// a sandbox OU removed afterwards; skipped without the server.
#include "blocking_session.hpp"
#include "ldif.hpp"
#include "session.hpp"

#include <catch2/catch_test_macros.hpp>

#include <cstdlib>
#include <format>
#include <span>
#include <string>

using namespace browser;

namespace {

auto env(const char *name) -> std::string
{
	const char *v = std::getenv(name);// NOLINT(concurrency-mt-unsafe): read-only
	return v != nullptr ? v : "";
}

auto admin() -> connect_params
{
	connect_params p{ .host = env("BROWSER_TEST_HOST"),
		.port = env("BROWSER_TEST_PORT"),
		.auth = auth_method::simple,
		.bind_dn = env("BROWSER_TEST_BIND_DN"),
		.password = env("BROWSER_TEST_PASSWORD"),
		.allow_cleartext_passwords = true };
	if (p.host.empty()) {
		SKIP("BROWSER_TEST_HOST not set: run under tests/run_test_server.sh");
	}
	return p;
}

void clear(blocking_session &s, const std::string &dn)
{
	if (auto all = s.subtree(dn)) {
		(void)s.remove(*all);
	}
}

auto photo() -> std::string
{
	std::string out("\xFF\xD8\xFF\xE0", 4);
	for (int i = 0; i < 300; ++i) {
		out.push_back(static_cast<char>(i * 7));
	}
	return out;
}

auto values(const ldap::entry &e, std::string_view name) -> std::vector<std::string>
{
	const auto *v = e.find(name);
	return v == nullptr ? std::vector<std::string>{} : std::vector<std::string>(v->begin(), v->end());
}

}// namespace

TEST_CASE("a subtree exported as LDIF comes back the same once imported")
{
	auto s = blocking_session::open(admin());
	REQUIRE(s);
	const std::string base = "ou=sandbox-ldif,dc=example,dc=org";
	clear(*s, base);
	const auto text = std::format("dn: {}\nobjectClass: organizationalUnit\nou: sandbox-ldif\n\n", base)
					  + to_ldif(ldif_record{ .dn = "cn=Jürgen Müller," + base,
						.attributes = { { .name = "objectClass", .values = { "inetOrgPerson" } },
						  { .name = "cn", .values = { "Jürgen Müller" } },
						  { .name = "sn", .values = { "Müller" } },
						  { .name = "description", .values = { "日本語のテキスト", " leading space" } },
						  { .name = "jpegPhoto", .values = { photo() } } } });
	auto doc = parse_ldif(text);
	REQUIRE(doc.problems.empty());
	REQUIRE(doc.records.size() == 2);
	for (const auto &r : doc.records) {
		REQUIRE(s->apply(r));
	}

	auto exported = s->entries(base, ldap::search_scope::whole_subtree);
	REQUIRE(exported);
	REQUIRE(exported->size() == 2);
	CHECK(std::string((*exported)[0].dn) == base);// parents first
	const auto ldif = to_ldif(std::span<const ldap::entry>(*exported));
	const auto csv = to_csv(std::span<const ldap::entry>(*exported));
	CHECK(csv.find("Jürgen Müller") != std::string::npos);

	clear(*s, base);
	auto again = parse_ldif(ldif);
	REQUIRE(again.problems.empty());
	REQUIRE(again.records.size() == 2);
	for (const auto &r : again.records) {
		REQUIRE(s->apply(r));
	}
	auto back = s->entries("cn=Jürgen Müller," + base, ldap::search_scope::base_object);
	REQUIRE(back);
	REQUIRE(back->size() == 1);
	const auto &e = back->front();
	CHECK(values(e, "description") == std::vector<std::string>{ "日本語のテキスト", " leading space" });
	CHECK(values(e, "jpegPhoto") == std::vector<std::string>{ photo() });
	CHECK(values(e, "sn") == std::vector<std::string>{ "Müller" });
	clear(*s, base);
}

TEST_CASE("a dry run follows the file's own records and writes nothing")
{
	auto s = blocking_session::open(admin());
	REQUIRE(s);
	const std::string base = "ou=sandbox-dry,dc=example,dc=org";
	clear(*s, base);
	const std::string text = std::format(
	  "dn: {0}\nchangetype: add\nobjectClass: organizationalUnit\nou: sandbox-dry\n\n"
	  "dn: cn=Zoë,{0}\nobjectClass: person\ncn: Zoë\nsn: Z\n\n"
	  "dn: cn=Zoë,{0}\nchangetype: modify\nreplace: sn\nsn: Zed\n-\n\n"
	  "dn: cn=Zoë,{0}\nchangetype: modrdn\nnewrdn: cn=Zoé\ndeleteoldrdn: 1\n\n"
	  "dn: cn=Zoë,{0}\nchangetype: delete\n\n"
	  "dn: cn=orphan,ou=missing,{0}\nobjectClass: person\ncn: orphan\nsn: O\n\n"
	  "dn: ou=people,dc=example,dc=org\nobjectClass: organizationalUnit\nou: people\n",
	  base);
	const auto doc = parse_ldif(text);
	REQUIRE(doc.problems.empty());
	REQUIRE(doc.records.size() == 7);
	dry_run state;
	std::vector<std::string> problems;
	for (const auto &r : doc.records) {
		problems.push_back(s->check(r, state));
	}
	CHECK(problems[0].empty());
	CHECK(problems[1].empty());
	CHECK(problems[2].empty());
	CHECK(problems[3].empty());
	CHECK(problems[4] == "No such entry");// renamed by the record before
	CHECK(problems[5] == std::format("Its parent ou=missing,{} does not exist", base));
	CHECK(problems[6] == "An entry with this name already exists");
	CHECK(s->entries(base, ldap::search_scope::base_object).error().code == ldap::errc::no_such_object);
}

TEST_CASE("applying records reports each failure")
{
	auto s = blocking_session::open(admin());
	REQUIRE(s);
	const std::string base = "ou=sandbox-apply,dc=example,dc=org";
	clear(*s, base);
	const auto doc =
	  parse_ldif(std::format("dn: {0}\nobjectClass: organizationalUnit\nou: sandbox-apply\n\n"
							 "dn: cn=gone,{0}\nchangetype: modify\nadd: description\ndescription: x\n-\n\n"
							 "dn: cn=Ånne,{0}\nobjectClass: person\ncn: Ånne\nsn: A\n\n"
							 "dn: cn=Ånne,{0}\nchangetype: modrdn\nnewrdn: cn=Anne\ndeleteoldrdn: 1\n",
		base));
	REQUIRE(doc.records.size() == 4);
	CHECK(s->apply(doc.records[0]));
	const auto missing = s->apply(doc.records[1]);
	REQUIRE_FALSE(missing);
	CHECK(missing.error().code == ldap::errc::no_such_object);
	CHECK(s->apply(doc.records[2]));
	CHECK(s->apply(doc.records[3]));
	auto renamed = s->entries("cn=Anne," + base, ldap::search_scope::base_object);
	REQUIRE(renamed);
	CHECK(values(renamed->front(), "cn") == std::vector<std::string>{ "Anne" });
	clear(*s, base);
}
