// Against the slapd of tests/run_test_server.sh; skipped without it.
#include "dump.hpp"
#include "session.hpp"
#include "worker.hpp"

#include <catch2/catch_test_macros.hpp>

#include <algorithm>
#include <cstdlib>
#include <future>
#include <sstream>
#include <string>

using namespace browser;

namespace {

auto env(const char *name) -> std::string
{
	const char *v = std::getenv(name);// NOLINT(concurrency-mt-unsafe): read-only
	return v != nullptr ? v : "";
}

auto server(bool bind = true) -> connect_params
{
	connect_params p{ .url = env("BROWSER_TEST_URL"), .allow_cleartext_passwords = true };
	if (p.url.empty()) {
		SKIP("BROWSER_TEST_URL not set: run under tests/run_test_server.sh");
	}
	if (bind) {
		p.bind_dn = env("BROWSER_TEST_BIND_DN");
		p.password = env("BROWSER_TEST_PASSWORD");
	}
	return p;
}

auto has(const std::vector<tree_child> &children, std::string_view dn) -> const tree_child *
{
	const auto it = std::ranges::find(children, dn, &tree_child::dn);
	return it != children.end() ? &*it : nullptr;
}

}// namespace

TEST_CASE("session reads the naming contexts from the root DSE")
{
	auto s = session::open(server(false));
	REQUIRE(s);
	CHECK(s->roots() == std::vector<std::string>{ "dc=example,dc=org" });
}

TEST_CASE("session lists children with hasSubordinates")
{
	auto p = server();
	p.base_dn = "dc=example,dc=org";
	auto s = session::open(p);
	REQUIRE(s);
	auto children = s->children("dc=example,dc=org");
	REQUIRE(children);
	CHECK(children->size() == 3);
	const auto *people = has(*children, "ou=people,dc=example,dc=org");
	REQUIRE(people != nullptr);
	CHECK(people->has_children == true);
	const auto *equipe = has(*children, "ou=Équipe,dc=example,dc=org");
	REQUIRE(equipe != nullptr);
	CHECK(equipe->has_children == false);
}

TEST_CASE("session reads UTF-8 and binary values")
{
	auto s = session::open(server());
	REQUIRE(s);
	auto e = s->read("cn=Jürgen Müller,ou=people,dc=example,dc=org", false);
	REQUIRE(e);
	REQUIRE(e->find("sn") != nullptr);
	CHECK(e->find("sn")->front() == "Müller");
	CHECK(e->find("description")->front() == "日本語のテキスト, Ελληνικά, emoji 🌍");
	CHECK(e->find("entryUUID") == nullptr);

	auto op = s->read("cn=Jürgen Müller,ou=people,dc=example,dc=org", true);
	REQUIRE(op);
	CHECK(op->find("entryUUID") != nullptr);

	auto jdoe = s->read("uid=jdoe,ou=people,dc=example,dc=org", false);
	REQUIRE(jdoe);
	const auto rows = attribute_rows(*jdoe);
	CHECK(std::ranges::count(rows, std::string("mail"), &attribute_row::name) == 2);
	const auto photo = std::ranges::find(rows, std::string("jpegPhoto"), &attribute_row::name);
	REQUIRE(photo != rows.end());
	CHECK(photo->binary);

	auto big = s->read("cn=binary,ou=people,dc=example,dc=org", false);
	REQUIRE(big);
	CHECK(format_value("audio", big->find("audio")->front()).text == "<300 bytes>");
}

TEST_CASE("session searches with a UTF-8 filter")
{
	auto s = session::open(server());
	REQUIRE(s);
	auto hits = s->search("dc=example,dc=org", ldap::search_scope::whole_subtree, "(sn=müller)");
	REQUIRE(hits);
	CHECK(hits->dns == std::vector<std::string>{ "cn=Jürgen Müller,ou=people,dc=example,dc=org" });
	CHECK(hits->note.empty());

	auto all = s->search("ou=people,dc=example,dc=org", parse_scope("one"), "");
	REQUIRE(all);
	CHECK(all->dns.size() == 4);

	auto bad = s->search("dc=example,dc=org", ldap::search_scope::whole_subtree, "(sn=");
	CHECK_FALSE(bad);
}

TEST_CASE("session reports LDAP result codes")
{
	auto s = session::open(server());
	REQUIRE(s);
	auto missing = s->read("cn=nobody,dc=example,dc=org", false);
	REQUIRE_FALSE(missing);
	CHECK(describe(missing.error()).starts_with("LDAP 32"));

	auto p = server();
	p.password = "wrong";
	auto refused = session::open(p);
	REQUIRE_FALSE(refused);
	CHECK(describe(refused.error()).starts_with("LDAP 49"));
}

TEST_CASE("session refuses a cleartext password unless allowed")
{
	auto p = server();
	p.allow_cleartext_passwords = false;
	auto s = session::open(p);
	REQUIRE_FALSE(s);
	CHECK(s.error().code == ldap::client_errc::tls_required);
}

TEST_CASE("the worker runs a session off the calling thread")
{
	auto p = server();
	worker w;
	std::promise<std::size_t> roots;
	w.post([&] {
		auto s = session::open(p);
		roots.set_value(s ? s->roots().size() : 0);
	});
	CHECK(roots.get_future().get() == 1);
}

TEST_CASE("dump prints the tree with its attributes")
{
	std::ostringstream out;
	std::ostringstream err;
	const auto p = server();
	REQUIRE(dump(p, out, err) == 0);
	const std::string text = out.str();
	CHECK(text.find("dc=example,dc=org\n") == 0);
	CHECK(text.find("\n  ou=Équipe\n") != std::string::npos);
	CHECK(text.find("\n    cn=Zoë, the second\n") != std::string::npos);
	CHECK(text.find("description: 日本語のテキスト") != std::string::npos);
	CHECK(text.find("audio:: <300 bytes>") != std::string::npos);
	CHECK(err.str().empty());
}
