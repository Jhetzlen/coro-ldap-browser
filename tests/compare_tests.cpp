#include "blocking_session.hpp"
#include "compare.hpp"
#include "session.hpp"

#include <catch2/catch_test_macros.hpp>

#include <algorithm>
#include <cstdlib>
#include <string>

using namespace browser;

namespace {

auto env(const char *name) -> std::string
{
	const char *v = std::getenv(name);// NOLINT(concurrency-mt-unsafe): read-only
	return v != nullptr ? v : "";
}

auto entry(std::string dn,
  std::initializer_list<std::pair<std::string_view, std::initializer_list<std::string_view>>> attrs) -> ldap::entry
{
	ldap::entry e;
	e.dn = dn;
	for (const auto &[type, values] : attrs) {
		e.attributes.emplace_back(ldap::attribute_description::unchecked(type), values);
	}
	return e;
}

const auto schema = directory_schema(ldap::server_schema::parse(
  std::vector<std::pmr::string>{
	"( 2.5.4.3 NAME ( 'cn' 'commonName' ) EQUALITY caseIgnoreMatch SYNTAX 1.3.6.1.4.1.1466.115.121.1.15 )",
	"( 2.5.4.31 NAME 'member' EQUALITY distinguishedNameMatch SYNTAX 1.3.6.1.4.1.1466.115.121.1.12 )",
	"( 0.9.2342.19200300.100.1.1 NAME 'uid' EQUALITY caseIgnoreMatch SYNTAX 1.3.6.1.4.1.1466.115.121.1.15 )",
	"( 2.5.4.20 NAME 'telephoneNumber' EQUALITY telephoneNumberMatch SYNTAX 1.3.6.1.4.1.1466.115.121.1.50 )",
	"( 2.5.4.13 NAME 'description' EQUALITY caseExactMatch SYNTAX 1.3.6.1.4.1.1466.115.121.1.15 )",
  },
  {}));

auto compared(const ldap::entry &e, std::string_view base, const std::set<std::string> &ignored = {}) -> compared_entry
{
	compared_entry out;
	REQUIRE(make_compared(e, base, &schema, ignored, out));
	return out;
}

}// namespace

TEST_CASE("values compare by their equality rule")
{
	CHECK(equality_key("caseIgnoreMatch", "Jürgen  MÜLLER") == equality_key("2.5.13.2", "jürgen müller"));
	CHECK(equality_key("caseExactMatch", "Ä") != equality_key("caseExactMatch", "ä"));
	CHECK(equality_key("telephoneNumberMatch", "+33 1-23") == equality_key("telephoneNumberMatch", "+33123"));
	CHECK(equality_key("distinguishedNameMatch", "CN=Zoë\\, the second,DC=Example")
		  == equality_key("distinguishedNameMatch", "cn=ZOË\\2C the second,dc=example"));
	CHECK(equality_key("", "A") != equality_key("", "a"));
	CHECK(
	  ignore_list("userPassword, modifiersName;  x") == std::set<std::string>{ "userpassword", "modifiersname", "x" });
}

TEST_CASE("entries are keyed by their DN below the base")
{
	const auto e = compared(entry("CN=Jürgen,ou=People,dc=a", {}), "ou=people,dc=a");
	CHECK(e.relative == "CN=Jürgen");
	CHECK(e.key == compared(entry("cn=JÜRGEN,ou=people,dc=a", {}), "ou=people,dc=a").key);
	CHECK(compared(entry("ou=people,dc=a", {}), "ou=People,dc=a").key.empty());
	compared_entry outside;
	CHECK_FALSE(make_compared(entry("cn=x,ou=groups,dc=a", {}), "ou=people,dc=a", &schema, {}, outside));
}

TEST_CASE("two entries give an attribute diff")
{
	const auto left = compared(entry("uid=j,ou=p,dc=prod",
								 { { "uid", { "j" } },
								   { "commonName", { "Jane Doe" } },
								   { "telephoneNumber", { "+33 1 23" } },
								   { "member", { "CN=A,dc=x", "cn=b,dc=x" } },
								   { "description", { "old" } },
								   { "userPassword", { "secret" } } }),
	  "ou=p,dc=prod",
	  { "userpassword" });
	const auto right = compared(entry("uid=J,ou=p,dc=staging",
								  { { "uid", { "J" } },
									{ "cn", { "jane doe" } },
									{ "telephoneNumber", { "+33123" } },
									{ "member", { "cn=a,dc=x", "cn=c,dc=x" } },
									{ "mail", { "j@example.org" } } }),
	  "ou=p,dc=staging",
	  { "userpassword" });
	CHECK(left.key == right.key);
	const auto diffs = compare_attributes(left, right);
	REQUIRE(diffs.size() == 6);
	const auto find = [&diffs](std::string_view name) -> const attribute_diff * {
		const auto it = std::ranges::find(diffs, name, &attribute_diff::name);
		return it == diffs.end() ? nullptr : &*it;
	};
	REQUIRE(find("cn") != nullptr);
	CHECK(find("cn")->kind == diff_kind::same);
	CHECK(find("telephoneNumber")->kind == diff_kind::same);
	CHECK(find("description")->kind == diff_kind::only_left);
	CHECK(find("mail")->kind == diff_kind::only_right);
	REQUIRE(find("member") != nullptr);
	CHECK(find("member")->kind == diff_kind::different);
	CHECK(find("member")->left == std::vector<std::string>{ "cn=b,dc=x" });
	CHECK(find("member")->right == std::vector<std::string>{ "cn=c,dc=x" });
	CHECK(find("member")->common.size() == 1);
	CHECK(find("userPassword") == nullptr);
	CHECK(diffs.front().kind != diff_kind::same);
}

TEST_CASE("a subtree compare lists entries only on one side or different, parents first")
{
	subtree_compare c(3);
	CHECK(c.add(compare_side::left,
	  { compared(entry("ou=p,dc=l", {}), "ou=p,dc=l"),
		compared(entry("cn=b,ou=p,dc=l", { { "cn", { "b" } } }), "ou=p,dc=l") }));
	CHECK(c.add(compare_side::right,
			{ compared(entry("cn=c,ou=p,dc=r", {}), "ou=p,dc=r"),
			  compared(entry("cn=B,ou=p,dc=r", { { "cn", { "B" } }, { "uid", { "b" } } }), "ou=p,dc=r"),
			  compared(entry("ou=p,dc=r", {}), "ou=p,dc=r") })
		  == false);
	CHECK(c.capped());
	const auto rows = c.rows();
	REQUIRE(rows.size() == 3);
	CHECK(rows[0].key.empty());
	CHECK(rows[0].kind == diff_kind::same);
	CHECK(rows[1].kind == diff_kind::different);
	CHECK(rows[1].attributes == 1);
	CHECK(rows[2].kind == diff_kind::only_right);
	CHECK(c.find(compare_side::left, rows[2].key) == nullptr);
	CHECK(c.find(compare_side::right, rows[2].key) != nullptr);
}

TEST_CASE("the differences as text, of the kinds shown")
{
	subtree_compare c;
	(void)c.add(compare_side::left,
	  { compared(entry("ou=p,dc=l", {}), "ou=p,dc=l"),
		compared(entry("cn=a,ou=p,dc=l", {}), "ou=p,dc=l"),
		compared(entry("cn=b,ou=p,dc=l", { { "description", { "old" } } }), "ou=p,dc=l") });
	(void)c.add(compare_side::right,
	  { compared(entry("ou=p,dc=r", {}), "ou=p,dc=r"),
		compared(entry("cn=b,ou=p,dc=r", { { "description", { "new" } } }), "ou=p,dc=r") });
	const auto rows = c.rows();
	CHECK(compare_report(c, rows, { true, true, true, false })
		  == "Only on the left: cn=a,ou=p,dc=l\n"
			 "Different: cn=b,ou=p,dc=l\n"
			 "  - description: old\n"
			 "  + description: new\n");
	CHECK(compare_report(c, rows, { false, false, false, true }) == "Same: ou=p,dc=l\n");
}

TEST_CASE("the other side starts at the same DN when that server holds it")
{
	CHECK(matching_base("ou=p,dc=a", { "dc=b", "dc=a" }) == "ou=p,dc=a");
	CHECK(matching_base("ou=p,dc=a", { "dc=b" }) == "dc=b");
	CHECK(matching_base("ou=p,dc=a", {}) == "ou=p,dc=a");
}

TEST_CASE("session pages a subtree for a compare")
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
	auto s = blocking_session::open(p);
	REQUIRE(s);
	const std::string base = "ou=people,dc=example,dc=org";
	subtree_compare c;
	for (const auto side : { compare_side::left, compare_side::right }) {
		std::optional<page_token> next;
		int pages = 0;
		do {
			auto page = s->entries_page(base, ldap::search_scope::whole_subtree, next ? &*next : nullptr, 3);
			REQUIRE(page);
			std::vector<compared_entry> entries;
			for (const auto &e : page->entries) {
				compared_entry x;
				if (make_compared(e, base, s->schema().get(), {}, x)) {
					entries.push_back(std::move(x));
				}
			}
			CHECK(c.add(side, std::move(entries)));
			next = page->next;
			++pages;
		} while (next);
		CHECK(pages > 1);
	}
	const auto rows = c.rows();
	REQUIRE(rows.size() > 3);
	CHECK(std::ranges::all_of(rows, [](const compare_row &r) { return r.kind == diff_kind::same; }));

	auto one = s->entries_page("uid=jdoe," + base, ldap::search_scope::base_object, nullptr, 10);
	auto two = s->entries_page("cn=Anne Martin," + base, ldap::search_scope::base_object, nullptr, 10);
	REQUIRE(one);
	REQUIRE(two);
	REQUIRE(one->entries.size() == 1);
	REQUIRE(two->entries.size() == 1);
	compared_entry l;
	compared_entry r;
	REQUIRE(make_compared(one->entries.front(), "uid=jdoe," + base, s->schema().get(), {}, l));
	REQUIRE(make_compared(two->entries.front(), "cn=Anne Martin," + base, s->schema().get(), {}, r));
	CHECK(l.key == r.key);
	const auto diffs = compare_attributes(l, r);
	CHECK(std::ranges::any_of(diffs, [](const attribute_diff &d) { return d.kind != diff_kind::same; }));
}
