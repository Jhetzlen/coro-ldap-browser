// Paging through the generated container of tests/run_test_server.sh
// (BROWSER_TEST_LARGE entries under BROWSER_TEST_LARGE_DN); skipped without it.
#include "blocking_session.hpp"
#include "session.hpp"

#include <catch2/catch_test_macros.hpp>

#include <cstdlib>
#include <format>
#include <optional>
#include <set>
#include <string>

using namespace browser;

namespace {

auto env(const char *name) -> std::string
{
	const char *v = std::getenv(name);// NOLINT(concurrency-mt-unsafe): read-only
	return v != nullptr ? v : "";
}

struct large_fixture
{
	connect_params params{};
	std::string dn{};
	std::size_t count = 0;
};

// Needs more than two pages of `page`.
auto large(std::size_t page) -> large_fixture
{
	large_fixture f{
		.params = { .host = env("BROWSER_TEST_HOST"), .port = env("BROWSER_TEST_PORT") },
		.dn = env("BROWSER_TEST_LARGE_DN"),
	};
	const auto n = env("BROWSER_TEST_LARGE");
	f.count = n.empty() ? 0 : std::stoul(n);
	if (f.params.host.empty() || f.dn.empty() || f.count <= 2 * page) {
		SKIP("no large container: run under tests/run_test_server.sh with BROWSER_TEST_LARGE > " << 2 * page);
	}
	f.params.auth = auth_method::simple;
	f.params.bind_dn = env("BROWSER_TEST_BIND_DN");
	f.params.password = env("BROWSER_TEST_PASSWORD");
	f.params.allow_cleartext_passwords = true;
	return f;
}

// Every page from the first, each DN once; the sort order checked when the
// server sorted.
auto page_all(blocking_session &s, const std::string &dn, std::int32_t size) -> std::set<std::string>
{
	std::set<std::string> seen;
	std::optional<page_token> next;
	std::string last;
	std::size_t pages = 0;
	do {
		auto page = s.children_page(dn, next ? &*next : nullptr, size);
		REQUIRE(page);
		CHECK(page->children.size() <= static_cast<std::size_t>(size));
		for (const auto &c : page->children) {
			CHECK(seen.insert(c.dn).second);
			if (page->sorted) {
				CHECK(last < c.dn);
				last = c.dn;
			}
		}
		if (page->next) {
			CHECK(page->next->loaded == seen.size());
		}
		next = std::move(page->next);
		++pages;
	} while (next && pages < 1000);
	return seen;
}

}// namespace

TEST_CASE("children come in pages, sorted by the server when it can")
{
	const auto f = large(500);
	auto s = blocking_session::open(f.params);
	REQUIRE(s);
	auto first = s->children_page(f.dn, nullptr, 500);
	REQUIRE(first);
	CHECK(first->children.size() == 500);
	REQUIRE(first->next);
	if (s->support().sort) {
		CHECK(first->sorted);
		CHECK(first->children.front().dn == "cn=Person 00001," + f.dn);
		CHECK(first->next->sort_key == "cn");
	}
	if (s->support().vlv) {
		CHECK(first->next->offset == 501);
		CHECK(first->next->total == static_cast<std::int32_t>(f.count));
	}
	CHECK(page_all(*s, f.dn, 500).size() == f.count);
}

TEST_CASE("a page after another paged search on the connection is still right")
{
	const auto f = large(400);
	auto s = blocking_session::open(f.params);
	REQUIRE(s);
	std::set<std::string> seen;
	auto page = s->children_page(f.dn, nullptr, 400);
	REQUIRE(page);
	for (const auto &c : page->children) {
		seen.insert(c.dn);
	}
	REQUIRE(page->next);
	// Paged too: OpenLDAP keeps one paged search per connection.
	auto other = s->quick_search(f.dn, ldap::search_scope::single_level, "(sn=0*)", match_mode::contains, {}, 10);
	REQUIRE(other);
	CHECK(other->entries.size() == 10);
	CHECK(other->next);
	std::optional<page_token> next = page->next;
	while (next) {
		auto more = s->children_page(f.dn, &*next, 400);
		REQUIRE(more);
		for (const auto &c : more->children) {
			CHECK(seen.insert(c.dn).second);
		}
		next = std::move(more->next);
	}
	CHECK(seen.size() == f.count);
}

TEST_CASE("search results come in pages to the end")
{
	const auto f = large(300);
	auto s = blocking_session::open(f.params);
	REQUIRE(s);
	std::set<std::string> seen;
	std::optional<page_token> next;
	do {
		auto hits = s->quick_search(f.dn,
		  ldap::search_scope::single_level,
		  "(objectClass=inetOrgPerson)",
		  match_mode::contains,
		  {},
		  300,
		  next ? &*next : nullptr);
		REQUIRE(hits);
		CHECK(hits->entries.size() <= 300);
		for (const auto &e : hits->entries) {
			CHECK(seen.insert(e.dn).second);
		}
		if (hits->next) {
			CHECK(hits->limited);
			CHECK(hits->note == std::format("Showing the first {} results — refine your search", seen.size()));
		}
		next = std::move(hits->next);
	} while (next);
	CHECK(seen.size() == f.count);
}

TEST_CASE("every child and the whole subtree of a large container")
{
	const auto f = large(tree_page_size / 2);
	auto s = blocking_session::open(f.params);
	REQUIRE(s);
	auto all = s->children(f.dn);
	REQUIRE(all);
	CHECK(all->size() == f.count);
	auto subtree = s->subtree(f.dn);
	REQUIRE(subtree);
	CHECK(subtree->size() == f.count + 1);
	CHECK(subtree->back() == f.dn);
}
