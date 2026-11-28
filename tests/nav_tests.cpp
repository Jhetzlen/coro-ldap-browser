#include "nav.hpp"
#include "profiles.hpp"

#include <catch2/catch_test_macros.hpp>

#include <algorithm>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <string>
#include <vector>

using namespace browser;

namespace {

auto dns(const std::vector<palette_hit> &hits) -> std::vector<std::string>
{
	std::vector<std::string> out;
	for (const auto &h : hits) {
		out.push_back(h.dn);
	}
	return out;
}

}// namespace

TEST_CASE("entry_history goes back and forward through visited entries")
{
	entry_history h;
	CHECK_FALSE(h.can_back());
	CHECK_FALSE(h.can_forward());
	CHECK_FALSE(h.current());
	CHECK_FALSE(h.go(-1));

	h.visit("cn=a,dc=x");
	h.visit("cn=b,dc=x");
	h.visit("CN=B, DC=X");// the same entry: not recorded twice
	h.visit("");
	h.visit("cn=c,dc=x");
	REQUIRE(h.entries().size() == 3);
	CHECK(h.current() == "cn=c,dc=x");
	CHECK(h.can_back());
	CHECK_FALSE(h.can_forward());
	CHECK(h.peek(-1) == "cn=b,dc=x");
	CHECK(h.peek(1) == std::nullopt);
	CHECK(h.peek(0) == std::nullopt);

	REQUIRE(h.go(-1));
	REQUIRE(h.go(-1));
	CHECK(h.current() == "cn=a,dc=x");
	CHECK_FALSE(h.can_back());
	CHECK_FALSE(h.go(-1));
	CHECK(h.peek(2) == "cn=c,dc=x");
	REQUIRE(h.go(1));
	CHECK(h.current() == "cn=b,dc=x");
	// What a back/forward step selects is visited again: nothing changes.
	h.visit("cn=b,dc=x");
	CHECK(h.entries().size() == 3);
	CHECK(h.can_forward());

	// A new entry from the middle drops what was ahead.
	h.visit("cn=d,dc=x");
	CHECK(h.entries() == std::vector<std::string>{ "cn=a,dc=x", "cn=b,dc=x", "cn=d,dc=x" });
	CHECK_FALSE(h.can_forward());
	CHECK(h.position() == 2);

	h.clear();
	CHECK(h.entries().empty());
	CHECK_FALSE(h.can_back());
}

TEST_CASE("entry_history keeps the newest entries up to its cap")
{
	entry_history h(3);
	for (const char *dn : { "cn=1", "cn=2", "cn=3", "cn=4", "cn=5" }) {
		h.visit(dn);
	}
	CHECK(h.entries() == std::vector<std::string>{ "cn=3", "cn=4", "cn=5" });
	CHECK(h.position() == 2);
	REQUIRE(h.go(-2));
	CHECK(h.current() == "cn=3");
	CHECK_FALSE(h.go(-1));

	entry_history one(0);// at least one
	one.visit("cn=1");
	one.visit("cn=2");
	CHECK(one.entries() == std::vector<std::string>{ "cn=2" });
}

TEST_CASE("entry_history lists each entry once, the most recent first")
{
	entry_history h;
	for (const char *dn : { "cn=a", "cn=b", "cn=a", "cn=c", "cn=d" }) {
		h.visit(dn);
	}
	REQUIRE(h.go(-1));// at cn=c, cn=d ahead
	CHECK(h.recent() == std::vector<std::string>{ "cn=c", "cn=a", "cn=b", "cn=d" });
	CHECK(entry_history{}.recent().empty());
}

TEST_CASE("bookmarks are pinned once and unpinned by DN")
{
	std::vector<std::string> b;
	CHECK(toggle_bookmark(b, "cn=a,dc=x"));
	CHECK(toggle_bookmark(b, "cn=b,dc=x"));
	CHECK_FALSE(toggle_bookmark(b, ""));
	CHECK(is_bookmarked(b, "CN=A,dc=X"));
	CHECK(b == std::vector<std::string>{ "cn=a,dc=x", "cn=b,dc=x" });
	CHECK_FALSE(toggle_bookmark(b, "cn=A, dc=x"));// unpinned: the same DN
	CHECK(b == std::vector<std::string>{ "cn=b,dc=x" });
	CHECK_FALSE(remove_bookmark(b, "cn=a,dc=x"));
	CHECK(remove_bookmark(b, "cn=b,dc=x"));
	CHECK(b.empty());
}

TEST_CASE("bookmarks are saved with their connection")
{
	const auto dir = std::filesystem::temp_directory_path() / "coro-ldap-browser-nav-tests";
	std::filesystem::remove_all(dir);
	const auto file = dir / "profiles.conf";
	const std::vector<profile> saved{
		{ .name = "prod",
		  .params = { .host = "ldap.example.org" },
		  .bookmarks = { "cn=Jürgen Müller,ou=people,dc=example,dc=org", "cn=a\\,b,dc=example,dc=org", "dc=example,dc=org" } },
		{ .name = "none", .params = { .host = "h" } },
		{ .name = "newline", .params = { .host = "h" }, .bookmarks = { "cn=line\nbreak,dc=x" } },
	};
	REQUIRE(save_profiles(file, saved));
	{
		std::ifstream in(file);
		const std::string text{ std::istreambuf_iterator<char>(in), {} };
		CHECK(text.find("\nbookmark=cn=Jürgen Müller,ou=people,dc=example,dc=org\n") != std::string::npos);
		CHECK(text.find("bookmark=cn=line\\nbreak,dc=x\n") != std::string::npos);
	}
	const auto loaded = load_profiles(file);
	REQUIRE(loaded.size() == 3);
	CHECK(loaded[0].bookmarks == saved[0].bookmarks);
	CHECK(loaded[1].bookmarks.empty());
	CHECK(loaded[2].bookmarks == saved[2].bookmarks);
	CHECK(loaded[0].params.host == "ldap.example.org");
	std::filesystem::remove_all(dir);
}

TEST_CASE("bookmarks and saved searches are both kept with their connection")
{
	const auto dir = std::filesystem::temp_directory_path() / "coro-ldap-browser-nav-search-tests";
	std::filesystem::remove_all(dir);
	const auto file = dir / "profiles.conf";
	profile p{ .name = "prod", .params = { .host = "ldap.example.org" }, .bookmarks = { "ou=people,dc=example,dc=org", "dc=example,dc=org" } };
	p.search = {
		.searches = { { .name = "Martins", .text = "martin", .mode = 1, .base = "ou=people,dc=example,dc=org", .scope = 1 },
		  { .name = "All mail", .text = "(mail=*)", .mode = 0, .base = "", .scope = 2 } },
		.columns = { "mail", "sn" },
		.table = true,
	};
	REQUIRE(save_profiles(file, { p }));
	const auto loaded = load_profiles(file);
	REQUIRE(loaded.size() == 1);
	CHECK(loaded[0].bookmarks == p.bookmarks);
	CHECK(loaded[0].search == p.search);
	// Saved again as loaded: nothing lost.
	REQUIRE(save_profiles(file, loaded));
	const auto again = load_profiles(file);
	REQUIRE(again.size() == 1);
	CHECK(again[0].bookmarks == p.bookmarks);
	CHECK(again[0].search == p.search);
	std::filesystem::remove_all(dir);
}

TEST_CASE("looks_like_dn and rdn_name")
{
	CHECK(looks_like_dn("cn=Marie Martin,ou=people,dc=example,dc=org"));
	CHECK(looks_like_dn("dc=org"));
	CHECK_FALSE(looks_like_dn("Marie"));
	CHECK_FALSE(looks_like_dn(""));
	CHECK_FALSE(looks_like_dn("=x,,"));
	CHECK(rdn_name("cn=Jürgen Müller,ou=people,dc=example,dc=org") == "Jürgen Müller");
	CHECK(rdn_name("cn=a\\,b,dc=x") == "a,b");
	CHECK(rdn_name("Marie") == "Marie");
}

TEST_CASE("palette_matches ranks names: whole, start, word start, inside, DN")
{
	const std::vector<palette_candidate> c{
		{ .dn = "cn=Paul Martinez,ou=people,dc=example,dc=org", .kind = entry_kind::person },
		{ .dn = "cn=Martin,ou=people,dc=example,dc=org", .kind = entry_kind::person },
		{ .dn = "cn=Marie Martin,ou=people,dc=example,dc=org", .kind = entry_kind::person },
		{ .dn = "cn=Martina,ou=people,dc=example,dc=org", .kind = entry_kind::person },
		{ .dn = "cn=admins,ou=martin-groups,dc=example,dc=org", .kind = entry_kind::group },
		{ .dn = "cn=lemartinet,ou=people,dc=example,dc=org", .kind = entry_kind::person },
		{ .dn = "cn=Anna Schmidt,ou=people,dc=example,dc=org", .kind = entry_kind::person },
	};
	const auto hits = palette_matches("martin", c);
	CHECK(dns(hits)
		  == std::vector<std::string>{
			"cn=Martin,ou=people,dc=example,dc=org",// whole name
			"cn=Martina,ou=people,dc=example,dc=org",// its start
			"cn=Marie Martin,ou=people,dc=example,dc=org",// a word's start, shorter DN first
			"cn=Paul Martinez,ou=people,dc=example,dc=org",
			"cn=lemartinet,ou=people,dc=example,dc=org",// inside
			"cn=admins,ou=martin-groups,dc=example,dc=org",// in the DN only
		  });
	REQUIRE_FALSE(hits.empty());
	CHECK(hits.front().name == "Martin");
	CHECK(hits.front().kind == entry_kind::person);

	// Unicode case folding; several words, each anywhere in the DN.
	const std::vector<palette_candidate> u{
		{ .dn = "cn=Jürgen Müller,ou=people,dc=example,dc=org" },
		{ .dn = "cn=Léa Moreau,ou=people,dc=example,dc=org" },
	};
	CHECK(dns(palette_matches("MÜLLER", u)) == std::vector<std::string>{ u[0].dn });
	CHECK(dns(palette_matches("  léa  ", u)) == std::vector<std::string>{ u[1].dn });
	CHECK(dns(palette_matches("moreau people", u)) == std::vector<std::string>{ u[1].dn });
	CHECK(palette_matches("nobody", u).empty());
}

TEST_CASE("palette_matches prefers bookmarks, then recent history, and lists each DN once")
{
	const std::vector<palette_candidate> c{
		{ .dn = "cn=Marie Curie,ou=people,dc=x", .source = palette_source::bookmark },
		{ .dn = "cn=Marie Martin,ou=people,dc=x", .source = palette_source::history },
		{ .dn = "cn=Marie Dubois,ou=people,dc=x", .source = palette_source::history },
		{ .dn = "cn=Marie,ou=people,dc=x", .source = palette_source::tree },
		{ .dn = "CN=Marie Curie,OU=people,DC=x", .kind = entry_kind::person, .source = palette_source::tree },
		{ .dn = "cn=Marie Dubois,ou=people,dc=x", .source = palette_source::bookmark },
	};
	const auto hits = palette_matches("marie", c);
	REQUIRE(hits.size() == 4);
	CHECK(hits[0].dn == "cn=Marie,ou=people,dc=x");// the whole name beats any source
	CHECK(hits[1].dn == "cn=Marie Curie,ou=people,dc=x");
	CHECK(hits[1].source == palette_source::bookmark);
	CHECK(hits[1].kind == entry_kind::person);// from the tree's copy
	CHECK(hits[2].dn == "cn=Marie Dubois,ou=people,dc=x");
	CHECK(hits[2].source == palette_source::bookmark);// its better source
	CHECK(hits[3].dn == "cn=Marie Martin,ou=people,dc=x");

	// No query: bookmarks then history, in their order; not the tree.
	CHECK(dns(palette_matches("", c))
		  == std::vector<std::string>{
			"cn=Marie Curie,ou=people,dc=x",
			"cn=Marie Dubois,ou=people,dc=x",// bookmarked too
			"cn=Marie Martin,ou=people,dc=x",
		  });
	CHECK(palette_matches("marie", c, 2).size() == 2);
}

TEST_CASE("palette_matches takes a typed or pasted DN")
{
	const std::vector<palette_candidate> c{
		{ .dn = "ou=people,dc=example,dc=org", .kind = entry_kind::unit },
		{ .dn = "cn=Marie Martin,ou=people,dc=example,dc=org", .kind = entry_kind::person },
		{ .dn = "cn=Marie Curie,ou=people,dc=example,dc=org", .kind = entry_kind::person },
		{ .dn = "cn=x,ou=other,dc=example,dc=org" },
	};
	// The same DN, spelt differently: first, and no typed hit.
	auto hits = palette_matches("CN=Marie Martin,OU=People,DC=example,DC=org", c);
	REQUIRE_FALSE(hits.empty());
	CHECK(hits.front().dn == "cn=Marie Martin,ou=people,dc=example,dc=org");
	CHECK(std::ranges::none_of(hits, [](const auto &h) { return h.source == palette_source::typed; }));

	// The start of DNs: those, then the text as typed.
	hits = palette_matches("cn=marie", c);
	CHECK(dns(hits)
		  == std::vector<std::string>{
			"cn=Marie Curie,ou=people,dc=example,dc=org",
			"cn=Marie Martin,ou=people,dc=example,dc=org",
			"cn=marie",
		  });
	CHECK(hits.back().source == palette_source::typed);

	// A DN nothing loaded knows: offered as typed, before the DNs below it.
	hits = palette_matches("ou=people,dc=example,dc=org,", c);// not a DN: no typed hit
	CHECK(std::ranges::none_of(hits, [](const auto &h) { return h.source == palette_source::typed; }));
	hits = palette_matches("cn=Léa Moreau,ou=people,dc=example,dc=org", c);
	REQUIRE(hits.size() == 1);
	CHECK(hits[0].source == palette_source::typed);
	CHECK(hits[0].name == "Léa Moreau");
	hits = palette_matches("dc=example,dc=org", c);
	REQUIRE(hits.size() == 5);
	CHECK(hits[0].source == palette_source::typed);
	CHECK(hits[0].kind == entry_kind::domain);
	CHECK(hits[1].dn == "ou=people,dc=example,dc=org");// contains it, shorter first
}

TEST_CASE("dit_tree::nodes lists every loaded node, depth first")
{
	dit_tree t;
	t.reset({ "dc=example,dc=org" });
	REQUIRE(t.toggle("dc=example,dc=org") == toggle_result::needs_load);
	t.set_children("dc=example,dc=org",
	  { { .dn = "ou=people,dc=example,dc=org", .has_children = true },
		{ .dn = "ou=groups,dc=example,dc=org", .has_children = true } });
	REQUIRE(t.toggle("ou=people,dc=example,dc=org") == toggle_result::needs_load);
	t.set_children("ou=people,dc=example,dc=org", { { .dn = "cn=a,ou=people,dc=example,dc=org" } });
	REQUIRE(t.toggle("ou=people,dc=example,dc=org") == toggle_result::collapsed);
	const auto nodes = t.nodes();
	std::vector<std::string> names;
	for (const auto &n : nodes) {
		names.push_back(n.dn);
	}
	CHECK(names
		  == std::vector<std::string>{
			"dc=example,dc=org",
			"ou=groups,dc=example,dc=org",
			"ou=people,dc=example,dc=org",
			"cn=a,ou=people,dc=example,dc=org",
		  });
}
