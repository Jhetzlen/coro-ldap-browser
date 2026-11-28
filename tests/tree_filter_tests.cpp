#include "tree_filter.hpp"

#include <catch2/catch_test_macros.hpp>

#include <algorithm>
#include <format>
#include <string>
#include <vector>

using namespace browser;

namespace {

const std::string base = "dc=example,dc=org";
const std::string people = "ou=people,dc=example,dc=org";
const std::string jdoe = "uid=jdoe,ou=people,dc=example,dc=org";
const std::string asmith = "uid=asmith,ou=people,dc=example,dc=org";
const std::string admins = "cn=admins,ou=groups,dc=example,dc=org";

auto labels(const std::vector<tree_row> &rows) -> std::vector<std::string>
{
	std::vector<std::string> out;
	for (const auto &r : rows) {
		out.push_back(std::format("{}{}{}", std::string(static_cast<std::size_t>(r.depth) * 2, ' '), r.label, r.match ? " *" : ""));
	}
	return out;
}

}// namespace

TEST_CASE("filtered_tree shows the results and the path down to each, expanded")
{
	filtered_tree f;
	f.reset({ base });
	CHECK(f.empty());
	CHECK(f.rows().empty());
	const std::vector<filter_match> hits{
		{ .dn = jdoe, .kind = entry_kind::person },
		{ .dn = admins, .kind = entry_kind::group },
		{ .dn = asmith, .kind = entry_kind::person },
	};
	const auto unknown = f.add(hits);
	CHECK(f.matches() == 3);
	CHECK(labels(f.rows())
		  == std::vector<std::string>{
			"dc=example,dc=org",
			"  ou=groups",
			"    cn=admins *",
			"  ou=people",
			"    uid=asmith *",
			"    uid=jdoe *",
		  });
	const auto rows = f.rows();
	CHECK(rows[0].expanded);
	CHECK(rows[0].expandable);
	CHECK_FALSE(rows[0].match);
	CHECK(rows[2].kind == entry_kind::group);
	CHECK_FALSE(rows[2].expandable);
	CHECK(rows[3].kind == entry_kind::unit);// from the RDN, until read
	// The ancestors no loaded tree knows, to read; never the root or a result.
	CHECK(std::ranges::is_permutation(
	  unknown, std::vector<std::string>{ "ou=groups,dc=example,dc=org", "ou=people,dc=example,dc=org" }));
}

TEST_CASE("filtered_tree takes the spelling and kind of the nodes the tree has loaded")
{
	dit_tree full;
	full.reset({ base });
	(void)full.toggle(base);
	full.set_children(base, { { .dn = "OU=People,dc=example,dc=org", .has_children = true, .kind = entry_kind::domain } });

	filtered_tree f;
	f.reset({ base });
	const std::vector<filter_match> hits{ { .dn = jdoe, .kind = entry_kind::person } };
	const auto unknown = f.add(hits, &full);
	CHECK(unknown.empty());
	const auto rows = f.rows();
	REQUIRE(rows.size() == 3);
	CHECK(rows[1].dn == "OU=People,dc=example,dc=org");
	CHECK(rows[1].kind == entry_kind::domain);
	CHECK(f.find("ou=people,dc=example,dc=org") == "OU=People,dc=example,dc=org");

	const auto many = full.known({ "ou=PEOPLE,dc=example,dc=org", "ou=nowhere", base });
	REQUIRE(many.size() == 3);
	CHECK(many[0]->dn == "OU=People,dc=example,dc=org");
	CHECK_FALSE(many[1]);
	CHECK(many[2]->dn == base);
}

TEST_CASE("filtered_tree adds the next page of results, ignoring repeats")
{
	filtered_tree f;
	f.reset({ base });
	const std::vector<filter_match> first{ { .dn = jdoe, .kind = entry_kind::person } };
	(void)f.add(first);
	CHECK(f.toggle(people) == toggle_result::collapsed);
	CHECK(f.rows().size() == 2);

	const std::vector<filter_match> next{
		{ .dn = "UID=jdoe,ou=people,dc=example,dc=org", .kind = entry_kind::person },
		{ .dn = asmith, .kind = entry_kind::person },
	};
	const auto unknown = f.add(next);
	CHECK(unknown.empty());// ou=people was made before
	CHECK(f.matches() == 2);
	// The new result's path is expanded again.
	CHECK(labels(f.rows())
		  == std::vector<std::string>{
			"dc=example,dc=org",
			"  ou=people",
			"    uid=asmith *",
			"    uid=jdoe *",
		  });
}

TEST_CASE("filtered_tree: a result can be an ancestor of another, or a root")
{
	filtered_tree f;
	f.reset({ base });
	const std::vector<filter_match> hits{
		{ .dn = jdoe, .kind = entry_kind::person },
		{ .dn = people, .kind = entry_kind::unit },
		{ .dn = base, .kind = entry_kind::domain },
	};
	const auto unknown = f.add(hits);
	CHECK(unknown.empty());// ou=people turned out to be a result
	CHECK(labels(f.rows())
		  == std::vector<std::string>{
			"dc=example,dc=org *",
			"  ou=people *",
			"    uid=jdoe *",
		  });
	f.set_kind(people, entry_kind::other);// a read for a result changes nothing
	CHECK(f.rows()[1].kind == entry_kind::unit);
}

TEST_CASE("filtered_tree toggles nodes with filtered children only")
{
	filtered_tree f;
	f.reset({ base });
	const std::vector<filter_match> hits{ { .dn = jdoe, .kind = entry_kind::person } };
	(void)f.add(hits);
	CHECK(f.toggle(jdoe) == toggle_result::none);
	CHECK(f.toggle("cn=nowhere") == toggle_result::none);
	CHECK(f.toggle(base) == toggle_result::collapsed);
	CHECK(f.rows().size() == 1);
	CHECK_FALSE(f.rows()[0].expanded);
	CHECK(f.toggle(base) == toggle_result::expanded);
	CHECK(f.rows().size() == 3);// ou=people kept its state
}

TEST_CASE("filtered_tree hangs results under the deepest root, else at the top")
{
	filtered_tree f;
	f.reset({ "dc=org", base, "o=other" });
	const std::vector<filter_match> hits{
		{ .dn = jdoe, .kind = entry_kind::person },
		{ .dn = "cn=x,o=elsewhere", .kind = entry_kind::other },
		{ .dn = "cn=y,o=other", .kind = entry_kind::other },
	};
	const auto unknown = f.add(hits);
	CHECK(labels(f.rows())
		  == std::vector<std::string>{
			"dc=example,dc=org",
			"  ou=people",
			"    uid=jdoe *",
			"o=other",
			"  cn=y *",
			"o=elsewhere",
			"  cn=x *",
		  });
	CHECK(std::ranges::count(unknown, std::string("o=elsewhere")) == 1);
	f.set_kind("o=elsewhere", entry_kind::domain);
	CHECK(f.rows()[5].kind == entry_kind::domain);
}

TEST_CASE("filtered_tree reads few ancestors and never whole containers")
{
	// 5000 results spread over 50 containers of a large one: only those 50
	// ancestors are asked for, and at most max_unknown at a time.
	filtered_tree f;
	f.reset({ base });
	std::vector<filter_match> hits;
	for (int i = 0; i < 5000; ++i) {
		hits.push_back({ .dn = std::format("cn=p{},ou=c{},ou=large,{}", i, i % 50, base), .kind = entry_kind::person });
	}
	const auto unknown = f.add(hits, nullptr, 20);
	CHECK(unknown.size() == 20);
	CHECK(f.matches() == 5000);
	CHECK(f.rows().size() == 1 + 1 + 50 + 5000);
	f.clear();
	CHECK(f.empty());
	CHECK(f.matches() == 0);
}
