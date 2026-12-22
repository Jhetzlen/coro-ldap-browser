#include "profiles.hpp"
#include "results_table.hpp"
#include "saved_search.hpp"

#include <catch2/catch_test_macros.hpp>

#include <chrono>
#include <filesystem>
#include <string>
#include <vector>

using namespace browser;

namespace {

auto hit(std::string title, std::vector<std::vector<std::string>> cells) -> search_hit
{
	return { .dn = "cn=" + title + ",dc=x", .title = title, .cells = std::move(cells) };
}

auto titles(std::span<const search_hit> hits, const std::vector<std::size_t> &order) -> std::vector<std::string>
{
	std::vector<std::string> out;
	for (const auto i : order) {
		out.push_back(hits[i].title);
	}
	return out;
}

}// namespace

TEST_CASE("the collator sorts by the locale, not by bytes")
{
	const text_collator fr("fr_FR");
	CHECK(fr.compare("élodie", "Emma") < 0);// é sorts with e, case second
	CHECK(fr.compare("Zoé", "émile") > 0);
	CHECK(fr.compare("a", "B") < 0);
	CHECK(fr.compare("abc", "abc") == 0);
	const text_collator sv("sv_SE");
	CHECK(sv.compare("ö", "z") > 0);// Swedish: ö after z
	CHECK(fr.compare("ö", "z") < 0);
}

TEST_CASE("table_order: text by collation, numbers and dates by value, empty last")
{
	const std::vector<search_hit> hits{
		hit("Émile", { { "10" }, { "20261127120000Z" }, { "zeta" } }),
		hit("anna", { { "9" }, { "20250101000000Z" }, {} }),
		hit("Zoé", { {}, { "20261201000000Z" }, { "Alpha" } }),
		hit("bob", { { "-3" }, {}, { "éclair" } }),
	};
	std::vector<std::vector<std::string>> texts;
	for (const auto &h : hits) {
		std::vector<std::string> row;
		for (const auto &c : h.cells) {
			row.push_back(c.empty() ? std::string() : c.front());
		}
		texts.push_back(row);
	}
	const text_collator collator("fr_FR");
	CHECK(titles(hits, table_order(hits, texts, -1, true, collator)) == std::vector<std::string>{ "anna", "bob", "Émile", "Zoé" });
	CHECK(titles(hits, table_order(hits, texts, -1, false, collator)) == std::vector<std::string>{ "Zoé", "Émile", "bob", "anna" });
	// Numbers: 9 before 10 (not "10" < "9"), the empty cell last either way.
	CHECK(titles(hits, table_order(hits, texts, 0, true, collator)) == std::vector<std::string>{ "bob", "anna", "Émile", "Zoé" });
	CHECK(titles(hits, table_order(hits, texts, 0, false, collator)) == std::vector<std::string>{ "Émile", "anna", "bob", "Zoé" });
	CHECK(titles(hits, table_order(hits, texts, 1, true, collator)) == std::vector<std::string>{ "anna", "Émile", "Zoé", "bob" });
	CHECK(titles(hits, table_order(hits, texts, 2, true, collator)) == std::vector<std::string>{ "Zoé", "bob", "Émile", "anna" });
	// Ties keep the order the server returned.
	const std::vector<search_hit> same{ hit("b", { { "x" } }), hit("a", { { "x" } }), hit("c", { { "x" } }) };
	const std::vector<std::vector<std::string>> same_texts{ { "x" }, { "x" }, { "x" } };
	CHECK(titles(same, table_order(same, same_texts, 0, true, collator)) == std::vector<std::string>{ "b", "a", "c" });
	CHECK(titles(same, table_order(same, same_texts, 0, false, collator)) == std::vector<std::string>{ "b", "a", "c" });
}

TEST_CASE("cell_text reads values like the entry view")
{
	using namespace std::chrono;
	const auto now = sys_days(year(2026) / 11 / 27) + hours(12);
	const date_formatter dates("UTC", "en_US");
	CHECK(cell_text("mail", std::vector<std::string>{ "a@x.org" }, nullptr, now, dates) == "a@x.org");
	CHECK(cell_text("mail", std::vector<std::string>{ "a@x.org", "b@x.org" }, nullptr, now, dates) == "a@x.org; b@x.org");
	CHECK(cell_text("mail", std::vector<std::string>{ "1", "2", "3", "4", "5" }, nullptr, now, dates) == "1; 2; 3 +2");
	CHECK(cell_text("description", std::vector<std::string>{ "two\nlines" }, nullptr, now, dates) == "two lines");
	CHECK(cell_text("jpegPhoto", std::vector<std::string>{ std::string("\xFF\xD8\xFF\x00", 4) }, nullptr, now, dates) == "4 bytes");
	CHECK(cell_text("mail", std::vector<std::string>{}, nullptr, now, dates).empty());
	// A FILETIME and a GeneralizedTime: relative, then the date.
	CHECK(cell_text("pwdLastSet", std::vector<std::string>{ "0" }, nullptr, now, dates) == "Must change at next logon");
	CHECK(cell_text("modifyTimestamp", std::vector<std::string>{ "20261126120000Z" }, nullptr, now, dates).starts_with("1 day ago"));
	CHECK(cell_text("Password expires", std::vector<std::string>{ "20261207120000Z" }, nullptr, now, dates).starts_with("in 10 days"));
	CHECK(cell_text("userAccountControl", std::vector<std::string>{ "514" }, nullptr, now, dates).contains("Disabled"));
}

TEST_CASE("the table's export: the columns shown, in order")
{
	const std::vector<std::string> columns{ "mail", "cn", "jpegPhoto" };
	const auto h = hit("Zoé", { { "z@x.org", "zoe@x.org" }, {}, { std::string("\x01\x02\x03", 3) } });
	const auto e = table_entry(h, columns);
	CHECK(e.dn == "cn=Zoé,dc=x");
	REQUIRE(e.find("mail") != nullptr);
	CHECK(e.find("mail")->size() == 2);
	CHECK(e.find("cn") == nullptr);// an empty cell: no attribute
	const std::vector<ldap::entry> entries{ e, table_entry(hit("a,b", { { "\"q\"" }, { "a" }, {} }), columns) };
	CHECK(table_csv(entries, columns)
		  == "\xEF\xBB\xBF"
			 "dn,mail,cn,jpegPhoto\r\n"
			 "\"cn=Zoé,dc=x\",\"z@x.org\nzoe@x.org\",,AQID\r\n"
			 "\"cn=a,b,dc=x\",\"\"\"q\"\"\",a,\r\n");
	// The same writer as the LDIF export's CSV: leading and trailing spaces quoted.
	const std::vector<ldap::entry> padded{ table_entry(hit("p", { {}, { " padded " }, {} }), columns) };
	CHECK(table_csv(padded, columns).ends_with(",,\" padded \",\r\n"));
}

TEST_CASE("the column picker: shown, then seen, then the schema; a typed name")
{
	const std::vector<std::pmr::string> types{
		"( 2.5.4.3 NAME 'cn' SYNTAX 1.3.6.1.4.1.1466.115.121.1.15 )",
		"( 0.9.2342.19200300.100.1.3 NAME 'mail' SYNTAX 1.3.6.1.4.1.1466.115.121.1.26 )",
		"( 2.5.4.20 NAME 'telephoneNumber' SYNTAX 1.3.6.1.4.1.1466.115.121.1.50 )",
	};
	const auto schema = directory_schema(ldap::server_schema::parse(types, {}));
	const std::vector<std::string> shown{ "mail" };
	const std::vector<std::string> seen{ "uid", "cn" };
	const auto all = column_choices(shown, seen, &schema, "");
	REQUIRE(all.size() == 4);
	CHECK(all[0].name == "mail");
	CHECK(all[0].checked);
	CHECK(all[1].name == "cn");
	CHECK(all[1].detail.starts_with("in these results"));
	CHECK(all[2].name == "uid");
	CHECK(all[3].name == "telephoneNumber");
	CHECK_FALSE(all[3].checked);
	const auto phone = column_choices(shown, seen, &schema, "PHONE");
	REQUIRE(phone.size() == 2);
	CHECK(phone[0].name == "telephoneNumber");
	CHECK(phone[1].name == "PHONE");// last: as typed
	const auto typed = column_choices(shown, seen, &schema, "employeeID");
	REQUIRE(typed.size() == 1);
	CHECK(typed[0].name == "employeeID");
	CHECK(typed[0].detail.contains("as typed"));
	CHECK(column_choices(shown, seen, nullptr, "no such(").empty());
	CHECK(valid_column_name("msDS-User-Account-Control-Computed"));
	CHECK(valid_column_name("userCertificate;binary"));
	CHECK(valid_column_name("2.5.4.3"));
	CHECK_FALSE(valid_column_name("cn)(x"));
	CHECK_FALSE(valid_column_name("-x"));
}

TEST_CASE("saved searches and columns: names, and kept with the profile")
{
	CHECK(split_columns(" cn, mail,,CN ,telephoneNumber") == std::vector<std::string>{ "cn", "mail", "telephoneNumber" });
	CHECK(join_columns(std::vector<std::string>{ "cn", "mail" }) == "cn,mail");
	std::vector<saved_search> searches{ { .name = "Admins" }, { .name = "Admins (2)" } };
	CHECK(unique_search_name(searches, "admins") == "admins (3)");
	CHECK(unique_search_name(searches, "  Sales  ") == "Sales");
	CHECK(unique_search_name(searches, "") == "Search");
	CHECK(unique_search_name(searches, "Admins", 0) == "Admins");// renamed in place
	CHECK(suggested_search_name("  (mail=*)  ") == "(mail=*)");
	CHECK(suggested_search_name(std::string(39, 'a') + "éé") == std::string(39, 'a') + "…");

	const auto file = std::filesystem::current_path() / "saved_search_tests" / "profiles.conf";
	std::filesystem::remove_all(file.parent_path());
	profile p{ .name = "Prod", .params = { .host = "ldap.example.org" } };
	p.search = {
		.searches = {
		  { .name = "Martins in Sales", .text = "martin", .mode = 1, .base = "ou=Sales,dc=example,dc=org", .scope = 1 },
		  { .name = "Mail = x\ny", .text = "(mail=*@example.org)", .mode = 0, .base = "", .scope = 2 },
		},
		.columns = { "mail", "telephoneNumber" },
		.table = true,
	};
	const profile bare{ .name = "Bare", .params = { .host = "h" } };
	REQUIRE(save_profiles(file, { p, bare }));
	const auto loaded = load_profiles(file);
	REQUIRE(loaded.size() == 2);
	CHECK(loaded[0].search == p.search);
	CHECK(loaded[1].search == search_settings{});
	std::filesystem::remove_all(file.parent_path());

	// Fields before any "search" and out-of-range numbers are ignored.
	search_settings s;
	CHECK(read_search_setting(s, "search_text", "x"));
	CHECK(s.searches.empty());
	CHECK(read_search_setting(s, "search", "n"));
	CHECK(read_search_setting(s, "search_scope", "7"));
	CHECK(read_search_setting(s, "search_mode", "z"));
	CHECK(s.searches.front().scope == 2);
	CHECK(s.searches.front().mode == 0);
	CHECK_FALSE(read_search_setting(s, "host", "h"));
}
