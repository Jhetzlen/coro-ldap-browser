#include "model.hpp"

#include <catch2/catch_test_macros.hpp>

#include <algorithm>
#include <string>
#include <vector>

using namespace browser;

TEST_CASE("is_text accepts UTF-8 text and refuses binary")
{
	CHECK(is_text("plain"));
	CHECK(is_text("Jürgen Müller 日本語 🌍"));
	CHECK(is_text("two\nlines\ttab"));
	CHECK_FALSE(is_text(std::string("nul\0byte", 8)));
	CHECK_FALSE(is_text("\xFF\xD8\xFF\xE0"));
	CHECK_FALSE(is_text("\xC0\x80"));// overlong
	CHECK_FALSE(is_text("\xED\xA0\x80"));// surrogate
	CHECK_FALSE(is_text("\xE2\x82"));// truncated
}

TEST_CASE("base64 pads")
{
	CHECK(base64("") == "");
	CHECK(base64("f") == "Zg==");
	CHECK(base64("fo") == "Zm8=");
	CHECK(base64("foo") == "Zm9v");
	CHECK(base64("foobar") == "Zm9vYmFy");
}

TEST_CASE("format_value summarizes binary values and keeps their base64")
{
	CHECK(format_value("cn", "Zoë").text == "Zoë");
	CHECK_FALSE(format_value("cn", "Zoë").binary);
	const auto photo = format_value("jpegPhoto", "\xFF\xD8\xFF");
	CHECK(photo.binary);
	CHECK(photo.text == "<3 bytes, image/jpeg>");
	CHECK(photo.full == "/9j/");
	CHECK(format_value("userCertificate;binary", "text").binary);
	const auto large = format_value("audio", std::string(500, '\0'));
	CHECK(large.text == "<500 bytes>");
	CHECK(large.full.size() == 668);
}

TEST_CASE("format_value keeps long and multi-line text to one line")
{
	const auto lines = format_value("description", "first line\nsecond");
	CHECK(lines.text == "first line…");
	CHECK(lines.full == "first line\nsecond");
	std::string longer;
	for (int i = 0; i < 300; ++i) {
		longer += "é";
	}
	const auto cut = format_value("description", longer);
	CHECK(cut.text.size() == max_line_chars * 2 + std::string_view("…").size());
	CHECK(cut.full == longer);
}

TEST_CASE("filter_rows matches attribute names ignoring case")
{
	const std::vector<attribute_row> rows{
		{ .name = "objectClass", .value = "top" },
		{ .name = "mail", .value = "a@x" },
		{ .name = "mail", .value = "b@x", .first = false },
		{ .name = "givenName", .value = "Zoë" },
	};
	CHECK(filter_rows(rows, "").size() == 4);
	CHECK(filter_rows(rows, "MAI").size() == 2);
	CHECK(filter_rows(rows, "name").front().name == "givenName");
	CHECK(filter_rows(rows, "zzz").empty());
}

TEST_CASE("same_dn compares DNs, not strings")
{
	CHECK(same_dn("cn=Zoë,DC=Example,dc=org", "CN=Zoë, dc=example,dc=org"));
	CHECK_FALSE(same_dn("cn=a,dc=org", "cn=b,dc=org"));
}

TEST_CASE("attribute_rows gives one row per value")
{
	ldap::entry e;
	e.dn = "uid=jdoe,dc=example,dc=org";
	e.attributes.emplace_back(
	  ldap::attribute::unchecked("mail"), std::initializer_list<std::string_view>{ "a@x", "b@x" });
	e.attributes.emplace_back(ldap::attribute::unchecked("cn"), std::initializer_list<std::string_view>{ "John" });
	const auto rows = attribute_rows(e);
	REQUIRE(rows.size() == 3);
	CHECK(rows[0].name == "mail");
	CHECK(rows[0].first);
	CHECK(rows[1].value == "b@x");
	CHECK_FALSE(rows[1].first);
	CHECK(rows[2].name == "cn");
}

TEST_CASE("rdn_label unescapes the leftmost RDN")
{
	CHECK(rdn_label("cn=Jürgen Müller,ou=people,dc=example,dc=org") == "cn=Jürgen Müller");
	CHECK(rdn_label("cn=Zoë\\, the second,ou=people") == "cn=Zoë, the second");
	CHECK(rdn_label("cn=a+sn=b,dc=x") == "cn=a+sn=b");
	CHECK(rdn_label("") == "Root DSE");
	CHECK(rdn_label("not a dn") == "not a dn");
}

TEST_CASE("dit_tree loads lazily and flattens the expanded nodes")
{
	dit_tree t;
	t.reset({ "dc=example,dc=org" });
	REQUIRE(t.rows().size() == 1);
	CHECK(t.rows()[0].expandable);

	CHECK(t.toggle("dc=example,dc=org") == toggle_result::needs_load);
	CHECK(t.rows()[0].loading);
	CHECK(t.toggle("dc=example,dc=org") == toggle_result::none);
	t.set_children("dc=example,dc=org",
	  {
		{ .dn = "ou=people,dc=example,dc=org", .has_children = true },
		{ .dn = "ou=Équipe,dc=example,dc=org", .has_children = false },
		{ .dn = "ou=groups,dc=example,dc=org" },
	  });
	auto rows = t.rows();
	REQUIRE(rows.size() == 4);
	CHECK(rows[0].expanded);
	CHECK(rows[1].label == "ou=groups");
	CHECK(rows[1].expandable);
	CHECK(rows[2].label == "ou=people");
	CHECK(rows[3].label == "ou=Équipe");
	CHECK_FALSE(rows[3].expandable);
	CHECK(rows[3].depth == 1);

	CHECK(t.toggle("ou=Équipe,dc=example,dc=org") == toggle_result::none);
	CHECK(t.toggle("ou=groups,dc=example,dc=org") == toggle_result::needs_load);
	t.set_children("ou=groups,dc=example,dc=org", {});
	CHECK_FALSE(t.rows()[1].expandable);

	CHECK(t.toggle("dc=example,dc=org") == toggle_result::collapsed);
	CHECK(t.rows().size() == 1);
	CHECK(t.toggle("dc=example,dc=org") == toggle_result::expanded);
	CHECK(t.rows().size() == 4);
}

TEST_CASE("dit_tree retries a failed load")
{
	dit_tree t;
	t.reset({ "dc=example,dc=org" });
	CHECK(t.toggle("dc=example,dc=org") == toggle_result::needs_load);
	t.set_failed("dc=example,dc=org");
	CHECK_FALSE(t.rows()[0].loading);
	CHECK(t.toggle("dc=example,dc=org") == toggle_result::needs_load);
	CHECK(t.toggle("ou=missing") == toggle_result::none);
}

TEST_CASE("dit_tree reveals an entry, loading its ancestors one at a time")
{
	dit_tree t;
	t.reset({ "dc=example,dc=org" });
	const std::string target = "cn=Jürgen Müller,ou=people,dc=example,dc=org";
	auto step = t.reveal(target);
	CHECK_FALSE(step.visible);
	CHECK(step.load == "dc=example,dc=org");
	t.set_children(step.load, { { .dn = "ou=people,dc=example,dc=org" }, { .dn = "ou=groups,dc=example,dc=org" } });
	step = t.reveal(target);
	CHECK(step.load == "ou=people,dc=example,dc=org");
	t.set_children(step.load, { { .dn = target, .has_children = false } });
	step = t.reveal(target);
	CHECK(step.visible);
	const auto rows = t.rows();
	CHECK(std::ranges::find(rows, target, &tree_row::dn) != rows.end());

	CHECK_FALSE(t.reveal("cn=x,dc=elsewhere").visible);
	CHECK(t.reveal("cn=x,dc=elsewhere").load.empty());
	CHECK(t.reveal("cn=gone,ou=people,dc=example,dc=org").load.empty());
}

TEST_CASE("dit_tree reload forgets the children")
{
	dit_tree t;
	t.reset({ "dc=example,dc=org" });
	CHECK(t.toggle("dc=example,dc=org") == toggle_result::needs_load);
	t.set_children("dc=example,dc=org", { { .dn = "ou=a,dc=example,dc=org" } });
	REQUIRE(t.rows().size() == 2);
	CHECK(t.reload("dc=example,dc=org"));
	CHECK(t.rows().size() == 1);
	CHECK(t.rows()[0].loading);
	CHECK_FALSE(t.reload("dc=nowhere"));
}
