#include "model.hpp"

#include <catch2/catch_test_macros.hpp>

#include <string>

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

TEST_CASE("format_value shows binary values as base64 or a size")
{
	CHECK(format_value("cn", "Zoë").text == "Zoë");
	CHECK_FALSE(format_value("cn", "Zoë").binary);
	const auto small = format_value("jpegPhoto", "\xFF\xD8\xFF");
	CHECK(small.binary);
	CHECK(small.text == "/9j/");
	CHECK(format_value("userCertificate;binary", "text").binary);
	const auto large = format_value("audio", std::string(500, '\0'));
	CHECK(large.binary);
	CHECK(large.text == "<500 bytes>");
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
