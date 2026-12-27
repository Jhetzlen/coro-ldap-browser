#include "model.hpp"

#include <catch2/catch_test_macros.hpp>

#include <algorithm>
#include <format>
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
	CHECK(photo.text == "image/jpeg · 3 bytes");
	CHECK(photo.full == "/9j/");
	CHECK(format_value("userCertificate;binary", "text").binary);
	const auto large = format_value("audio", std::string(500, '\0'));
	CHECK(large.text == "binary · 500 bytes");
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

TEST_CASE("filter_rows matches attribute names and values ignoring case")
{
	const std::vector<attribute_row> rows{
		{ .name = "objectClass", .value = "top" },
		{ .name = "mail", .value = "a@x" },
		{ .name = "mail", .value = "b@x", .first = false },
		{ .name = "givenName", .value = "Zoë", .full = "Zoë" },
		{ .name = "userPassword", .value = "{SSHA}x", .full = "{SSHA}x" },
	};
	CHECK(filter_rows(rows, "").size() == 5);
	CHECK(filter_rows(rows, "MAI").size() == 2);
	CHECK(filter_rows(rows, "name").front().name == "givenName");
	CHECK(filter_rows(rows, "zo").size() == 1);// values too
	CHECK(filter_rows(rows, "ssha").empty());// but never a password's
	CHECK(filter_rows(rows, "zzz").empty());
}

TEST_CASE("same_dn compares DNs, not strings")
{
	CHECK(same_dn("cn=Zoë,DC=Example,dc=org", "CN=Zoë, dc=example,dc=org"));
	CHECK_FALSE(same_dn("cn=a,dc=org", "cn=b,dc=org"));
	// dn_key: LDAPprep case folding beyond ASCII, AVAs in any order.
	CHECK(same_dn("cn=ZOË,dc=org", "cn=zoë,dc=org"));
	CHECK(same_dn("cn=a+uid=b,dc=org", "UID=b+cn=A,dc=org"));
	CHECK(same_dn("not a dn", "NOT A DN"));
}

TEST_CASE("attribute_rows gives one row per value, grouped by section")
{
	ldap::entry e;
	e.dn = "uid=jdoe,dc=example,dc=org";
	e.attributes.emplace_back(
	  ldap::attribute_description::unchecked("objectClass"), std::initializer_list<std::string_view>{ "inetOrgPerson" });
	e.attributes.emplace_back(
	  ldap::attribute_description::unchecked("mail"), std::initializer_list<std::string_view>{ "a@x", "b@x" });
	e.attributes.emplace_back(ldap::attribute_description::unchecked("cn"), std::initializer_list<std::string_view>{ "John" });
	e.attributes.emplace_back(ldap::attribute_description::unchecked("carLicense"), std::initializer_list<std::string_view>{ "X" });
	ldap::entry op;
	op.attributes.emplace_back(ldap::attribute_description::unchecked("entryUUID"), std::initializer_list<std::string_view>{ "u" });
	const auto rows = attribute_rows(e, &op);
	REQUIRE(rows.size() == 5);
	CHECK(rows[0].name == "cn");
	CHECK(rows[0].group == section::identity);
	CHECK(rows[1].name == "mail");
	CHECK(rows[1].first);
	CHECK(rows[2].value == "b@x");
	CHECK_FALSE(rows[2].first);
	CHECK(rows[3].group == section::other);
	CHECK(rows[4].group == section::operational);
	CHECK(section_title(rows[4].group) == "Operational");
	CHECK(display_name(e) == "John");
	CHECK(kind_of(e.find("objectClass")) == entry_kind::person);
}

TEST_CASE("entry helpers for the card and the search box")
{
	CHECK(initials("Jürgen Müller") == "JM");
	CHECK(initials("élodie") == "é");
	CHECK(initials("Παναγιώτης Κωνσταντινόπουλος") == "ΠΚ");
	CHECK(initials("") == "?");
	CHECK(avatar_slot("x") == avatar_slot("x"));
	CHECK(avatar_slot("x") >= 0);
	CHECK(avatar_slot("x") < 8);
	CHECK(parent_text("cn=Zoë\\, the second,ou=people,dc=org") == "ou=people,dc=org");
	CHECK(parent_text("dc=org").empty());
	CHECK(kind_of_dn("ou=people,dc=org") == entry_kind::unit);
	CHECK(kind_of_dn("dc=example,dc=org") == entry_kind::domain);
	CHECK(section_of("userPassword") == section::security);
	CHECK(section_of("pwdChangedTime") == section::security);
	CHECK(section_of("MAIL;lang-de") == section::contact);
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
	step = t.reveal("CN=Jürgen Müller,ou=people,dc=example,dc=org");
	CHECK(step.visible);
	CHECK(step.dn == target);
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

TEST_CASE("dit_tree pages long child lists behind a \"Show more\" row")
{
	const std::string parent = "ou=large,dc=example,dc=org";
	const auto child = [&parent](int i) { return tree_child{ .dn = std::format("cn=Person {:05},{}", i, parent) }; };
	dit_tree t;
	t.reset({ parent });
	CHECK(t.toggle(parent) == toggle_result::needs_load);
	t.set_children(parent, { child(2), child(1) }, page_token{ .cookie = "c1", .loaded = 2, .total = 5 }, true);
	auto rows = t.rows();
	REQUIRE(rows.size() == 4);
	CHECK(rows[1].label == "cn=Person 00002");// the server's order
	CHECK(rows[3].more);
	CHECK(rows[3].dn == parent);
	CHECK(rows[3].depth == 1);
	CHECK(rows[3].label == "Show more · 2 of 5 loaded");
	REQUIRE(t.more(parent) != nullptr);
	CHECK(t.more(parent)->cookie == "c1");

	CHECK(t.load_more(parent));
	CHECK_FALSE(t.load_more(parent));
	CHECK(t.rows().back().loading);
	t.more_failed(parent);
	CHECK_FALSE(t.rows().back().loading);

	CHECK(t.load_more(parent));
	t.append_children(parent, { child(1), child(3) }, page_token{ .cookie = "c2", .loaded = 4, .total = 5 }, true);
	rows = t.rows();
	REQUIRE(rows.size() == 5);// the duplicate dropped
	CHECK(rows[3].label == "cn=Person 00003");
	CHECK(rows[4].label == "Show more · 4 of 5 loaded");

	t.append_children(parent, { child(4) }, std::nullopt, true);
	rows = t.rows();
	REQUIRE(rows.size() == 5);
	CHECK_FALSE(rows.back().more);
	CHECK(t.more(parent) == nullptr);
	CHECK_FALSE(t.load_more(parent));
}

TEST_CASE("dit_tree: an empty first page with a cookie can still be expanded")
{
	const std::string parent = "ou=hidden,dc=example,dc=org";
	dit_tree t;
	t.reset({ parent });
	REQUIRE(t.toggle(parent) == toggle_result::needs_load);
	t.set_children(parent, {}, page_token{ .cookie = "c1", .loaded = 0 });
	auto rows = t.rows();
	REQUIRE(rows.size() == 2);
	CHECK(rows[0].expandable);
	CHECK(rows[0].expanded);
	CHECK(rows[1].more);
	CHECK(t.load_more(parent));
	t.append_children(parent, { { .dn = "cn=a," + parent } }, std::nullopt, false);
	rows = t.rows();
	REQUIRE(rows.size() == 2);
	CHECK(rows[1].label == "cn=a");

	dit_tree none;
	none.reset({ parent });
	(void)none.toggle(parent);
	none.set_children(parent, {});
	CHECK_FALSE(none.rows()[0].expandable);
}

TEST_CASE("dit_tree sorts unsorted pages by label as they come")
{
	const std::string parent = "ou=large,dc=example,dc=org";
	dit_tree t;
	t.reset({ parent });
	(void)t.toggle(parent);
	t.set_children(
	  parent, { { .dn = "cn=b," + parent }, { .dn = "cn=d," + parent } }, page_token{ .cookie = "x", .loaded = 2 });
	t.append_children(parent, { { .dn = "cn=a," + parent }, { .dn = "cn=c," + parent } }, std::nullopt, false);
	const auto rows = t.rows();
	REQUIRE(rows.size() == 5);
	CHECK(rows[1].label == "cn=a");
	CHECK(rows[4].label == "cn=d");
}

TEST_CASE("dit_tree reveals an entry not loaded yet among a long list")
{
	const std::string parent = "ou=large,dc=example,dc=org";
	const std::string far = "cn=Person 40000," + parent;
	dit_tree t;
	t.reset({ parent });
	(void)t.toggle(parent);
	t.set_children(parent, { { .dn = "cn=Person 00001," + parent } }, page_token{ .cookie = "x", .loaded = 1 });
	const auto step = t.reveal(far);
	CHECK(step.visible);
	CHECK(step.dn == far);
	t.append_children(parent, { { .dn = far } }, std::nullopt, false);
	const auto rows = t.rows();
	CHECK(std::ranges::count(rows, far, &tree_row::dn) == 1);

	// The server spells the DN differently from the reveal(): still one row.
	dit_tree spelled;
	spelled.reset({ parent });
	(void)spelled.toggle(parent);
	spelled.set_children(parent, { { .dn = "cn=Person 00001," + parent } }, page_token{ .cookie = "x", .loaded = 1 });
	REQUIRE(spelled.reveal("cn=ZOË,ou=large,dc=example,dc=org").visible);
	spelled.append_children(parent, { { .dn = "cn=Zoë," + parent } }, std::nullopt, false);
	CHECK(spelled.rows().size() == 3);// the parent, Person 00001 and Zoë once

	dit_tree done;
	done.reset({ parent });
	(void)done.toggle(parent);
	done.set_children(parent, { { .dn = "cn=Person 00001," + parent } });
	CHECK_FALSE(done.reveal(far).visible);
	CHECK(done.reload(parent));
	CHECK(done.more(parent) == nullptr);
}

TEST_CASE("a password is offered on accounts, not on groups or containers")
{
	const auto fits = [](std::initializer_list<const char *> classes) {
		std::pmr::vector<std::pmr::string> names;
		for (const char *c : classes) {
			names.emplace_back(c);
		}
		return password_fits(kind_of(&names));
	};
	CHECK(fits({ "top", "inetOrgPerson" }));
	CHECK(fits({ "account", "simpleSecurityObject" }));
	CHECK(fits({ "applicationProcess" }));
	CHECK_FALSE(fits({ "top", "organizationalUnit" }));
	CHECK_FALSE(fits({ "posixGroup" }));
	CHECK_FALSE(fits({ "groupOfNames" }));
	CHECK_FALSE(fits({ "dcObject", "organization" }));
}
