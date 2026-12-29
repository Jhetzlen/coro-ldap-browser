#include "entries.hpp"
#include "ldif.hpp"

#include <catch2/catch_test_macros.hpp>

#include <algorithm>
#include <optional>
#include <span>
#include <string>
#include <vector>

using namespace browser;

namespace {

auto binary_bytes() -> std::string
{
	std::string out;
	for (int i = 0; i < 256; ++i) {
		out.push_back(static_cast<char>(i));
	}
	return out;
}

// Each line of `text` at most 76 columns.
auto folded(std::string_view text) -> bool
{
	while (!text.empty()) {
		const auto nl = text.find('\n');
		if (text.substr(0, nl).size() > 76) {
			return false;
		}
		text = nl == std::string_view::npos ? std::string_view() : text.substr(nl + 1);
	}
	return true;
}

auto without_lines(std::vector<ldif_record> records) -> std::vector<ldif_record>
{
	for (auto &r : records) {
		r.line = 0;
	}
	return records;
}

}// namespace

TEST_CASE("SAFE-STRING values stay text, the others go base64")
{
	CHECK(ldif_safe("Jane Doe"));
	CHECK(ldif_safe(""));
	CHECK(ldif_safe("a:b<c"));
	CHECK_FALSE(ldif_safe("Jürgen"));
	CHECK_FALSE(ldif_safe(" leading"));
	CHECK_FALSE(ldif_safe("trailing "));
	CHECK_FALSE(ldif_safe(":colon"));
	CHECK_FALSE(ldif_safe("<less"));
	CHECK_FALSE(ldif_safe("two\nlines"));
	CHECK_FALSE(ldif_safe(std::string("nul\0here", 8)));
	CHECK(ldif_line("cn", "Jane Doe") == "cn: Jane Doe\n");
	CHECK(ldif_line("cn", "Jürgen") == "cn:: SsO8cmdlbg==\n");
	CHECK(ldif_line("description", "") == "description:\n");
}

TEST_CASE("long lines fold at 76 columns and unfold back")
{
	const std::string value(300, 'x');
	const auto line = ldif_line("description", value);
	CHECK(folded(line));
	CHECK(line.starts_with("description: xxx"));
	CHECK(line.find("\n x") != std::string::npos);
	const auto doc = parse_ldif("dn: cn=a,dc=example,dc=org\n" + line);
	REQUIRE(doc.records.size() == 1);
	REQUIRE(doc.records[0].attributes.size() == 1);
	CHECK(doc.records[0].attributes[0].values[0] == value);
	CHECK(ldif_fold(std::string(76, 'y')) == std::string(76, 'y'));
	CHECK(ldif_fold(std::string(77, 'y')) == std::string(76, 'y') + "\n y");
}

TEST_CASE("entries round-trip through LDIF with UTF-8 and binary values")
{
	const std::vector<ldap::entry> entries{
		make_entry("cn=Jürgen Müller,ou=people,dc=example,dc=org",
		  {
			{ "objectClass", { "top", "inetOrgPerson" } },
			{ "cn", { "Jürgen Müller" } },
			{ "sn", { "Müller" } },
			{ "description", { "日本語のテキスト", std::string(200, 'z'), " spaced " } },
			{ "jpegPhoto", { binary_bytes() } },
		  }),
		make_entry("cn=Zoë\\, the second,ou=people,dc=example,dc=org",
		  { { "objectClass", { "person" } }, { "cn", { "Zoë, the second" } }, { "sn", { "Zoë" } } }),
	};
	const auto text = to_ldif(std::span<const ldap::entry>(entries));
	CHECK(text.starts_with("version: 1\n\n"));
	CHECK(folded(text));
	CHECK(text.find("dn:: ") != std::string::npos);// a non-ASCII DN
	CHECK(text.find("Jürgen") == std::string::npos);

	const auto doc = parse_ldif(text);
	CHECK(doc.problems.empty());
	REQUIRE(doc.records.size() == 2);
	for (std::size_t i = 0; i < entries.size(); ++i) {
		const auto &r = doc.records[i];
		CHECK(r.content);
		CHECK(r.change == ldif_change::add);
		CHECK(r.dn == std::string(entries[i].dn));
		REQUIRE(r.attributes.size() == entries[i].attributes.size());
		for (std::size_t a = 0; a < r.attributes.size(); ++a) {
			CHECK(r.attributes[a].name == std::string(entries[i].attributes[a].type.text()));
			CHECK(std::ranges::equal(r.attributes[a].values,
			  entries[i].attributes[a].values,
			  [](std::string_view x, std::string_view y) { return x == y; }));
		}
	}
}

TEST_CASE("change records round-trip: add, modify, delete, modrdn")
{
	const std::vector<ldif_record> records{
		{ .dn = "cn=Ångström,ou=people,dc=example,dc=org",
		  .change = ldif_change::add,
		  .attributes = { { .name = "objectClass", .values = { "person" } },
			{ .name = "cn", .values = { "Ångström" } },
			{ .name = "sn", .values = { "Å" } },
			{ .name = "userCertificate;binary", .values = { binary_bytes() } } } },
		{ .dn = "cn=Jane,dc=example,dc=org",
		  .change = ldif_change::modify,
		  .modifications = { { .operation = ldif_operation::add,
							   .attribute = "mail",
							   .values = { "jane@example.org" } },
			{ .operation = ldif_operation::remove, .attribute = "description", .values = {} },
			{ .operation = ldif_operation::remove, .attribute = "telephoneNumber", .values = { "+1 555" } },
			{ .operation = ldif_operation::replace, .attribute = "title", .values = { "Ingénieure", "Chef" } },
			{ .operation = ldif_operation::replace, .attribute = "seeAlso", .values = {} },
			{ .operation = ldif_operation::increment, .attribute = "uidNumber", .values = { "1" } } } },
		{ .dn = "cn=Old,dc=example,dc=org", .change = ldif_change::remove },
		{ .dn = "cn=Old Name,dc=example,dc=org",
		  .change = ldif_change::modrdn,
		  .new_rdn = "cn=Nouveau Nom",
		  .delete_old_rdn = false,
		  .new_superior = "ou=Équipe,dc=example,dc=org" },
		{ .dn = "cn=x,dc=example,dc=org", .change = ldif_change::modrdn, .new_rdn = "cn=y" },
	};
	std::string text(ldif_version);
	for (const auto &r : records) {
		text += to_ldif(r);
	}
	CHECK(folded(text));
	CHECK(text.find("changetype: modify\nadd: mail\nmail: jane@example.org\n-\ndelete: description\n-\n")
		  != std::string::npos);
	const auto doc = parse_ldif(text);
	CHECK(doc.problems.empty());
	CHECK(without_lines(doc.records) == records);
}

TEST_CASE("LDIF parsing: comments, CRLF, folded base64, controls, URLs")
{
	const std::string text =
	  "version: 1\r\n"
	  "# a comment\r\n"
	  "#  folded comment\r\n"
	  "dn: cn=a,dc=example,dc=org\r\n"
	  "control: 1.2.840.113556.1.4.805 true\r\n"
	  "changetype: delete\r\n"
	  "\r\n"
	  "dn: cn=b,dc=example,dc=org\r\n"
	  "cn:: SsO8cmdlb\r\n"
	  " g==\r\n"
	  "jpegPhoto:< file:///photo.jpg\r\n";
	const auto doc = parse_ldif(text, [](std::string_view url) -> std::optional<std::string> {
		if (url == "file:///photo.jpg") {
			return std::string("\xFF\xD8\xFF", 3);
		}
		return std::nullopt;
	});
	CHECK(doc.problems.empty());
	REQUIRE(doc.records.size() == 2);
	CHECK(doc.records[0].change == ldif_change::remove);
	CHECK(doc.records[0].line == 4);
	CHECK(doc.records[1].content);
	CHECK(doc.records[1].attributes[0].values[0] == "Jürgen");
	CHECK(doc.records[1].attributes[1].values[0] == std::string("\xFF\xD8\xFF", 3));

	const auto no_loader = parse_ldif("dn: cn=c,dc=example,dc=org\njpegPhoto:< file:///photo.jpg\n");
	CHECK(no_loader.records.empty());
	REQUIRE(no_loader.problems.size() == 1);
	CHECK(no_loader.problems[0].line == 2);
}

TEST_CASE("LDIF keywords ignore case")
{
	const auto doc = parse_ldif(
	  "Version: 1\n"
	  "DN: cn=a,dc=example,dc=org\n"
	  "Control: 1.2.840.113556.1.4.805 true\n"
	  "changeType: Delete\n"
	  "\n"
	  "dn: cn=b,dc=example,dc=org\n"
	  "CHANGETYPE: ADD\n"
	  "cn: b\n"
	  "\n"
	  "dn: cn=c,dc=example,dc=org\n"
	  "ChangeType: Modify\n"
	  "Replace: mail\n"
	  "Mail: c@example.org\n"
	  "-\n"
	  "\n"
	  "dn: cn=d,dc=example,dc=org\n"
	  "Changetype: ModRDN\n"
	  "NewRDN: cn=e\n"
	  "DeleteOldRDN: 0\n"
	  "\n"
	  "dn: cn=f,dc=example,dc=org\n"
	  "changetype: MODDN\n"
	  "newrdn: cn=g\n"
	  "\n"
	  "dn: cn=h,dc=example,dc=org\n"
	  "changeType: Frobnicate\n");
	REQUIRE(doc.records.size() == 5);
	CHECK(doc.records[0].change == ldif_change::remove);
	CHECK(doc.records[0].line == 2);
	CHECK_FALSE(doc.records[0].content);
	CHECK(doc.records[1].change == ldif_change::add);
	CHECK_FALSE(doc.records[1].content);
	CHECK(doc.records[1].attributes.size() == 1);
	CHECK(doc.records[2].change == ldif_change::modify);
	REQUIRE(doc.records[2].modifications.size() == 1);
	CHECK(doc.records[2].modifications[0].values == std::vector<std::string>{ "c@example.org" });
	CHECK(doc.records[3].change == ldif_change::modrdn);
	CHECK_FALSE(doc.records[3].delete_old_rdn);
	CHECK(doc.records[4].change == ldif_change::modrdn);
	REQUIRE(doc.problems.size() == 1);
	CHECK(doc.problems[0].line == 26);
	CHECK(doc.problems[0].message == "unknown changetype \"Frobnicate\"");
}

TEST_CASE("bad records are left out with their line and why")
{
	const std::string text =
	  "dn: cn=ok,dc=example,dc=org\n"
	  "cn: ok\n"
	  "\n"
	  "cn: no dn\n"
	  "\n"
	  "dn: cn=x,dc=example,dc=org\n"
	  "changetype: frobnicate\n"
	  "\n"
	  "dn: cn=y,dc=example,dc=org\n"
	  "changetype: modify\n"
	  "replace: mail\n"
	  "cn: wrong attribute\n"
	  "\n"
	  "dn: cn=z,dc=example,dc=org\n"
	  "changetype: modrdn\n"
	  "deleteoldrdn: 1\n"
	  "\n"
	  "dn: cn=w,dc=example,dc=org\n"
	  "cn:: !!!notbase64\n"
	  "\n"
	  "dn: cn=last,dc=example,dc=org\n"
	  "changetype: modify\n"
	  "add: mail\n"
	  "mail: a@example.org\n";
	const auto doc = parse_ldif(text);
	REQUIRE(doc.records.size() == 2);
	CHECK(doc.records[0].dn == "cn=ok,dc=example,dc=org");
	CHECK(doc.records[1].dn == "cn=last,dc=example,dc=org");// the last "-" may be left out
	REQUIRE(doc.problems.size() == 5);
	CHECK(doc.problems[0].line == 4);
	CHECK(doc.problems[1].line == 7);
	CHECK(doc.problems[1].message == "unknown changetype \"frobnicate\"");
	CHECK(doc.problems[2].line == 12);
	CHECK(doc.problems[3].message == "a modrdn needs newrdn");
	CHECK(doc.problems[4].line == 19);
}

TEST_CASE("base64 decodes what base64 encodes")
{
	const auto bytes = binary_bytes();
	CHECK(base64_decode(base64(bytes)) == bytes);
	CHECK(base64_decode("") == std::string());
	CHECK(base64_decode("Zm9v") == std::string("foo"));
	CHECK(base64_decode("Zm8=") == std::string("fo"));
	CHECK_FALSE(base64_decode("Zm9=v"));
	CHECK_FALSE(base64_decode("Z"));
	CHECK_FALSE(base64_decode("Zm9v!"));
}

TEST_CASE("CSV: a dn column, then each attribute; quoting and several values")
{
	const std::vector<ldap::entry> entries{
		make_entry("cn=Jürgen Müller,dc=example,dc=org",
		  { { "cn", { "Jürgen Müller" } }, { "mail", { "a@example.org", "b@example.org" } } }),
		make_entry("cn=Zoë\\, the second,dc=example,dc=org",
		  { { "cn", { "Zoë, the \"second\"" } }, { "audio", { std::string("\x00\x01", 2) } } }),
	};
	const auto csv = to_csv(std::span<const ldap::entry>(entries));
	CHECK(csv
		  == "\xEF\xBB\xBF"
			 "dn,cn,mail,audio\r\n"
			 "\"cn=Jürgen Müller,dc=example,dc=org\",Jürgen Müller,\"a@example.org\nb@example.org\",\r\n"
			 "\"cn=Zoë\\, the second,dc=example,dc=org\",\"Zoë, the \"\"second\"\"\",,AAE=\r\n");
}

TEST_CASE("record labels and summaries")
{
	CHECK(change_label(ldif_change::modrdn) == "Rename");
	CHECK(record_summary({ .dn = "cn=a", .change = ldif_change::modrdn, .new_rdn = "cn=b" }) == "to cn=b");
	CHECK(record_summary({ .dn = "cn=a",
			.change = ldif_change::modify,
			.modifications = { { .operation = ldif_operation::replace, .attribute = "mail" },
			  { .operation = ldif_operation::remove, .attribute = "cn" } } })
		  == "replace mail, delete cn");
	CHECK(record_summary({ .dn = "cn=a", .attributes = { { .name = "cn", .values = { "a", "b" } } } })
		  == "1 attribute, 2 values");
}

TEST_CASE("control lines: OID, criticality and value")
{
	const auto doc = parse_ldif(
	  "dn: cn=a,dc=example,dc=org\n"
	  "control: 1.2.3\n"
	  "control:1.2.4 true\n"
	  "Control:   1.2.5   FALSE\n"
	  "control: 1.2.6 true: text: more\n"
	  "control: 1.2.7:: AAE=\n"
	  "control: 1.2.8 false:< file:///value.bin\n"
	  "control: 1.2.9 true:\n"
	  "control: 1.2.\n"
	  " 10 tr\n"
	  " ue\n"
	  "changetype: delete\n",
	  [](std::string_view url) -> std::optional<std::string> {
		  return url == "file:///value.bin" ? std::optional<std::string>("loaded") : std::nullopt;
	  });
	CHECK(doc.problems.empty());
	REQUIRE(doc.records.size() == 1);
	CHECK(doc.records[0].change == ldif_change::remove);
	const std::vector<ldif_control> expected{
		{ .oid = "1.2.3" },
		{ .oid = "1.2.4", .critical = true },
		{ .oid = "1.2.5" },
		{ .oid = "1.2.6", .critical = true, .value = "text: more" },
		{ .oid = "1.2.7", .value = std::string("\0\1", 2) },
		{ .oid = "1.2.8", .value = "loaded" },
		{ .oid = "1.2.9", .critical = true, .value = "" },
		{ .oid = "1.2.10", .critical = true },
	};
	CHECK(doc.records[0].controls == expected);
}

TEST_CASE("a malformed control line leaves its record out")
{
	for (const std::string line : { "control:",
		   "control: true",
		   "control:: MS4yLjM=",
		   "control: 1..2",
		   "control: 1.2.",
		   "control: 1.2.3x",
		   "control: 1.2.3 yes",
		   "control: 1.2.3 true false",
		   "control: 1.2.3 : value",
		   "control: 1.2.3 true:: !!!",
		   "control: 1.2.3 true:< file:///missing" }) {
		CAPTURE(line);
		const auto doc = parse_ldif("dn: cn=a,dc=example,dc=org\ncontrol: 1.2.3\n" + line
									+ "\nchangetype: delete\n\ndn: cn=b,dc=example,dc=org\nchangetype: delete\n");
		REQUIRE(doc.records.size() == 1);
		CHECK(doc.records[0].dn == "cn=b,dc=example,dc=org");
		REQUIRE(doc.problems.size() == 1);
		CHECK(doc.problems[0].line == 3);
		CHECK_FALSE(doc.problems[0].message.empty());
	}
}

TEST_CASE("records round-trip with their controls")
{
	const std::vector<ldif_control> controls{
		{ .oid = "1.2.840.113556.1.4.805", .critical = true },
		{ .oid = "1.3.6.1.1.12", .critical = true, .value = binary_bytes() },
		{ .oid = "1.2.3", .value = "plain" },
		{ .oid = "1.2.4", .value = "" },
	};
	const std::vector<edit_attribute> attributes{ { .name = "cn", .values = { "a" } } };
	const std::vector<ldif_record> records{
		{ .dn = "cn=a,dc=example,dc=org", .change = ldif_change::remove, .controls = controls },
		{ .dn = "cn=a,dc=example,dc=org", .content = true, .attributes = attributes, .controls = controls },
		{ .dn = "cn=a,dc=example,dc=org", .change = ldif_change::modrdn, .new_rdn = "cn=b", .controls = controls },
	};
	std::string text;
	for (const auto &r : records) {
		text += to_ldif(r);
	}
	CHECK(folded(text));
	const auto doc = parse_ldif(text);
	CHECK(doc.problems.empty());
	CHECK(without_lines(doc.records) == records);
	CHECK(to_ldif(ldif_record{ .dn = "cn=a", .change = ldif_change::remove, .controls = { controls[0], controls[2] } })
		  == "dn: cn=a\ncontrol: 1.2.840.113556.1.4.805 true\ncontrol: 1.2.3: plain\nchangetype: delete\n\n");
	CHECK(to_ldif(ldif_record{ .dn = "cn=a", .change = ldif_change::remove }) == "dn: cn=a\nchangetype: delete\n\n");
}

TEST_CASE("a record's summary names its controls")
{
	CHECK(record_summary({ .dn = "cn=a",
			.change = ldif_change::remove,
			.controls = { { .oid = "1.2.840.113556.1.4.805", .critical = true } } })
		  == "the entry, with Tree delete (AD)");
	CHECK(record_summary({ .dn = "cn=a",
			.change = ldif_change::modrdn,
			.new_rdn = "cn=b",
			.controls = { { .oid = "1.2.3.4" }, { .oid = "2.16.840.1.113730.3.4.2" } } })
		  == "to cn=b, with 1.2.3.4, ManageDsaIT (RFC 3296)");
	const auto removal_as = [](std::optional<std::string> identity) {
		return record_summary({ .dn = "cn=a",
		  .change = ldif_change::remove,
		  .controls = { { .oid = "2.16.840.1.113730.3.4.18", .critical = true, .value = std::move(identity) } } });
	};
	CHECK(removal_as("dn:cn=Ann,dc=x") == "the entry, with Proxied authorization (RFC 4370) as \"dn:cn=Ann,dc=x\"");
	CHECK(removal_as("u:a\nb") == "the entry, with Proxied authorization (RFC 4370) as \"u:a\\nb\"");
	CHECK(removal_as("") == "the entry, with Proxied authorization (RFC 4370) as anonymous");
	CHECK(removal_as(std::nullopt) == "the entry, with Proxied authorization (RFC 4370)");
}

TEST_CASE("an undelete names the DN it restores")
{
	ldif_record r{ .dn = "CN=x\\0ADEL:1,CN=Deleted Objects,DC=x", .change = ldif_change::modify };
	r.modifications = { { .operation = ldif_operation::remove, .attribute = "isDeleted" } };
	CHECK(undeleted_dn(r).empty());
	r.modifications.push_back(
	  { .operation = ldif_operation::replace, .attribute = "distinguishedname", .values = { "CN=x,DC=x" } });
	CHECK(undeleted_dn(r) == "CN=x,DC=x");
}

TEST_CASE("CSV cells a spreadsheet would run as formulas are defused")
{
	const auto cell = [](const char *value) {
		const std::vector<ldap::entry> entries{ make_entry("cn=a", { { "x", { value } } }) };
		const std::vector<std::string> columns{ "x" };
		auto csv = to_csv(entries, columns);
		csv = csv.substr(csv.rfind("cn=a,") + 5);
		return csv.substr(0, csv.size() - 2);
	};
	CHECK(cell("=1+1") == "'=1+1");
	CHECK(cell("@SUM(A1)") == "'@SUM(A1)");
	CHECK(cell("+cmd|' /C calc'!A0") == "'+cmd|' /C calc'!A0");
	CHECK(cell("-2+3+cmd") == "'-2+3+cmd");
	CHECK(cell("+33 1 23 45 67 89") == "+33 1 23 45 67 89");
	CHECK(cell("-5") == "-5");
	CHECK(cell("a=b") == "a=b");
}

TEST_CASE("file URLs name local files only")
{
	CHECK_FALSE(file_url_path("http://example.org/a"));
	CHECK_FALSE(file_url_path("file://server/share/a"));
	CHECK_FALSE(file_url_path("file:////server/share/a"));
	CHECK_FALSE(file_url_path("file:///%5Cserver/share/a"));
	CHECK_FALSE(file_url_path("file://"));
#ifdef _WIN32
	CHECK(file_url_path("file:///C:/a%20b.jpg") == "C:/a b.jpg");
#else
	CHECK(file_url_path("file:///tmp/a%20b.jpg") == "/tmp/a b.jpg");
	CHECK(file_url_path("FILE:///tmp/a.jpg") == "/tmp/a.jpg");
#endif
}
