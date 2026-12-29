// LDIF export and import against the slapd of tests/run_test_server.sh, in
// a sandbox OU removed afterwards; skipped without the server.
#include "change_log.hpp"
#include "entries.hpp"
#include "ldif.hpp"
#include "server_info.hpp"
#include "server_support.hpp"
#include "session.hpp"

#include <catch2/catch_test_macros.hpp>

#include <filesystem>
#include <format>
#include <memory>
#include <span>
#include <string>
#include <vector>

using namespace browser;

namespace {

auto photo() -> std::string
{
	std::string out("\xFF\xD8\xFF\xE0", 4);
	for (int i = 0; i < 300; ++i) {
		out.push_back(static_cast<char>(i * 7));
	}
	return out;
}

auto values(const ldap::entry &e, std::string_view name) -> std::vector<std::string>
{
	const auto *v = e.find(name);
	return v == nullptr ? std::vector<std::string>{} : std::vector<std::string>(v->begin(), v->end());
}

auto stored(blocking_session &s, const std::string &dn, std::string_view name) -> std::vector<std::string>
{
	const auto e = s.read(dn);
	return e ? values(e->user, name) : std::vector<std::string>{};
}

// The one record of `text`.
auto record_of(const std::string &text) -> ldif_record
{
	auto doc = parse_ldif(text);
	REQUIRE(doc.problems.empty());
	REQUIRE(doc.records.size() == 1);
	return std::move(doc.records[0]);
}

// An RFC 4528 assertion control line: (attribute=value), BER in base64.
auto assertion_line(std::string_view attribute, std::string_view value) -> std::string
{
	const auto element = [](char tag, std::string_view content) {
		return std::string{ tag, static_cast<char>(content.size()) } + std::string(content);
	};
	const auto filter = element('\xA3', element('\x04', attribute) + element('\x04', value));
	return std::format("control: 1.3.6.1.1.12 true:: {}\n", base64(filter));
}

}// namespace

TEST_CASE("a subtree exported as LDIF comes back the same once imported")
{
	auto s = blocking_session::open(admin());
	REQUIRE(s);
	const std::string base = "ou=sandbox-ldif,dc=example,dc=org";
	remove_tree(*s, base);
	const auto text = std::format("dn: {}\nobjectClass: organizationalUnit\nou: sandbox-ldif\n\n", base)
					  + to_ldif(ldif_record{ .dn = "cn=Jürgen Müller," + base,
						.attributes = { { .name = "objectClass", .values = { "inetOrgPerson" } },
						  { .name = "cn", .values = { "Jürgen Müller" } },
						  { .name = "sn", .values = { "Müller" } },
						  { .name = "description", .values = { "日本語のテキスト", " leading space" } },
						  { .name = "jpegPhoto", .values = { photo() } } } });
	auto doc = parse_ldif(text);
	REQUIRE(doc.problems.empty());
	REQUIRE(doc.records.size() == 2);
	for (const auto &r : doc.records) {
		REQUIRE(s->apply(r));
	}

	auto exported = s->entries(base, ldap::search_scope::whole_subtree);
	REQUIRE(exported);
	REQUIRE(exported->size() == 2);
	CHECK(std::string((*exported)[0].dn) == base);// parents first
	const auto ldif = to_ldif(std::span<const ldap::entry>(*exported));
	const auto csv = to_csv(std::span<const ldap::entry>(*exported));
	CHECK(csv.find("Jürgen Müller") != std::string::npos);

	remove_tree(*s, base);
	auto again = parse_ldif(ldif);
	REQUIRE(again.problems.empty());
	REQUIRE(again.records.size() == 2);
	for (const auto &r : again.records) {
		REQUIRE(s->apply(r));
	}
	auto back = s->entries("cn=Jürgen Müller," + base, ldap::search_scope::base_object);
	REQUIRE(back);
	REQUIRE(back->size() == 1);
	const auto &e = back->front();
	CHECK(values(e, "description") == std::vector<std::string>{ "日本語のテキスト", " leading space" });
	CHECK(values(e, "jpegPhoto") == std::vector<std::string>{ photo() });
	CHECK(values(e, "sn") == std::vector<std::string>{ "Müller" });
	remove_tree(*s, base);
}

TEST_CASE("a dry run follows the file's own records and writes nothing")
{
	auto s = blocking_session::open(admin());
	REQUIRE(s);
	const std::string base = "ou=sandbox-dry,dc=example,dc=org";
	remove_tree(*s, base);
	const std::string text = std::format(
	  "dn: {0}\nchangetype: add\nobjectClass: organizationalUnit\nou: sandbox-dry\n\n"
	  "dn: cn=Zoë,{0}\nobjectClass: person\ncn: Zoë\nsn: Z\n\n"
	  "dn: cn=Zoë,{0}\nchangetype: modify\nreplace: sn\nsn: Zed\n-\n\n"
	  "dn: cn=Zoë,{0}\nchangetype: modrdn\nnewrdn: cn=Zoé\ndeleteoldrdn: 1\n\n"
	  "dn: cn=Zoë,{0}\nchangetype: delete\n\n"
	  "dn: cn=orphan,ou=missing,{0}\nobjectClass: person\ncn: orphan\nsn: O\n\n"
	  "dn: ou=people,dc=example,dc=org\nobjectClass: organizationalUnit\nou: people\n",
	  base);
	const auto doc = parse_ldif(text);
	REQUIRE(doc.problems.empty());
	REQUIRE(doc.records.size() == 7);
	dry_run state;
	std::vector<std::string> problems;
	for (const auto &r : doc.records) {
		problems.push_back(s->check(r, state));
	}
	CHECK(problems[0].empty());
	CHECK(problems[1].empty());
	CHECK(problems[2].empty());
	CHECK(problems[3].empty());
	CHECK(problems[4] == "No such entry");// renamed by the record before
	CHECK(problems[5] == std::format("Its parent ou=missing,{} does not exist", base));
	CHECK(problems[6] == "An entry with this name already exists");
	CHECK(s->entries(base, ldap::search_scope::base_object).error().code == ldap::errc::no_such_object);
}

TEST_CASE("applying records reports each failure")
{
	auto s = blocking_session::open(admin());
	REQUIRE(s);
	const std::string base = "ou=sandbox-apply,dc=example,dc=org";
	remove_tree(*s, base);
	const auto doc =
	  parse_ldif(std::format("dn: {0}\nobjectClass: organizationalUnit\nou: sandbox-apply\n\n"
							 "dn: cn=gone,{0}\nchangetype: modify\nadd: description\ndescription: x\n-\n\n"
							 "dn: cn=Ånne,{0}\nobjectClass: person\ncn: Ånne\nsn: A\n\n"
							 "dn: cn=Ånne,{0}\nchangetype: modrdn\nnewrdn: cn=Anne\ndeleteoldrdn: 1\n",
		base));
	REQUIRE(doc.records.size() == 4);
	CHECK(s->apply(doc.records[0]));
	const auto missing = s->apply(doc.records[1]);
	REQUIRE_FALSE(missing);
	CHECK(missing.error().code == ldap::errc::no_such_object);
	CHECK(s->apply(doc.records[2]));
	CHECK(s->apply(doc.records[3]));
	auto renamed = s->entries("cn=Anne," + base, ldap::search_scope::base_object);
	REQUIRE(renamed);
	CHECK(values(renamed->front(), "cn") == std::vector<std::string>{ "Anne" });
	remove_tree(*s, base);
}

TEST_CASE("a control is known by the root DSE, OpenLDAP's unlisted ones included")
{
	const auto openldap =
	  make_entry("", { { "objectClass", { "top", "OpenLDAProotDSE" } }, { "supportedControl", { "1.3.6.1.1.12" } } });
	CHECK(control_supported(openldap, "1.3.6.1.1.12") == true);
	CHECK(control_supported(openldap, openldap_no_op_control) == true);
	CHECK(control_supported(openldap, "1.3.6.1.4.1.4203.666.5.12") == true);
	CHECK(control_supported(openldap, lazy_commit_control) == true);
	CHECK(control_supported(openldap, session_tracking_control) == true);
	CHECK_FALSE(control_supported(openldap, tree_delete_control).has_value());
	CHECK(control_supported(openldap, tree_delete_ex_control) == false);
	const auto other = make_entry("", { { "supportedControl", { "1.3.6.1.1.12" } } });
	CHECK(control_supported(other, openldap_no_op_control) == false);
	CHECK(control_supported(other, tree_delete_control) == false);
	CHECK_FALSE(control_supported(make_entry("", { { "vendorName", { "X" } } }), "1.3.6.1.1.12").has_value());
}

TEST_CASE("an imported assertion control decides whether its record applies")
{
	auto s = blocking_session::open(admin());
	REQUIRE(s);
	sandbox box(*s, "import-assertion");
	const auto dn = box.person("Ann");
	const auto change = [&dn](const std::string &control, std::string_view title) {
		return record_of(
		  std::format("dn: {}\n{}changetype: modify\nreplace: title\ntitle: {}\n-\n", dn, control, title));
	};
	const auto verdict = [&s](const std::vector<ldif_record> &records) {
		dry_run state;
		s->prefetch(records, state);
		std::string last;
		for (const auto &r : records) {
			last = s->check(r, state);
		}
		return last;
	};
	CHECK(verdict({ change(assertion_line("sn", "Test"), "First") }).empty());
	CHECK(verdict({ change(assertion_line("sn", "Other"), "First") }) == assertion_does_not_hold);
	CHECK(verdict({ change("", "First"), change(assertion_line("title", "First"), "Second") }).empty());
	CHECK(s->apply(change(assertion_line("sn", "Test"), "First")));
	CHECK(stored(*s, dn, "title") == std::vector<std::string>{ "First" });
	const auto refused = s->apply(change(assertion_line("sn", "Other"), "Second"));
	REQUIRE_FALSE(refused);
	CHECK(refused.error().code == ldap::errc::assertion_failed);
	CHECK(stored(*s, dn, "title") == std::vector<std::string>{ "First" });

	const auto asserted = assertion_line("sn", "Other");
	CHECK_FALSE(s->apply(record_of(std::format("dn: {}\n{}changetype: delete\n", dn, asserted))));
	CHECK_FALSE(
	  s->apply(record_of(std::format("dn: {}\n{}changetype: modrdn\nnewrdn: cn=Bea\ndeleteoldrdn: 1\n", dn, asserted))));
	CHECK(s->read(dn));
}

TEST_CASE("an unknown control stops a record only when critical")
{
	auto s = blocking_session::open(admin());
	REQUIRE(s);
	sandbox box(*s, "import-unknown");
	const auto entry = [&box](std::string_view control) {
		return record_of(
		  std::format("dn: cn=New,{}\n{}\nobjectClass: person\ncn: New\nsn: N\n", box.dn(), control));
	};
	dry_run state;
	CHECK(s->check(entry("control: 1.2.3.4.5 true"), state)
		  == "The server does not support the critical control 1.2.3.4.5");
	const auto refused = s->apply(entry("control: 1.2.3.4.5 true"));
	REQUIRE_FALSE(refused);
	CHECK(refused.error().code == ldap::errc::unavailable_critical_extension);
	CHECK(explain(refused.error()).summary.starts_with("The server cannot do this with a control"));
	CHECK_FALSE(s->read("cn=New," + box.dn()));

	CHECK(s->check(entry("control: 1.2.3.4.5"), state).empty());
	CHECK(s->apply(entry("control: 1.2.3.4.5")));
	CHECK(s->read("cn=New," + box.dn()));
}

TEST_CASE("ManageDsaIT reaches a referral entry, in a dry run too")
{
	auto s = blocking_session::open(admin());
	REQUIRE(s);
	sandbox box(*s, "import-referral");
	const auto dn = "ou=elsewhere," + box.dn();
	const std::string manage = "control: 2.16.840.1.113730.3.4.2 true\n";
	REQUIRE(s->apply(record_of(std::format(
	  "dn: {}\n{}changetype: add\nobjectClass: referral\nobjectClass: extensibleObject\nou: elsewhere\nref: ldap://127.0.0.1:1/dc=x\n",
	  dn,
	  manage))));
	const auto change = [&dn](const std::string &control) {
		return record_of(
		  std::format("dn: {}\n{}changetype: modify\nreplace: ref\nref: ldap://127.0.0.1:1/dc=y\n-\n", dn, control));
	};
	dry_run state;
	CHECK_FALSE(s->check(change(""), state).empty());
	CHECK_FALSE(s->apply(change("")));
	CHECK(s->check(change(manage), state).empty());
	CHECK(s->apply(change(manage)));
	CHECK(s->apply(record_of(std::format("dn: {}\n{}changetype: delete\n", dn, manage))));
}

TEST_CASE("a No-Op record goes through, changes nothing and leaves no history")
{
	auto s = blocking_session::open(admin());
	REQUIRE(s);
	sandbox box(*s, "import-noop");
	const auto dn = box.person("Ann");
	auto log = std::make_shared<change_log>(std::filesystem::path());
	s->record_in(log);
	for (const std::string control :
	  { "control: 1.3.6.1.4.1.4203.666.5.2 true\n", "control: 1.3.6.1.4.1.4203.666.5.2\n" }) {
		CAPTURE(control);
		const std::vector<ldif_record> records{
			record_of(std::format("dn: cn=New,{}\n{}objectClass: person\ncn: New\nsn: N\n", box.dn(), control)),
			record_of(std::format("dn: {}\n{}changetype: modify\nreplace: sn\nsn: Changed\n-\n", dn, control)),
			record_of(std::format("dn: {}\n{}changetype: modrdn\nnewrdn: cn=Bea\ndeleteoldrdn: 1\n", dn, control)),
			record_of(std::format("dn: {}\n{}changetype: delete\n", dn, control)),
		};
		dry_run state;
		for (const auto &r : records) {
			CHECK(s->check(r, state).empty());
			CHECK(s->apply(r));
		}
		CHECK(state.added.empty());
		CHECK(state.removed.empty());
	}
	CHECK(stored(*s, dn, "sn") == std::vector<std::string>{ "Test" });
	CHECK_FALSE(s->read("cn=New," + box.dn()));
	CHECK(log->records().empty());
}

// Adds Bob below `top` (ann is there), deletes `top` with the control, then
// modifies both, creates `top` again and modifies ann: what each check() says.
auto tree_verdicts(blocking_session &s, const std::string &top, const std::string &ann, std::string_view control)
  -> std::vector<std::string>
{
	const std::string bob = "cn=Bob," + top;
	const auto touch = [](const std::string &dn) {
		return record_of(std::format("dn: {}\nchangetype: modify\nreplace: sn\nsn: X\n-\n", dn));
	};
	const std::vector<ldif_record> records{
		record_of(std::format("dn: {}\nobjectClass: person\ncn: Bob\nsn: B\n", bob)),
		record_of(std::format("dn: {}\ncontrol: {}\nchangetype: delete\n", top, control)),
		touch(ann),
		touch(bob),
		record_of(std::format("dn: {}\nobjectClass: organizationalUnit\n", top)),
		touch(ann),
	};
	dry_run state;
	s.prefetch(records, state);
	std::vector<std::string> out;
	for (const auto &r : records) {
		out.push_back(s.check(r, state));
	}
	return out;
}

TEST_CASE("a dry run takes everything below a Tree delete away", "[ranged-server]")
{
	auto s = fake_ad();// no supportedControl: not known to lack it
	const std::string staff = "OU=Staff,DC=corp,DC=example,DC=com";
	CHECK(tree_verdicts(s, staff, "CN=User 0001," + staff, "1.2.840.113556.1.4.805")
		  == std::vector<std::string>{ "", "", "No such entry", "No such entry", "", "No such entry" });
}

TEST_CASE("a Tree delete the server lacks is a plain delete, in the dry run and the history")
{
	auto s = blocking_session::open(admin());
	REQUIRE(s);
	sandbox box(*s, "import-tree");
	const auto ann = box.person("Ann");
	CHECK(tree_verdicts(*s, box.dn(), ann, "1.2.840.113556.1.4.2204") == std::vector<std::string>(6));

	auto log = std::make_shared<change_log>(std::filesystem::path());
	s->record_in(log);
	REQUIRE(s->apply(
	  record_of(std::format("dn: {}\ncontrol: 1.2.840.113556.1.4.2204\nchangetype: delete\n", ann))));
	const auto records = log->records();
	REQUIRE(records.size() == 1);
	CHECK(records[0]->state == change_state::done);
	CHECK(records[0]->note.empty());
}

TEST_CASE("a write the server makes despite its No-Op is recorded", "[ranged-server]")
{
	auto s = fake_ad();// ignores every control
	auto log = std::make_shared<change_log>(std::filesystem::path());
	s.record_in(log);
	const std::string dn = "OU=No-Op,DC=corp,DC=example,DC=com";
	const std::string control = "control: 1.3.6.1.4.1.4203.666.5.2 true\n";
	REQUIRE(s.apply(record_of(std::format("dn: {}\n{}objectClass: top\nobjectClass: organizationalUnit\n", dn, control))));
	CHECK(log->records().size() == 1);
	REQUIRE(s.apply(record_of(std::format("dn: {}\n{}changetype: delete\n", dn, control))));
	const auto records = log->records();
	REQUIRE(records.size() == 2);
	CHECK(records[0]->kind == write_kind::add);
	CHECK(records[1]->kind == write_kind::remove);
	CHECK(records[1]->state == change_state::done);
}

TEST_CASE("Tree delete on an mdb database: refused when critical, else a plain delete")
{
	auto s = blocking_session::open(admin());
	REQUIRE(s);
	sandbox box(*s, "import-no-tree");
	const auto ann = box.person("Ann");
	const auto removal = [](const std::string &dn, std::string_view critical) {
		return record_of(
		  std::format("dn: {}\ncontrol: 1.2.840.113556.1.4.805{}\nchangetype: delete\n", dn, critical));
	};
	auto log = std::make_shared<change_log>(std::filesystem::path());
	s->record_in(log);
	CHECK_FALSE(s->apply(removal(box.dn(), " true")));
	CHECK_FALSE(s->apply(removal(box.dn(), "")));
	CHECK_FALSE(s->apply(removal("cn=Nobody," + box.dn(), "")));
	CHECK(s->read(ann));
	CHECK(log->records().empty());

	REQUIRE(s->apply(removal(ann, "")));
	const auto records = log->records();
	REQUIRE(records.size() == 1);
	CHECK(records[0]->state == change_state::done);
	CHECK(records[0]->entries.size() == 1);
	CHECK(s->undo({ records[0]->id }).undone == 1);
	CHECK(s->read(ann));
}

TEST_CASE("a Permissive modify is recorded, not undone")
{
	auto s = blocking_session::open(admin());
	REQUIRE(s);
	sandbox box(*s, "import-permissive");
	const auto dn = box.person("Ann");
	set_mail(*s, dn, "ann@example.org");
	auto log = std::make_shared<change_log>(std::filesystem::path());
	s->record_in(log);
	const auto change = [&dn](std::string_view control) {
		return record_of(
		  std::format("dn: {}\n{}changetype: modify\nadd: mail\nmail: ann@example.org\n-\n", dn, control));
	};
	CHECK_FALSE(s->apply(change("")));
	dry_run state;
	const auto permissive = change("control: 1.2.840.113556.1.4.1413 true\n");
	CHECK(s->check(permissive, state).empty());
	REQUIRE(s->apply(permissive));
	const auto records = log->records();
	REQUIRE(records.size() == 1);
	CHECK_FALSE(records[0]->blocked.empty());
	CHECK(s->undo({ records[0]->id }).undone == 0);
	CHECK(stored(*s, dn, "mail") == std::vector<std::string>{ "ann@example.org" });
}
