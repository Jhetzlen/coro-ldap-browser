// Writes against the slapd of tests/run_test_server.sh, each test in a
// sandbox OU it removes; skipped without the server.
#include "blocking_session.hpp"
#include "edit.hpp"
#include "session.hpp"

#include <catch2/catch_test_macros.hpp>

#include <cstdlib>
#include <format>
#include <string>

using namespace browser;

namespace {

auto env(const char *name) -> std::string
{
	const char *v = std::getenv(name);// NOLINT(concurrency-mt-unsafe): read-only
	return v != nullptr ? v : "";
}

auto admin() -> connect_params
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
	return p;
}

auto as(std::string dn, std::string password) -> connect_params
{
	auto p = admin();
	p.bind_dn = std::move(dn);
	p.password = std::move(password);
	return p;
}

// ou=<name>,dc=example,dc=org for one test, removed with everything below.
class sandbox
{
  public:
	sandbox(blocking_session &s, std::string_view name) : s_(s), dn_(std::format("ou={},dc=example,dc=org", name))
	{
		clear();
		REQUIRE(s_.add(dn_,
		  add_attributes(
			template_classes(entry_template::unit), { { .name = "ou", .values = { std::string(name) } } })));
	}
	sandbox(const sandbox &) = delete;
	auto operator=(const sandbox &) -> sandbox & = delete;
	~sandbox() { clear(); }

	[[nodiscard]] auto dn() const -> const std::string & { return dn_; }

	auto person(std::string_view cn) -> std::string
	{
		const auto dn = child_dn("cn", cn, dn_);
		REQUIRE(s_.add(dn,
		  add_attributes(template_classes(entry_template::person),
			{ { .name = "cn", .values = { std::string(cn) } }, { .name = "sn", .values = { "Test" } } })));
		return dn;
	}

  private:
	void clear()
	{
		if (auto all = s_.subtree(dn_)) {
			(void)s_.remove(*all);
		}
	}

	blocking_session &s_;
	std::string dn_;
};

}// namespace

TEST_CASE("modify adds, replaces and deletes values, UTF-8 and binary")
{
	auto s = blocking_session::open(admin());
	REQUIRE(s);
	REQUIRE(s->schema() != nullptr);
	sandbox box(*s, "sandbox-modify");
	const auto dn = box.person("Élodie Durand");

	auto read = s->read(dn);
	REQUIRE(read);
	entry_edit e(read->user, s->schema());
	REQUIRE(e.add_value("title", "Ingénieure réseau").empty());
	REQUIRE(e.add_value("mail", "elodie@example.org").empty());
	REQUIRE(e.add_value("mail", "e.durand@example.fr").empty());
	const std::string photo("\xFF\xD8\xFF\xE0\0\x10JFIF\0", 11);
	REQUIRE(e.add_value("jpegPhoto", photo).empty());
	REQUIRE(e.set_value("sn", 0, "Durand").empty());
	auto applied = s->modify(dn, e.changes(), change_guard(*read));
	INFO((applied ? std::string() : explain(applied.error()).details));
	REQUIRE(applied);

	read = s->read(dn);
	REQUIRE(read);
	CHECK(read->user.find("title")->front() == "Ingénieure réseau");
	CHECK(read->user.find("mail")->size() == 2);
	CHECK(std::string_view(read->user.find("jpegPhoto")->front()) == photo);
	CHECK(read->user.find("sn")->front() == "Durand");

	entry_edit ascii_only(read->user, s->schema());
	REQUIRE(ascii_only.add_value("mail", "élodie@exemple.fr").empty());
	auto syntax = s->modify(dn, ascii_only.changes(), change_guard(*read));
	REQUIRE_FALSE(syntax);
	CHECK(explain(syntax.error()).summary.starts_with("A value does not fit its attribute's syntax"));

	entry_edit again(read->user, s->schema());
	REQUIRE(again.remove_value("mail", 0).empty());
	REQUIRE(again.remove_value("jpegPhoto", 0).empty());
	REQUIRE(s->modify(dn, again.changes(), change_guard(*read)));
	read = s->read(dn);
	REQUIRE(read);
	CHECK(read->user.find("mail")->size() == 1);
	CHECK(read->user.find("jpegPhoto") == nullptr);
}

TEST_CASE("an assertion on entryCSN catches a concurrent change")
{
	auto a = blocking_session::open(admin());
	auto b = blocking_session::open(admin());
	REQUIRE(a);
	REQUIRE(b);
	sandbox box(*a, "sandbox-conflict");
	const auto dn = box.person("Shared Entry");
	auto seen_by_a = a->read(dn);
	auto seen_by_b = b->read(dn);
	REQUIRE(seen_by_a);
	REQUIRE(seen_by_b);
	CHECK(change_guard(*seen_by_a)->first == "entryCSN");

	entry_edit first(seen_by_a->user, a->schema());
	REQUIRE(first.add_value("description", "from A").empty());
	REQUIRE(a->modify(dn, first.changes(), change_guard(*seen_by_a)));

	entry_edit second(seen_by_b->user, b->schema());
	REQUIRE(second.add_value("description", "from B").empty());
	auto refused = b->modify(dn, second.changes(), change_guard(*seen_by_b));
	REQUIRE_FALSE(refused);
	CHECK(refused.error().code == ldap::errc::assertion_failed);
	CHECK(explain(refused.error()).summary == "This entry was changed by someone else — Reload");

	auto fresh = b->read(dn);
	REQUIRE(fresh);
	CHECK(b->modify(dn, second.changes(), change_guard(*fresh)));
}

TEST_CASE("password modify, then bind with the new password")
{
	auto s = blocking_session::open(admin());
	REQUIRE(s);
	sandbox box(*s, "sandbox-password");
	const auto dn = box.person("Pass Word");
	auto set = s->set_password(dn, "n3w-Pässwörd");
	REQUIRE(set);
	CHECK_FALSE(*set);
	CHECK(blocking_session::open(as(dn, "n3w-Pässwörd")));
	CHECK_FALSE(blocking_session::open(as(dn, "old")));

	auto generated = s->set_password(dn, "");
	REQUIRE(generated);
	REQUIRE(*generated);
	CHECK(blocking_session::open(as(dn, **generated)));
}

TEST_CASE("add from each template")
{
	auto s = blocking_session::open(admin());
	REQUIRE(s);
	sandbox box(*s, "sandbox-add");
	const auto person = child_dn("uid", "mdupont", box.dn());
	REQUIRE(s->add(person,
	  add_attributes(template_classes(entry_template::person),
		{ { .name = "uid", .values = { "mdupont" } },
		  { .name = "cn", .values = { "Maëlle Dupont" } },
		  { .name = "sn", .values = { "Dupont" } },
		  { .name = "mail", .values = { "" } } })));
	const auto group = child_dn("cn", "équipe", box.dn());
	REQUIRE(s->add(group,
	  add_attributes(template_classes(entry_template::group),
		{ { .name = "cn", .values = { "équipe" } }, { .name = "member", .values = { person } } })));
	const auto unit = child_dn("ou", "Sous-unité", box.dn());
	REQUIRE(s->add(
	  unit, add_attributes(template_classes(entry_template::unit), { { .name = "ou", .values = { "Sous-unité" } } })));
	for (const auto &dn : { person, group, unit }) {
		auto read = s->read(dn);
		REQUIRE(read);
	}
	auto missing = s->add(child_dn("cn", "incomplete", box.dn()),
	  add_attributes(template_classes(entry_template::group), { { .name = "cn", .values = { "incomplete" } } }));
	REQUIRE_FALSE(missing);
	CHECK(explain(missing.error()).summary.starts_with("The entry would break its object classes' rules"));
	auto twice = s->add(
	  unit, add_attributes(template_classes(entry_template::unit), { { .name = "ou", .values = { "Sous-unité" } } }));
	REQUIRE_FALSE(twice);
	CHECK(explain(twice.error()).summary == "An entry with this name already exists");
}

TEST_CASE("rename and move")
{
	auto s = blocking_session::open(admin());
	REQUIRE(s);
	sandbox box(*s, "sandbox-rename");
	const auto dn = box.person("Old Name");
	const auto target = child_dn("ou", "target", box.dn());
	REQUIRE(s->add(
	  target, add_attributes(template_classes(entry_template::unit), { { .name = "ou", .values = { "target" } } })));

	auto renamed = s->rename(dn, "cn=Nouveau Nom", true);
	REQUIRE(renamed);
	CHECK(*renamed == child_dn("cn", "Nouveau Nom", box.dn()));
	auto read = s->read(*renamed);
	REQUIRE(read);
	CHECK(read->user.find("cn")->size() == 1);

	auto moved = s->rename(*renamed, "cn=Nouveau Nom", true, target);
	REQUIRE(moved);
	CHECK(*moved == child_dn("cn", "Nouveau Nom", target));
	CHECK(s->read(*moved));
	CHECK_FALSE(s->read(*renamed));
}

TEST_CASE("delete a leaf, then a subtree leaves first")
{
	auto s = blocking_session::open(admin());
	REQUIRE(s);
	sandbox box(*s, "sandbox-delete");
	const auto leaf = box.person("Leaf");
	auto one = s->remove({ leaf });
	CHECK(one.deleted == 1);
	CHECK_FALSE(one.failure);

	const auto unit = child_dn("ou", "deep", box.dn());
	REQUIRE(
	  s->add(unit, add_attributes(template_classes(entry_template::unit), { { .name = "ou", .values = { "deep" } } })));
	for (const auto *cn : { "a", "b", "c" }) {
		REQUIRE(s->add(child_dn("cn", cn, unit),
		  add_attributes(template_classes(entry_template::person),
			{ { .name = "cn", .values = { cn } }, { .name = "sn", .values = { cn } } })));
	}
	auto not_leaf = s->remove({ unit });
	REQUIRE(not_leaf.failure);
	CHECK(explain(*not_leaf.failure).summary == "The entry has entries below it: delete or move them first");
	CHECK(not_leaf.deleted == 0);

	auto all = s->subtree(unit);
	REQUIRE(all);
	REQUIRE(all->size() == 4);
	CHECK(all->back() == unit);
	std::size_t calls = 0;
	auto report = s->remove(*all, [&calls](std::size_t) { ++calls; });
	CHECK(report.deleted == 4);
	CHECK(calls == 4);
	CHECK_FALSE(report.failure);
	CHECK_FALSE(s->read(unit));
}

TEST_CASE("a limited bind is refused writes in a human message")
{
	auto s = blocking_session::open(as("uid=jdoe,ou=people,dc=example,dc=org", env("BROWSER_TEST_SCRAM_PASSWORD")));
	REQUIRE(s);
	auto read = s->read("uid=jdoe,ou=people,dc=example,dc=org");
	REQUIRE(read);
	entry_edit e(read->user, s->schema());
	REQUIRE(e.add_value("description", "self service").empty());
	auto refused = s->modify(read->user.dn, e.changes(), change_guard(*read));
	REQUIRE_FALSE(refused);
	CHECK(explain(refused.error()).summary.starts_with("Your bind identity is not allowed to do this"));
}
