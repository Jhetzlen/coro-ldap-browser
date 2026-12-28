// The live feed against an Active Directory (or Samba AD) domain controller:
// DirSync polls woken by change notifications. Skipped unless
// BROWSER_TEST_AD_HOST is set; also BROWSER_TEST_AD_PORT (389),
// BROWSER_TEST_AD_BASE (the domain's DN), BROWSER_TEST_AD_ADMIN and
// BROWSER_TEST_AD_ADMIN_PASSWORD (a domain admin, "CORP\\Administrator"),
// BROWSER_TEST_AD_USER and BROWSER_TEST_AD_USER_PASSWORD (an ordinary user).
// Binds with NTLM; writes contacts in OU=sandbox-dirsync-* under the base.
#include "edit.hpp"
#include "live_feed.hpp"
#include "model.hpp"
#include "server_support.hpp"
#include "session.hpp"

#include <catch2/catch_test_macros.hpp>

#include <algorithm>
#include <cctype>
#include <chrono>
#include <string>
#include <vector>

using namespace browser;

namespace {

// DirSync answers after a change notification, or the 30 s poll interval.
constexpr std::chrono::seconds patience{ 45 };

const std::vector<std::string> contact{ "top", "person", "organizationalPerson", "contact" };

auto same_name(std::string_view a, std::string_view b) -> bool
{
	return std::ranges::equal(a, b, [](char x, char y) {
		return std::tolower(static_cast<unsigned char>(x)) == std::tolower(static_cast<unsigned char>(y));
	});
}

// Attribute names compare without case: AD may answer "Mail" for "mail".
auto change(const live_event &e, std::string_view name) -> const attribute_change *
{
	const auto it =
	  std::ranges::find_if(e.changes, [name](const attribute_change &c) { return same_name(c.name, name); });
	return it != e.changes.end() ? &*it : nullptr;
}

}// namespace

TEST_CASE("DirSync: adds, modifies, renames and deletes, as a domain admin")
{
	const auto admin = ad_as("BROWSER_TEST_AD_ADMIN", "BROWSER_TEST_AD_ADMIN_PASSWORD");
	auto writer = blocking_session::open(admin);
	REQUIRE(writer);
	const auto base = fresh_unit(*writer, "sandbox-dirsync-admin", ad_base());

	auto resume = std::make_shared<feed_resume>(feed_resume{ .query = { .base = base } });
	collector seen(patience);
	{
		live_feed feed(admin, resume, seen.sink());
		const bool seen_live = seen.wait_live();
		INFO("feed: " << seen.last().message << " | " << seen.last().details);
		REQUIRE(seen_live);
		CHECK(seen.last().mode == "DirSync");
		INFO(seen.last().message);
		CHECK(seen.last().message.find("only what this account may read") == std::string::npos);

		const auto dn = add_person(*writer, "Zoë Ångström", base, contact);
		const auto added = seen.wait_event(change_kind::added, dn);
		REQUIRE(added);
		REQUIRE(change(*added, "sn") != nullptr);
		CHECK(change(*added, "sn")->after == std::vector<std::string>{ "Test" });

		set_mail(*writer, dn, "zoe@example.test");
		const auto modified = seen.wait_event(change_kind::modified, dn);
		REQUIRE(modified);
		REQUIRE(change(*modified, "mail") != nullptr);
		CHECK(change(*modified, "mail")->after == std::vector<std::string>{ "zoe@example.test" });

		// AD refuses to keep the old RDN value: delete_old_rdn.
		auto renamed = writer->rename(dn, "CN=Zoë Å", true);
		INFO((
		  renamed ? std::string() : explain(renamed.error()).summary + " | " + std::string(renamed.error().message())));
		REQUIRE(renamed);
		const auto moved = seen.wait_event(change_kind::renamed, *renamed);
		REQUIRE(moved);
		CHECK(same_dn(moved->old_dn, dn));

		REQUIRE(writer->remove({ *renamed }).deleted == 1);
		const auto deleted = seen.wait_event(change_kind::deleted, *renamed);
		INFO("events:\n" << seen.describe());
		REQUIRE(deleted);
		CHECK(deleted->snapshot.has_value());
	}
	remove_tree(*writer, base);
}

TEST_CASE("DirSync: an ordinary user falls back to object security and still sees changes")
{
	const auto admin = ad_as("BROWSER_TEST_AD_ADMIN", "BROWSER_TEST_AD_ADMIN_PASSWORD");
	const auto user = ad_as("BROWSER_TEST_AD_USER", "BROWSER_TEST_AD_USER_PASSWORD");
	if (user.username.empty()) {
		SKIP("BROWSER_TEST_AD_USER not set");
	}
	auto writer = blocking_session::open(admin);
	REQUIRE(writer);
	const auto base = fresh_unit(*writer, "sandbox-dirsync-user", ad_base());

	auto resume = std::make_shared<feed_resume>(feed_resume{ .query = { .base = base } });
	collector seen(patience);
	{
		live_feed feed(user, resume, seen.sink());
		const bool seen_live = seen.wait_live();
		INFO("feed: " << seen.last().message << " | " << seen.last().details);
		REQUIRE(seen_live);
		CHECK(seen.last().mode == "DirSync");
		INFO(seen.last().message);
		CHECK(seen.last().message.find("only what this account may read") != std::string::npos);

		const auto dn = add_person(*writer, "Visible", base, contact);
		CHECK(seen.wait_event(change_kind::added, dn));
		set_mail(*writer, dn, "visible@example.test");
		CHECK(seen.wait_event(change_kind::modified, dn));
		REQUIRE(writer->remove({ dn }).deleted == 1);
		// Not returned by DirSync with object security: found by listing the base.
		INFO("events:\n" << seen.describe());
		CHECK(seen.wait_event(change_kind::deleted, dn));
	}
	remove_tree(*writer, base);
}

// The domain's root is where a server refers to its other naming contexts.
TEST_CASE("DirSync: an ordinary user's feed can check deletions on the whole domain")
{
	const auto user = ad_as("BROWSER_TEST_AD_USER", "BROWSER_TEST_AD_USER_PASSWORD");
	if (user.username.empty()) {
		SKIP("BROWSER_TEST_AD_USER not set");
	}
	collector seen(patience);
	live_feed feed(user, std::make_shared<feed_resume>(feed_resume{ .query = { .base = ad_base() } }), seen.sink());
	const bool seen_live = seen.wait_live();
	INFO("feed: " << seen.last().message << " | " << seen.last().details);
	REQUIRE(seen_live);
	CHECK(seen.last().message.find("only what this account may read") != std::string::npos);
	CHECK(seen.last().message.find("could not be checked") == std::string::npos);
}

TEST_CASE("DirSync: a restarted feed resumes from its cookie with what changed meanwhile")
{
	const auto admin = ad_as("BROWSER_TEST_AD_ADMIN", "BROWSER_TEST_AD_ADMIN_PASSWORD");
	auto writer = blocking_session::open(admin);
	REQUIRE(writer);
	const auto base = fresh_unit(*writer, "sandbox-dirsync-resume", ad_base());
	const auto kept = add_person(*writer, "Kept", base, contact);
	const auto dropped = add_person(*writer, "Dropped", base, contact);

	auto resume = std::make_shared<feed_resume>(feed_resume{ .query = { .base = base } });
	{
		collector first(patience);
		live_feed feed(admin, resume, first.sink());
		const bool first_live = first.wait_live();
		INFO("feed: " << first.last().message << " | " << first.last().details);
		REQUIRE(first_live);
	}
	REQUIRE(resume->dirsync.loaded());

	set_mail(*writer, kept, "kept@example.test");
	REQUIRE(writer->remove({ dropped }).deleted == 1);
	const auto added = add_person(*writer, "Nouveau", base, contact);

	collector second(patience);
	live_feed feed(admin, resume, second.sink());
	const bool second_live = second.wait_live();
	INFO("feed: " << second.last().message << " | " << second.last().details);
	REQUIRE(second_live);
	CHECK(second.wait_event(change_kind::modified, kept));
	CHECK(second.wait_event(change_kind::deleted, dropped));
	CHECK(second.wait_event(change_kind::added, added));
	feed.stop();
	remove_tree(*writer, base);
}
