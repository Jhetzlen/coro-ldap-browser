// The live feed against an Active Directory (or Samba AD) domain controller:
// DirSync polls woken by change notifications. Skipped unless
// BROWSER_TEST_AD_HOST is set; also BROWSER_TEST_AD_PORT (389),
// BROWSER_TEST_AD_BASE (the domain's DN), BROWSER_TEST_AD_ADMIN and
// BROWSER_TEST_AD_ADMIN_PASSWORD (a domain admin, "CORP\\Administrator"),
// BROWSER_TEST_AD_USER and BROWSER_TEST_AD_USER_PASSWORD (an ordinary user).
// Binds with NTLM; writes contacts in OU=sandbox-dirsync-* under the base.
#include "blocking_session.hpp"
#include "edit.hpp"
#include "live_feed.hpp"
#include "model.hpp"
#include "session.hpp"

#include <catch2/catch_test_macros.hpp>

#include <algorithm>
#include <cctype>
#include <chrono>
#include <condition_variable>
#include <cstdlib>
#include <format>
#include <mutex>
#include <string>
#include <vector>

using namespace browser;

namespace {

// DirSync answers after a change notification, or the 30 s poll interval.
constexpr std::chrono::seconds patience{ 45 };

auto env(const char *name) -> std::string
{
	const char *v = std::getenv(name);// NOLINT(concurrency-mt-unsafe): read-only
	return v != nullptr ? v : "";
}

auto ad_base() -> std::string
{
	if (env("BROWSER_TEST_AD_HOST").empty()) {
		SKIP("BROWSER_TEST_AD_HOST not set: no Active Directory to test DirSync against");
	}
	return env("BROWSER_TEST_AD_BASE");
}

auto as(const char *user, const char *password) -> connect_params
{
	(void)ad_base();// skips the test without a server
	return {
		.host = env("BROWSER_TEST_AD_HOST"),
		.port = env("BROWSER_TEST_AD_PORT"),
		.auth = auth_method::ntlm,
		.username = env(user),
		.password = env(password),
	};
}

class collector
{
  public:
	auto sink() -> live_feed::sink
	{
		return {
			.events =
			  [this](std::vector<live_event> events) {
				  const std::scoped_lock lock(mutex_);
				  for (auto &e : events) {
					  events_.push_back(std::move(e));
				  }
				  changed_.notify_all();
			  },
			.status =
			  [this](feed_status s) {
				  const std::scoped_lock lock(mutex_);
				  states_.push_back(s.state);
				  last_ = std::move(s);
				  changed_.notify_all();
			  },
		};
	}

	auto wait_live() -> bool
	{
		std::unique_lock lock(mutex_);
		return changed_.wait_for(lock, patience, [this] {
			return std::ranges::find(states_, feed_state::live) != states_.end()
				   || std::ranges::find(states_, feed_state::failed) != states_.end();
		}) && std::ranges::find(states_, feed_state::live) != states_.end();
	}

	// The first event of `kind` about `dn` after `from`, once there.
	auto wait_event(change_kind kind, std::string_view dn, std::size_t from = 0) -> std::optional<live_event>
	{
		std::unique_lock lock(mutex_);
		std::optional<live_event> found;
		(void)changed_.wait_for(lock, patience, [&] {
			for (std::size_t i = from; i < events_.size(); ++i) {
				if (events_[i].kind == kind && same_dn(events_[i].dn, dn)) {
					found = events_[i];
					return true;
				}
			}
			return false;
		});
		return found;
	}

	// Every event so far, one per line, for a failure message.
	auto describe() -> std::string
	{
		const std::scoped_lock lock(mutex_);
		std::string out;
		for (const auto &e : events_) {
			out += std::format("{} {} (from {})\n", static_cast<int>(e.kind), e.dn, e.old_dn);
		}
		return out;
	}

	auto count() -> std::size_t
	{
		const std::scoped_lock lock(mutex_);
		return events_.size();
	}

	auto last() -> feed_status
	{
		const std::scoped_lock lock(mutex_);
		return last_;
	}

  private:
	std::mutex mutex_;
	std::condition_variable changed_;
	std::vector<live_event> events_;
	std::vector<feed_state> states_;
	feed_status last_;
};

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

// A fresh OU for one test, emptied first.
auto sandbox(blocking_session &s, std::string_view name) -> std::string
{
	const auto dn = std::format("OU={},{}", name, ad_base());
	if (auto all = s.subtree(dn)) {
		(void)s.remove(*all);
	}
	REQUIRE(s.add(dn,
	  add_attributes(template_classes(entry_template::unit), { { .name = "ou", .values = { std::string(name) } } })));
	return dn;
}

auto add_contact(blocking_session &s, std::string_view cn, std::string_view parent) -> std::string
{
	const auto dn = child_dn("CN", cn, parent);
	REQUIRE(s.add(dn,
	  add_attributes({ "top", "person", "organizationalPerson", "contact" },
		{ { .name = "cn", .values = { std::string(cn) } }, { .name = "sn", .values = { "Test" } } })));
	return dn;
}

void set_mail(blocking_session &s, const std::string &dn, std::string_view mail)
{
	auto read = s.read(dn);
	REQUIRE(read);
	entry_edit e(read->user, s.schema());
	if (const auto *old = read->user.find("mail"); old != nullptr && !old->empty()) {
		REQUIRE(e.set_value("mail", 0, std::string(mail)).empty());
	} else {
		REQUIRE(e.add_value("mail", std::string(mail)).empty());
	}
	REQUIRE(s.modify(dn, e.changes(), std::nullopt));
}

void clean(blocking_session &s, const std::string &base)
{
	if (auto all = s.subtree(base)) {
		(void)s.remove(*all);
	}
}

}// namespace

TEST_CASE("DirSync: adds, modifies, renames and deletes, as a domain admin")
{
	const auto admin = as("BROWSER_TEST_AD_ADMIN", "BROWSER_TEST_AD_ADMIN_PASSWORD");
	auto writer = blocking_session::open(admin);
	REQUIRE(writer);
	const auto base = sandbox(*writer, "sandbox-dirsync-admin");

	auto resume = std::make_shared<feed_resume>(feed_resume{ .query = { .base = base } });
	collector seen;
	{
		live_feed feed(admin, resume, seen.sink());
		const bool seen_live = seen.wait_live();
		INFO("feed: " << seen.last().message << " | " << seen.last().details);
		REQUIRE(seen_live);
		CHECK(seen.last().mode == "DirSync");
		INFO(seen.last().message);
		CHECK(seen.last().message.find("only what this account may read") == std::string::npos);

		const auto dn = add_contact(*writer, "Zoë Ångström", base);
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
	clean(*writer, base);
}

TEST_CASE("DirSync: an ordinary user falls back to object security and still sees changes")
{
	const auto admin = as("BROWSER_TEST_AD_ADMIN", "BROWSER_TEST_AD_ADMIN_PASSWORD");
	const auto user = as("BROWSER_TEST_AD_USER", "BROWSER_TEST_AD_USER_PASSWORD");
	if (user.username.empty()) {
		SKIP("BROWSER_TEST_AD_USER not set");
	}
	auto writer = blocking_session::open(admin);
	REQUIRE(writer);
	const auto base = sandbox(*writer, "sandbox-dirsync-user");

	auto resume = std::make_shared<feed_resume>(feed_resume{ .query = { .base = base } });
	collector seen;
	{
		live_feed feed(user, resume, seen.sink());
		const bool seen_live = seen.wait_live();
		INFO("feed: " << seen.last().message << " | " << seen.last().details);
		REQUIRE(seen_live);
		CHECK(seen.last().mode == "DirSync");
		INFO(seen.last().message);
		CHECK(seen.last().message.find("only what this account may read") != std::string::npos);

		const auto dn = add_contact(*writer, "Visible", base);
		CHECK(seen.wait_event(change_kind::added, dn));
		set_mail(*writer, dn, "visible@example.test");
		CHECK(seen.wait_event(change_kind::modified, dn));
		REQUIRE(writer->remove({ dn }).deleted == 1);
		// Not returned by DirSync with object security: found by listing the base.
		INFO("events:\n" << seen.describe());
		CHECK(seen.wait_event(change_kind::deleted, dn));
	}
	clean(*writer, base);
}

TEST_CASE("DirSync: a restarted feed resumes from its cookie with what changed meanwhile")
{
	const auto admin = as("BROWSER_TEST_AD_ADMIN", "BROWSER_TEST_AD_ADMIN_PASSWORD");
	auto writer = blocking_session::open(admin);
	REQUIRE(writer);
	const auto base = sandbox(*writer, "sandbox-dirsync-resume");
	const auto kept = add_contact(*writer, "Kept", base);
	const auto dropped = add_contact(*writer, "Dropped", base);

	auto resume = std::make_shared<feed_resume>(feed_resume{ .query = { .base = base } });
	{
		collector first;
		live_feed feed(admin, resume, first.sink());
		const bool first_live = first.wait_live();
		INFO("feed: " << first.last().message << " | " << first.last().details);
		REQUIRE(first_live);
	}
	REQUIRE(resume->dirsync.loaded());

	set_mail(*writer, kept, "kept@example.test");
	REQUIRE(writer->remove({ dropped }).deleted == 1);
	const auto added = add_contact(*writer, "Nouveau", base);

	collector second;
	live_feed feed(admin, resume, second.sink());
	const bool second_live = second.wait_live();
	INFO("feed: " << second.last().message << " | " << second.last().details);
	REQUIRE(second_live);
	CHECK(second.wait_event(change_kind::modified, kept));
	CHECK(second.wait_event(change_kind::deleted, dropped));
	CHECK(second.wait_event(change_kind::added, added));
	feed.stop();
	clean(*writer, base);
}
