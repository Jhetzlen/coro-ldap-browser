// The live feed against the slapd of tests/run_test_server.sh (syncprov):
// a second session writes, the feed reports; skipped without the server.
#include "blocking_session.hpp"
#include "edit.hpp"
#include "live_feed.hpp"
#include "session.hpp"

#include <catch2/catch_test_macros.hpp>

#include <algorithm>
#include <chrono>
#include <condition_variable>
#include <cstdlib>
#include <format>
#include <mutex>
#include <string>
#include <vector>

using namespace browser;

namespace {

constexpr std::chrono::seconds patience{ 15 };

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

// What a feed reported, for the test thread to wait on.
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

	auto wait_state(feed_state state) -> bool
	{
		std::unique_lock lock(mutex_);
		return changed_.wait_for(
		  lock, patience, [this, state] { return std::ranges::find(states_, state) != states_.end(); });
	}

	// The first `n` events, once there.
	auto wait_events(std::size_t n) -> std::vector<live_event>
	{
		std::unique_lock lock(mutex_);
		(void)changed_.wait_for(lock, patience, [this, n] { return events_.size() >= n; });
		return events_;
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

auto change(const live_event &e, std::string_view name) -> const attribute_change *
{
	const auto it = std::ranges::find(e.changes, name, &attribute_change::name);
	return it != e.changes.end() ? &*it : nullptr;
}

auto unit(blocking_session &s, std::string_view name) -> std::string
{
	const auto dn = std::format("ou={},dc=example,dc=org", name);
	if (auto all = s.subtree(dn)) {
		(void)s.remove(*all);
	}
	REQUIRE(s.add(dn,
	  add_attributes(template_classes(entry_template::unit), { { .name = "ou", .values = { std::string(name) } } })));
	return dn;
}

auto add_person(blocking_session &s, std::string_view cn, std::string_view parent) -> std::string
{
	const auto dn = child_dn("cn", cn, parent);
	REQUIRE(s.add(dn,
	  add_attributes(template_classes(entry_template::person),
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

}// namespace

TEST_CASE("syncrepl: adds, modifies, renames and deletes from another session, with diffs")
{
	const auto p = admin();
	auto writer = blocking_session::open(p);
	REQUIRE(writer);
	const auto base = unit(*writer, "sandbox-live");

	auto resume = std::make_shared<feed_resume>(feed_resume{ .query = { .base = base } });
	collector seen;
	{
		live_feed feed(p, resume, seen.sink());
		REQUIRE(seen.wait_live());
		CHECK(seen.last().mode == "syncrepl");

		const auto dn = add_person(*writer, "Zoë Ångström", base);
		set_mail(*writer, dn, "zoe@example.org");
		auto renamed = writer->rename(dn, "cn=Zoë Å", false);
		REQUIRE(renamed);
		REQUIRE(writer->remove({ *renamed }).deleted == 1);

		const auto events = seen.wait_events(4);
		REQUIRE(events.size() == 4);
		CHECK(events[0].kind == change_kind::added);
		CHECK(same_dn(events[0].dn, dn));
		CHECK(events[0].entry == entry_kind::person);
		REQUIRE(change(events[0], "sn") != nullptr);
		CHECK(change(events[0], "sn")->after == std::vector<std::string>{ "Test" });

		CHECK(events[1].kind == change_kind::modified);
		REQUIRE(change(events[1], "mail") != nullptr);
		CHECK(change(events[1], "mail")->before.empty());
		CHECK(change(events[1], "mail")->after == std::vector<std::string>{ "zoe@example.org" });

		CHECK(events[2].kind == change_kind::renamed);
		CHECK(same_dn(events[2].old_dn, dn));
		CHECK(same_dn(events[2].dn, *renamed));
		REQUIRE(change(events[2], "cn") != nullptr);
		CHECK(change(events[2], "cn")->after == std::vector<std::string>{ "Zoë Å" });

		CHECK(events[3].kind == change_kind::deleted);
		CHECK(same_dn(events[3].dn, *renamed));
	}
	if (auto all = writer->subtree(base)) {
		(void)writer->remove(*all);
	}
}

TEST_CASE("syncrepl: a restarted feed resumes from its cookie and reports what changed meanwhile")
{
	const auto p = admin();
	auto writer = blocking_session::open(p);
	REQUIRE(writer);
	const auto base = unit(*writer, "sandbox-resume");
	const auto kept = add_person(*writer, "Kept", base);
	const auto dropped = add_person(*writer, "Dropped", base);

	auto resume = std::make_shared<feed_resume>(feed_resume{ .query = { .base = base } });
	{
		collector first;
		live_feed feed(p, resume, first.sink());
		REQUIRE(first.wait_live());
	}
	REQUIRE(resume->sync.cookie());
	CHECK(resume->sync.size() == 3);

	set_mail(*writer, kept, "kept@example.org");
	REQUIRE(writer->remove({ dropped }).deleted == 1);
	const auto added = add_person(*writer, "Nouveau", base);

	collector second;
	live_feed feed(p, resume, second.sink());
	REQUIRE(second.wait_live());
	const auto events = second.wait_events(3);
	REQUIRE(events.size() == 3);
	const auto find = [&events](change_kind k) {
		const auto it = std::ranges::find(events, k, &live_event::kind);
		return it != events.end() ? &*it : nullptr;
	};
	const auto *modified = find(change_kind::modified);
	REQUIRE(modified != nullptr);
	CHECK(same_dn(modified->dn, kept));
	REQUIRE(change(*modified, "mail") != nullptr);
	CHECK(change(*modified, "mail")->after == std::vector<std::string>{ "kept@example.org" });
	const auto *deleted = find(change_kind::deleted);
	REQUIRE(deleted != nullptr);
	CHECK(same_dn(deleted->dn, dropped));
	const auto *new_one = find(change_kind::added);
	REQUIRE(new_one != nullptr);
	CHECK(same_dn(new_one->dn, added));

	feed.stop();
	if (auto all = writer->subtree(base)) {
		(void)writer->remove(*all);
	}
}

TEST_CASE("the feed reconnects after its connection is refused, and stops at once")
{
	auto p = admin();
	p.port = "1";// nothing listens
	collector seen;
	const auto start = std::chrono::steady_clock::now();
	{
		live_feed feed(p, std::make_shared<feed_resume>(), seen.sink());
		REQUIRE(seen.wait_state(feed_state::waiting));
		CHECK(seen.last().message.starts_with("Reconnecting in 1 s"));
	}
	CHECK(seen.last().state == feed_state::stopped);
	CHECK(std::chrono::steady_clock::now() - start < std::chrono::seconds(5));
}
