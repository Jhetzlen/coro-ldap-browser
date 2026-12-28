// The live feed against the slapd of tests/run_test_server.sh (syncprov):
// a second session writes, the feed reports; skipped without the server.
#include "edit.hpp"
#include "live_feed.hpp"
#include "server_support.hpp"
#include "session.hpp"

#include <catch2/catch_test_macros.hpp>

#include <algorithm>
#include <chrono>
#include <string>
#include <vector>

using namespace browser;

namespace {

constexpr std::chrono::seconds patience{ 15 };

auto change(const live_event &e, std::string_view name) -> const attribute_change *
{
	const auto it = std::ranges::find(e.changes, name, &attribute_change::name);
	return it != e.changes.end() ? &*it : nullptr;
}

}// namespace

TEST_CASE("syncrepl: adds, modifies, renames and deletes from another session, with diffs")
{
	const auto p = admin();
	auto writer = blocking_session::open(p);
	REQUIRE(writer);
	const auto base = fresh_unit(*writer, "sandbox-live");

	auto resume = std::make_shared<feed_resume>(feed_resume{ .query = { .base = base } });
	collector seen(patience);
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
	const auto base = fresh_unit(*writer, "sandbox-resume");
	const auto kept = add_person(*writer, "Kept", base);
	const auto dropped = add_person(*writer, "Dropped", base);

	auto resume = std::make_shared<feed_resume>(feed_resume{ .query = { .base = base } });
	{
		collector first(patience);
		live_feed feed(p, resume, first.sink());
		REQUIRE(first.wait_live());
	}
	REQUIRE(resume->sync.cookie());
	CHECK(resume->sync.size() == 3);

	set_mail(*writer, kept, "kept@example.org");
	REQUIRE(writer->remove({ dropped }).deleted == 1);
	const auto added = add_person(*writer, "Nouveau", base);

	collector second(patience);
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
	collector seen(patience);
	const auto start = std::chrono::steady_clock::now();
	{
		live_feed feed(p, std::make_shared<feed_resume>(), seen.sink());
		REQUIRE(seen.wait_state(feed_state::waiting));
		CHECK(seen.last().message.starts_with("Reconnecting in 1 s"));
	}
	CHECK(seen.last().state == feed_state::stopped);
	CHECK(std::chrono::steady_clock::now() - start < std::chrono::seconds(5));
}
