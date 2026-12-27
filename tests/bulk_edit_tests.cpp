// Bulk edits of search results: the plan from what was read, its preview and
// LDIF, the writes sent in order and stopped between requests.
#include "bulk_edit.hpp"
#include "model.hpp"
#include "runtime.hpp"

#include "jhetz/ldap/operations.hpp"

#include <boost/corosio/delay.hpp>

#include <catch2/catch_test_macros.hpp>

#include <algorithm>
#include <chrono>
#include <format>
#include <stop_token>
#include <string>
#include <vector>

using namespace browser;

namespace {

auto make_entry(const std::string &dn,
  std::initializer_list<std::string_view> classes,
  std::initializer_list<std::pair<std::string_view, std::vector<std::string>>> attributes) -> ldap::entry
{
	ldap::entry e;
	e.dn = dn;
	e.attributes.emplace_back(ldap::attribute_description::unchecked("objectClass"), classes);
	for (const auto &[name, values] : attributes) {
		auto &a = e.attributes.emplace_back(
		  ldap::attribute_description::unchecked(name), std::initializer_list<std::string_view>{});
		for (const auto &v : values) {
			a.values.emplace_back(v);
		}
	}
	return e;
}

auto user_dn(int i) -> std::string { return std::format("CN=User {},OU=Staff,DC=corp,DC=example,DC=com", i); }

auto ad_user(int i, std::string control) -> ldap::entry
{
	return make_entry(user_dn(i),
	  { "top", "person", "organizationalPerson", "user" },
	  { { "userAccountControl", { std::move(control) } }, { "sAMAccountName", { std::format("user{}", i) } } });
}

void add(bulk_context &c, ldap::entry e)
{
	auto key = dn_key(std::string_view(e.dn));
	c.entries.emplace(std::move(key), std::move(e));
}

auto group(std::string dn, std::vector<std::string> classes, std::vector<std::string> members) -> group_state
{
	return { .dn = std::move(dn), .title = "Admins", .classes = std::move(classes), .members = std::move(members) };
}

}// namespace

TEST_CASE("a bulk request says what is missing before anything is read")
{
	CHECK(bulk_input_error({ .op = bulk_op::set_attribute }) == "Type the attribute's name");
	CHECK(bulk_input_error({ .op = bulk_op::set_attribute, .attribute = "bad name!" }).starts_with("Not an attribute"));
	CHECK(bulk_input_error({ .op = bulk_op::clear_attribute, .attribute = "userPassword" }).starts_with("Passwords change"));
	CHECK(bulk_input_error({ .op = bulk_op::set_attribute, .attribute = "title" }).starts_with("Type the value"));
	CHECK(bulk_input_error({ .op = bulk_op::set_attribute, .attribute = "title", .values = { "Engineer" } }).empty());
	CHECK(bulk_input_error({ .op = bulk_op::clear_attribute, .attribute = " description " }).empty());
	CHECK(bulk_input_error({ .op = bulk_op::add_to_group }) .starts_with("Pick a group"));
	CHECK(bulk_input_error({ .op = bulk_op::add_to_group, .group = "not a dn" }).starts_with("Pick the group"));
	CHECK(bulk_input_error({ .op = bulk_op::remove_from_group, .group = "cn=admins,dc=example,dc=org" }).empty());
	CHECK(bulk_input_error({ .op = bulk_op::disable }).empty());

	const auto read = bulk_read_attributes({ .op = bulk_op::set_attribute, .attribute = " title " }, false);
	CHECK(std::ranges::find(read, "title") != read.end());
	const auto account = bulk_read_attributes({ .op = bulk_op::disable }, true);
	CHECK(std::ranges::find(account, "userAccountControl") != account.end());
	const auto member = bulk_read_attributes({ .op = bulk_op::add_to_group }, true);
	CHECK(std::ranges::find(member, "primaryGroupID") != member.end());
}

TEST_CASE("disabling 200 accounts: each one's userAccountControl with ACCOUNTDISABLE set, the rest kept")
{
	bulk_context read;
	std::vector<bulk_target> targets;
	for (int i = 0; i < 200; ++i) {
		// 512 NORMAL_ACCOUNT; 66048 also DONT_EXPIRE_PASSWD; every tenth already disabled (514).
		add(read, ad_user(i, i % 10 == 0 ? "514" : i % 2 == 0 ? "66048" : "512"));
		targets.push_back({ .dn = user_dn(i), .title = std::format("User {}", i) });
	}
	targets.push_back({ .dn = "CN=Gone,DC=corp,DC=example,DC=com" });
	add(read, make_entry("CN=Printer,DC=corp,DC=example,DC=com", { "top", "device" }, {}));
	targets.push_back({ .dn = "CN=Printer,DC=corp,DC=example,DC=com", .title = "Printer" });
	read.unreadable.emplace(dn_key("CN=Secret,DC=corp,DC=example,DC=com"), "Insufficient access");
	targets.push_back({ .dn = "CN=Secret,DC=corp,DC=example,DC=com" });

	const auto plan = plan_bulk({ .op = bulk_op::disable }, targets, read);
	REQUIRE(plan.items.size() == 203);
	CHECK(plan.changes() == 180);
	CHECK(plan.count(bulk_status::unchanged) == 20);
	CHECK(plan.count(bulk_status::blocked) == 3);
	CHECK(bulk_headline(plan) == "Disable 180 accounts");

	const auto &plain = plan.items[1];// 512
	CHECK(plain.status == bulk_status::change);
	CHECK(plain.before == "Enabled (512)");
	CHECK(plain.after == "Disabled (514)");
	CHECK(plain.record.dn == user_dn(1));
	REQUIRE(plain.record.modifications.size() == 1);
	CHECK(plain.record.modifications[0]
		  == ldif_modification{
			.operation = ldif_operation::replace, .attribute = "userAccountControl", .values = { "514" } });
	// Asserting the value read: a change made meanwhile is refused, not overwritten.
	CHECK(plain.guard == std::pair<std::string, std::string>("userAccountControl", "512"));

	const auto &no_expiry = plan.items[2];// 66048: DONT_EXPIRE_PASSWD kept
	CHECK(no_expiry.record.modifications[0].values == std::vector<std::string>{ "66050" });

	CHECK(plan.items[0].status == bulk_status::unchanged);
	CHECK(plan.items[0].note == "already disabled");
	CHECK(plan.items[200].status == bulk_status::blocked);
	CHECK(plan.items[200].note.starts_with("no longer exists"));
	CHECK(plan.items[201].note.starts_with("not an Active Directory account"));
	CHECK(plan.items[202].note == "could not be read: Insufficient access");

	// The preview: one line per entry, in order.
	const auto lines = preview_lines(plan);
	REQUIRE(lines.size() == 203);
	CHECK(lines[1].kind == 0);
	CHECK(lines[1].text == "Enabled (512) → Disabled (514)");
	CHECK(lines[0].kind == 1);
	CHECK(lines[202].kind == 3);
}

TEST_CASE("enabling clears ACCOUNTDISABLE alone; the bound identity is never disabled in bulk")
{
	bulk_context read;
	add(read, ad_user(1, "66050"));
	add(read, ad_user(2, "512"));
	const std::vector<bulk_target> targets{ { .dn = user_dn(1) }, { .dn = user_dn(2) } };
	const auto enable = plan_bulk({ .op = bulk_op::enable }, targets, read);
	CHECK(enable.items[0].record.modifications[0].values == std::vector<std::string>{ "66048" });
	CHECK(enable.items[0].after == "Enabled (66048)");
	CHECK(enable.items[1].status == bulk_status::unchanged);
	CHECK(enable.items[1].note == "already enabled");

	read.is_self = [](std::string_view dn, const ldap::entry &) { return same_dn(dn, user_dn(2)); };
	const auto disable = plan_bulk({ .op = bulk_op::disable }, targets, read);
	CHECK(disable.items[0].status == bulk_status::unchanged);
	CHECK(disable.items[1].status == bulk_status::blocked);
	CHECK(disable.items[1].note.starts_with("the account this connection is bound as"));
	CHECK(disable.changes() == 0);
	CHECK(bulk_headline(disable) == "Nothing to change");
}

TEST_CASE("disabling accounts on AD LDS: msDS-UserAccountDisabled")
{
	bulk_context read;
	read.accounts = account_kind::ad_lds;
	add(read, make_entry("CN=A,O=App", { "top", "user" }, {}));
	add(read, make_entry("CN=B,O=App", { "top", "user" }, { { "msDS-UserAccountDisabled", { "TRUE" } } }));
	add(read, make_entry("CN=C,O=App", { "top", "group" }, {}));
	const std::vector<bulk_target> targets{ { .dn = "CN=A,O=App" }, { .dn = "CN=B,O=App" }, { .dn = "CN=C,O=App" } };
	const auto plan = plan_bulk({ .op = bulk_op::disable }, targets, read);
	CHECK(plan.items[0].record.modifications[0]
		  == ldif_modification{
			.operation = ldif_operation::replace, .attribute = "msDS-UserAccountDisabled", .values = { "TRUE" } });
	CHECK(plan.items[1].status == bulk_status::unchanged);
	CHECK(plan.items[2].status == bulk_status::blocked);
}

TEST_CASE("setting and clearing an attribute: values replaced, unchanged when already so")
{
	bulk_context read;
	add(read, make_entry("uid=a,dc=example,dc=org", { "inetOrgPerson" }, { { "title", { "Engineer" } } }));
	add(read, make_entry("uid=b,dc=example,dc=org", { "inetOrgPerson" }, { { "title", { "Manager" } } }));
	add(read, make_entry("uid=c,dc=example,dc=org", { "inetOrgPerson" }, {}));
	const std::vector<bulk_target> targets{
		{ .dn = "uid=a,dc=example,dc=org", .title = "A" },
		{ .dn = "uid=b,dc=example,dc=org", .title = "B" },
		{ .dn = "uid=c,dc=example,dc=org", .title = "C" },
	};
	const auto set =
	  plan_bulk({ .op = bulk_op::set_attribute, .attribute = " title ", .values = { "Engineer", "" } }, targets, read);
	CHECK(set.request.attribute == "title");
	CHECK(set.items[0].status == bulk_status::unchanged);
	CHECK(set.items[1].status == bulk_status::change);
	CHECK(set.items[1].before == "Manager");
	CHECK(set.items[1].after == "Engineer");
	CHECK(set.items[1].record.modifications[0]
		  == ldif_modification{ .operation = ldif_operation::replace, .attribute = "title", .values = { "Engineer" } });
	CHECK(set.items[2].before == "(none)");
	CHECK(!set.items[2].guard);
	CHECK(bulk_headline(set) == "Set title on 2 entries");

	const auto clear = plan_bulk({ .op = bulk_op::clear_attribute, .attribute = "title" }, targets, read);
	CHECK(clear.changes() == 2);
	CHECK(clear.items[0].record.modifications[0]
		  == ldif_modification{ .operation = ldif_operation::remove, .attribute = "title", .values = {} });
	CHECK(clear.items[2].status == bulk_status::unchanged);
	CHECK(clear.items[2].note == "already empty");

	// The plan as LDIF: change records of what is sent, comments for the rest.
	const auto ldif = bulk_ldif(clear);
	CHECK(ldif.starts_with("version: 1\n"));
	CHECK(ldif.find("# A: Engineer -> (none)\ndn: uid=a,dc=example,dc=org\nchangetype: modify\ndelete: title\n-\n")
		  != std::string::npos);
	CHECK(ldif.find("# C (uid=c,dc=example,dc=org): not changed, already empty\n") != std::string::npos);
	// It reads back as the records planned.
	const auto parsed = parse_ldif(ldif);
	CHECK(parsed.problems.empty());
	REQUIRE(parsed.records.size() == 2);
	CHECK(parsed.records[0].dn == "uid=a,dc=example,dc=org");
	CHECK(parsed.records[0].modifications == clear.items[0].record.modifications);
}

TEST_CASE("adding entries to a group: one modify of the group per entry, through membership.hpp's plan")
{
	const std::string admins = "cn=admins,ou=groups,dc=example,dc=org";
	bulk_context read;
	add(read, make_entry("uid=a,dc=example,dc=org", { "inetOrgPerson" }, { { "uid", { "a" } } }));
	add(read, make_entry("uid=b,dc=example,dc=org", { "inetOrgPerson" }, { { "uid", { "b" } } }));
	read.group = group(admins, { "top", "groupOfNames" }, { "uid=b,dc=example,dc=org" });
	const std::vector<bulk_target> targets{ { .dn = "uid=a,dc=example,dc=org" }, { .dn = "uid=b,dc=example,dc=org" } };

	const auto plan = plan_bulk({ .op = bulk_op::add_to_group, .group = admins }, targets, read);
	REQUIRE(plan.items.size() == 2);
	CHECK(plan.items[0].status == bulk_status::change);
	CHECK(plan.items[0].record.dn == admins);
	CHECK(plan.items[0].record.modifications
		  == std::vector<ldif_modification>{
			{ .operation = ldif_operation::add, .attribute = "member", .values = { "uid=a,dc=example,dc=org" } } });
	CHECK(plan.items[0].before == "not a member of Admins");
	CHECK(plan.items[0].after == "member of Admins");
	CHECK(plan.items[1].status == bulk_status::unchanged);
	CHECK(plan.items[1].note == "already a member");
	CHECK(bulk_headline(plan) == "Add 1 entry to Admins");
	CHECK(bulk_window(plan.request) == 1);

	// A posixGroup takes the uid.
	read.group = group(admins, { "posixGroup" }, {});
	const auto posix = plan_bulk({ .op = bulk_op::add_to_group, .group = admins }, targets, read);
	CHECK(posix.items[0].record.modifications[0].attribute == "memberUid");
	CHECK(posix.items[0].record.modifications[0].values == std::vector<std::string>{ "a" });

	// Removing the last member of a groupOfNames: warned of before sending.
	read.group = group(admins, { "groupOfNames" }, { "uid=b,dc=example,dc=org" });
	const auto remove = plan_bulk({ .op = bulk_op::remove_from_group, .group = admins }, targets, read);
	CHECK(remove.items[0].status == bulk_status::unchanged);
	CHECK(remove.items[1].status == bulk_status::change);
	CHECK(remove.items[1].record.modifications[0].operation == ldif_operation::remove);
	REQUIRE(remove.warnings.size() == 1);
	CHECK(remove.warnings[0].starts_with("This removes its last member"));

	// No group: nothing is sent.
	read.group = group_state{ .dn = admins, .found = false };
	const auto missing = plan_bulk({ .op = bulk_op::add_to_group, .group = admins }, targets, read);
	CHECK(missing.changes() == 0);
	CHECK(missing.items[0].note.starts_with("the group was not found"));
}

TEST_CASE("an LDIF modification is sent as the same modify change")
{
	const std::vector<ldif_modification> m{
		{ .operation = ldif_operation::replace, .attribute = "title", .values = { "x" } },
		{ .operation = ldif_operation::remove, .attribute = "description" },
		{ .operation = ldif_operation::add, .attribute = "member", .values = { "a", "b" } },
	};
	const auto changes = modify_changes(m);
	REQUIRE(changes.size() == 3);
	CHECK(changes[0] == ldap::mod::replace("title", { "x" }));
	CHECK(changes[1] == ldap::mod::remove("description"));
	CHECK(changes[2] == ldap::mod::add("member", { "a", "b" }));
}

namespace {

auto disable_plan(int n) -> bulk_plan
{
	bulk_context read;
	std::vector<bulk_target> targets;
	for (int i = 0; i < n; ++i) {
		add(read, ad_user(i, i == 3 ? "514" : "512"));
		targets.push_back({ .dn = user_dn(i) });
	}
	return plan_bulk({ .op = bulk_op::disable }, targets, read);
}

}// namespace

TEST_CASE("the writes' outcomes come in the plan's order, whatever order they are answered in")
{
	const auto plan = disable_plan(20);
	std::vector<std::string> answered;
	const auto outcomes = runtime().block_on([&]() -> task<std::vector<bulk_outcome>> {
		co_return co_await send_bulk(plan, [&](const bulk_item &item) -> task<ldap::result<void>> {
			// Later ones answered first; every fifth refused.
			const auto i = static_cast<int>(&item - plan.items.data());
			(void)co_await boost::corosio::delay(std::chrono::milliseconds(2 * (20 - i)));
			answered.push_back(item.dn);
			if (i % 5 == 4) {
				co_return ldap::fail(ldap::errc::insufficient_access_rights, "modify");
			}
			co_return ldap::result<void>{};
		});
	});
	REQUIRE(outcomes.size() == 20);
	CHECK(answered.size() == 19);// item 3 was already disabled: not sent
	CHECK(answered.front() != user_dn(0));
	for (int i = 0; i < 20; ++i) {
		INFO(i);
		const auto expected = i == 3 ? bulk_result::unchanged : i % 5 == 4 ? bulk_result::failed : bulk_result::done;
		CHECK(outcomes[static_cast<std::size_t>(i)].result == expected);
	}

	const auto summary = summarize_bulk(plan, outcomes, nullptr);
	CHECK(summary.done == 15);
	CHECK(summary.failed == 4);
	CHECK(summary.unchanged == 1);
	CHECK(summary.headline == "Disabled 15 accounts · 4 failed · 1 unchanged");
	REQUIRE(summary.lines.size() == 20);
	CHECK(summary.lines[4].kind == 3);
	CHECK(summary.lines[4].text == "Not allowed: this needs the right to write userAccountControl on the account");
	CHECK(summary.lines[0].text == "Disabled (514)");
}

TEST_CASE("Cancel stops between requests: none sent after it, those sent let finish")
{
	const auto plan = disable_plan(200);
	std::stop_source stop;
	int sent = 0;
	int finished = 0;
	std::vector<std::size_t> progress;
	const auto outcomes = runtime().block_on([&]() -> task<std::vector<bulk_outcome>> {
		co_return co_await send_bulk(
		  plan,
		  [&](const bulk_item &) -> task<ldap::result<void>> {
			  if (++sent == 10) {
				  stop.request_stop();// while the 10th is in flight
			  }
			  (void)co_await boost::corosio::delay(std::chrono::milliseconds(1));
			  ++finished;
			  co_return ldap::result<void>{};
		  },
		  stop.get_token(),
		  [&](std::size_t n) { progress.push_back(n); },
		  1);
	});
	CHECK(sent == 10);
	CHECK(finished == 10);// the one in flight was not abandoned
	CHECK(progress.size() == 10);
	CHECK(progress.back() == 10);
	const auto count = [&](bulk_result r) { return std::ranges::count(outcomes, r, &bulk_outcome::result); };
	CHECK(count(bulk_result::done) == 10);
	CHECK(count(bulk_result::unchanged) == 1);
	CHECK(count(bulk_result::not_sent) == 189);
	// Sent in order: the first ten changes are the ones done.
	CHECK(outcomes[10].result == bulk_result::done);// items 0-2, 4-10
	CHECK(outcomes[11].result == bulk_result::not_sent);

	const auto summary = summarize_bulk(plan, outcomes, nullptr);
	CHECK(summary.headline == "Disabled 10 accounts · 189 not sent · 1 unchanged");
	CHECK(summary.lines[11].kind == 2);
}

TEST_CASE("membership outcomes: already a member, or no longer one, is a note")
{
	const std::string admins = "cn=admins,ou=groups,dc=example,dc=org";
	bulk_context read;
	add(read, make_entry("uid=a,dc=example,dc=org", { "inetOrgPerson" }, {}));
	add(read, make_entry("uid=b,dc=example,dc=org", { "inetOrgPerson" }, {}));
	read.group = group(admins, { "groupOfNames" }, { "uid=z,dc=example,dc=org" });
	const std::vector<bulk_target> targets{ { .dn = "uid=a,dc=example,dc=org" }, { .dn = "uid=b,dc=example,dc=org" } };
	const auto plan = plan_bulk({ .op = bulk_op::add_to_group, .group = admins }, targets, read);
	REQUIRE(plan.changes() == 2);
	const std::vector<bulk_outcome> outcomes{
		{ .result = bulk_result::failed, .error = ldap::make_error(ldap::errc::attribute_or_value_exists) },
		{ .result = bulk_result::failed, .error = ldap::make_error(ldap::errc::insufficient_access_rights) },
	};
	const auto summary = summarize_bulk(plan, outcomes, nullptr);
	CHECK(summary.lines[0].kind == 1);
	CHECK(summary.lines[0].text == "already a member");
	CHECK(summary.lines[1].kind == 3);
	CHECK(summary.lines[1].text.starts_with("Not allowed"));
	CHECK(summary.headline == "Nothing changed · 1 failed · 1 unchanged");
}
