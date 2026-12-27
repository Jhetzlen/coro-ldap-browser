// OpenLDAP's password policies: the account state the pwd* attributes say,
// and, against the slapd of tests/run_test_server.sh (its ppolicy overlay),
// that what the browser says is what the server does.
#include "ad_account.hpp"
#include "blocking_session.hpp"
#include "ppolicy.hpp"
#include "session.hpp"

#include <catch2/catch_test_macros.hpp>

#include <chrono>
#include <cstdlib>
#include <string>
#include <thread>
#include <vector>

using namespace browser;
namespace chrono = std::chrono;

namespace {

const chrono::sys_seconds now_s = chrono::sys_days(chrono::year(2026) / 11 / 24) + chrono::hours(10);
const auto now = chrono::system_clock::time_point(now_s);
const date_formatter paris("Europe/Paris", "fr_FR.UTF-8");

auto entry(std::initializer_list<std::pair<std::string_view, std::vector<std::string>>> attributes) -> ldap::entry
{
	ldap::entry e;
	e.dn = "uid=jdoe,ou=people,dc=example,dc=org";
	for (const auto &[name, values] : attributes) {
		auto &a = e.attributes.emplace_back(ldap::attribute_description::unchecked(name), std::initializer_list<std::string_view>{});
		for (const auto &v : values) {
			a.values.emplace_back(v);
		}
	}
	return e;
}

auto texts(const account_state &s) -> std::vector<std::string>
{
	std::vector<std::string> out;
	for (const auto &c : account_chips(s, now, paris)) {
		out.push_back(c.text);
	}
	return out;
}

using lines = std::vector<std::string>;

const password_policy strict{ .dn = "cn=default,dc=x", .max_age = 90 * 86'400, .lockout = true, .lockout_duration = 1800 };

auto state(const ldap::entry &e, const password_policy *p = &strict) { return ppolicy_account_state({}, e, p, now); }

}// namespace

TEST_CASE("ppolicy: every policy attribute read; what is not set is the overlay's default")
{
	const auto p = parse_password_policy(entry({ { "pwdAttribute", { "userPassword" } },
	  { "pwdLockout", { "TRUE" } },
	  { "pwdLockoutDuration", { "600" } },
	  { "pwdGraceAuthNLimit", { "3" } },
	  { "pwdMustChange", { "TRUE" } } }));
	REQUIRE(p);
	CHECK(p->max_age == 0);
	CHECK(p->lockout);
	CHECK(p->lockout_duration == 600);
	CHECK(p->grace_logins == 3);
	CHECK(p->must_change);
	CHECK(p->max_idle == 0);
}

TEST_CASE("ppolicy: entries without a password have no account state")
{
	CHECK_FALSE(state(entry({ { "cn", { "People" } }, { "pwdPolicySubentry", { "cn=x" } } })).applies);
	CHECK(account_chips(state(entry({})), now, paris).empty());
}

TEST_CASE("ppolicy: active, with its password's expiry")
{
	const auto e = entry({ { "userPassword", { "x" } }, { "pwdChangedTime", { "20260901100000Z" } } });
	const auto s = state(e);
	CHECK(s.kind == account_kind::ppolicy);
	CHECK(texts(s) == lines{ "Active", "Password expires in 6 days · 30/11/2026" });
	CHECK_FALSE(s.can_unlock);
	CHECK(s.lock_refused.empty());

	auto endless = strict;
	endless.max_age = 0;
	CHECK(texts(state(e, &endless)) == lines{ "Active", "Password never expires" });
	// No pwdChangedTime, or no readable policy: nothing claimed about the expiry.
	CHECK(texts(state(entry({ { "userPassword", { "x" } } }))) == lines{ "Active" });
	const auto unknown = state(e, nullptr);
	CHECK(texts(unknown) == lines{ "Active" });
	CHECK(unknown.lock_refused.contains("no password policy was found"));
	CHECK(unknown.policy_missing);
}

TEST_CASE("ppolicy: locked out for a while, until unlocked, or by an administrator")
{
	const auto recent = entry({ { "pwdAccountLockedTime", { "20261124094500Z" } } });
	const auto s = state(recent);
	CHECK(s.locked);
	CHECK(s.can_unlock);
	CHECK(s.locked_until == now_s + chrono::minutes(15));
	CHECK(texts(s) == lines{ "Locked out until 11:15:00" });

	// Its end is past: the server leaves the attribute there until the next login.
	CHECK_FALSE(state(entry({ { "pwdAccountLockedTime", { "20261124090000Z" } } })).locked);
	// Exactly at the end: open again.
	CHECK_FALSE(state(entry({ { "pwdAccountLockedTime", { "20261124093000Z" } } })).locked);
	// Dated in the future: not in effect yet.
	CHECK_FALSE(state(entry({ { "pwdAccountLockedTime", { "20261124110000Z" } } })).locked);

	auto manual = strict;
	manual.lockout_duration = 0;
	CHECK(texts(state(entry({ { "pwdAccountLockedTime", { "20200101000000Z" } } }), &manual)) == lines{ "Locked out" });

	// 000001010000Z: no end, whatever the duration.
	const auto permanent = entry({ { "pwdAccountLockedTime", { "000001010000Z" } } });
	CHECK(texts(state(permanent)) == lines{ "Locked by an administrator" });
	CHECK(texts(state(permanent, nullptr)) == lines{ "Locked by an administrator" });
	CHECK(texts(state(recent, nullptr)) == lines{ "Locked out, may have ended" });

	auto week = strict;
	week.lockout_duration = 7 * 86'400;
	CHECK(texts(state(recent, &week)) == lines{ "Locked out until 10:45:00 · 01/12/2026" });
}

TEST_CASE("ppolicy: a policy without pwdLockout ignores locks, and says so")
{
	auto open = strict;
	open.lockout = false;
	const auto s = state(entry({ { "pwdAccountLockedTime", { "000001010000Z" } } }), &open);
	CHECK_FALSE(s.locked);
	CHECK(s.can_unlock);
	CHECK(s.lock_refused.contains("pwdLockout"));
	CHECK(texts(s) == lines{ "Active", "Lock ignored by its policy" });
}

TEST_CASE("ppolicy: expired, with the grace logins left")
{
	auto p = strict;
	p.grace_logins = 3;
	const auto e = entry({ { "pwdChangedTime", { "20260101000000Z" } }, { "pwdGraceUseTime", { "20261101000000Z", "20261102000000Z" } } });
	CHECK(texts(state(e, &p)) == lines{ "Active", "Password expired · 1 grace login left" });
	CHECK(texts(state(e)) == lines{ "Active", "Password expired" });
	p.grace_expiry = 86'400;// the time for grace logins is over too
	CHECK(texts(state(e, &p)) == lines{ "Active", "Password expired" });
}

TEST_CASE("ppolicy: must change, unused for too long, and the password's validity dates")
{
	auto p = strict;
	const auto reset = entry({ { "pwdChangedTime", { "20261120000000Z" } }, { "pwdReset", { "TRUE" } } });
	CHECK_FALSE(state(reset, &p).must_change);// without pwdMustChange the overlay ignores it
	CHECK_FALSE(state(reset, &p).can_must_change);
	p.must_change = true;
	CHECK(texts(state(reset, &p)) == lines{ "Active", "Must change password at next logon" });

	p.max_idle = 30 * 86'400;
	p.max_age = 0;
	CHECK(texts(state(entry({ { "pwdChangedTime", { "20260101000000Z" } }, { "pwdLastSuccess", { "20260601000000Z" } } }), &p))
		  == lines{ "Locked: unused for too long", "Password never expires" });

	p.lockout = false;// the dates hold even without pwdLockout
	CHECK(texts(state(entry({ { "userPassword", { "x" } }, { "pwdEndTime", { "20261101000000Z" } } }), &p))
		  == lines{ "Account expired", "Password never expires" });
	CHECK(texts(state(entry({ { "userPassword", { "x" } }, { "pwdStartTime", { "20261201090000Z" } } }), &p)).front()
	  .starts_with("Not active before 01/12/2026"));
}

TEST_CASE("ppolicy: the changes, and refusals in words")
{
	account_state s{ .kind = account_kind::ppolicy };
	const auto lock = set_disabled_change(s, true);
	REQUIRE(lock.changes.size() == 1);
	CHECK(lock.changes[0].modification.type == "pwdAccountLockedTime");
	CHECK(lock.changes[0].modification.values.front() == "000001010000Z");
	CHECK_FALSE(lock.guard);
	// Deleted, not replaced with nothing: only then does the overlay clear the failures.
	const auto unlock = unlock_change(account_kind::ppolicy);
	CHECK(unlock.changes[0].operation == ldap::modify_operation::delete_);
	CHECK(unlock.changes[0].modification.values.empty());
	CHECK(must_change_change(true, account_kind::ppolicy).changes[0].modification.type == "pwdReset");

	ldap::error e;
	e.code = ldap::errc::insufficient_access_rights;
	CHECK(explain_account_error(e, account_action::unlock, account_kind::ppolicy).contains("write pwdAccountLockedTime"));
	CHECK(explain_account_error(e, account_action::must_change, account_kind::ppolicy).contains("write pwdReset"));
	CHECK(explain_account_error(e, account_action::disable, account_kind::ad_lds).contains("write msDS-UserAccountDisabled"));
}

TEST_CASE("AD LDS: one attribute per flag")
{
	const auto user = [](std::initializer_list<std::pair<std::string_view, std::vector<std::string>>> more) {
		auto e = entry(more);
		e.attributes.emplace_back(
		  ldap::attribute_description::unchecked("objectClass"), std::initializer_list<std::string_view>{ "top", "user" });
		return lds_account_state_of(e, {}, now);
	};
	CHECK_FALSE(lds_account_state_of(entry({ { "cn", { "Readers" } } }), {}, now).applies);
	CHECK(texts(user({})) == lines{ "Enabled" });
	CHECK(texts(user({ { "msDS-UserAccountDisabled", { "TRUE" } }, { "msDS-UserDontExpirePassword", { "TRUE" } } }))
		  == lines{ "Disabled", "Password never expires" });
	CHECK(texts(user({ { "ms-DS-UserAccountAutoLocked", { "TRUE" } }, { "msDS-UserPasswordExpired", { "TRUE" } } }))
		  == lines{ "Enabled", "Locked out", "Password expired" });
	// A new user must change its password: AD LDS calls that expired too.
	CHECK(texts(user({ { "pwdLastSet", { "0" } }, { "msDS-UserPasswordExpired", { "TRUE" } } }))
		  == lines{ "Enabled", "Must change password at next logon" });
	// The computed flags alone (disabled 2, locked out 16): enough.
	CHECK(texts(user({ { "msDS-User-Account-Control-Computed", { "18" } } })) == lines{ "Disabled", "Locked out" });
	// lockoutTime alone is no lock: it stays after the lockout ended.
	CHECK_FALSE(user({ { "lockoutTime", { "134090000000000000" } } }).locked);

	const auto change = set_disabled_change(user({}), true);
	CHECK(change.changes[0].modification.type == "msDS-UserAccountDisabled");
	CHECK(change.changes[0].modification.values.front() == "TRUE");
	CHECK_FALSE(change.guard);
	CHECK(unlock_change(account_kind::ad_lds).changes[0].modification.type == "lockoutTime");
}

// ---- against slapd

namespace {

auto env(const char *name) -> std::string
{
	const char *v = std::getenv(name);// NOLINT(concurrency-mt-unsafe): read-only
	return v != nullptr ? v : "";
}

auto login(std::string dn, std::string password) -> connect_params
{
	return { .host = env("BROWSER_TEST_HOST"),
		.port = env("BROWSER_TEST_PORT"),
		.auth = auth_method::simple,
		.bind_dn = std::move(dn),
		.password = std::move(password),
		.allow_cleartext_passwords = true };
}

}// namespace

TEST_CASE("ppolicy on slapd: the state said is what the server does")
{
	if (env("BROWSER_TEST_HOST").empty()) {
		SKIP("BROWSER_TEST_HOST not set: run under tests/run_test_server.sh");
	}
	auto s = blocking_session::open(login(env("BROWSER_TEST_BIND_DN"), env("BROWSER_TEST_PASSWORD")));
	REQUIRE(s);
	if (s->run([](session &x) -> task<bool> { co_return x.accounts() == account_kind::ppolicy; }) == false) {
		SKIP("this slapd has no ppolicy overlay");
	}
	// Where run_test_server.sh's ppolicy_default points.
	const std::string base = "ou=ppolicy,dc=example,dc=org";
	const std::string policy = "cn=default," + base;
	const std::string user = "uid=mallory," + base;
	const std::string password = "correct horse";
	const auto clean = [&] {
		if (auto all = s->subtree(base)) {
			(void)s->remove(*all);
		}
	};
	const auto read = [&] {
		auto r = s->run([&](session &x) { return x.read_account(user); });
		REQUIRE(r);
		return *r;
	};
	const auto state_now = [&] {
		const auto r = read();
		return ppolicy_account_state(r.attributes, {}, r.password ? &*r.password : nullptr, chrono::system_clock::now());
	};
	const auto change = [&](account_change c) {
		const auto done = s->run([&](session &x) { return x.account_modify(user, std::move(c)); });
		if (!done) {
			FAIL(done.error().message());
		}
	};
	const auto logs_in = [&](const std::string &with) { return blocking_session::open(login(user, with)).has_value(); };
	const auto set_policy = [&](std::string_view attribute, std::string_view value) {
		const auto done = s->modify(policy, { ldap::mod::replace(attribute, { value }) }, {});
		REQUIRE(done);
	};

	clean();
	REQUIRE(s->add(base, { { "objectClass", { "organizationalUnit" } }, { "ou", { "ppolicy" } } }));
	REQUIRE(s->add(policy,
	  { { "objectClass", { "device", "pwdPolicy" } },
		{ "cn", { "default" } },
		{ "pwdAttribute", { "userPassword" } },
		{ "pwdLockout", { "TRUE" } },
		{ "pwdLockoutDuration", { "2" } },
		{ "pwdMaxFailure", { "2" } },
		{ "pwdMustChange", { "TRUE" } } }));
	REQUIRE(s->add(user, { { "objectClass", { "inetOrgPerson" } }, { "uid", { "mallory" } }, { "cn", { "M" } }, { "sn", { "M" } } }));
	REQUIRE(s->set_password(user, password));

	// Without find_policy the default one is only announced; then found, and kept.
	const auto quick = s->run([&](session &x) { return x.read_account(user, false); });
	REQUIRE(quick);
	CHECK(quick->policy_pending);
	REQUIRE(read().password);
	const auto after = s->run([&](session &x) { return x.read_account(user, false); });
	REQUIRE(after);
	CHECK_FALSE(after->policy_pending);
	CHECK(after->password);

	// An administrator's password must be changed (pwdMustChange): said, then taken back.
	CHECK(state_now().must_change);
	change(must_change_change(false, account_kind::ppolicy));
	auto st = state_now();
	CHECK_FALSE(st.must_change);
	CHECK(st.never_expires);
	CHECK_FALSE(st.locked);
	CHECK(logs_in(password));
	change(must_change_change(true, account_kind::ppolicy));
	CHECK(state_now().must_change);
	change(must_change_change(false, account_kind::ppolicy));

	// Two wrong passwords: locked out, for two seconds.
	CHECK_FALSE(logs_in("wrong"));
	CHECK_FALSE(logs_in("wrong"));
	st = state_now();
	CHECK(st.locked);
	CHECK(st.locked_until);
	CHECK_FALSE(logs_in(password));
	std::this_thread::sleep_for(chrono::milliseconds(3100));
	CHECK_FALSE(state_now().locked);
	CHECK(logs_in(password));

	// Unlocked by hand; the failures are gone too: one wrong password does not lock again.
	set_policy("pwdLockoutDuration", "0");
	CHECK_FALSE(logs_in("wrong"));
	CHECK_FALSE(logs_in("wrong"));
	CHECK(state_now().locked);
	change(unlock_change(account_kind::ppolicy));
	CHECK_FALSE(logs_in("wrong"));
	CHECK_FALSE(state_now().locked);
	CHECK(logs_in(password));

	// Locked by an administrator, for good even with a duration.
	set_policy("pwdLockoutDuration", "1");
	change(set_disabled_change(state_now(), true));
	std::this_thread::sleep_for(chrono::milliseconds(2100));
	CHECK(state_now().locked_by_admin);
	CHECK_FALSE(logs_in(password));

	// The policy stops locking: the same lock does nothing (and the policy was read again).
	set_policy("pwdLockout", "FALSE");
	st = state_now();
	CHECK_FALSE(st.locked);
	CHECK(st.lock_ignored);
	CHECK(logs_in(password));
	change(unlock_change(account_kind::ppolicy));

	// Expired, with grace logins that run out.
	set_policy("pwdMaxAge", "1");
	set_policy("pwdGraceAuthNLimit", "1");
	st = state_now();
	CHECK(st.expired);
	CHECK(st.grace_logins == 1);
	CHECK(logs_in(password));
	CHECK(state_now().grace_logins == 0);
	CHECK_FALSE(logs_in(password));

	// Its own policy (pwdPolicySubentry) wins over the default.
	const std::string own = "cn=service," + base;
	REQUIRE(s->add(own, { { "objectClass", { "device", "pwdPolicy" } }, { "cn", { "service" } }, { "pwdAttribute", { "userPassword" } } }));
	REQUIRE(s->modify(user, { ldap::mod::replace("pwdPolicySubentry", { std::string_view(own) }) }, {}));
	CHECK(state_now().never_expires);
	CHECK(logs_in(password));
	clean();
}

TEST_CASE("an account naming a policy that cannot be read is told apart from a server without one")
{
	const auto s = state(entry({ { "userPassword", { "x" } }, { "pwdPolicySubentry", { "cn=strict,dc=example,dc=org" } } }), nullptr);
	CHECK(s.applies);
	CHECK_FALSE(s.policy_missing);
	CHECK(s.lock_refused.contains("can't read"));
}
