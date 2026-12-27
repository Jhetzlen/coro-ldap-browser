#include "ad_account.hpp"
#include "session.hpp"

#include <catch2/catch_test_macros.hpp>

#include <algorithm>
#include <chrono>
#include <limits>
#include <random>
#include <string>

using namespace browser;
namespace chrono = std::chrono;

namespace {

const chrono::sys_seconds now_s = chrono::sys_days(chrono::year(2026) / 11 / 24) + chrono::hours(10);
const auto now = chrono::system_clock::time_point(now_s);
const date_formatter paris("Europe/Paris", "fr_FR.UTF-8");

constexpr std::int64_t ticks_per_second = 10'000'000;
constexpr std::int64_t day = 86'400 * ticks_per_second;

auto filetime(chrono::sys_seconds t) -> std::string
{
	return std::to_string((t.time_since_epoch().count() + 11'644'473'600LL) * ticks_per_second);
}

auto entry(std::initializer_list<std::pair<std::string_view, std::string>> attributes) -> ldap::entry
{
	ldap::entry e;
	e.dn = "CN=Jane Doe,OU=Staff,DC=corp,DC=example,DC=com";
	e.attributes.emplace_back(ldap::attribute_description::unchecked("objectClass"),
	  std::initializer_list<std::string_view>{ "top", "person", "organizationalPerson", "user" });
	for (const auto &[name, value] : attributes) {
		e.attributes.emplace_back(
		  ldap::attribute_description::unchecked(name), std::initializer_list<std::string_view>{ value });
	}
	return e;
}

auto texts(const std::vector<account_chip> &chips) -> std::vector<std::string>
{
	std::vector<std::string> out;
	for (const auto &c : chips) {
		out.push_back(c.text);
	}
	return out;
}

auto values_of(const ldap::modify_change &c) -> std::vector<std::string>
{
	return { c.modification.values.begin(), c.modification.values.end() };
}

auto ad_error(std::error_code code, std::string_view diagnostic) -> ldap::error
{
	ldap::error e;
	e.code = code;
	e.diagnostic_message = diagnostic;
	return e;
}

const ad_policy policy{ .max_password_age = -42 * day, .lockout_duration = -30LL * 60 * ticks_per_second };

}// namespace

TEST_CASE("account state: a plain entry, and an enabled user whose password expires")
{
	ldap::entry person;
	person.attributes.emplace_back(
	  ldap::attribute_description::unchecked("objectClass"), std::initializer_list<std::string_view>{ "inetOrgPerson" });
	CHECK_FALSE(account_state_of(person, {}, policy, now).applies);

	const auto e = entry({ { "userAccountControl", "512" }, { "pwdLastSet", filetime(now_s - chrono::days(40)) } });
	const auto s = account_state_of(e, {}, policy, now);
	REQUIRE(s.applies);
	CHECK_FALSE(s.computer);
	CHECK_FALSE(s.disabled);
	CHECK_FALSE(s.locked);
	CHECK_FALSE(s.must_change);
	CHECK_FALSE(s.expired);
	REQUIRE(s.expires);
	CHECK(*s.expires == now_s + chrono::days(2));
	CHECK(texts(account_chips(s, now, paris))
		  == std::vector<std::string>{ "Enabled", "Password expires in 2 days · 26/11/2026" });
	CHECK(account_chips(s, now, paris)[1].tone == chip_tone::warning);
}

TEST_CASE("account state: disabled, locked out within the lockout duration, then not")
{
	const auto locked = entry({ { "userAccountControl", "514" },
	  { "lockoutTime", filetime(now_s - chrono::minutes(10)) },
	  { "pwdLastSet", "0" } });
	const auto s = account_state_of(locked, {}, policy, now);
	CHECK(s.disabled);
	CHECK(s.locked);
	REQUIRE(s.locked_until);
	CHECK(*s.locked_until == now_s + chrono::minutes(20));
	CHECK(s.must_change);
	CHECK_FALSE(s.expires);
	CHECK(texts(account_chips(s, now, paris))
		  == std::vector<std::string>{ "Disabled", "Locked out until 11:20:00", "Must change password at next logon" });

	// The lockout has run out.
	const auto old = entry({ { "userAccountControl", "512" }, { "lockoutTime", filetime(now_s - chrono::hours(2)) } });
	CHECK_FALSE(account_state_of(old, {}, policy, now).locked);
	// No duration: locked until an administrator unlocks.
	const ad_policy forever{ .max_password_age = 0, .lockout_duration = std::numeric_limits<std::int64_t>::min() };
	const auto f = account_state_of(old, {}, forever, now);
	CHECK(f.locked);
	CHECK_FALSE(f.locked_until);
	CHECK(f.never_expires);// no maximum age either
	// lockoutTime 0: not locked.
	CHECK_FALSE(account_state_of(entry({ { "userAccountControl", "512" }, { "lockoutTime", "0" } }), {}, forever, now).locked);
}

TEST_CASE("account state: the constructed attributes win")
{
	// msDS-User-Account-Control-Computed says unlocked although lockoutTime is recent.
	const auto e = entry({ { "userAccountControl", "512" },
	  { "lockoutTime", filetime(now_s - chrono::minutes(1)) },
	  { "pwdLastSet", filetime(now_s - chrono::days(1)) } });
	const auto extra =
	  entry({ { "msDS-User-Account-Control-Computed", "8388608" },// PASSWORD_EXPIRED
		{ "msDS-UserPasswordExpiryTimeComputed", filetime(now_s - chrono::days(3)) } });
	const auto s = account_state_of(e, extra, policy, now);
	CHECK_FALSE(s.locked);
	CHECK(s.expired);
	CHECK(*s.expires == now_s - chrono::days(3));
	CHECK(texts(account_chips(s, now, paris)) == std::vector<std::string>{ "Enabled", "Password expired" });

	const auto lockout = entry({ { "msDS-User-Account-Control-Computed", "16" } });
	CHECK(account_state_of(entry({ { "userAccountControl", "512" } }), lockout, policy, now).locked);

	const auto never = entry({ { "msDS-UserPasswordExpiryTimeComputed", "9223372036854775807" } });
	const auto n = account_state_of(entry({ { "userAccountControl", "512" } }), never, policy, now);
	CHECK(n.never_expires);
	CHECK(texts(account_chips(n, now, paris)) == std::vector<std::string>{ "Enabled", "Password never expires" });
}

TEST_CASE("account state: DONT_EXPIRE_PASSWD, computers, expired accounts")
{
	const auto e = entry({ { "userAccountControl", "66048" }, { "pwdLastSet", filetime(now_s - chrono::days(400)) } });
	const auto s = account_state_of(e, {}, policy, now);
	CHECK(s.never_expires);
	CHECK_FALSE(s.expired);

	auto computer = entry({ { "userAccountControl", "4096" }, { "accountExpires", filetime(now_s - chrono::days(1)) } });
	computer.attributes.front().values.emplace_back("computer");
	const auto c = account_state_of(computer, {}, policy, now);
	CHECK(c.computer);
	CHECK(c.account_expired);
	CHECK(texts(account_chips(c, now, paris)) == std::vector<std::string>{ "Enabled", "Account expired" });
	// accountExpires "never"
	CHECK_FALSE(account_state_of(entry({ { "userAccountControl", "512" }, { "accountExpires", "9223372036854775807" } }),
	  {},
	  policy,
	  now)
				  .account_expired);
}

TEST_CASE("userAccountControl: ACCOUNTDISABLE toggled, other bits kept, the value read asserted")
{
	using uac = ldap::ad::user_account_control;
	CHECK(with_disabled(uac{ 0x200 }, true) == uac{ 0x202 });
	CHECK(with_disabled(uac{ 0x202 }, false) == uac{ 0x200 });
	CHECK(with_disabled(uac{ 0x10202 }, true) == uac{ 0x10202 });
	CHECK(with_disabled(uac{ 0x8001'0200 }, false) == uac{ 0x8001'0200 });
	CHECK(account_control_text(uac{ 0x8000'0200 }) == "-2147483136");// AD's signed 32-bit INTEGER

	const auto s = account_state_of(entry({ { "userAccountControl", "66050" } }), {}, policy, now);
	const auto enable = set_disabled_change(s, false);
	REQUIRE(enable.changes.size() == 1);
	CHECK(enable.changes[0].operation == ldap::modify_operation::replace);
	CHECK(enable.changes[0].modification.type == "userAccountControl");
	CHECK(values_of(enable.changes[0]) == std::vector<std::string>{ "66048" });
	REQUIRE(enable.guard);
	CHECK(*enable.guard == std::pair<std::string, std::string>("userAccountControl", "66050"));
}

TEST_CASE("unlock and must change password at next logon")
{
	const auto unlock = unlock_change();
	REQUIRE(unlock.changes.size() == 1);
	CHECK(unlock.changes[0].operation == ldap::modify_operation::replace);
	CHECK(unlock.changes[0].modification.type == "lockoutTime");
	CHECK(values_of(unlock.changes[0]) == std::vector<std::string>{ "0" });
	CHECK_FALSE(unlock.guard);
	CHECK(values_of(must_change_change(true).changes[0]) == std::vector<std::string>{ "0" });
	CHECK(values_of(must_change_change(false).changes[0]) == std::vector<std::string>{ "-1" });
	CHECK(must_change_change(false).changes[0].modification.type == "pwdLastSet");
}

TEST_CASE("the password dialog asks for what is missing before sending")
{
	CHECK(password_input_error(std::nullopt, "Secret1!").empty());
	CHECK(password_input_error(std::nullopt, "") == "Type a new password");
	CHECK(password_input_error(std::string_view("old"), "new").empty());
	CHECK(password_input_error(std::string_view(""), "new") == "Type the current password");
	CHECK(password_input_error(std::string_view("old"), "") == "Type a new password");
}

TEST_CASE("the password path follows what the server advertises")
{
	const std::vector<std::string> user{ "top", "person", "organizationalPerson", "user" };
	const std::vector<std::string> computer{ "top", "person", "organizationalPerson", "user", "computer" };
	const std::vector<std::string> lds_user{ "top", "person", "organizationalPerson", "user", "inetOrgPerson" };
	const std::vector<std::string> contact{ "top", "person", "organizationalPerson", "contact" };
	const std::vector<std::string> person{ "top", "person", "inetOrgPerson" };

	// AD DS, Samba AD, AD LDS: unicodePwd on accounts, whatever the extensions say.
	for (const auto kind : { server_kind::active_directory, server_kind::samba_ad, server_kind::ad_lds }) {
		const auto on_user = choose_password_route(kind, false, user, true);
		CHECK(on_user.route == password_route::unicode_pwd);
		CHECK(on_user.reason.empty());
		CHECK(on_user.note.empty());
		CHECK(choose_password_route(kind, true, computer, true).route == password_route::unicode_pwd);
		const auto on_contact = choose_password_route(kind, true, contact, true);
		CHECK(on_contact.route == password_route::refused);// never Password Modify on AD
		CHECK(on_contact.reason == "Active Directory sets passwords only on user and computer accounts");
	}
	CHECK(choose_password_route(server_kind::ad_lds, false, lds_user, true).route == password_route::unicode_pwd);
	const auto cleartext = choose_password_route(server_kind::active_directory, false, user, false);
	CHECK(cleartext.route == password_route::unicode_pwd);// the dialog says why first
	CHECK(cleartext.note.contains("encrypted connection"));

	// Others: Password Modify only when the root DSE lists it; never userPassword written.
	CHECK(choose_password_route(server_kind::openldap, true, person, false).route == password_route::password_modify);
	CHECK(choose_password_route(server_kind::unknown, true, person, true).route == password_route::password_modify);
	const auto none = choose_password_route(server_kind::ds389, false, person, true);
	CHECK(none.route == password_route::refused);
	CHECK(none.reason == "This server doesn't offer the Password Modify operation");
	CHECK(choose_password_route(server_kind::openldap, false, user, true).route == password_route::refused);

	CHECK(is_account_class(std::vector<std::string>{ "top", "USER" }));
	CHECK_FALSE(is_account_class(contact));
}
TEST_CASE("generated passwords have every class and no look-alikes")
{
	std::mt19937 random(7);
	for (int i = 0; i < 200; ++i) {
		const auto p = generate_password(20, random);
		REQUIRE(p.size() == 20);
		CHECK(std::ranges::any_of(p, [](char c) { return c >= 'A' && c <= 'Z'; }));
		CHECK(std::ranges::any_of(p, [](char c) { return c >= 'a' && c <= 'z'; }));
		CHECK(std::ranges::any_of(p, [](char c) { return c >= '0' && c <= '9'; }));
		CHECK(std::ranges::any_of(p, [](char c) { return std::string_view("!#$%&()*+-.:;<=>?@[]^_{}~").contains(c); }));
		CHECK(std::ranges::none_of(p, [](char c) { return std::string_view("0O1lI\"' ").contains(c); }));
	}
	CHECK(generate_password(2, random).size() == 4);
	CHECK(generate_password() != generate_password());
}

TEST_CASE("the domain of a DN, and whether the bind identity is the entry")
{
	CHECK(domain_of("CN=Jane Doe,OU=Staff,DC=corp,DC=example,DC=com") == "DC=corp,DC=example,DC=com");
	CHECK(domain_of("cn=x,dc=example") == "dc=example");
	CHECK(domain_of("cn=x,o=example") == "");
	CHECK(domain_of("not a dn").empty());

	auto user = entry({ { "sAMAccountName", "jdoe" }, { "userPrincipalName", "jane.doe@corp.example.com" } });
	const std::string dn = "CN=Jane Doe,OU=Staff,DC=corp,DC=example,DC=com";
	connect_params p{ .auth = auth_method::simple, .bind_dn = "cn=jane doe,ou=staff,dc=corp,dc=example,dc=com" };
	CHECK(bound_to(p, dn, user));
	p.bind_dn = "CN=Administrator,CN=Users,DC=corp,DC=example,DC=com";
	CHECK_FALSE(bound_to(p, dn, user));
	p.bind_dn = "Jane.Doe@corp.example.com";
	CHECK(bound_to(p, dn, user));
	p.bind_dn = "CORP\\jdoe";
	CHECK(bound_to(p, dn, user));
	p = { .auth = auth_method::ntlm, .username = "jdoe" };
	CHECK(bound_to(p, dn, user));
	p.username = "jdoe2";
	CHECK_FALSE(bound_to(p, dn, user));
	p = { .auth = auth_method::gssapi, .username = "" };// the logged-on user: not known here
	CHECK_FALSE(bound_to(p, dn, user));
	p = { .auth = auth_method::anonymous };
	CHECK_FALSE(bound_to(p, dn, user));
}

TEST_CASE("AD's errors in words")
{
	CHECK(ad_error_code("0000052D: Constraint violation - check_password_restrictions") == 0x52D);
	CHECK(ad_error_code("00000056: AtrErr: DSID-03190F80") == 0x56);
	CHECK_FALSE(ad_error_code("no code"));
	CHECK_FALSE(ad_error_code("0000ZZZZ: x"));

	const auto policy_error = ad_error(ldap::errc::constraint_violation,
	  "0000052D: Constraint violation - check_password_restrictions: the password does not meet the complexity "
	  "criteria.");
	CHECK(explain_account_error(policy_error, account_action::reset_password).starts_with("The new password does not meet"));
	CHECK(explain_account_error(ad_error(ldap::errc::unwilling_to_perform, "0000052D: SvcErr: DSID-031A1254, problem 5003"),
	  account_action::reset_password)
			.starts_with("The new password does not meet"));
	CHECK(explain_account_error(ad_error(ldap::errc::unwilling_to_perform, "0000052D: SvcErr"), account_action::enable)
			.starts_with("The account cannot be enabled"));
	CHECK(explain_account_error(ad_error(ldap::errc::constraint_violation, "00000056: AtrErr: DSID-03191083"),
	  account_action::change_password)
		  == "The old password is wrong");// ldap::ad::explain()'s words
	CHECK(explain_account_error(ad_error(ldap::errc::constraint_violation, "0000056B: something"),
	  account_action::change_password)
			.starts_with("Not accepted: the current password is wrong"));
	CHECK(explain_account_error(ad_error(ldap::errc::unwilling_to_perform,
								  "0000001F: SvcErr: DSID-031A12D2, problem 5003 (WILL_NOT_PERFORM), data 0"),
	  account_action::reset_password)
			.contains("must be encrypted"));
	CHECK(explain_account_error(ad_error(ldap::errc::insufficient_access_rights, "00000005: SecErr: DSID-031A11E2"),
	  account_action::reset_password)
			.contains("Reset password"));
	CHECK(explain_account_error(ad_error(ldap::errc::insufficient_access_rights, "00002098: SecErr"), account_action::unlock)
			.contains("lockoutTime"));
	CHECK(explain_account_error(ad_error(ldap::errc::assertion_failed, ""), account_action::disable)
			.starts_with("Someone else changed"));
	CHECK(explain_account_error(ad_error(ldap::client_errc::tls_required, ""), account_action::change_password)
			.contains("encrypted"));
	CHECK(explain_account_error(ad_error(ldap::errc::constraint_violation, "00000775: SecErr"), account_action::unlock)
		  == "The account is locked out");
	CHECK(explain_account_error(ad_error(ldap::client_errc::encode_error, ""), account_action::reset_password)
		  == "The password is not valid UTF-8");
	// The action's right, not ldap::ad::explain()'s password wording, for 00000005.
	CHECK(explain_account_error(ad_error(ldap::errc::insufficient_access_rights, "00000005: SecErr"),
	  account_action::disable)
			.contains("userAccountControl"));
	CHECK(explain_account_error(ad_error(ldap::errc::busy, "no code"), account_action::unlock) == explain(ad_error(ldap::errc::busy, "no code")).summary);
}

TEST_CASE("on Active Directory, any error's Win32 code in ldap::ad::explain()'s words")
{
	const auto refused = ad_error(ldap::errc::unwilling_to_perform, "0000052D: SvcErr: DSID-031A1254, problem 5003");
	CHECK(explain(refused, true).summary.starts_with("The new password does not meet the password policy"));
	CHECK(explain(refused, true).summary.contains("(server: 0000052D"));
	CHECK(explain(refused).summary.starts_with("The server refuses to do this, or is busy"));// not AD: as before
	const auto denied = ad_error(ldap::errc::insufficient_access_rights, "00000005: SecErr: DSID-03152E29");
	CHECK(explain(denied, true).summary.starts_with("Your bind identity is not allowed to do this"));
	const auto other = ad_error(ldap::errc::constraint_violation, "00002082: AtrErr");
	CHECK(explain(other, true).summary == explain(other).summary);
}

TEST_CASE("Active Directory says why it refused a sign-in")
{
	const auto refused = [](const char *data) {
		ldap::error e;
		e.code = ldap::errc::invalid_credentials;
		e.diagnostic_message = std::string("80090308: LdapErr: DSID-0C09041C, comment: AcceptSecurityContext error, data ")
							   + data + ", v4563";
		return explain(e).summary;
	};
	CHECK(refused("533") == "This account is disabled");
	CHECK(refused("775").starts_with("This account is locked out"));
	CHECK(refused("532").contains("expired"));
	CHECK(refused("52e").starts_with("Wrong user or password"));
}
