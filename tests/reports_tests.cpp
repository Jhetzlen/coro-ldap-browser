#include "ad_account.hpp"
#include "app_report_request.hpp"
#include "reports.hpp"

#include <catch2/catch_test_macros.hpp>

#include <algorithm>
#include <chrono>
#include <format>
#include <limits>
#include <string>

using namespace browser;
using namespace std::chrono;

namespace {

auto entry_of(std::string dn, std::initializer_list<std::pair<std::string_view, std::string_view>> values) -> ldap::entry
{
	ldap::entry e;
	e.dn = dn;
	for (const auto &[type, value] : values) {
		e.attributes.emplace_back(ldap::attribute_description::unchecked(type), std::initializer_list<std::string_view>{ value });
	}
	return e;
}

auto kinds(const std::vector<report_definition> &reports) -> std::vector<report_kind>
{
	std::vector<report_kind> out;
	for (const auto &r : reports) {
		out.push_back(r.kind);
	}
	return out;
}

// 2026-11-27 12:00:00 UTC
const sys_seconds now = sys_days(year(2026) / 11 / 27) + hours(12);

}// namespace

TEST_CASE("FILETIME converts both ways, with AD's never values")
{
	// 1970-01-01 is 11644473600 s after 1601-01-01.
	CHECK(to_filetime(sys_seconds{}) == 116'444'736'000'000'000);
	CHECK(to_filetime(now) == (now.time_since_epoch().count() + 11'644'473'600) * 10'000'000);
	CHECK(from_filetime(to_filetime(now)) == now);
	CHECK(from_filetime(to_filetime(now) + 9'999'999) == now);// ticks below a second dropped
	CHECK_FALSE(from_filetime(0).has_value());
	CHECK_FALSE(from_filetime(std::numeric_limits<std::int64_t>::max()).has_value());
	CHECK_FALSE(from_filetime(-1).has_value());
	CHECK_FALSE(from_filetime(1).has_value());// 1601: before 1970
	CHECK(parse_filetime("133000000000000000") == 133'000'000'000'000'000);
	CHECK_FALSE(parse_filetime("12a").has_value());
	CHECK_FALSE(parse_filetime("").has_value());
	CHECK(generalized_time(now) == "20261127120000Z");
}

TEST_CASE("bit filters use LDAP_MATCHING_RULE_BIT_AND")
{
	CHECK(bit_filter("userAccountControl", 2) == "(userAccountControl:1.2.840.113556.1.4.803:=2)");
	CHECK(bit_filter("userAccountControl", uac_dont_expire_password)
		  == "(userAccountControl:1.2.840.113556.1.4.803:=65536)");
}

TEST_CASE("only the reports that apply to the server are offered")
{
	const auto ad = kinds(available_reports(true, nullptr));
	CHECK(ad.size() == 8);
	CHECK(std::ranges::contains(ad, report_kind::ad_disabled));
	CHECK(std::ranges::contains(ad, report_kind::ad_admin_count));
	CHECK_FALSE(std::ranges::contains(ad, report_kind::ppolicy_locked));
	CHECK_FALSE(std::ranges::contains(ad, report_kind::empty_groups));

	// Schema unknown: the ppolicy reports are offered (they say so if the attributes are not there).
	const auto other = kinds(available_reports(false, nullptr));
	CHECK(other == std::vector{ report_kind::ppolicy_locked, report_kind::ppolicy_password_expiring, report_kind::empty_groups });

	// A schema without the ppolicy overlay: empty groups only.
	const std::vector<std::string> types{ "( 2.5.4.3 NAME 'cn' SYNTAX 1.3.6.1.4.1.1466.115.121.1.15 )" };
	const auto plain = directory_schema::parse(types, {});
	CHECK(kinds(available_reports(false, &plain)) == std::vector{ report_kind::empty_groups });
	const std::vector<std::string> with_ppolicy{
		"( 2.5.4.3 NAME 'cn' SYNTAX 1.3.6.1.4.1.1466.115.121.1.15 )",
		"( 1.3.6.1.4.1.42.2.27.8.1.16 NAME 'pwdChangedTime' SYNTAX 1.3.6.1.4.1.1466.115.121.1.24 USAGE directoryOperation )",
		"( 1.3.6.1.4.1.42.2.27.8.1.17 NAME 'pwdAccountLockedTime' SYNTAX 1.3.6.1.4.1.1466.115.121.1.24 USAGE directoryOperation )",
	};
	const auto ppolicy = directory_schema::parse(with_ppolicy, {});
	CHECK(kinds(available_reports(false, &ppolicy)).size() == 3);
	CHECK(report_info(report_kind::ad_inactive).takes_days);
	CHECK(report_info(report_kind::ad_inactive).default_days == 90);
}

TEST_CASE("Active Directory report filters")
{
	const report_context context{ .now = now };
	const auto filter = [&](report_kind k, int days = 0) { return build_report(k, days, context).value().filter; };
	const std::string users = "(objectCategory=person)(objectClass=user)";
	CHECK(filter(report_kind::ad_disabled) == "(&" + users + "(userAccountControl:1.2.840.113556.1.4.803:=2))");
	CHECK(filter(report_kind::ad_password_never_expires)
		  == "(&" + users + "(userAccountControl:1.2.840.113556.1.4.803:=65536))");
	CHECK(filter(report_kind::ad_never_logged_on) == "(&" + users + "(!(lastLogonTimestamp=*)))");
	CHECK(filter(report_kind::ad_locked_out) == "(&" + users + "(lockoutTime>=1))");
	CHECK(filter(report_kind::ad_admin_count) == "(&" + users + "(adminCount=1))");
	CHECK(filter(report_kind::ad_empty_groups) == "(&(objectClass=group)(!(member=*)))");
	CHECK(filter(report_kind::ad_password_expiring)
		  == "(&" + users
			   + "(!(userAccountControl:1.2.840.113556.1.4.803:=2))(!(userAccountControl:1.2.840.113556.1.4.803:=65536))"
				 "(!(pwdLastSet=0)))");

	// 30 days before now, as a FILETIME.
	const auto since = to_filetime(now - days(30));
	CHECK(filter(report_kind::ad_inactive, 30) == std::format("(&{}(lastLogonTimestamp<={}))", users, since));
	CHECK(since == 134'376'624'000'000'000);

	const auto expiring = build_report(report_kind::ad_password_expiring, 14, context).value();
	CHECK(expiring.post_filter);
	CHECK(std::ranges::contains(expiring.attributes, "msDS-UserPasswordExpiryTimeComputed"));
	CHECK(expiring.columns == expiring.attributes);
}

TEST_CASE("the AD reports check constructed attributes on each entry")
{
	const report_context context{ .now = now };
	auto locked = entry_of("CN=a", { { "lockoutTime", "134000000000000000" }, { computed_account_control, "16" } });
	CHECK(report_keeps(report_kind::ad_locked_out, 0, context, locked));
	auto unlocked = entry_of("CN=b", { { "lockoutTime", "134000000000000000" }, { computed_account_control, "512" } });
	CHECK_FALSE(report_keeps(report_kind::ad_locked_out, 0, context, unlocked));
	auto old_dc = entry_of("CN=c", { { "lockoutTime", "134000000000000000" } });
	CHECK(report_keeps(report_kind::ad_locked_out, 0, context, old_dc));

	const auto in_days = [](int d) { return std::to_string(to_filetime(now + days(d))); };
	auto soon = entry_of("CN=d", { { computed_password_expiry, in_days(5) } });
	auto later = entry_of("CN=e", { { computed_password_expiry, in_days(40) } });
	auto expired = entry_of("CN=f", { { computed_password_expiry, in_days(-3) } });
	auto never = entry_of("CN=g", { { computed_password_expiry, "9223372036854775807" } });
	auto must_change = entry_of("CN=h", { { computed_password_expiry, "0" } });
	auto missing = entry_of("CN=i", {});
	CHECK(report_keeps(report_kind::ad_password_expiring, 14, context, soon));
	CHECK_FALSE(report_keeps(report_kind::ad_password_expiring, 14, context, later));
	CHECK(report_keeps(report_kind::ad_password_expiring, 14, context, expired));
	CHECK_FALSE(report_keeps(report_kind::ad_password_expiring, 14, context, never));
	CHECK_FALSE(report_keeps(report_kind::ad_password_expiring, 14, context, must_change));
	CHECK_FALSE(report_keeps(report_kind::ad_password_expiring, 14, context, missing));
	CHECK(report_keeps(report_kind::ad_password_expiring, 40, context, later));
	// Reports without a check keep everything.
	CHECK(report_keeps(report_kind::ad_disabled, 0, context, missing));
}

TEST_CASE("OpenLDAP reports: ppolicy and empty groups")
{
	report_context context{ .now = now };
	CHECK(build_report(report_kind::ppolicy_locked, 0, context).value().filter == "(pwdAccountLockedTime=*)");
	CHECK(build_report(report_kind::empty_groups, 0, context).value().filter
		  == "(|(&(objectClass=groupOfNames)(!(member=*)))(&(objectClass=groupOfUniqueNames)(!(uniqueMember=*)))"
			 "(&(objectClass=posixGroup)(!(memberUid=*))))");

	// No policy readable, or none with a maximum age: the report says why.
	CHECK_FALSE(build_report(report_kind::ppolicy_password_expiring, 14, context).has_value());
	context.policies = { { .dn = "cn=default,ou=policies,dc=example,dc=org", .max_age = 0 } };
	CHECK_FALSE(build_report(report_kind::ppolicy_password_expiring, 14, context).has_value());

	// 90 days by default, 30 for admins: candidates changed before now + 14 days - 30 days.
	context.policies = {
		{ .dn = "cn=default,ou=policies,dc=example,dc=org", .max_age = 90 * 86400 },
		{ .dn = "cn=admins,ou=policies,dc=example,dc=org", .max_age = 30 * 86400 },
	};
	const auto q = build_report(report_kind::ppolicy_password_expiring, 14, context).value();
	CHECK(q.filter == "(pwdChangedTime<=" + generalized_time(now + days(14) - days(30)) + ")");
	CHECK(q.filter == "(pwdChangedTime<=20261111120000Z)");
	CHECK(q.post_filter);
	CHECK(std::ranges::contains(q.columns, std::string(password_expires_column)));

	const auto changed = [](int days_ago) { return generalized_time(now - days(days_ago)); };
	// Default policy (90 days): changed 80 days ago expires in 10 days.
	auto user = entry_of("uid=a", { { "pwdChangedTime", changed(80) } });
	REQUIRE(report_keeps(report_kind::ppolicy_password_expiring, 14, context, user));
	CHECK(std::string(user.find(password_expires_column)->front()) == generalized_time(now + days(10)));
	auto fresh = entry_of("uid=b", { { "pwdChangedTime", changed(20) } });
	CHECK_FALSE(report_keeps(report_kind::ppolicy_password_expiring, 14, context, fresh));
	// The admins' policy (30 days): changed 20 days ago expires in 10 days.
	auto admin = entry_of("uid=c",
	  { { "pwdChangedTime", changed(20) }, { "pwdPolicySubentry", "CN=Admins,ou=policies,dc=example,dc=org" } });
	CHECK(report_keeps(report_kind::ppolicy_password_expiring, 14, context, admin));
	// Expired long ago is kept too; a policy not readable or no pwdChangedTime is not.
	auto expired = entry_of("uid=d", { { "pwdChangedTime", changed(400) } });
	CHECK(report_keeps(report_kind::ppolicy_password_expiring, 14, context, expired));
	auto unknown = entry_of("uid=e",
	  { { "pwdChangedTime", changed(400) }, { "pwdPolicySubentry", "cn=other,ou=policies,dc=example,dc=org" } });
	CHECK_FALSE(report_keeps(report_kind::ppolicy_password_expiring, 14, context, unknown));
	auto never_changed = entry_of("uid=f", {});
	CHECK_FALSE(report_keeps(report_kind::ppolicy_password_expiring, 14, context, never_changed));
}

TEST_CASE("password policies: parsed, and the default one found")
{
	auto p = parse_password_policy(entry_of("cn=default,ou=policies,dc=x", { { "pwdMaxAge", "7776000" } }));
	REQUIRE(p);
	CHECK(p->max_age == 7'776'000);
	CHECK_FALSE(parse_password_policy(entry_of("cn=x", {})).has_value());
	CHECK_FALSE(parse_password_policy(entry_of("cn=x", { { "pwdMaxAge", "-5" } })).has_value());

	const std::vector<password_policy> one{ { .dn = "cn=only,dc=x", .max_age = 1 } };
	CHECK(default_policy(one) == one.data());
	const std::vector<password_policy> two{ { .dn = "cn=strict,dc=x", .max_age = 1 }, { .dn = "CN=Default,dc=x", .max_age = 2 } };
	CHECK(default_policy(two) == &two[1]);
	const std::vector<password_policy> none{ { .dn = "cn=a,dc=x", .max_age = 1 }, { .dn = "cn=b,dc=x", .max_age = 2 } };
	CHECK(default_policy(none) == nullptr);
}

TEST_CASE("a report's search keeps what its post-filter reads, whatever the columns")
{
	report_context context{ .now = now, .policies = { { .dn = "cn=default,ou=policies,dc=example,dc=org", .max_age = 90 * 86400 } } };
	const std::pair<report_kind, std::vector<std::string>> needs[] = {
		{ report_kind::ad_locked_out, { "msDS-User-Account-Control-Computed" } },
		{ report_kind::ad_password_expiring, { "msDS-UserPasswordExpiryTimeComputed" } },
		{ report_kind::ppolicy_password_expiring, { "pwdChangedTime", "pwdPolicySubentry" } },
	};
	for (const auto &[kind, attributes] : needs) {
		const auto q = build_report(kind, 14, context).value();
		REQUIRE(q.post_filter);
		// The columns as built, then each one removed, then all removed and one added.
		std::vector<std::vector<std::string>> layouts{ q.columns };
		for (std::size_t i = 0; i < q.columns.size(); ++i) {
			auto shown = q.columns;
			shown.erase(shown.begin() + static_cast<std::ptrdiff_t>(i));
			layouts.push_back(std::move(shown));
		}
		layouts.push_back({ "mail" });
		for (const auto &shown : layouts) {
			const auto requested = report_request(q, shown);
			for (const auto &a : attributes) {
				CHECK(std::ranges::contains(requested, a));
			}
			for (const auto &a : q.attributes) {
				CHECK(std::ranges::contains(requested, a));
			}
			// A computed column is not an attribute to ask for.
			CHECK_FALSE(std::ranges::contains(requested, std::string(password_expires_column)));
		}
		CHECK(std::ranges::contains(report_request(q, { "mail" }), std::string("mail")));
		// Added once, in any case.
		auto twice = q.columns;
		twice.push_back("MAIL");
		twice.push_back("mail");
		CHECK(std::ranges::count_if(report_request(q, twice), [](const std::string &a) { return text::iequals(a, "mail"); }) == 1);
	}
}
