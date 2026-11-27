#include "reports.hpp"

#include "ad_account.hpp"
#include "values.hpp"

#include <algorithm>
#include <array>
#include <cctype>
#include <charconv>
#include <format>
#include <limits>

namespace browser {

namespace chrono = std::chrono;

namespace {

	constexpr std::array<report_definition, 11> definitions{ {
	  { report_kind::ad_disabled,
		"Disabled accounts",
		"User accounts with ACCOUNTDISABLE set in userAccountControl.",
		false,
		0 },
	  { report_kind::ad_locked_out,
		"Locked-out accounts",
		"Users with a lockoutTime, still locked by msDS-User-Account-Control-Computed (the domain's lockout "
		"duration not over).",
		false,
		0 },
	  { report_kind::ad_never_logged_on,
		"Never logged on",
		"Users without a lastLogonTimestamp (replicated, up to 14 days behind the last logon).",
		false,
		0 },
	  { report_kind::ad_inactive,
		"Not logged on for N days",
		"Users whose lastLogonTimestamp is older than N days (it can lag the last logon by up to 14 days).",
		true,
		90 },
	  { report_kind::ad_password_expiring,
		"Passwords expired or expiring within N days",
		"Enabled users whose password may expire, by msDS-UserPasswordExpiryTimeComputed (fine-grained "
		"policies included).",
		true,
		14 },
	  { report_kind::ad_password_never_expires,
		"Password never expires",
		"Users with DONT_EXPIRE_PASSWD set in userAccountControl.",
		false,
		0 },
	  { report_kind::ad_empty_groups,
		"Empty groups",
		"Groups without a member value (members by primaryGroupID are not listed in member).",
		false,
		0 },
	  { report_kind::ad_admin_count,
		"Accounts with adminCount=1",
		"Users that are or were in a protected group (AdminSDHolder): their permissions are not inherited.",
		false,
		0 },
	  { report_kind::ppolicy_locked,
		"Locked accounts (ppolicy)",
		"Entries with a pwdAccountLockedTime (000001010000Z: locked until an administrator unlocks).",
		false,
		0 },
	  { report_kind::ppolicy_password_expiring,
		"Passwords expired or expiring within N days (ppolicy)",
		"pwdChangedTime plus the pwdMaxAge of the entry's policy (pwdPolicySubentry, else the default one), "
		"where the policies can be read.",
		true,
		14 },
	  { report_kind::empty_groups,
		"Empty groups",
		"groupOfNames, groupOfUniqueNames and posixGroup entries without a member, uniqueMember or memberUid.",
		false,
		0 },
	} };

	constexpr std::string_view ad_users = "(objectCategory=person)(objectClass=user)";
	constexpr std::int64_t ticks_per_second = 10'000'000;
	constexpr std::int64_t unix_epoch_seconds = 11'644'473'600;// 1601-01-01 to 1970-01-01

	auto lower(std::string_view s) -> std::string
	{
		std::string out(s);
		std::ranges::transform(out, out.begin(), [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
		return out;
	}

	auto first(const ldap::entry &e, std::string_view name) -> std::optional<std::string>
	{
		const auto *values = e.find(name);
		if (values == nullptr || values->empty()) {
			return std::nullopt;
		}
		return std::string(values->front());
	}

	auto integer(std::string_view text) -> std::optional<std::int64_t>
	{
		std::int64_t v = 0;
		const auto [end, ec] = std::from_chars(text.data(), text.data() + text.size(), v);
		if (ec != std::errc{} || end != text.data() + text.size() || text.empty()) {
			return std::nullopt;
		}
		return v;
	}

	void put(ldap::entry &e, std::string_view type, const std::string &value)
	{
		e.attributes.emplace_back(
		  ldap::attribute_description::unchecked(type), std::initializer_list<std::string_view>{ value });
	}

	auto days_of(int days) -> chrono::seconds { return chrono::days(std::clamp(days, 0, max_report_days)); }

	// The ppolicy entry an entry falls under: its pwdPolicySubentry, else the default.
	auto policy_for(const ldap::entry &e, std::span<const password_policy> policies) -> const password_policy *
	{
		if (const auto named = first(e, "pwdPolicySubentry")) {
			const auto key = lower(*named);
			const auto it = std::ranges::find_if(policies, [&key](const password_policy &p) { return lower(p.dn) == key; });
			return it != policies.end() ? &*it : nullptr;
		}
		return default_policy(policies);
	}

}// namespace

auto available_reports(bool active_directory, const directory_schema *schema) -> std::vector<report_definition>
{
	std::vector<report_definition> out;
	for (const auto &d : definitions) {
		const auto k = static_cast<int>(d.kind);
		const bool ad = k <= static_cast<int>(report_kind::ad_admin_count);
		if (active_directory) {
			if (ad) {
				out.push_back(d);
			}
			continue;
		}
		if (ad) {
			continue;
		}
		const bool ppolicy = d.kind == report_kind::ppolicy_locked || d.kind == report_kind::ppolicy_password_expiring;
		const auto *needed = d.kind == report_kind::ppolicy_locked ? "pwdAccountLockedTime" : "pwdChangedTime";
		if (ppolicy && schema != nullptr && !schema->empty() && schema->attribute(needed) == nullptr) {
			continue;// no ppolicy overlay schema
		}
		out.push_back(d);
	}
	return out;
}

auto report_info(report_kind kind) -> report_definition
{
	for (const auto &d : definitions) {
		if (d.kind == kind) {
			return d;
		}
	}
	return definitions.back();
}

auto bit_filter(std::string_view attribute, std::uint32_t bits) -> std::string
{
	return std::format("({}:{}:={})", attribute, bit_and_rule, bits);
}

auto to_filetime(chrono::sys_seconds t) -> std::int64_t
{
	return (t.time_since_epoch().count() + unix_epoch_seconds) * ticks_per_second;
}

auto from_filetime(std::int64_t ticks) -> std::optional<chrono::sys_seconds>
{
	if (ticks <= 0 || ticks == std::numeric_limits<std::int64_t>::max()) {
		return std::nullopt;
	}
	const std::int64_t seconds = ticks / ticks_per_second - unix_epoch_seconds;
	if (seconds < 0) {
		return std::nullopt;
	}
	return chrono::sys_seconds(chrono::seconds(seconds));
}

auto parse_filetime(std::string_view decimal) -> std::optional<std::int64_t> { return integer(decimal); }

auto generalized_time(chrono::sys_seconds t) -> std::string { return std::format("{:%Y%m%d%H%M%S}Z", t); }

auto parse_password_policy(const ldap::entry &e) -> std::optional<password_policy>
{
	const auto age = first(e, "pwdMaxAge");
	if (!age) {
		return std::nullopt;
	}
	const auto seconds = integer(*age);
	if (!seconds || *seconds < 0) {
		return std::nullopt;
	}
	return password_policy{ .dn = std::string(e.dn), .max_age = *seconds };
}

auto default_policy(std::span<const password_policy> policies) -> const password_policy *
{
	if (policies.size() == 1) {
		return policies.data();
	}
	for (const auto &p : policies) {
		if (lower(p.dn).starts_with("cn=default,") || lower(p.dn) == "cn=default") {
			return &p;
		}
	}
	return nullptr;
}

auto needs_policies(report_kind kind) -> bool { return kind == report_kind::ppolicy_password_expiring; }

auto build_report(report_kind kind, int days, const report_context &context) -> std::expected<report_query, std::string>
{
	report_query q;
	const auto users = [](std::string_view more) { return std::format("(&{}{})", ad_users, more); };
	switch (kind) {
	case report_kind::ad_disabled:
		q.filter = users(bit_filter("userAccountControl", uac_account_disable));
		q.attributes = { "sAMAccountName", "userPrincipalName", "whenChanged", "lastLogonTimestamp" };
		break;
	case report_kind::ad_locked_out:
		q.filter = users("(lockoutTime>=1)");
		q.attributes = { "sAMAccountName", "lockoutTime", "badPwdCount", std::string(computed_account_control) };
		q.post_filter = true;
		break;
	case report_kind::ad_never_logged_on:
		q.filter = users("(!(lastLogonTimestamp=*))");
		q.attributes = { "sAMAccountName", "whenCreated", "userAccountControl" };
		break;
	case report_kind::ad_inactive: {
		const auto since = chrono::floor<chrono::seconds>(context.now - days_of(days));
		q.filter = users(std::format("(lastLogonTimestamp<={})", to_filetime(since)));
		q.attributes = { "sAMAccountName", "lastLogonTimestamp", "userAccountControl" };
		break;
	}
	case report_kind::ad_password_expiring:
		// Enabled, may expire, not "must change at next logon"; the date is constructed: checked on each entry.
		q.filter = users(std::format("(!{})(!{})(!(pwdLastSet=0))",
		  bit_filter("userAccountControl", uac_account_disable),
		  bit_filter("userAccountControl", uac_dont_expire_password)));
		q.attributes = { "sAMAccountName", "pwdLastSet", std::string(computed_password_expiry) };
		q.post_filter = true;
		break;
	case report_kind::ad_password_never_expires:
		q.filter = users(bit_filter("userAccountControl", uac_dont_expire_password));
		q.attributes = { "sAMAccountName", "pwdLastSet", "userAccountControl" };
		break;
	case report_kind::ad_empty_groups:
		q.filter = "(&(objectClass=group)(!(member=*)))";
		q.attributes = { "sAMAccountName", "groupType", "description" };
		break;
	case report_kind::ad_admin_count:
		q.filter = users("(adminCount=1)");
		q.attributes = { "sAMAccountName", "userAccountControl", "lastLogonTimestamp" };
		break;
	case report_kind::ppolicy_locked:
		q.filter = "(pwdAccountLockedTime=*)";
		q.attributes = { "uid", "pwdAccountLockedTime", "pwdFailureTime" };
		break;
	case report_kind::ppolicy_password_expiring: {
		std::optional<std::int64_t> shortest;
		for (const auto &p : context.policies) {
			if (p.max_age > 0 && (!shortest || p.max_age < *shortest)) {
				shortest = p.max_age;
			}
		}
		if (!shortest) {
			return std::unexpected(context.policies.empty()
									 ? std::string("No password policy could be read (pwdPolicy entries with pwdMaxAge)")
									 : std::string("No password policy has a maximum age: passwords do not expire"));
		}
		// Changed before now + N days - the shortest maximum age: the candidates; each checked on its own policy.
		const auto latest = chrono::floor<chrono::seconds>(context.now + days_of(days) - chrono::seconds(*shortest));
		q.filter = std::format("(pwdChangedTime<={})", generalized_time(latest));
		q.attributes = { "uid", "pwdChangedTime", "pwdPolicySubentry" };
		q.post_filter = true;
		q.columns = { "uid", "pwdChangedTime", std::string(password_expires_column), "pwdPolicySubentry" };
		return q;
	}
	case report_kind::empty_groups:
		q.filter = "(|(&(objectClass=groupOfNames)(!(member=*)))(&(objectClass=groupOfUniqueNames)(!(uniqueMember=*)))"
				   "(&(objectClass=posixGroup)(!(memberUid=*))))";
		q.attributes = { "objectClass", "description" };
		break;
	}
	q.columns = q.attributes;
	return q;
}

auto report_keeps(report_kind kind, int days, const report_context &context, ldap::entry &e) -> bool
{
	switch (kind) {
	case report_kind::ad_locked_out: {
		const auto computed = first(e, computed_account_control);
		if (!computed) {
			return true;// not returned (an older DC): lockoutTime alone
		}
		const auto flags = integer(*computed);
		return flags && (static_cast<std::uint32_t>(*flags) & uac_lockout) != 0;
	}
	case report_kind::ad_password_expiring: {
		const auto computed = first(e, computed_password_expiry);
		const auto ticks = computed ? parse_filetime(*computed) : std::nullopt;
		const auto when = ticks ? from_filetime(*ticks) : std::nullopt;
		return when && *when <= context.now + days_of(days);
	}
	case report_kind::ppolicy_password_expiring: {
		const auto *policy = policy_for(e, context.policies);
		const auto changed_text = first(e, "pwdChangedTime");
		const auto changed = changed_text ? parse_generalized_time(*changed_text) : std::nullopt;
		if (policy == nullptr || policy->max_age <= 0 || !changed) {
			return false;
		}
		const auto expires = chrono::floor<chrono::seconds>(*changed) + chrono::seconds(policy->max_age);
		if (expires > context.now + days_of(days)) {
			return false;
		}
		put(e, password_expires_column, generalized_time(expires));
		return true;
	}
	default:
		return true;
	}
}

}// namespace browser
