#include "ppolicy.hpp"

#include "model.hpp"
#include "session.hpp"
#include "text.hpp"
#include "values.hpp"

#include <algorithm>
#include <array>
#include <charconv>
#include <string_view>

namespace browser {

namespace chrono = std::chrono;

namespace {

	auto values_of(const ldap::entry &a, const ldap::entry &b, std::string_view name)
	  -> const std::pmr::vector<std::pmr::string> *
	{
		for (const auto *e : { &a, &b }) {
			if (const auto *v = e->find(name); v != nullptr && !v->empty()) {
				return v;
			}
		}
		return nullptr;
	}

	auto first_of(const ldap::entry &a, const ldap::entry &b, std::string_view name) -> std::optional<std::string_view>
	{
		const auto *v = values_of(a, b, name);
		return v != nullptr ? std::optional<std::string_view>(v->front()) : std::nullopt;
	}

	auto integer(std::string_view text) -> std::optional<std::int64_t>
	{
		std::int64_t n = 0;
		const auto [end, ec] = std::from_chars(text.data(), text.data() + text.size(), n);
		if (text.empty() || ec != std::errc{} || end != text.data() + text.size()) {
			return std::nullopt;
		}
		return n;
	}

	auto time_of(std::optional<std::string_view> text) -> std::optional<chrono::sys_seconds>
	{
		const auto t = text ? parse_generalized_time(*text) : std::nullopt;
		return t ? std::optional(chrono::floor<chrono::seconds>(*t)) : std::nullopt;
	}

	// 000001010000Z: "locked by an administrator", whatever pwdLockoutDuration says.
	auto permanent(std::string_view locked_time) -> bool { return locked_time.starts_with("00000101"); }

	constexpr std::array<std::string_view, 5> account_evidence{
		"userPassword", "pwdChangedTime", "pwdAccountLockedTime", "pwdFailureTime", "pwdReset"
	};

}// namespace

auto password_policy_attributes() -> std::vector<std::string>
{
	return { "pwdAttribute",// required: tells a policy that sets nothing from one that cannot be read
		"pwdMaxAge",
		"pwdLockout",
		"pwdLockoutDuration",
		"pwdMaxIdle",
		"pwdGraceAuthNLimit",
		"pwdGraceExpiry",
		"pwdMustChange" };
}

auto parse_password_policy(const ldap::entry &e) -> std::optional<password_policy>
{
	const ldap::entry none;
	const auto known = password_policy_attributes();
	if (std::ranges::none_of(known, [&](const auto &name) { return first_of(e, none, name).has_value(); })) {
		return std::nullopt;
	}
	password_policy out{ .dn = std::string(e.dn) };
	if (const auto age = first_of(e, none, "pwdMaxAge")) {
		const auto seconds = integer(*age);
		if (!seconds || *seconds < 0) {
			return std::nullopt;
		}
		out.max_age = *seconds;
	}
	const auto number = [&](std::string_view name) {
		const auto text = first_of(e, none, name);
		return std::max<std::int64_t>(0, text ? integer(*text).value_or(0) : 0);
	};
	const auto flag = [&](std::string_view name) { return text::iequals(first_of(e, none, name).value_or(""), "TRUE"); };
	out.lockout = flag("pwdLockout");
	out.lockout_duration = number("pwdLockoutDuration");
	out.max_idle = number("pwdMaxIdle");
	out.grace_logins = number("pwdGraceAuthNLimit");
	out.grace_expiry = number("pwdGraceExpiry");
	out.must_change = flag("pwdMustChange");
	return out;
}

auto default_policy(std::span<const password_policy> policies) -> const password_policy *
{
	if (policies.size() == 1) {
		return policies.data();
	}
	for (const auto &p : policies) {
		if (text::ascii_lower(p.dn).starts_with("cn=default,") || text::ascii_lower(p.dn) == "cn=default") {
			return &p;
		}
	}
	return nullptr;
}

auto policy_for(const ldap::entry &e, std::span<const password_policy> policies) -> const password_policy *
{
	const ldap::entry none;
	if (const auto named = first_of(e, none, "pwdPolicySubentry")) {
		const auto it =
		  std::ranges::find_if(policies, [&named](const password_policy &p) { return same_dn(p.dn, *named); });
		return it != policies.end() ? &*it : nullptr;
	}
	return default_policy(policies);
}

auto ppolicy_account_attributes() -> std::vector<std::string>
{
	std::vector<std::string> out(account_evidence.begin(), account_evidence.end());
	out.insert(out.end(),
	  { "objectClass",
		"uid",
		"pwdPolicySubentry",
		"pwdGraceUseTime",
		"pwdStartTime",
		"pwdEndTime",
		"pwdLastSuccess",
		"pwdAccountTmpLockoutEnd" });
	return out;
}

auto has_ppolicy_account(const ldap::entry &user, const ldap::entry &operational) -> bool
{
	return std::ranges::any_of(
	  account_evidence, [&](std::string_view name) { return values_of(user, operational, name) != nullptr; });
}

auto ppolicy_account_state(const ldap::entry &user,
  const ldap::entry &operational,
  const password_policy *policy,
  chrono::system_clock::time_point now) -> account_state
{
	account_state s;
	s.kind = account_kind::ppolicy;
	if (!has_ppolicy_account(user, operational)) {
		return s;
	}
	const auto value = [&](std::string_view name) { return first_of(user, operational, name); };
	const auto at = chrono::floor<chrono::seconds>(now);
	s.applies = true;
	s.policy_known = policy != nullptr;

	// The password's own validity dates: checked even without pwdLockout.
	if (const auto start = time_of(value("pwdStartTime")); start && at < *start) {
		s.not_before = start;
	}
	if (const auto end = time_of(value("pwdEndTime"))) {
		s.account_expired = *end <= at;
	}

	const auto stamp = value("pwdAccountLockedTime");
	s.can_unlock = stamp.has_value();
	if (policy != nullptr && !policy->lockout) {
		s.lock_ignored = stamp.has_value();
	} else {
		if (stamp && permanent(*stamp)) {
			s.locked = true;
			s.locked_by_admin = true;
		} else if (const auto since = time_of(stamp); since && *since <= at) {
			if (policy == nullptr) {
				s.locked = true;
				s.lock_may_have_ended = true;
			} else if (policy->lockout_duration == 0) {
				s.locked = true;
			} else if (const auto until = *since + chrono::seconds(policy->lockout_duration); at < until) {
				s.locked = true;
				s.locked_until = until;
			}
		}
		// A delay between attempts (pwdMinDelay): ends by itself.
		if (const auto until = time_of(value("pwdAccountTmpLockoutEnd")); until && at < *until && !s.locked) {
			s.locked = true;
			s.locked_until = until;
		}
		// Only where the server keeps the last login (lastbind).
		if (const auto last = time_of(value("pwdLastSuccess")); last && policy != nullptr && policy->max_idle > 0) {
			s.idle = at > *last + chrono::seconds(policy->max_idle);
		}
	}
	if (policy == nullptr) {
		s.policy_missing = !value("pwdPolicySubentry").has_value();
		s.lock_refused = s.policy_missing ? "no password policy was found on this server"
										  : "your sign-in can't read this account's password policy";
	} else if (!policy->lockout) {
		s.lock_refused = "locking is turned off in its password policy (pwdLockout)";
	}

	s.can_must_change = policy != nullptr && policy->must_change;
	s.must_change = s.can_must_change && text::iequals(value("pwdReset").value_or(""), "TRUE");
	if (policy == nullptr) {
		return s;
	}
	if (policy->max_age == 0) {
		s.never_expires = true;
		return s;
	}
	// Without a pwdChangedTime the overlay never expires it; no claim: it may only be unreadable.
	if (const auto changed = time_of(value("pwdChangedTime"))) {
		s.expires = *changed + chrono::seconds(policy->max_age);
		s.expired = !s.must_change && *s.expires < at;
		if (s.expired) {
			const auto *used = values_of(user, operational, "pwdGraceUseTime");
			const auto left = policy->grace_logins - (used != nullptr ? static_cast<std::int64_t>(used->size()) : 0);
			const bool over = policy->grace_expiry > 0 && at > *s.expires + chrono::seconds(policy->grace_expiry);
			s.grace_logins = over ? 0 : std::max<std::int64_t>(0, left);
		}
	}
	return s;
}

}// namespace browser
