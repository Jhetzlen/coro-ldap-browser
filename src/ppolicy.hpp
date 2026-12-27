// Password policies as OpenLDAP's ppolicy overlay applies them (pwdPolicy
// entries, and the pwd* operational attributes of the entries under them):
// the policy an entry falls under and the account state its attributes say.
// The rules are ppolicy.c's account_locked() and ppolicy_bind_response(). No I/O.
#pragma once

#include "ad_account.hpp"

#include "jhetz/ldap/entry.hpp"

#include <chrono>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <vector>

namespace browser {

// A pwdPolicy entry. Seconds; 0 or false, as in the overlay, for what it does not set.
struct password_policy
{
	std::string dn{};
	std::int64_t max_age = 0;// pwdMaxAge; 0: passwords do not expire
	bool lockout = false;// pwdLockout: without it every lock is ignored
	std::int64_t lockout_duration = 0;// pwdLockoutDuration; 0: until an administrator unlocks
	std::int64_t max_idle = 0;// pwdMaxIdle
	std::int64_t grace_logins = 0;// pwdGraceAuthNLimit
	std::int64_t grace_expiry = 0;// pwdGraceExpiry; 0: no end
	bool must_change = false;// pwdMustChange: without it pwdReset is ignored
};

// What parse_password_policy() reads, to request.
[[nodiscard]] auto password_policy_attributes() -> std::vector<std::string>;
// Nullopt when no policy attribute could be read, or pwdMaxAge is not one.
[[nodiscard]] auto parse_password_policy(const ldap::entry &e) -> std::optional<password_policy>;
// The policy for entries without pwdPolicySubentry: the only one, else the
// one named cn=default (any case), else none (the overlay's own setting,
// ppolicy_default, is in the server's configuration).
[[nodiscard]] auto default_policy(std::span<const password_policy> policies) -> const password_policy *;
// The policy an entry falls under: its pwdPolicySubentry, else the default.
[[nodiscard]] auto policy_for(const ldap::entry &e, std::span<const password_policy> policies)
  -> const password_policy *;

// An entry's attributes the account state is made of, to request.
[[nodiscard]] auto ppolicy_account_attributes() -> std::vector<std::string>;
// Whether the entry has a password, as far as the identity can read: a
// userPassword, or an attribute the overlay keeps with one.
[[nodiscard]] auto has_ppolicy_account(const ldap::entry &user, const ldap::entry &operational) -> bool;

// `policy`: the one in effect, null when it could not be read (then a lock's
// end and the password's expiry are unknown).
[[nodiscard]] auto ppolicy_account_state(const ldap::entry &user,
  const ldap::entry &operational,
  const password_policy *policy,
  std::chrono::system_clock::time_point now) -> account_state;

}// namespace browser
