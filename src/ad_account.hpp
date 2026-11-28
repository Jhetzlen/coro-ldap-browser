// Active Directory accounts: the state an entry's attributes say (disabled,
// locked out, password expiry) and the modifications that change it
// (unlock, enable / disable, must change password), with AD's errors in
// words; password resets and changes are coro-ldap's ldap::ad ones. No I/O.
#pragma once

#include "connect_params.hpp"
#include "server_info.hpp"
#include "time_format.hpp"

#include "jhetz/ldap/entry.hpp"
#include "jhetz/ldap/error.hpp"
#include "jhetz/ldap/message.hpp"

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <iterator>
#include <optional>
#include <random>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace browser {

// userAccountControl bits used here (MS-ADTS 2.2.16).
inline constexpr std::uint32_t uac_account_disable = 0x0000'0002;
inline constexpr std::uint32_t uac_lockout = 0x0000'0010;
inline constexpr std::uint32_t uac_dont_expire_password = 0x0001'0000;
inline constexpr std::uint32_t uac_password_expired = 0x0080'0000;

// The constructed attributes AD returns only when asked for by name.
inline constexpr std::string_view computed_account_control = "msDS-User-Account-Control-Computed";
inline constexpr std::string_view computed_password_expiry = "msDS-UserPasswordExpiryTimeComputed";

// The domain's password and lockout policy, from its root object.
struct ad_policy
{
	// maxPwdAge and lockoutDuration as AD stores them: negative 100 ns
	// ticks; INT64_MIN or 0 for "never" / "until an administrator unlocks".
	std::optional<std::int64_t> max_password_age{};
	std::optional<std::int64_t> lockout_duration{};
};

struct account_state
{
	bool applies = false;// an AD user or computer: objectClass user and a userAccountControl
	bool computer = false;
	std::uint32_t control = 0;// userAccountControl
	std::string control_value{};// as read, for the assertion of a change
	bool disabled = false;
	bool locked = false;
	std::optional<std::chrono::sys_seconds> locked_until{};// when the lockout ends by itself
	bool must_change = false;// pwdLastSet = 0
	bool never_expires = false;// DONT_EXPIRE_PASSWD, or no maximum age in the domain
	bool expired = false;
	std::optional<std::chrono::sys_seconds> expires{};// when the password expires
	bool account_expired = false;// accountExpires in the past
};

// `user`: the entry's attributes ("*"); `extra`: its operational and
// constructed ones (either may hold any of them).
[[nodiscard]] auto account_state_of(const ldap::entry &user,
  const ldap::entry &extra,
  const ad_policy &policy,
  std::chrono::system_clock::time_point now) -> account_state;

enum class chip_tone : std::uint8_t { neutral, good, warning, bad };

struct account_chip
{
	std::string text{};
	chip_tone tone = chip_tone::neutral;
};

// "Disabled", "Locked out until 14:05", "Password expires in 12 days · 09/12/2026"...
[[nodiscard]] auto account_chips(const account_state &s,
  std::chrono::system_clock::time_point now,
  const date_formatter &dates = system_dates()) -> std::vector<account_chip>;

// The DN of the domain an entry is in: its trailing DC= components.
[[nodiscard]] auto domain_of(std::string_view dn) -> std::string;

// One ModifyRequest's changes, and the assertion (attribute, value) it
// sends, if any.
struct account_change
{
	std::vector<ldap::modify_change> changes{};
	std::optional<std::pair<std::string, std::string>> guard{};
};

// userAccountControl with ACCOUNTDISABLE set or cleared, every other bit kept.
[[nodiscard]] constexpr auto with_disabled(std::uint32_t control, bool disabled) noexcept -> std::uint32_t
{
	return disabled ? control | uac_account_disable : control & ~uac_account_disable;
}
// AD's spelling of userAccountControl: a signed 32-bit decimal.
[[nodiscard]] auto account_control_text(std::uint32_t control) -> std::string;

// Replaces userAccountControl, asserting the value read.
[[nodiscard]] auto set_disabled_change(const account_state &s, bool disabled) -> account_change;
// lockoutTime replaced with 0.
[[nodiscard]] auto unlock_change() -> account_change;
// pwdLastSet replaced with 0 (must change) or -1 (now: no longer must).
[[nodiscard]] auto must_change_change(bool must_change) -> account_change;

// What is missing from the password dialog before anything is sent: the
// current password of a change (old_password given), the new one; empty
// when both are there. The request itself is ldap::ad::reset_password or
// change_password (session_account.cpp).
[[nodiscard]] auto password_input_error(std::optional<std::string_view> old_password, std::string_view new_password)
  -> std::string;

// How "Set password…" sets this entry's password, from what the server
// advertises: AD DS, Samba AD and AD LDS through unicodePwd on user and
// computer accounts (ldap::ad::reset_password / change_password), others
// through Password Modify (RFC 3062) when the root DSE lists it; never by
// writing userPassword.
enum class password_route : std::uint8_t { password_modify, unicode_pwd, refused };

struct password_choice
{
	password_route route = password_route::refused;
	std::string reason{};// refused: why, for the disabled action
	std::string note{};// allowed, but the dialog will say this first (unicodePwd unencrypted)
};

// classes: the entry's objectClass values; ncrypted: TLS or a SASL
// confidentiality layer on the connection.
[[nodiscard]] auto choose_password_route(server_kind kind,
  bool password_modify,
  std::span<const std::string> classes,
  bool encrypted) -> password_choice;
// objectClass user (computer is one too): what AD sets a password on.
[[nodiscard]] auto is_account_class(std::span<const std::string> classes) -> bool;

inline constexpr std::string_view unencrypted_password_refusal =
  "Active Directory sets passwords only over an encrypted connection: use LDAPS or StartTLS";

// A strong password: `length` characters (at least 4) with upper and lower
// case letters, digits and symbols, none of the look-alikes (0 O 1 l I).
[[nodiscard]] auto generate_password(std::size_t length = 20) -> std::string;
[[nodiscard]] auto generate_password(std::size_t length, std::uniform_random_bit_generator auto &random)
  -> std::string;

// Whether the connection's identity is this entry: the bind DN, a
// user@domain (userPrincipalName) or DOMAIN\name / name (sAMAccountName).
[[nodiscard]] auto bound_to(const connect_params &p, std::string_view dn, const ldap::entry &user) -> bool;

enum class account_action : std::uint8_t { unlock, enable, disable, must_change, reset_password, change_password };

// The leading Win32 code of an AD diagnosticMessage ("0000052D: ..."); nullopt without one.
[[nodiscard]] auto ad_error_code(std::string_view diagnostic) -> std::optional<std::uint32_t>;
// One sentence for an action's failure, from the result code and AD's code:
// which right or policy the action needed, else ldap::ad::explain()'s words.
[[nodiscard]] auto explain_account_error(const ldap::error &e, account_action action) -> std::string;
// "the account is locked out" as a sentence: "The account is locked out".
[[nodiscard]] auto sentence(std::string_view text) -> std::string;

// ---- implementation of the template

namespace detail {
	inline constexpr std::string_view password_classes[] = {
		"ABCDEFGHJKLMNPQRSTUVWXYZ",
		"abcdefghijkmnopqrstuvwxyz",
		"23456789",
		"!#$%&()*+-.:;<=>?@[]^_{}~",
	};
}// namespace detail

auto generate_password(std::size_t length, std::uniform_random_bit_generator auto &random) -> std::string
{
	length = std::max<std::size_t>(length, std::size(detail::password_classes));
	std::string all;
	for (const auto c : detail::password_classes) {
		all += c;
	}
	const auto pick = [&random](std::string_view from) {
		std::uniform_int_distribution<std::size_t> d(0, from.size() - 1);
		return from[d(random)];
	};
	std::string out;
	for (const auto c : detail::password_classes) {
		out += pick(c);// one of each class
	}
	while (out.size() < length) {
		out += pick(all);
	}
	for (std::size_t i = out.size() - 1; i > 0; --i) {// Fisher-Yates: the first four not at fixed places
		std::uniform_int_distribution<std::size_t> d(0, i);
		std::swap(out[i], out[d(random)]);
	}
	return out;
}

}// namespace browser
