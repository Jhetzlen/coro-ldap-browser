#include "ad_account.hpp"

#include "model.hpp"
#include "ppolicy.hpp"
#include "session.hpp"
#include "text.hpp"
#include "values.hpp"

#include "jhetz/ldap/ad/filetime.hpp"
#include "jhetz/ldap/ad/diagnostic.hpp"
#include "jhetz/ldap/dn.hpp"
#include "jhetz/ldap/operations.hpp"

#include <charconv>
#include <format>

namespace browser {

namespace chrono = std::chrono;
namespace ad = ldap::ad;

namespace {

	constexpr std::string_view lds_disabled = "msDS-UserAccountDisabled";
	constexpr std::string_view ppolicy_locked_time = "pwdAccountLockedTime";

	auto first_value(const ldap::entry &a, const ldap::entry &b, std::string_view name) -> const std::pmr::string *
	{
		for (const auto *e : { &a, &b }) {
			if (const auto *v = e->find(name); v != nullptr && !v->empty()) {
				return &v->front();
			}
		}
		return nullptr;
	}

	// The value as coro-ldap decodes it; nullopt when absent or not one.
	template<class T> auto decoded(const std::pmr::string *v) -> std::optional<T>
	{
		if (v == nullptr) {
			return std::nullopt;
		}
		auto out = ldap::value_traits<T>::decode(*v);
		return out ? std::optional<T>(*out) : std::nullopt;
	}

	// A FILETIME date as a time; nullopt for 0, -1 and "never" (INT64_MAX).
	auto filetime(const std::pmr::string *v) -> std::optional<chrono::sys_seconds>
	{
		const auto t = decoded<ad::filetime_clock::time_point>(v);
		if (!t || t->time_since_epoch().count() <= 0 || ad::is_never(*t)) {
			return std::nullopt;
		}
		return chrono::floor<chrono::seconds>(ad::filetime_clock::to_sys(*t));
	}

	// A policy interval with no end: 0 or ad::forever (INT64_MIN).
	auto endless(ad::filetime_clock::duration interval) -> bool
	{
		return interval == ad::filetime_clock::duration::zero() || interval == ad::forever;
	}

	auto interval(ad::filetime_clock::duration d) -> chrono::seconds
	{
		return chrono::floor<chrono::seconds>(d < ad::filetime_clock::duration::zero() ? -d : d);
	}

	auto ticks(std::int64_t n) -> ad::filetime_clock::duration { return ad::filetime_clock::duration{ n }; }

	auto has_class(const ldap::entry &e, std::string_view name) -> bool
	{
		const auto *classes = e.find("objectClass");
		return classes != nullptr
			   && std::ranges::any_of(*classes, [name](const auto &c) { return text::iequals(c, name); });
	}

	auto replace(std::string_view attribute, std::string value) -> ldap::modify_change
	{
		return ldap::mod::replace(attribute, { std::string_view(value) });
	}

}// namespace

auto account_state_of(const ldap::entry &user,
  const ldap::entry &extra,
  const ad_policy &policy,
  chrono::system_clock::time_point now) -> account_state
{
	using enum ad::user_account_control;
	account_state s;
	const auto *control = first_value(user, extra, "userAccountControl");
	const auto bits = decoded<ad::user_account_control>(control);
	if (!bits || !has_class(user, "user")) {
		return s;
	}
	s.applies = true;
	s.can_unlock = true;
	s.computer = has_class(user, "computer");
	s.control = *bits;
	s.control_value = std::string(*control);
	s.disabled = ad::has(s.control, account_disable);
	const auto at = chrono::floor<chrono::seconds>(now);
	const auto lockout_duration = policy.lockout_duration.transform(ticks);
	const auto max_password_age = policy.max_password_age.transform(ticks);

	// Locked out: the computed flag when AD gave it, else lockoutTime within the duration.
	const auto computed = decoded<ad::user_account_control>(first_value(user, extra, computed_account_control));
	if (const auto since = filetime(first_value(user, extra, "lockoutTime"))) {
		if (!lockout_duration || endless(*lockout_duration)) {
			s.locked = true;
		} else {
			const auto until = *since + interval(*lockout_duration);
			s.locked = until > at;
			if (s.locked) {
				s.locked_until = until;
			}
		}
	}
	if (computed) {
		s.locked = ad::has(*computed, lockout);
		if (!s.locked) {
			s.locked_until.reset();
		}
	}

	const auto *last_set = first_value(user, extra, "pwdLastSet");
	s.must_change = decoded<ad::filetime_clock::time_point>(last_set) == ad::pwd_must_change;
	s.never_expires = ad::has(s.control, dont_expire_passwd) || (max_password_age && endless(*max_password_age));
	if (!s.never_expires && !s.must_change) {
		const auto *computed_expiry = first_value(user, extra, computed_password_expiry);
		if (const auto expiry = decoded<ad::filetime_clock::time_point>(computed_expiry)) {
			if (*expiry == ad::never) {
				s.never_expires = true;
			} else {
				s.expires = filetime(computed_expiry);
			}
		} else if (max_password_age) {
			if (const auto set = filetime(last_set)) {
				s.expires = *set + interval(*max_password_age);
			}
		}
	}
	s.expired =
	  !s.must_change && ((s.expires && *s.expires <= at) || (computed && ad::has(*computed, password_expired)));
	if (const auto when = filetime(first_value(user, extra, "accountExpires"))) {
		s.account_expired = *when <= at;
	}
	return s;
}

auto lds_account_state_of(const ldap::entry &user, const ldap::entry &extra, chrono::system_clock::time_point now)
  -> account_state
{
	using enum ad::user_account_control;
	account_state s;
	s.kind = account_kind::ad_lds;
	const auto *disabled = first_value(user, extra, lds_disabled);
	const auto computed = decoded<ad::user_account_control>(first_value(user, extra, computed_account_control));
	if (!has_class(user, "user") && disabled == nullptr) {
		return s;
	}
	const auto set = [&](std::string_view name, ad::user_account_control bit) {
		const auto *v = first_value(user, extra, name);
		return v != nullptr ? text::iequals(*v, "TRUE") : computed && ad::has(*computed, bit);
	};
	s.applies = true;
	s.can_unlock = true;
	s.disabled = set(lds_disabled, account_disable);
	s.control_value = s.disabled ? "TRUE" : "FALSE";
	s.locked = set("ms-DS-UserAccountAutoLocked", lockout);
	s.never_expires = set("msDS-UserDontExpirePassword", dont_expire_passwd);
	s.must_change =
	  decoded<ad::filetime_clock::time_point>(first_value(user, extra, "pwdLastSet")) == ad::pwd_must_change;
	s.expired = !s.must_change && set("msDS-UserPasswordExpired", password_expired);
	if (const auto when = filetime(first_value(user, extra, "accountExpires"))) {
		s.account_expired = *when <= chrono::floor<chrono::seconds>(now);
	}
	return s;
}

auto account_attributes(account_kind kind) -> std::vector<std::string>
{
	std::vector<std::string> out{ "objectClass", "lockoutTime", "pwdLastSet", "accountExpires" };
	switch (kind) {
	case account_kind::active_directory:
		out.insert(out.end(),
		  { "userAccountControl",
			std::string(computed_account_control),
			std::string(computed_password_expiry),
			"userPrincipalName",
			"sAMAccountName" });
		return out;
	case account_kind::ad_lds:
		out.insert(out.end(),
		  { std::string(lds_disabled),
			"ms-DS-UserAccountAutoLocked",
			"msDS-UserPasswordExpired",
			"msDS-UserDontExpirePassword",
			std::string(computed_account_control),
			"userPrincipalName" });
		return out;
	case account_kind::ppolicy:
		break;
	}
	return ppolicy_account_attributes();
}

auto account_chips(const account_state &s, chrono::system_clock::time_point now, const date_formatter &dates)
  -> std::vector<account_chip>
{
	std::vector<account_chip> out;
	if (!s.applies) {
		return out;
	}
	const auto at = chrono::floor<chrono::seconds>(now);
	if (s.kind != account_kind::ppolicy) {
		out.push_back(s.disabled ? account_chip{ "Disabled", chip_tone::bad } : account_chip{ "Enabled", chip_tone::good });
	} else if (!s.locked && !s.idle && !s.account_expired && !s.not_before) {
		out.push_back({ "Active", chip_tone::good });// no "disabled" there: an administrator's lock instead
	}
	if (s.locked_by_admin) {
		out.push_back({ "Locked by an administrator", chip_tone::bad });
	} else if (s.lock_may_have_ended) {
		out.push_back({ "Locked out, may have ended", chip_tone::warning });
	} else if (s.locked) {
		std::string text = "Locked out";
		if (s.locked_until) {
			text += std::format(" until {}", dates.time_of_day(*s.locked_until));
			if (*s.locked_until - at >= chrono::days(1)) {
				text += std::format(" · {}", dates.date(*s.locked_until));
			}
		}
		out.push_back({ std::move(text), chip_tone::bad });
	}
	if (s.lock_ignored) {
		out.push_back({ "Lock ignored by its policy", chip_tone::warning });
	}
	if (s.idle) {
		out.push_back({ "Locked: unused for too long", chip_tone::bad });
	}
	if (s.not_before) {
		out.push_back({ std::format("Not active before {}", dates.date_time(*s.not_before)), chip_tone::bad });
	}
	if (s.account_expired) {
		out.push_back({ "Account expired", chip_tone::bad });
	}
	if (s.computer) {
		return out;// a machine password changes by itself
	}
	if (s.must_change) {
		out.push_back({ "Must change password at next logon", chip_tone::warning });
	} else if (s.expired) {
		out.push_back(s.grace_logins > 0
						? account_chip{ std::format("Password expired · {} grace login{} left",
										  s.grace_logins,
										  s.grace_logins == 1 ? "" : "s"),
							  chip_tone::warning }
						: account_chip{ "Password expired", chip_tone::bad });
	} else if (s.never_expires) {
		out.push_back({ "Password never expires", chip_tone::neutral });
	} else if (s.expires) {
		constexpr auto soon = chrono::days(14);
		out.push_back({ std::format("Password expires {} · {}", relative_time(*s.expires, at), dates.date(*s.expires)),
		  *s.expires - at < soon ? chip_tone::warning : chip_tone::neutral });
	}
	return out;
}

auto domain_of(std::string_view dn) -> std::string
{
	auto parsed = ldap::dn::parse(dn);
	if (!parsed) {
		return {};
	}
	const auto &rdns = parsed->rdns();
	std::size_t first = rdns.size();
	while (first > 0) {
		const auto &r = rdns[first - 1];
		if (r.avas.size() != 1 || text::ascii_lower(r.avas.front().type.text()) != "dc") {
			break;
		}
		--first;
	}
	std::string out;
	for (std::size_t i = first; i < rdns.size(); ++i) {
		if (!out.empty()) {
			out += ',';
		}
		out += rdns[i].to_string();
	}
	return out;
}

auto account_control_text(ad::user_account_control control) -> std::string
{
	return ldap::value_traits<ad::user_account_control>::encode(control);
}

auto set_disabled_change(const account_state &s, bool disabled) -> account_change
{
	account_change out;
	if (s.kind == account_kind::ad_lds) {
		out.changes.push_back(replace(lds_disabled, disabled ? "TRUE" : "FALSE"));
		return out;// the whole flag is written: nothing of the value read to protect
	}
	if (s.kind == account_kind::ppolicy) {
		if (!disabled) {
			return unlock_change(s.kind);
		}
		out.changes.push_back(replace(ppolicy_locked_time, "000001010000Z"));
		return out;
	}
	out.changes.push_back(replace("userAccountControl", account_control_text(with_disabled(s.control, disabled))));
	out.guard = std::pair<std::string, std::string>("userAccountControl", s.control_value);
	return out;
}

auto unlock_change(account_kind kind) -> account_change
{
	account_change out;
	if (kind == account_kind::ppolicy) {
		out.changes.push_back(ldap::mod::remove(ppolicy_locked_time));
		return out;
	}
	out.changes.push_back(replace("lockoutTime", "0"));
	return out;
}

auto must_change_change(bool must_change, account_kind kind) -> account_change
{
	account_change out;
	if (kind == account_kind::ppolicy) {
		out.changes.push_back(must_change ? replace("pwdReset", "TRUE") : ldap::mod::remove("pwdReset"));
		return out;
	}
	out.changes.push_back(replace("pwdLastSet", must_change ? "0" : "-1"));
	return out;
}

auto is_account_class(std::span<const std::string> classes) -> bool
{
	return std::ranges::any_of(
	  classes, [](const std::string &c) { return text::iequals(c, "user") || text::iequals(c, "computer"); });
}

auto choose_password_route(server_kind kind, bool password_modify, std::span<const std::string> classes, bool encrypted)
  -> password_choice
{
	if (ad_family(kind)) {
		if (!is_account_class(classes)) {
			return { .reason = "Active Directory sets passwords only on user and computer accounts" };
		}
		return { .route = password_route::unicode_pwd,
			.note = encrypted ? std::string() : std::string(unencrypted_password_refusal) };
	}
	if (!password_modify) {
		return { .reason = "This server doesn't offer the Password Modify operation" };
	}
	return { .route = password_route::password_modify };
}

auto password_input_error(std::optional<std::string_view> old_password, std::string_view new_password) -> std::string
{
	if (old_password && old_password->empty()) {
		return "Type the current password";
	}
	if (new_password.empty()) {
		return "Type a new password";
	}
	return {};
}

auto generate_password(std::size_t length) -> std::string
{
	std::random_device random;// the system's CSPRNG (rand_s, /dev/urandom)
	return generate_password(length, random);
}

auto bound_to(const connect_params &p, std::string_view dn, const ldap::entry &user) -> bool
{
	std::string name;
	if (p.auth == auth_method::simple) {
		name = p.bind_dn;
	} else if (p.auth == auth_method::ntlm || p.auth == auth_method::gssapi) {
		name = p.username;
	}
	if (name.empty()) {
		return false;
	}
	if (name.find('=') != std::string::npos) {
		return same_dn(name, dn);
	}
	const auto value = [&user](std::string_view attribute) {
		const auto *v = user.find(attribute);
		return v != nullptr && !v->empty() ? text::ascii_lower(v->front()) : std::string();
	};
	name = text::ascii_lower(name);
	if (name.find('@') != std::string::npos) {
		const auto upn = value("userPrincipalName");
		if (!upn.empty() && upn == name) {
			return true;
		}
		name = name.substr(0, name.find('@'));// a Kerberos principal: user@REALM
	}
	if (const auto slash = name.find('\\'); slash != std::string::npos) {
		name = name.substr(slash + 1);
	}
	const auto account = value("sAMAccountName");
	return !account.empty() && account == name;
}

auto ad_error_code(std::string_view diagnostic) -> std::optional<std::uint32_t>
{
	constexpr std::size_t digits = 8;
	if (diagnostic.size() <= digits || diagnostic[digits] != ':') {
		return std::nullopt;
	}
	std::uint32_t code = 0;
	const auto [end, ec] = std::from_chars(diagnostic.data(), diagnostic.data() + digits, code, 16);
	if (ec != std::errc{} || end != diagnostic.data() + digits) {
		return std::nullopt;
	}
	return code;
}

auto explain_account_error(const ldap::error &e, account_action action, account_kind kind) -> std::string
{
	if (kind == account_kind::ppolicy) {
		if (e.code == ldap::errc::insufficient_access_rights) {
			return std::format("Not allowed: this needs the right to write {} on the account",
			  action == account_action::must_change ? "pwdReset" : ppolicy_locked_time);
		}
		if (e.code == ldap::errc::no_such_attribute && action == account_action::unlock) {
			return "The account is no longer locked: it was read again";
		}
		return explain(e, false).summary;
	}
	constexpr std::uint32_t access_denied = 0x5;
	constexpr std::uint32_t password_restriction = 0x52D;// ERROR_PASSWORD_RESTRICTION
	const bool password = action == account_action::reset_password || action == account_action::change_password;
	const auto code = ad_error_code(e.diagnostic_message);
	if (e.code == ldap::client_errc::tls_required || e.code == ldap::errc::confidentiality_required) {
		return std::string(unencrypted_password_refusal);
	}
	if (e.code == ldap::errc::assertion_failed) {
		return "Someone else changed this account meanwhile: it was read again, try once more";
	}
	if (e.code == ldap::client_errc::encode_error && password) {
		return "The password is not valid UTF-8";
	}
	// What AD's code means for this action, where ldap::ad::explain() speaks of password changes only.
	if (code == password_restriction && action == account_action::enable) {
		return "The account cannot be enabled: its password does not meet the domain's policy; set a password first";
	}
	if (code == password_restriction && action == account_action::must_change) {
		return "Active Directory refused: the password policy does not allow it for this account";
	}
	if (e.code == ldap::errc::insufficient_access_rights || code == access_denied) {
		switch (action) {
		case account_action::reset_password:
			return "Not allowed: resetting this password needs the \"Reset password\" right on the account";
		case account_action::change_password:
			return "Not allowed: the account may not change its own password (\"User cannot change password\")";
		case account_action::unlock:
			return "Not allowed: unlocking needs the right to write lockoutTime on the account";
		case account_action::enable:
		case account_action::disable:
			return std::format("Not allowed: this needs the right to write {} on the account",
			  kind == account_kind::ad_lds ? lds_disabled : "userAccountControl");
		case account_action::must_change:
			return "Not allowed: this needs the right to write pwdLastSet on the account";
		}
	}
	// 0000052D (policy), 00000056 (wrong current password), 00000775 (locked out): coro-ldap's words.
	if (const auto text = ldap::ad::explain(e); !text.empty()) {
		return sentence(text);
	}
	if (e.code == ldap::errc::unwilling_to_perform && password) {
		return "Active Directory will not set this password: the connection must be encrypted (LDAPS, StartTLS or a "
			   "sealed Kerberos bind), or the domain's policy forbids it";
	}
	if (e.code == ldap::errc::constraint_violation) {
		if (action == account_action::change_password) {
			return "Not accepted: the current password is wrong, or the new one does not meet the domain's policy";
		}
		if (password) {
			return "The new password does not meet the domain's policy: length, complexity, history or minimum age";
		}
		return "Active Directory refused the value (constraint violation)";
	}
	return explain(e, true).summary;
}

auto sentence(std::string_view text) -> std::string
{
	std::string out(text);
	if (!out.empty() && out.front() >= 'a' && out.front() <= 'z') {
		out.front() = static_cast<char>(out.front() - ('a' - 'A'));
	}
	return out;
}

}// namespace browser
