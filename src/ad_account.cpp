#include "ad_account.hpp"

#include "model.hpp"
#include "session.hpp"
#include "values.hpp"

#include "jhetz/ldap/ad/filetime.hpp"
#include "jhetz/ldap/ad/diagnostic.hpp"
#include "jhetz/ldap/dn.hpp"
#include "jhetz/ldap/operations.hpp"

#include <charconv>
#include <format>
#include <limits>

namespace browser {

namespace chrono = std::chrono;

namespace {

	auto lower(std::string_view s) -> std::string
	{
		std::string out(s);
		for (char &c : out) {
			if (c >= 'A' && c <= 'Z') {
				c = static_cast<char>(c + ('a' - 'A'));
			}
		}
		return out;
	}

	auto first_value(const ldap::entry &a, const ldap::entry &b, std::string_view name) -> const std::pmr::string *
	{
		for (const auto *e : { &a, &b }) {
			if (const auto *v = e->find(name); v != nullptr && !v->empty()) {
				return &v->front();
			}
		}
		return nullptr;
	}

	auto integer(const std::pmr::string *v) -> std::optional<std::int64_t>
	{
		if (v == nullptr) {
			return std::nullopt;
		}
		std::int64_t n = 0;
		const auto *end = v->data() + v->size();
		const auto [p, ec] = std::from_chars(v->data(), end, n);
		if (ec != std::errc{} || p != end) {
			return std::nullopt;
		}
		return n;
	}

	// A FILETIME as a time; nullopt for 0 and "never" (INT64_MAX).
	auto filetime(std::int64_t ticks) -> std::optional<chrono::sys_seconds>
	{
		if (ticks <= 0 || ticks == std::numeric_limits<std::int64_t>::max()) {
			return std::nullopt;
		}
		const ldap::ad::filetime_clock::time_point t{ ldap::ad::filetime_clock::duration{ ticks } };
		return chrono::floor<chrono::seconds>(ldap::ad::filetime_clock::to_sys(t));
	}

	// A policy interval with no end: 0 or INT64_MIN.
	auto endless(std::int64_t interval) -> bool
	{
		return interval == 0 || interval == std::numeric_limits<std::int64_t>::min();
	}

	auto interval(std::int64_t ticks) -> chrono::seconds
	{
		const ldap::ad::filetime_clock::duration d{ ticks < 0 ? -ticks : ticks };
		return chrono::floor<chrono::seconds>(d);
	}

	auto has_class(const ldap::entry &e, std::string_view name) -> bool
	{
		const auto *classes = e.find("objectClass");
		return classes != nullptr
			   && std::ranges::any_of(*classes, [name](const auto &c) { return lower(c) == name; });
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
	account_state s;
	const auto *control = first_value(user, extra, "userAccountControl");
	const auto bits = integer(control);
	if (!bits || !has_class(user, "user")) {
		return s;
	}
	s.applies = true;
	s.computer = has_class(user, "computer");
	s.control = static_cast<std::uint32_t>(*bits);
	s.control_value = std::string(*control);
	s.disabled = (s.control & uac_account_disable) != 0;
	const auto at = chrono::floor<chrono::seconds>(now);

	// Locked out: the computed flag when AD gave it, else lockoutTime within the duration.
	const auto computed = integer(first_value(user, extra, computed_account_control));
	const auto lockout_time = integer(first_value(user, extra, "lockoutTime"));
	if (const auto since = lockout_time ? filetime(*lockout_time) : std::nullopt) {
		if (!policy.lockout_duration || endless(*policy.lockout_duration)) {
			s.locked = true;
		} else {
			const auto until = *since + interval(*policy.lockout_duration);
			s.locked = until > at;
			if (s.locked) {
				s.locked_until = until;
			}
		}
	}
	if (computed) {
		s.locked = (static_cast<std::uint32_t>(*computed) & uac_lockout) != 0;
		if (!s.locked) {
			s.locked_until.reset();
		}
	}

	const auto last_set = integer(first_value(user, extra, "pwdLastSet"));
	s.must_change = last_set && *last_set == 0;
	s.never_expires = (s.control & uac_dont_expire_password) != 0
					  || (policy.max_password_age && endless(*policy.max_password_age));
	if (!s.never_expires && !s.must_change) {
		if (const auto expiry = integer(first_value(user, extra, computed_password_expiry))) {
			if (*expiry == std::numeric_limits<std::int64_t>::max()) {
				s.never_expires = true;
			} else {
				s.expires = filetime(*expiry);
			}
		} else if (last_set && policy.max_password_age) {
			if (const auto set = filetime(*last_set)) {
				s.expires = *set + interval(*policy.max_password_age);
			}
		}
	}
	s.expired = !s.must_change
				&& ((s.expires && *s.expires <= at)
					|| (computed && (static_cast<std::uint32_t>(*computed) & uac_password_expired) != 0));
	if (const auto expires = integer(first_value(user, extra, "accountExpires"))) {
		const auto when = filetime(*expires);
		s.account_expired = when && *when <= at;
	}
	return s;
}

auto account_chips(const account_state &s, chrono::system_clock::time_point now, const date_formatter &dates)
  -> std::vector<account_chip>
{
	std::vector<account_chip> out;
	if (!s.applies) {
		return out;
	}
	const auto at = chrono::floor<chrono::seconds>(now);
	out.push_back(s.disabled ? account_chip{ "Disabled", chip_tone::bad } : account_chip{ "Enabled", chip_tone::good });
	if (s.locked) {
		out.push_back({ s.locked_until ? std::format("Locked out until {}", dates.time_of_day(*s.locked_until))
									   : std::string("Locked out"),
		  chip_tone::bad });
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
		out.push_back({ "Password expired", chip_tone::bad });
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
		if (r.avas.size() != 1 || lower(r.avas.front().type.text()) != "dc") {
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

auto account_control_text(std::uint32_t control) -> std::string
{
	return std::to_string(static_cast<std::int32_t>(control));
}

auto set_disabled_change(const account_state &s, bool disabled) -> account_change
{
	account_change out;
	out.changes.push_back(replace("userAccountControl", account_control_text(with_disabled(s.control, disabled))));
	out.guard = std::pair<std::string, std::string>("userAccountControl", s.control_value);
	return out;
}

auto unlock_change() -> account_change
{
	account_change out;
	out.changes.push_back(replace("lockoutTime", "0"));
	return out;
}

auto must_change_change(bool must_change) -> account_change
{
	account_change out;
	out.changes.push_back(replace("pwdLastSet", must_change ? "0" : "-1"));
	return out;
}

auto is_account_class(std::span<const std::string> classes) -> bool
{
	return std::ranges::any_of(classes, [](const std::string &c) { return lower(c) == "user" || lower(c) == "computer"; });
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
		return v != nullptr && !v->empty() ? lower(v->front()) : std::string();
	};
	name = lower(name);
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

auto explain_account_error(const ldap::error &e, account_action action) -> std::string
{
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
			return "Not allowed: this needs the right to write userAccountControl on the account";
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
