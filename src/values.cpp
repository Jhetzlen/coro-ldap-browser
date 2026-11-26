#include "values.hpp"

#include "jhetz/ldap/ad/filetime.hpp"
#include "jhetz/ldap/ad/guid.hpp"
#include "jhetz/ldap/ad/sid.hpp"
#include "jhetz/ldap/ad/user_account_control.hpp"
#include "jhetz/ldap/dn.hpp"

#include <openssl/asn1.h>
#include <openssl/bio.h>
#include <openssl/bn.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/x509.h>

#include <algorithm>
#include <charconv>
#include <cstdlib>
#include <format>
#include <limits>
#include <memory>
#include <utility>

namespace browser {

namespace {

	namespace chrono = std::chrono;

	// The name without options, ASCII letters lowered.
	auto base_name(std::string_view attribute) -> std::string
	{
		std::string out(attribute.substr(0, attribute.find(';')));
		for (char &c : out) {
			if (c >= 'A' && c <= 'Z') {
				c = static_cast<char>(c + ('a' - 'A'));
			}
		}
		return out;
	}

	template<std::size_t N> auto listed(const std::string_view (&names)[N], std::string_view name) -> bool
	{
		return std::ranges::find(names, name) != std::end(names);
	}

	constexpr std::string_view sid_names[] = {
		"objectsid",
		"sidhistory",
		"securityidentifier",
		"tokengroups",
		"tokengroupsglobalanduniversal",
		"tokengroupsnogcacceptable",
	};
	constexpr std::string_view guid_names[] = {
		"objectguid",
		"schemaidguid",
		"attributesecurityguid",
		"invocationid",
		"msexchmailboxguid",
		"ms-ds-consistencyguid",
		"msds-consistencyguid",
	};
	constexpr std::string_view filetime_names[] = {
		"lastlogon",
		"lastlogontimestamp",
		"lastlogoff",
		"pwdlastset",
		"accountexpires",
		"badpasswordtime",
		"lockouttime",
		"msds-userpasswordexpirytimecomputed",
		"msds-lastsuccessfulinteractivelogontime",
		"msds-lastfailedinteractivelogontime",
		"creationtime",
	};
	constexpr std::string_view interval_names[] = {
		"maxpwdage",
		"minpwdage",
		"lockoutduration",
		"lockoutobservationwindow",
		"forcelogoff",
	};
	constexpr std::string_view certificate_names[] = { "usercertificate", "cacertificate" };
	constexpr std::string_view dn_names[] = {
		"member",
		"uniquemember",
		"memberof",
		"manager",
		"owner",
		"seealso",
		"secretary",
		"roleoccupant",
		"creatorsname",
		"modifiersname",
		"distinguishedname",
		"subschemasubentry",
		"entrydn",
		"directreports",
		"managedby",
		"namingcontexts",
		"aliasedobjectname",
	};
	constexpr std::string_view time_names[] = {
		"createtimestamp",
		"modifytimestamp",
		"pwdchangedtime",
		"pwdaccountlockedtime",
		"pwdfailuretime",
		"pwdlastsuccess",
		"authtimestamp",
		"whencreated",
		"whenchanged",
	};

	auto integer(std::string_view text) -> std::optional<std::int64_t>
	{
		std::int64_t v = 0;
		const auto *end = text.data() + text.size();
		const auto [ptr, ec] = std::from_chars(text.data(), end, v);
		if (ec != std::errc{} || ptr != end) {
			return std::nullopt;
		}
		return v;
	}

	// AD's 32-bit INTEGERs come signed or not.
	auto flags_of(std::string_view text) -> std::optional<std::uint32_t>
	{
		const auto v = integer(text);
		if (!v || *v < std::numeric_limits<std::int32_t>::min() || *v > std::numeric_limits<std::uint32_t>::max()) {
			return std::nullopt;
		}
		return static_cast<std::uint32_t>(*v);
	}

	auto joined(const std::vector<std::string> &parts, std::string_view separator) -> std::string
	{
		std::string out;
		for (const auto &p : parts) {
			if (!out.empty()) {
				out += separator;
			}
			out += p;
		}
		return out;
	}

	auto when(chrono::sys_seconds t, chrono::system_clock::time_point now, const date_formatter &dates) -> std::string
	{
		return std::format("{} · {}", relative_time(t, chrono::floor<chrono::seconds>(now)), dates.date_time(t));
	}

	auto when_details(const std::string &summary, chrono::sys_seconds t) -> std::string
	{
		return std::format("{}\nUTC: {}", summary, utc_text(t));
	}

	// ---- OpenSSL

	struct bio_free
	{
		void operator()(BIO *b) const noexcept { BIO_free(b); }
	};
	struct x509_free
	{
		void operator()(X509 *x) const noexcept { X509_free(x); }
	};
	struct bn_free
	{
		void operator()(BIGNUM *b) const noexcept { BN_free(b); }
	};

	auto name_text(const X509_NAME *name) -> std::string
	{
		std::unique_ptr<BIO, bio_free> out(BIO_new(BIO_s_mem()));
		if (!out || X509_NAME_print_ex(out.get(), name, 0, XN_FLAG_RFC2253 & ~ASN1_STRFLGS_ESC_MSB) < 0) {
			return {};
		}
		char *data = nullptr;
		const long size = BIO_get_mem_data(out.get(), &data);
		return size > 0 ? std::string(data, static_cast<std::size_t>(size)) : std::string();
	}

	auto time_of(const ASN1_TIME *t) -> std::optional<chrono::sys_seconds>
	{
		std::tm tm{};
		if (t == nullptr || ASN1_TIME_to_tm(t, &tm) != 1) {
			return std::nullopt;
		}
		const chrono::year_month_day day{ chrono::year(tm.tm_year + 1900),
			chrono::month(static_cast<unsigned>(tm.tm_mon + 1)),
			chrono::day(static_cast<unsigned>(tm.tm_mday)) };
		return chrono::sys_days(day) + chrono::hours(tm.tm_hour) + chrono::minutes(tm.tm_min)
			   + chrono::seconds(tm.tm_sec);
	}

	auto hex_bytes(const unsigned char *data, std::size_t size) -> std::string
	{
		std::string out;
		for (std::size_t i = 0; i < size; ++i) {
			out += std::format("{}{:02X}", i == 0 ? "" : ":", data[i]);
		}
		return out;
	}

}// namespace

auto value_kind_of(std::string_view attribute, std::string_view syntax_oid) -> value_kind
{
	const std::string name = base_name(attribute);
	if (listed(sid_names, name)) {
		return value_kind::sid;
	}
	if (listed(guid_names, name)) {
		return value_kind::guid;
	}
	if (listed(filetime_names, name)) {
		return value_kind::filetime;
	}
	if (listed(interval_names, name)) {
		return value_kind::interval;
	}
	if (name == "useraccountcontrol" || name == "msds-user-account-control-computed") {
		return value_kind::account_control;
	}
	if (name == "grouptype") {
		return value_kind::group_type;
	}
	if (syntax_oid == "1.3.6.1.4.1.1466.115.121.1.12" || syntax_oid == "1.3.6.1.4.1.1466.115.121.1.34") {
		return value_kind::dn;
	}
	if (syntax_oid == "1.3.6.1.4.1.1466.115.121.1.24") {
		return value_kind::time;
	}
	if (syntax_oid == "1.3.6.1.4.1.1466.115.121.1.8" || listed(certificate_names, name)) {
		return value_kind::certificate;
	}
	if (!syntax_oid.empty()) {
		return value_kind::plain;
	}
	if (listed(dn_names, name)) {
		return value_kind::dn;
	}
	if (listed(time_names, name)) {
		return value_kind::time;
	}
	return value_kind::plain;
}

auto describe_value(value_kind kind,
  std::string_view attribute,
  std::string_view value,
  chrono::system_clock::time_point now,
  const date_formatter &dates) -> value_insight
{
	value_insight out;
	switch (kind) {
	case value_kind::plain:
		break;
	case value_kind::dn: {
		const auto uid = value.find("#'");
		const std::string_view dn = uid == std::string_view::npos ? value : value.substr(0, uid);
		if (!dn.empty() && ldap::dn::parse(dn)) {
			out.link = std::string(dn);
		}
		break;
	}
	case value_kind::time:
		if (const auto t = parse_generalized_time(value)) {
			out.summary = when(chrono::floor<chrono::seconds>(*t), now, dates);
			out.details = when_details(out.summary, chrono::floor<chrono::seconds>(*t));
		}
		break;
	case value_kind::certificate:
		if (const auto c = decode_certificate(value)) {
			const auto at = chrono::floor<chrono::seconds>(now);
			out.summary = std::format("{} · {}",
			  c->subject,
			  c->not_after < at ? std::format("expired {}", relative_time(c->not_after, at))
								: std::format("expires {}", relative_time(c->not_after, at)));
			out.details = std::format(
			  "Subject: {}\nIssuer: {}\nValid from: {}\nValid until: {} ({})\nSerial: "
			  "{}\nSHA-256: {}\nKey: {}",
			  c->subject,
			  c->issuer,
			  std::format("{} ({})", dates.date_time(c->not_before), utc_text(c->not_before)),
			  std::format("{} ({})", dates.date_time(c->not_after), utc_text(c->not_after)),
			  relative_time(c->not_after, at),
			  c->serial,
			  c->sha256,
			  c->key);
		}
		break;
	case value_kind::sid:
		out.summary = sid_text(value);
		break;
	case value_kind::guid:
		out.summary = guid_text(value);
		break;
	case value_kind::filetime:
		out.summary = filetime_text(attribute, value, now, dates);
		if (auto t = ldap::value_traits<ldap::ad::filetime_clock::time_point>::decode(value);
		  t && out.summary.find(" · ") != std::string::npos) {
			out.details =
			  when_details(out.summary, chrono::floor<chrono::seconds>(ldap::ad::filetime_clock::to_sys(*t)));
		}
		break;
	case value_kind::interval:
		out.summary = interval_text(value);
		break;
	case value_kind::account_control:
	case value_kind::group_type:
		if (const auto flags = flags_of(value)) {
			const auto names =
			  kind == value_kind::account_control ? account_control_flags(*flags) : group_type_flags(*flags);
			out.summary = names.empty() ? std::string("No flags") : joined(names, ", ");
			out.details = std::format("0x{:08X}\n{}", *flags, joined(names, "\n"));
		}
		break;
	}
	return out;
}

auto value_describer(std::shared_ptr<const directory_schema> schema,
  chrono::system_clock::time_point now,
  date_formatter dates) -> row_describer
{
	return [schema = std::move(schema), now, dates = std::move(dates)](attribute_row &row, std::string_view raw) {
		const std::string syntax = schema ? schema->syntax(base_name(row.name)) : std::string();
		const auto kind = value_kind_of(row.name, syntax);
		if (kind == value_kind::plain) {
			return;
		}
		auto in = describe_value(kind, row.name, raw, now, dates);
		row.summary = std::move(in.summary);
		row.details = std::move(in.details);
		row.link = std::move(in.link);
	};
}

auto parse_generalized_time(std::string_view s) -> std::optional<chrono::sys_time<chrono::milliseconds>>
{
	std::size_t at = 0;
	const auto digits = [&](std::size_t n) -> std::optional<int> {
		if (at + n > s.size()) {
			return std::nullopt;
		}
		int v = 0;
		for (std::size_t i = 0; i < n; ++i) {
			const char c = s[at + i];
			if (c < '0' || c > '9') {
				return std::nullopt;
			}
			v = v * 10 + (c - '0');
		}
		at += n;
		return v;
	};
	const auto year = digits(4);
	const auto month = digits(2);
	const auto day = digits(2);
	const auto hour = digits(2);
	if (!year || !month || !day || !hour) {
		return std::nullopt;
	}
	int minute = 0;
	int second = 0;
	chrono::milliseconds unit = chrono::hours(1);
	if (const auto m = digits(2)) {
		minute = *m;
		unit = chrono::minutes(1);
		if (const auto sec = digits(2)) {
			second = *sec;
			unit = chrono::seconds(1);
		}
	}
	chrono::milliseconds fraction{ 0 };
	if (at < s.size() && (s[at] == '.' || s[at] == ',')) {
		++at;
		std::int64_t value = 0;
		std::int64_t scale = 1;
		std::size_t n = 0;
		while (at < s.size() && s[at] >= '0' && s[at] <= '9') {
			if (n < 9) {
				value = value * 10 + (s[at] - '0');
				scale *= 10;
			}
			++n;
			++at;
		}
		if (n == 0) {
			return std::nullopt;
		}
		fraction = chrono::milliseconds(value * unit.count() / scale);
	}
	chrono::minutes offset{ 0 };
	if (at >= s.size()) {
		return std::nullopt;
	}
	if (s[at] == 'Z') {
		++at;
	} else if (s[at] == '+' || s[at] == '-') {
		const int sign = s[at] == '-' ? -1 : 1;
		++at;
		const auto oh = digits(2);
		if (!oh || *oh > 23) {
			return std::nullopt;
		}
		int om = 0;
		if (at < s.size()) {
			const auto m = digits(2);
			if (!m || *m > 59) {
				return std::nullopt;
			}
			om = *m;
		}
		offset = chrono::minutes(sign * (*oh * 60 + om));
	} else {
		return std::nullopt;
	}
	if (at != s.size()) {
		return std::nullopt;
	}
	const chrono::year_month_day date{
		chrono::year(*year), chrono::month(static_cast<unsigned>(*month)), chrono::day(static_cast<unsigned>(*day))
	};
	if (!date.ok() || *hour > 23 || minute > 59 || second > 60) {
		return std::nullopt;
	}
	return chrono::sys_time<chrono::milliseconds>(chrono::sys_days(date)) + chrono::hours(*hour)
		   + chrono::minutes(minute) + chrono::seconds(second) + fraction - offset;
}

auto relative_time(chrono::sys_seconds t, chrono::sys_seconds now) -> std::string
{
	const auto diff = (t - now).count();
	const auto a = diff < 0 ? -diff : diff;
	if (a < 60) {
		return "just now";
	}
	constexpr std::int64_t minute = 60;
	constexpr std::int64_t hour = 60 * minute;
	constexpr std::int64_t day = 24 * hour;
	std::int64_t n = 0;
	std::string_view unit;
	if (a < hour) {
		n = a / minute;
		unit = "minute";
	} else if (a < day) {
		n = a / hour;
		unit = "hour";
	} else if (a < 60 * day) {
		n = a / day;
		unit = "day";
	} else if (a < 730 * day) {
		n = a / (30 * day);
		unit = "month";
	} else {
		n = a / (365 * day);
		unit = "year";
	}
	const std::string amount = std::format("{} {}{}", n, unit, n == 1 ? "" : "s");
	return diff > 0 ? std::format("in {}", amount) : std::format("{} ago", amount);
}

auto utc_text(chrono::sys_seconds t) -> std::string { return std::format("{:%Y-%m-%d %H:%M:%S} UTC", t); }

auto sid_text(std::string_view raw) -> std::string
{
	auto s = ldap::ad::sid::from_binary(raw);
	return s ? s->to_string() : std::string();
}

auto guid_text(std::string_view raw) -> std::string
{
	auto g = ldap::ad::guid::from_binary(raw);
	return g ? g->to_string() : std::string();
}

auto filetime_text(std::string_view attribute,
  std::string_view decimal,
  chrono::system_clock::time_point now,
  const date_formatter &dates) -> std::string
{
	auto t = ldap::value_traits<ldap::ad::filetime_clock::time_point>::decode(decimal);
	if (!t) {
		return {};
	}
	const std::string name = base_name(attribute);
	if (name == "pwdlastset" && *t == ldap::ad::pwd_must_change) {
		return "Must change at next logon";
	}
	if (ldap::ad::is_never(*t)) {
		if (name == "accountexpires") {
			return "Never expires";
		}
		if (name == "lockouttime") {
			return "Not locked";
		}
		return "Never";
	}
	return when(chrono::floor<chrono::seconds>(ldap::ad::filetime_clock::to_sys(*t)), now, dates);
}

auto interval_text(std::string_view decimal) -> std::string
{
	auto d = ldap::value_traits<ldap::ad::filetime_clock::duration>::decode(decimal);
	if (!d) {
		return {};
	}
	if (*d == ldap::ad::forever) {
		return "Forever";
	}
	auto left = chrono::floor<chrono::seconds>(*d < ldap::ad::filetime_clock::duration::zero() ? -*d : *d).count();
	if (left == 0) {
		return "None";
	}
	struct unit
	{
		std::int64_t seconds;
		std::string_view name;
	};
	constexpr unit units[] = { { 86400, "day" }, { 3600, "hour" }, { 60, "minute" }, { 1, "second" } };
	std::vector<std::string> parts;
	for (const auto &u : units) {
		if (left >= u.seconds && parts.size() < 2) {
			const auto n = left / u.seconds;
			parts.push_back(std::format("{} {}{}", n, u.name, n == 1 ? "" : "s"));
			left %= u.seconds;
		}
	}
	return joined(parts, " ");
}

auto account_control_flags(std::uint32_t flags) -> std::vector<std::string>
{
	using uac = ldap::ad::user_account_control;
	struct named
	{
		uac bit;
		std::string_view name;
	};
	static constexpr named names[] = {
		{ uac::normal_account, "Normal account" },
		{ uac::account_disable, "Disabled" },
		{ uac::lockout, "Locked out" },
		{ uac::password_expired, "Password expired" },
		{ uac::dont_expire_passwd, "Password never expires" },
		{ uac::passwd_notreqd, "No password required" },
		{ uac::passwd_cant_change, "Cannot change password" },
		{ uac::smartcard_required, "Smart card required" },
		{ uac::script, "Logon script" },
		{ uac::homedir_required, "Home directory required" },
		{ uac::encrypted_text_password_allowed, "Reversible password encryption" },
		{ uac::temp_duplicate_account, "Temporary duplicate account" },
		{ uac::interdomain_trust_account, "Interdomain trust" },
		{ uac::workstation_trust_account, "Workstation trust" },
		{ uac::server_trust_account, "Domain controller" },
		{ uac::mns_logon_account, "MNS logon account" },
		{ uac::trusted_for_delegation, "Trusted for delegation" },
		{ uac::not_delegated, "Not delegated" },
		{ uac::use_des_key_only, "DES keys only" },
		{ uac::dont_require_preauth, "No Kerberos preauthentication" },
		{ uac::trusted_to_authenticate_for_delegation, "Trusted to authenticate for delegation" },
		{ uac::no_auth_data_required, "No authorization data required" },
		{ uac::partial_secrets_account, "Read-only domain controller" },
		{ uac::use_aes_keys, "AES keys" },
	};
	std::vector<std::string> out;
	std::uint32_t rest = flags;
	for (const auto &n : names) {
		const auto bit = std::to_underlying(n.bit);
		if ((flags & bit) != 0) {
			out.emplace_back(n.name);
			rest &= ~bit;
		}
	}
	if (rest != 0) {
		out.push_back(std::format("0x{:08X}", rest));
	}
	return out;
}

auto group_type_flags(std::uint32_t flags) -> std::vector<std::string>
{
	constexpr std::uint32_t security = 0x8000'0000U;
	struct named
	{
		std::uint32_t bit;
		std::string_view name;
	};
	static constexpr named names[] = {
		{ 0x0000'0002U, "Global" },
		{ 0x0000'0004U, "Domain local" },
		{ 0x0000'0008U, "Universal" },
		{ 0x0000'0001U, "Built-in" },
		{ 0x0000'0010U, "App basic" },
		{ 0x0000'0020U, "App query" },
	};
	std::vector<std::string> out{ (flags & security) != 0 ? "Security" : "Distribution" };
	std::uint32_t rest = flags & ~security;
	for (const auto &n : names) {
		if ((flags & n.bit) != 0) {
			out.emplace_back(n.name);
			rest &= ~n.bit;
		}
	}
	if (rest != 0) {
		out.push_back(std::format("0x{:08X}", rest));
	}
	return out;
}

auto decode_certificate(std::string_view bytes) -> std::optional<certificate_info>
{
	if (bytes.empty() || bytes.size() > static_cast<std::size_t>(std::numeric_limits<int>::max())) {
		return std::nullopt;
	}
	std::unique_ptr<X509, x509_free> x;
	if (bytes.starts_with("-----BEGIN")) {
		std::unique_ptr<BIO, bio_free> in(BIO_new_mem_buf(bytes.data(), static_cast<int>(bytes.size())));
		x.reset(in ? PEM_read_bio_X509(in.get(), nullptr, nullptr, nullptr) : nullptr);
	} else {
		const auto *p = reinterpret_cast<const unsigned char *>(bytes.data());
		x.reset(d2i_X509(nullptr, &p, static_cast<long>(bytes.size())));
	}
	if (!x) {
		return std::nullopt;
	}
	const auto from = time_of(X509_get0_notBefore(x.get()));
	const auto until = time_of(X509_get0_notAfter(x.get()));
	if (!from || !until) {
		return std::nullopt;
	}
	certificate_info out{
		.subject = name_text(X509_get_subject_name(x.get())),
		.issuer = name_text(X509_get_issuer_name(x.get())),
		.not_before = *from,
		.not_after = *until,
	};
	if (std::unique_ptr<BIGNUM, bn_free> serial(ASN1_INTEGER_to_BN(X509_get0_serialNumber(x.get()), nullptr)); serial) {
		if (char *hex = BN_bn2hex(serial.get())) {
			out.serial = hex;
			OPENSSL_free(hex);
		}
	}
	unsigned char md[EVP_MAX_MD_SIZE];
	unsigned int md_size = 0;
	if (X509_digest(x.get(), EVP_sha256(), md, &md_size) == 1) {
		out.sha256 = hex_bytes(md, md_size);
	}
	if (EVP_PKEY *key = X509_get0_pubkey(x.get())) {
		const char *type = EVP_PKEY_get0_type_name(key);
		out.key = std::format("{} {} bits", type != nullptr ? type : "key", EVP_PKEY_get_bits(key));
	}
	return out;
}

}// namespace browser
