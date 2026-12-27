#include "connect_params.hpp"

#include "cert_store.hpp"
#include "text.hpp"

#include "jhetz/ldap/dn.hpp"
#include "jhetz/ldap/url.hpp"

#include <algorithm>
#include <charconv>
#include <cstdint>
#include <optional>

namespace browser {

namespace {

	auto parse_port(std::string_view text) -> std::optional<std::uint16_t>
	{
		std::uint16_t port = 0;
		const auto [end, ec] = std::from_chars(text.data(), text.data() + text.size(), port);
		if (ec != std::errc{} || end != text.data() + text.size() || port == 0) {
			return std::nullopt;
		}
		return port;
	}

	auto scheme(transport t) noexcept -> ldap::url_scheme
	{
		switch (t) {
		case transport::ldaps:
			return ldap::url_scheme::ldaps;
		case transport::ldapi:
			return ldap::url_scheme::ldapi;
		default:
			return ldap::url_scheme::ldap;
		}
	}

}// namespace

auto server_url(const connect_params &p) -> std::string
{
	std::optional<std::uint16_t> port;
	if (!p.port.empty() && p.security != transport::ldapi) {
		port = parse_port(p.port);
		if (!port) {
			return {};
		}
	}
	auto u = ldap::url::server(scheme(p.security), p.host, port);
	return u ? std::string(u->to_string()) : std::string();
}

auto auth_offered(auth_method a, const std::vector<std::string> &mechanisms) -> bool
{
	const auto lists = [&mechanisms](std::string_view name) {
		return mechanisms.empty()
			   || std::ranges::any_of(mechanisms, [name](const std::string &m) { return text::iequals(m, name); });
	};
	switch (a) {
	case auth_method::anonymous:
	case auth_method::simple:
	case auth_method::external:
		return true;
	case auth_method::scram:
		return lists("SCRAM-SHA-256");
	case auth_method::ntlm:
		return lists("GSS-SPNEGO");
	case auth_method::gssapi:
		return lists("GSSAPI");
	}
	return true;
}

auto apply_url(connect_params &p, std::string_view text) -> bool
{
	text = text::trim(text);
	if (!text.contains("://")) {
		return false;
	}
	const auto u = ldap::url::parse(text);
	if (!u || u->host().empty()) {
		return false;
	}
	switch (u->scheme()) {
	case ldap::url_scheme::ldap:
		p.security = p.security == transport::start_tls ? transport::start_tls : transport::plain;
		break;
	case ldap::url_scheme::ldaps:
		p.security = transport::ldaps;
		break;
	case ldap::url_scheme::ldapi:
		p.security = transport::ldapi;
		break;
	}
	p.host = std::string(u->host());
	p.port = u->port() ? std::to_string(*u->port()) : std::string();
	if (u->base_dn() && !u->base_dn()->empty()) {
		p.base_dn = std::string(u->base_dn()->to_string());
	}
	return true;
}

auto connection_options(const connect_params &p) -> ldap::connection_options
{
	ldap::connection_options options{
		.allow_cleartext_passwords = p.allow_cleartext_passwords,
		.start_tls = p.security == transport::start_tls,
	};
	if (!p.verify_certificate) {
		options.tls.verification = ldap::net::certificate_verification::insecure_accept_any;
	}
	options.tls.ca_file = p.ca_file;
	options.tls.cert_file = p.cert_file;
	options.tls.key_file = p.key_file;
	return options;
}

namespace {

	// A store certificate, a PKCS#12 file, or PEM certificate and key files.
	auto has_client_certificate(const connect_params &p) -> bool
	{
		return !p.cert_store.empty() || is_pkcs12(p.cert_file) || (!p.cert_file.empty() && !p.key_file.empty());
	}

}// namespace

auto validate(const connect_params &p) -> form_errors
{
	form_errors e;
	const bool tls = uses_tls(p.security);
	if (p.security == transport::ldapi) {
		if (p.host.empty()) {
			e.host = "Enter the server's socket path, e.g. /run/slapd/ldapi";
		} else if (server_url(p).empty()) {
			e.host = "Not a usable socket path";
		}
	} else if (p.host.empty()) {
		e.host = "Enter the server's host name or address";
	} else if (p.host.contains("://") || p.host.contains('/')) {
		e.host = "Only the host name here: choose ldap/ldaps with the Security setting";
	} else if (!p.port.empty() && !parse_port(p.port)) {
		e.port = "A port is a number from 1 to 65535";
	} else if (server_url(p).empty()) {
		e.host = "Not a valid host name or address";
	}

	switch (p.auth) {
	case auth_method::anonymous:
		break;
	case auth_method::simple:
		if (p.bind_dn.empty()) {
			e.bind_dn = "Enter the DN to bind as, e.g. cn=admin,dc=example,dc=org";
		} else if (!ldap::dn::parse(p.bind_dn)) {
			// user@domain or DOMAIN\user: an Active Directory extension (MS-ADTS
			// 5.1.1.1.1). RFC 4511 section 4.2 has a DN there, as coro-ldap does.
			const bool login_name = p.bind_dn.find('=') == std::string::npos && p.bind_dn.find_first_of("@\\") != std::string::npos;
			e.bind_dn = login_name ? "A simple bind needs the full DN here. To sign in with this name, choose NTLM"
								   : "Not a valid DN";
		}
		if (p.password.empty()) {
			e.password = "Enter the password for this DN";
		} else if (p.security == transport::plain && !p.allow_cleartext_passwords) {
			e.password =
			  "On plain ldap:// the password would travel unencrypted: use StartTLS or ldaps, "
			  "or tick \"Allow cleartext password\"";
		}
		break;
	case auth_method::external:
		if (p.security == transport::plain) {
			e.auth = "EXTERNAL needs TLS with a client certificate, or ldapi://";
		} else if (tls && !has_client_certificate(p)) {
			e.tls = "EXTERNAL over TLS needs a client certificate and its key";
		}
		break;
	case auth_method::scram:
		if (p.username.empty()) {
			e.username = "Enter the SASL user name";
		}
		if (p.password.empty()) {
			e.password = "Enter the password";
		}
		break;
	case auth_method::ntlm:
		if (p.username.empty()) {
			e.username = "Enter the user name: DOMAIN\\user or user@domain";
		}
		if (p.password.empty()) {
			e.password = "Enter the password";
		}
		break;
	case auth_method::gssapi:
		if (!gssapi_available()) {
			e.auth = "This build has no GSSAPI (coro-ldap without JHETZ_LDAP_WITH_GSSAPI)";
		}
		break;
	}
	if (tls && e.tls.empty() && !p.ca_store.empty() && !p.ca_file.empty()) {
		e.tls = "Trust a certificate store or a CA file, not both";
	}
	if (tls && e.tls.empty() && p.cert_store.empty() && !is_pkcs12(p.cert_file) && p.cert_file.empty() != p.key_file.empty()) {
		e.tls = "Give both the client certificate and its key, or neither";
	}
	if (!p.base_dn.empty() && !ldap::dn::parse(p.base_dn)) {
		e.base_dn = "Not a valid DN";
	}
	return e;
}

auto connection_title(const connect_params &p, std::string_view name) -> std::string
{
	if (!name.empty()) {
		return std::string(name);
	}
	if (p.security == transport::ldapi) {
		return "ldapi";
	}
	return p.host;
}

auto identity(const connect_params &p) -> std::string
{
	switch (p.auth) {
	case auth_method::anonymous:
		return "anonymous";
	case auth_method::simple:
		return p.bind_dn;
	case auth_method::external:
		return "SASL EXTERNAL";
	case auth_method::scram:
		return std::format("{} (SCRAM-SHA-256)", p.username);
	case auth_method::ntlm:
		return std::format("{} (NTLM)", p.username);
	case auth_method::gssapi:
		return p.username.empty() ? std::string(sso_label) : std::format("{} ({})", p.username, sso_label);
	}
	return {};
}

}// namespace browser
