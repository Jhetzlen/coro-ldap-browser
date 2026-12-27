// What the connect form describes: transport, authentication, TLS files and
// base DN; turned into a URL and connection options, and validated.
#pragma once

#include "jhetz/ldap/connection_options.hpp"

#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace browser {

namespace ldap = jhetz::ldap;

enum class transport : std::uint8_t {
	plain,// ldap://
	start_tls,// ldap:// then StartTLS
	ldaps,
	ldapi,// Unix socket
};

enum class auth_method : std::uint8_t {
	anonymous,
	simple,// bind DN and password
	external,// SASL EXTERNAL: TLS client certificate, or ldapi peer credentials
	scram,// SASL SCRAM-SHA-256
	ntlm,// SASL GSS-SPNEGO with NTLMv2: user name and password (Active Directory)
	gssapi,// SASL GSSAPI, if coro-ldap was built with it; last, so the form can leave it out
};

// NTLM over TLS: MsvAvChannelBindings (sasl_ntlm_options::channel_binding).
enum class ntlm_binding : std::uint8_t {
	automatic,// tls-server-end-point, coro-ldap's default
	none,// no MsvAvChannelBindings, for diagnosing a DC that refuses them
};

struct connect_params
{
	transport security = transport::plain;
	// The host name, or for ldapi the socket path.
	std::string host{};
	// Empty: 389, or 636 for ldaps.
	std::string port{};
	auth_method auth = auth_method::anonymous;
	std::string bind_dn{};// simple
	std::string username{};// SCRAM user name, GSSAPI principal (empty: default)
	std::string authz_id{};// SASL; empty: the authenticated identity
	std::string password{};// simple, SCRAM
	ntlm_binding channel_binding = ntlm_binding::automatic;// NTLM over TLS
	bool allow_cleartext_passwords = false;
	bool verify_certificate = true;
	std::string ca_file{};// empty: the system store
	// Trust anchors from this certificate store instead (Windows: a system
	// store name such as "Root" or "TrustedPeople"); not with ca_file.
	std::string ca_store{};
	// Client certificate and key: PEM files, or a PKCS#12 file (.pfx, .p12:
	// cert_file alone, with cert_password), or a certificate of the user's
	// store by its SHA-1 thumbprint (Windows "Personal", exportable key).
	std::string cert_file{};
	std::string key_file{};
	std::string cert_password{};// PKCS#12 only; never saved
	std::string cert_store{};
	std::string base_dn{};// empty: the root DSE's namingContexts
	// The SASL mechanisms the server said it takes, when asked; empty: not known.
	std::vector<std::string> mechanisms{};
};

[[nodiscard]] constexpr auto uses_tls(transport t) noexcept -> bool
{
	return t == transport::start_tls || t == transport::ldaps;
}

[[nodiscard]] constexpr auto needs_password(auth_method a) noexcept -> bool
{
	return a == auth_method::simple || a == auth_method::scram || a == auth_method::ntlm;
}

// Whether to offer `a` given the server's supportedSASLMechanisms: all when
// they are not known. Anonymous and password sign-in are no SASL mechanisms,
// and EXTERNAL is often listed only once a client certificate is shown: these
// are always offered.
[[nodiscard]] auto auth_offered(auth_method a, const std::vector<std::string> &mechanisms) -> bool;

// "ldap://host:port", "ldaps://...", "ldapi://%2Fpath"; empty if the host or
// port is not valid.
[[nodiscard]] auto server_url(const connect_params &p) -> std::string;

// A server's URL pasted where the host goes ("ldaps://dc1.example.com:636/dc=example,dc=com"):
// its transport, host, port and base DN taken over; false, nothing changed, when `text` is none.
// ldap:// keeps StartTLS if it was chosen.
auto apply_url(connect_params &p, std::string_view text) -> bool;

[[nodiscard]] auto connection_options(const connect_params &p) -> ldap::connection_options;

// Inline messages for the connect form, one per field; all empty when it can
// be submitted.
struct form_errors
{
	std::string host{};
	std::string port{};
	std::string auth{};
	std::string bind_dn{};
	std::string username{};
	std::string password{};
	std::string tls{};
	std::string base_dn{};

	[[nodiscard]] auto ok() const noexcept -> bool
	{
		return host.empty() && port.empty() && auth.empty() && bind_dn.empty() && username.empty() && password.empty()
			   && tls.empty() && base_dn.empty();
	}
};

[[nodiscard]] auto validate(const connect_params &p) -> form_errors;

// `name` if given, else the host ("ldapi" for a socket).
[[nodiscard]] auto connection_title(const connect_params &p, std::string_view name) -> std::string;

// Whether coro-ldap was built with SASL GSSAPI.
[[nodiscard]] auto gssapi_available() noexcept -> bool;

// SASL GSSAPI: on Windows, SSPI's Kerberos with the Windows sign-in.
#ifdef _WIN32
constexpr std::string_view sso_label = "Windows";
#else
constexpr std::string_view sso_label = "Kerberos";
#endif

// Who the connection binds as, for the header and the sidebar.
[[nodiscard]] auto identity(const connect_params &p) -> std::string;

}// namespace browser
