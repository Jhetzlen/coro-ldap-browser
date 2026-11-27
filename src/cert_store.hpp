// Certificates from outside PEM files: the platform's certificate stores
// (Windows; elsewhere none are listed) and PKCS#12 files (.pfx, .p12). The
// results go to coro-ldap as PEM text (tls_options ca_pem, cert_pem, key_pem).
// Store calls may block on the system: keep them off the UI thread.
#pragma once

#include <cstddef>
#include <expected>
#include <filesystem>
#include <string>
#include <string_view>
#include <vector>

namespace browser {

struct connect_params;

// A store of trust anchors the user can pick.
struct trust_store
{
	std::string name{};// the system store name, kept in profiles ("Root")
	std::string label{};// "Trusted Root Certification Authorities"
	std::size_t count = 0;// certificates in it
};

// A certificate of the user's personal store that has a private key.
struct client_certificate
{
	std::string thumbprint{};// SHA-1, upper-case hex: kept in profiles
	std::string subject{};// the subject's common name, else the whole name
	std::string issuer{};// the issuer's common name
	std::string expires{};// "2027-05-31"
	bool expired = false;
	bool exportable = false;// false: a smart card, TPM or non-exportable key
};

// A certificate (then its chain) and its unencrypted key, as PEM. The key
// is wiped when this is destroyed.
struct pem_credentials
{
	std::string cert{};
	std::string key{};
	pem_credentials() = default;
	pem_credentials(const pem_credentials &) = delete;
	auto operator=(const pem_credentials &) -> pem_credentials & = delete;
	pem_credentials(pem_credentials &&) noexcept = default;
	auto operator=(pem_credentials &&) noexcept -> pem_credentials & = default;
	~pem_credentials();
};

// The stores of trust anchors, the usual ones first; empty off Windows.
[[nodiscard]] auto trust_stores() -> std::vector<trust_store>;
// The certificates of store `name`, as PEM.
[[nodiscard]] auto trust_store_pem(std::string_view name) -> std::expected<std::string, std::string>;

// The personal certificates with a private key, by subject; empty off Windows.
[[nodiscard]] auto client_certificates() -> std::vector<client_certificate>;
// The certificate with this thumbprint and its key (exportable keys only).
[[nodiscard]] auto export_client_certificate(std::string_view thumbprint)
  -> std::expected<pem_credentials, std::string>;

// .pfx or .p12, by extension.
[[nodiscard]] auto is_pkcs12(const std::filesystem::path &file) -> bool;
// The certificate, chain and key of a PKCS#12 file.
[[nodiscard]] auto read_pkcs12(const std::filesystem::path &file, std::string_view password)
  -> std::expected<pem_credentials, std::string>;

}// namespace browser
