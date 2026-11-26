#include "cert_store.hpp"

#include <openssl/bio.h>
#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/pkcs12.h>
#include <openssl/provider.h>
#include <openssl/x509.h>

#include <algorithm>
#include <cctype>
#include <format>
#include <fstream>
#include <iterator>
#include <memory>
#include <mutex>

#ifdef _WIN32
#include <windows.h>
// After <windows.h>.
#include <ncrypt.h>
#include <wincrypt.h>
#endif

namespace browser {

pem_credentials::~pem_credentials()
{
	if (!key.empty()) {
		OPENSSL_cleanse(key.data(), key.size());
	}
}

namespace {

	struct bio_free
	{
		void operator()(BIO *b) const noexcept { BIO_free_all(b); }
	};
	struct pkcs12_free
	{
		void operator()(PKCS12 *p) const noexcept { PKCS12_free(p); }
	};
	struct x509_free
	{
		void operator()(X509 *x) const noexcept { X509_free(x); }
	};
	struct pkey_free
	{
		void operator()(EVP_PKEY *k) const noexcept { EVP_PKEY_free(k); }
	};
	struct x509_stack_free
	{
		void operator()(STACK_OF(X509) * s) const noexcept { sk_X509_pop_free(s, X509_free); }
	};
	using bio_ptr = std::unique_ptr<BIO, bio_free>;

	// The oldest OpenSSL error, for a message.
	auto openssl_error() -> std::string
	{
		const unsigned long e = ERR_get_error();
		ERR_clear_error();
		if (e == 0) {
			return "unknown OpenSSL error";
		}
		char text[256]{};
		ERR_error_string_n(e, text, sizeof text);
		return text;
	}

	auto bio_text(BIO *b) -> std::string
	{
		char *data = nullptr;
		const long n = BIO_get_mem_data(b, &data);
		return n > 0 ? std::string(data, static_cast<std::size_t>(n)) : std::string();
	}

	// Older .pfx files (RC2, 40-bit) need OpenSSL's legacy provider, which
	// ships next to the executable (legacy.dll / legacy.so).
	void load_legacy_provider_once()
	{
		static std::once_flag once;
		std::call_once(once, [] {
#ifdef _WIN32
			wchar_t exe[MAX_PATH]{};
			if (GetModuleFileNameW(nullptr, exe, MAX_PATH) != 0) {
				const auto dir = std::filesystem::path(exe).parent_path().string();
				(void)OSSL_PROVIDER_set_default_search_path(nullptr, dir.c_str());
			}
#endif
			// Loading "legacy" by name disables the implicit default: load both.
			(void)OSSL_PROVIDER_load(nullptr, "legacy");
			(void)OSSL_PROVIDER_load(nullptr, "default");
			ERR_clear_error();
		});
	}

	auto parse_pkcs12(std::string_view der, std::string_view password) -> std::expected<pem_credentials, std::string>
	{
		const auto attempt = [&]() -> std::expected<pem_credentials, std::string> {
			const bio_ptr in(BIO_new_mem_buf(der.data(), static_cast<int>(der.size())));
			const std::unique_ptr<PKCS12, pkcs12_free> p12(in ? d2i_PKCS12_bio(in.get(), nullptr) : nullptr);
			if (!p12) {
				return std::unexpected("not a PKCS#12 file: " + openssl_error());
			}
			const std::string pass(password);
			EVP_PKEY *key = nullptr;
			X509 *cert = nullptr;
			STACK_OF(X509) *chain = nullptr;
			if (PKCS12_parse(p12.get(), pass.c_str(), &key, &cert, &chain) != 1) {
				return std::unexpected("cannot open it (wrong password?): " + openssl_error());
			}
			const std::unique_ptr<EVP_PKEY, pkey_free> key_owner(key);
			const std::unique_ptr<X509, x509_free> cert_owner(cert);
			const std::unique_ptr<STACK_OF(X509), x509_stack_free> chain_owner(chain);
			if (key == nullptr || cert == nullptr) {
				return std::unexpected("it holds no certificate with a private key");
			}
			const bio_ptr cert_out(BIO_new(BIO_s_mem()));
			const bio_ptr key_out(BIO_new(BIO_s_mem()));
			if (!cert_out || !key_out || PEM_write_bio_X509(cert_out.get(), cert) != 1
				|| PEM_write_bio_PrivateKey(key_out.get(), key, nullptr, nullptr, 0, nullptr, nullptr) != 1) {
				return std::unexpected(openssl_error());
			}
			for (int i = 0; chain != nullptr && i < sk_X509_num(chain); ++i) {
				(void)PEM_write_bio_X509(cert_out.get(), sk_X509_value(chain, i));
			}
			pem_credentials out;
			out.cert = bio_text(cert_out.get());
			out.key = bio_text(key_out.get());
			char *data = nullptr;
			const long n = BIO_get_mem_data(key_out.get(), &data);
			if (n > 0) {
				OPENSSL_cleanse(data, static_cast<std::size_t>(n));
			}
			return out;
		};
		auto first = attempt();
		if (first) {
			return first;
		}
		load_legacy_provider_once();
		auto second = attempt();
		return second ? std::move(second) : std::move(first);
	}

#ifdef _WIN32

	auto utf8(std::wstring_view text) -> std::string
	{
		if (text.empty()) {
			return {};
		}
		const int n =
		  WideCharToMultiByte(CP_UTF8, 0, text.data(), static_cast<int>(text.size()), nullptr, 0, nullptr, nullptr);
		std::string out(static_cast<std::size_t>(n), '\0');
		WideCharToMultiByte(CP_UTF8, 0, text.data(), static_cast<int>(text.size()), out.data(), n, nullptr, nullptr);
		return out;
	}

	auto wide(std::string_view text) -> std::wstring
	{
		if (text.empty()) {
			return {};
		}
		const int n = MultiByteToWideChar(CP_UTF8, 0, text.data(), static_cast<int>(text.size()), nullptr, 0);
		std::wstring out(static_cast<std::size_t>(n), L'\0');
		MultiByteToWideChar(CP_UTF8, 0, text.data(), static_cast<int>(text.size()), out.data(), n);
		return out;
	}

	auto last_error(const char *what) -> std::string
	{
		const DWORD e = GetLastError();
		wchar_t *text = nullptr;
		FormatMessageW(FORMAT_MESSAGE_ALLOCATE_BUFFER | FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS,
		  nullptr,
		  e,
		  0,
		  reinterpret_cast<wchar_t *>(&text),
		  0,
		  nullptr);
		std::string message = text != nullptr ? utf8(text) : std::string();
		LocalFree(text);
		while (!message.empty() && (message.back() == '\n' || message.back() == '\r' || message.back() == '.')) {
			message.pop_back();
		}
		return std::format("{}: {} (0x{:08X})", what, message, static_cast<unsigned>(e));
	}

	struct store_closer
	{
		void operator()(void *s) const noexcept { CertCloseStore(static_cast<HCERTSTORE>(s), 0); }
	};
	using store_ptr = std::unique_ptr<void, store_closer>;

	struct cert_freer
	{
		void operator()(const CERT_CONTEXT *c) const noexcept { CertFreeCertificateContext(c); }
	};
	using cert_ptr = std::unique_ptr<const CERT_CONTEXT, cert_freer>;

	// A system store of the current user, read only (Root and CA include the
	// machine's).
	auto open_user_store(std::string_view name) -> store_ptr
	{
		const std::wstring w = wide(name);
		return store_ptr(CertOpenStore(CERT_STORE_PROV_SYSTEM_W,
		  0,
		  0,
		  CERT_SYSTEM_STORE_CURRENT_USER | CERT_STORE_READONLY_FLAG | CERT_STORE_OPEN_EXISTING_FLAG,
		  w.c_str()));
	}

	auto count_certificates(HCERTSTORE store) -> std::size_t
	{
		std::size_t n = 0;
		for (const CERT_CONTEXT *c = CertEnumCertificatesInStore(store, nullptr); c != nullptr;
		  c = CertEnumCertificatesInStore(store, c)) {
			++n;
		}
		return n;
	}

	auto pem_of(const CERT_CONTEXT *c) -> std::string
	{
		DWORD n = 0;
		const DWORD flags = CRYPT_STRING_BASE64HEADER;
		if (CryptBinaryToStringA(c->pbCertEncoded, c->cbCertEncoded, flags, nullptr, &n) == FALSE) {
			return {};
		}
		std::string out(n, '\0');
		if (CryptBinaryToStringA(c->pbCertEncoded, c->cbCertEncoded, flags, out.data(), &n) == FALSE) {
			return {};
		}
		out.resize(n);
		return out;
	}

	auto name_of(const CERT_CONTEXT *c, DWORD flags) -> std::string
	{
		wchar_t text[512]{};
		const DWORD n = CertGetNameStringW(c, CERT_NAME_SIMPLE_DISPLAY_TYPE, flags, nullptr, text, 512);
		return n > 1 ? utf8(std::wstring_view(text, n - 1)) : std::string();
	}

	auto thumbprint_of(const CERT_CONTEXT *c) -> std::string
	{
		BYTE hash[20]{};
		DWORD n = sizeof hash;
		if (CertGetCertificateContextProperty(c, CERT_SHA1_HASH_PROP_ID, hash, &n) == FALSE) {
			return {};
		}
		std::string out;
		for (DWORD i = 0; i < n; ++i) {
			out += std::format("{:02X}", hash[i]);
		}
		return out;
	}

	auto has_private_key(const CERT_CONTEXT *c) -> bool
	{
		DWORD n = 0;
		return CertGetCertificateContextProperty(c, CERT_KEY_PROV_INFO_PROP_ID, nullptr, &n) != FALSE && n > 0;
	}

	// Whether Windows lets the key out; asks nothing of the user.
	auto key_exportable(const CERT_CONTEXT *c) -> bool
	{
		HCRYPTPROV_OR_NCRYPT_KEY_HANDLE key = 0;
		DWORD spec = 0;
		BOOL free_key = FALSE;
		if (CryptAcquireCertificatePrivateKey(
			  c, CRYPT_ACQUIRE_SILENT_FLAG | CRYPT_ACQUIRE_PREFER_NCRYPT_KEY_FLAG, nullptr, &key, &spec, &free_key)
			== FALSE) {
			return false;
		}
		bool exportable = false;
		if (spec == CERT_NCRYPT_KEY_SPEC) {
			DWORD policy = 0;
			DWORD n = 0;
			if (NCryptGetProperty(
				  key, NCRYPT_EXPORT_POLICY_PROPERTY, reinterpret_cast<PBYTE>(&policy), sizeof policy, &n, 0)
				== ERROR_SUCCESS) {
				exportable = (policy & (NCRYPT_ALLOW_EXPORT_FLAG | NCRYPT_ALLOW_PLAINTEXT_EXPORT_FLAG)) != 0;
			}
			if (free_key != FALSE) {
				NCryptFreeObject(key);
			}
		} else {
			HCRYPTKEY user_key = 0;
			if (CryptGetUserKey(key, spec, &user_key) != FALSE) {
				DWORD permissions = 0;
				DWORD n = sizeof permissions;
				if (CryptGetKeyParam(user_key, KP_PERMISSIONS, reinterpret_cast<BYTE *>(&permissions), &n, 0)
					!= FALSE) {
					exportable = (permissions & CRYPT_EXPORT) != 0;
				}
				CryptDestroyKey(user_key);
			}
			if (free_key != FALSE) {
				CryptReleaseContext(key, 0);
			}
		}
		return exportable;
	}

	auto date_of(const FILETIME &t) -> std::string
	{
		SYSTEMTIME s{};
		FileTimeToSystemTime(&t, &s);
		return std::format("{:04}-{:02}-{:02}", s.wYear, s.wMonth, s.wDay);
	}

	struct known_store
	{
		const char *name;
		const char *label;
	};
	// The stores that hold trust anchors, in the order offered.
	constexpr known_store known_stores[] = {
		{ "Root", "Trusted Root Certification Authorities" },
		{ "CA", "Intermediate Certification Authorities" },
		{ "TrustedPeople", "Trusted People" },
		{ "AuthRoot", "Third-Party Root Certification Authorities" },
		{ "TrustedPublisher", "Trusted Publishers" },
	};
	// Stores that are not trust anchors: never offered.
	constexpr const char *not_anchors[] = { "My",
		"Disallowed",
		"Request",
		"UserDS",
		"SmartCardRoot",
		"ClientAuthIssuer",
		"Remote Desktop",
		"REQUEST",
		"ACRS",
		"TrustedDevices",
		"Windows Live ID Token Issuer",
		"FlightRoot",
		"eSIM Certification Authorities",
		"Local NonRemovable Certificates",
		"TestSignRoot",
		"Homegroup Machine Certificates",
		"PasspointTrustedRoots",
		"AAD Token Issuer" };

	auto CALLBACK collect_store(const void *name, DWORD, PCERT_SYSTEM_STORE_INFO, void *, void *arg) -> BOOL
	{
		static_cast<std::vector<std::string> *>(arg)->push_back(utf8(static_cast<const wchar_t *>(name)));
		return TRUE;
	}

#endif

}// namespace

auto is_pkcs12(const std::filesystem::path &file) -> bool
{
	auto ext = file.extension().string();
	std::ranges::transform(ext, ext.begin(), [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
	return ext == ".pfx" || ext == ".p12";
}

auto read_pkcs12(const std::filesystem::path &file, std::string_view password)
  -> std::expected<pem_credentials, std::string>
{
	std::ifstream in(file, std::ios::binary);
	if (!in) {
		return std::unexpected(std::format("Cannot read {}", file.string()));
	}
	const std::string der{ std::istreambuf_iterator<char>(in), {} };
	auto out = parse_pkcs12(der, password);
	if (!out) {
		return std::unexpected(std::format("{}: {}", file.filename().string(), out.error()));
	}
	return out;
}

#ifdef _WIN32

auto trust_stores() -> std::vector<trust_store>
{
	std::vector<std::string> names;
	CertEnumSystemStore(CERT_SYSTEM_STORE_CURRENT_USER, nullptr, &names, collect_store);
	std::vector<trust_store> out;
	for (const auto &k : known_stores) {
		if (const auto s = open_user_store(k.name)) {
			out.push_back({ .name = k.name, .label = k.label, .count = count_certificates(s.get()) });
		}
	}
	// Custom stores (a company's own), after the usual ones.
	std::ranges::sort(names);
	for (const auto &name : names) {
		const bool known = std::ranges::any_of(known_stores, [&](const known_store &k) { return name == k.name; })
						   || std::ranges::any_of(not_anchors, [&](const char *n) { return name == n; });
		if (known) {
			continue;
		}
		if (const auto s = open_user_store(name)) {
			const auto count = count_certificates(s.get());
			if (count > 0) {
				out.push_back({ .name = name, .label = name, .count = count });
			}
		}
	}
	return out;
}

auto trust_store_pem(std::string_view name) -> std::expected<std::string, std::string>
{
	const auto store = open_user_store(name);
	if (!store) {
		return std::unexpected(last_error(std::format("Certificate store \"{}\"", name).c_str()));
	}
	std::string pem;
	for (const CERT_CONTEXT *c = CertEnumCertificatesInStore(store.get(), nullptr); c != nullptr;
	  c = CertEnumCertificatesInStore(store.get(), c)) {
		pem += pem_of(c);
	}
	if (pem.empty()) {
		return std::unexpected(std::format("Certificate store \"{}\" holds no certificate", name));
	}
	return pem;
}

auto client_certificates() -> std::vector<client_certificate>
{
	std::vector<client_certificate> out;
	const auto store = open_user_store("My");
	if (!store) {
		return out;
	}
	FILETIME now{};
	GetSystemTimeAsFileTime(&now);
	for (const CERT_CONTEXT *c = CertEnumCertificatesInStore(store.get(), nullptr); c != nullptr;
	  c = CertEnumCertificatesInStore(store.get(), c)) {
		if (!has_private_key(c)) {
			continue;
		}
		out.push_back({
		  .thumbprint = thumbprint_of(c),
		  .subject = name_of(c, 0),
		  .issuer = name_of(c, CERT_NAME_ISSUER_FLAG),
		  .expires = date_of(c->pCertInfo->NotAfter),
		  .expired = CompareFileTime(&c->pCertInfo->NotAfter, &now) < 0,
		  .exportable = key_exportable(c),
		});
	}
	std::ranges::sort(out, {}, &client_certificate::subject);
	return out;
}

auto export_client_certificate(std::string_view thumbprint) -> std::expected<pem_credentials, std::string>
{
	const auto store = open_user_store("My");
	if (!store) {
		return std::unexpected(last_error("The personal certificate store"));
	}
	BYTE hash[20]{};
	if (thumbprint.size() != 40) {
		return std::unexpected("Not a certificate thumbprint");
	}
	for (std::size_t i = 0; i < 20; ++i) {
		hash[i] = static_cast<BYTE>(std::stoi(std::string(thumbprint.substr(2 * i, 2)), nullptr, 16));
	}
	CRYPT_HASH_BLOB blob{ .cbData = 20, .pbData = hash };
	const cert_ptr cert(CertFindCertificateInStore(
	  store.get(), X509_ASN_ENCODING | PKCS_7_ASN_ENCODING, 0, CERT_FIND_SHA1_HASH, &blob, nullptr));
	if (!cert) {
		return std::unexpected("The certificate is no longer in your personal store");
	}
	if (!key_exportable(cert.get())) {
		return std::unexpected(
		  "Windows does not let this certificate's private key out (smart card, TPM or non-exportable key)");
	}
	// A memory store with the certificate (its key reference comes along)
	// and its chain, exported to an AES-256 PKCS#12 that never leaves memory.
	const store_ptr temp(CertOpenStore(CERT_STORE_PROV_MEMORY, 0, 0, CERT_STORE_CREATE_NEW_FLAG, nullptr));
	if (!temp || CertAddCertificateContextToStore(temp.get(), cert.get(), CERT_STORE_ADD_ALWAYS, nullptr) == FALSE) {
		return std::unexpected(last_error("Copying the certificate"));
	}
	CERT_CHAIN_PARA chain_para{ .cbSize = sizeof(CERT_CHAIN_PARA) };
	const CERT_CHAIN_CONTEXT *chain = nullptr;
	if (CertGetCertificateChain(nullptr, cert.get(), nullptr, nullptr, &chain_para, 0, nullptr, &chain) != FALSE) {
		if (chain->cChain > 0) {
			const CERT_SIMPLE_CHAIN *simple = chain->rgpChain[0];
			for (DWORD i = 1; i < simple->cElement; ++i) {
				const CERT_CONTEXT *issuer = simple->rgpElement[i]->pCertContext;
				// The root is the server's to know; intermediates help it.
				if (i + 1 < simple->cElement) {
					(void)CertAddEncodedCertificateToStore(temp.get(),
					  X509_ASN_ENCODING,
					  issuer->pbCertEncoded,
					  issuer->cbCertEncoded,
					  CERT_STORE_ADD_ALWAYS,
					  nullptr);
				}
			}
		}
		CertFreeCertificateChain(chain);
	}
	const wchar_t *password = L"coro-ldap-browser";// the blob never leaves this function
	PKCS12_PBES2_EXPORT_PARAMS pbes2{
		.dwSize = sizeof(PKCS12_PBES2_EXPORT_PARAMS),
		.hNcryptDescriptor = nullptr,
		.pwszPbes2Alg = const_cast<LPWSTR>(PKCS12_PBES2_ALG_AES256_SHA256),
	};
	const DWORD flags = EXPORT_PRIVATE_KEYS | REPORT_NOT_ABLE_TO_EXPORT_PRIVATE_KEY | PKCS12_EXPORT_PBES2_PARAMS;
	CRYPT_DATA_BLOB pfx{};
	if (PFXExportCertStoreEx(temp.get(), &pfx, password, &pbes2, flags) == FALSE) {
		return std::unexpected(last_error("Exporting the certificate"));
	}
	std::string der(pfx.cbData, '\0');
	pfx.pbData = reinterpret_cast<BYTE *>(der.data());
	if (PFXExportCertStoreEx(temp.get(), &pfx, password, &pbes2, flags) == FALSE) {
		OPENSSL_cleanse(der.data(), der.size());
		return std::unexpected(last_error("Exporting the certificate"));
	}
	der.resize(pfx.cbData);
	auto out = parse_pkcs12(der, "coro-ldap-browser");
	OPENSSL_cleanse(der.data(), der.size());
	if (!out) {
		return std::unexpected("Reading the exported certificate: " + out.error());
	}
	return out;
}

#else

auto trust_stores() -> std::vector<trust_store> { return {}; }

auto trust_store_pem(std::string_view name) -> std::expected<std::string, std::string>
{
	return std::unexpected(std::format("No certificate store \"{}\" on this system", name));
}

auto client_certificates() -> std::vector<client_certificate> { return {}; }

auto export_client_certificate(std::string_view) -> std::expected<pem_credentials, std::string>
{
	return std::unexpected("No personal certificate store on this system");
}

#endif

}// namespace browser
