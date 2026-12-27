#include "cert_store.hpp"
#include "connect_params.hpp"
#include "profiles.hpp"

#include <catch2/catch_test_macros.hpp>

#include <openssl/evp.h>
#include <openssl/pkcs12.h>
#include <openssl/x509.h>

#include <filesystem>
#include <fstream>
#include <memory>
#include <string>

using namespace browser;

namespace {

// A self-signed EC certificate and its key in a PKCS#12 file with `password`.
void write_pkcs12(const std::filesystem::path &file, const char *password)
{
	const std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)> key(EVP_EC_gen("P-256"), EVP_PKEY_free);
	REQUIRE(key);
	const std::unique_ptr<X509, decltype(&X509_free)> cert(X509_new(), X509_free);
	REQUIRE(cert);
	ASN1_INTEGER_set(X509_get_serialNumber(cert.get()), 1);
	X509_gmtime_adj(X509_getm_notBefore(cert.get()), 0);
	X509_gmtime_adj(X509_getm_notAfter(cert.get()), 3600);
	// Its own name object: OpenSSL 4 gives the certificate's as const.
	const std::unique_ptr<X509_NAME, decltype(&X509_NAME_free)> name(X509_NAME_new(), X509_NAME_free);
	X509_NAME_add_entry_by_txt(
	  name.get(), "CN", MBSTRING_UTF8, reinterpret_cast<const unsigned char *>("Prüfung"), -1, -1, 0);
	X509_set_subject_name(cert.get(), name.get());
	X509_set_issuer_name(cert.get(), name.get());
	X509_set_pubkey(cert.get(), key.get());
	REQUIRE(X509_sign(cert.get(), key.get(), EVP_sha256()) > 0);
	const std::unique_ptr<PKCS12, decltype(&PKCS12_free)> p12(
	  PKCS12_create(password, "test", key.get(), cert.get(), nullptr, 0, 0, 0, 0, 0), PKCS12_free);
	REQUIRE(p12);
	unsigned char *der = nullptr;
	const int n = i2d_PKCS12(p12.get(), &der);
	REQUIRE(n > 0);
	std::ofstream(file, std::ios::binary).write(reinterpret_cast<const char *>(der), n);
	OPENSSL_free(der);
}

}// namespace

TEST_CASE("PKCS#12 files open with their password, as PEM")
{
	const auto dir = std::filesystem::current_path() / "cert_tests";
	std::filesystem::create_directories(dir);
	const auto file = dir / "client.p12";
	write_pkcs12(file, "s3cret");

	CHECK(is_pkcs12(file));
	CHECK(is_pkcs12(dir / "CLIENT.PFX"));
	CHECK_FALSE(is_pkcs12(dir / "client.pem"));

	const auto good = read_pkcs12(file, "s3cret");
	REQUIRE(good);
	CHECK(good->cert.starts_with("-----BEGIN CERTIFICATE-----"));
	CHECK(good->key.starts_with("-----BEGIN PRIVATE KEY-----"));

	const auto wrong = read_pkcs12(file, "nope");
	REQUIRE_FALSE(wrong);
	CHECK(wrong.error().find("client.p12") != std::string::npos);
	CHECK(wrong.error().find("wrong password") != std::string::npos);

	CHECK_FALSE(read_pkcs12(dir / "missing.p12", "s3cret"));
	std::filesystem::remove_all(dir);
}

TEST_CASE("certificate stores and PKCS#12 files in profiles and validation")
{
	connect_params p{
		.security = transport::ldaps,
		.host = "ldap.example.org",
		.auth = auth_method::external,
		.ca_store = "Root",
		.cert_store = "C1C88D978DE7E7201E0EC70DBFA29D5E2DE99760",
	};
	CHECK(validate(p).ok());

	// A PKCS#12 file stands alone: no key file.
	p.cert_store.clear();
	p.cert_file = "jdoe.pfx";
	p.cert_password = "s3cret";
	CHECK(validate(p).ok());
	// A PEM certificate still needs its key.
	p.cert_file = "jdoe.pem";
	CHECK_FALSE(validate(p).tls.empty());
	p.cert_file.clear();
	CHECK_FALSE(validate(p).tls.empty());// EXTERNAL over TLS without a certificate

	p.auth = auth_method::anonymous;
	p.ca_file = "ca.pem";
	CHECK(validate(p).tls == "Trust a certificate store or a CA file, not both");

	const auto file = std::filesystem::current_path() / "cert_tests_profiles" / "profiles.conf";
	std::filesystem::remove_all(file.parent_path());
	profile saved{ .name = "Corp", .params = p };
	saved.params.ca_file.clear();
	saved.params.cert_file = "jdoe.pfx";
	saved.params.cert_password = "s3cret";
	saved.params.cert_store = "C1C88D978DE7E7201E0EC70DBFA29D5E2DE99760";
	// What app::save_profile writes: never the PKCS#12 password.
	saved.params.cert_password.clear();
	REQUIRE(save_profiles(file, { saved }));
	const auto loaded = load_profiles(file);
	REQUIRE(loaded.size() == 1);
	CHECK(loaded[0].params.ca_store == "Root");
	CHECK(loaded[0].params.cert_store == "C1C88D978DE7E7201E0EC70DBFA29D5E2DE99760");
	CHECK(loaded[0].params.cert_file == "jdoe.pfx");
	CHECK(loaded[0].params.cert_password.empty());
	{
		std::ifstream in(file);
		const std::string text{ std::istreambuf_iterator<char>(in), {} };
		CHECK(text.find("s3cret") == std::string::npos);
	}
	std::filesystem::remove_all(file.parent_path());
}
