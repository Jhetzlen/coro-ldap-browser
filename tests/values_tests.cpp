#include "values.hpp"

#include <catch2/catch_test_macros.hpp>

#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/x509.h>

#include <algorithm>
#include <chrono>
#include <ctime>
#include <memory>
#include <string>

using namespace browser;
namespace chrono = std::chrono;

namespace {

const chrono::sys_seconds monday = chrono::sys_days(chrono::year(2026) / 11 / 24) + chrono::hours(10);
const chrono::sys_seconds wednesday = monday + chrono::days(2);
// A fixed zone and locale, whatever the machine's.
const date_formatter paris("Europe/Paris", "fr_FR.UTF-8");
const std::string monday_paris = "24/11/2026 11:00:00";

auto bytes(std::initializer_list<unsigned> list) -> std::string
{
	std::string out;
	for (const unsigned b : list) {
		out.push_back(static_cast<char>(b));
	}
	return out;
}

// A self-signed P-256 certificate for "CN=Jürgen Müller,O=Exemple", valid
// from `monday` for 30 days; DER, or PEM.
auto certificate(bool pem) -> std::string
{
	std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)> key(
	  EVP_PKEY_Q_keygen(nullptr, nullptr, "EC", "P-256"), EVP_PKEY_free);
	std::unique_ptr<X509, decltype(&X509_free)> x(X509_new(), X509_free);
	REQUIRE(key);
	REQUIRE(x);
	X509_set_version(x.get(), 2);
	ASN1_INTEGER_set(X509_get_serialNumber(x.get()), 0x1234);
	const std::time_t from = monday.time_since_epoch().count();
	ASN1_TIME_set(X509_getm_notBefore(x.get()), from);
	ASN1_TIME_set(X509_getm_notAfter(x.get()), from + 30 * 86400);
	std::unique_ptr<X509_NAME, decltype(&X509_NAME_free)> owned(X509_NAME_new(), X509_NAME_free);
	X509_NAME *name = owned.get();
	const std::string o = "Exemple";
	const std::string cn = "Jürgen Müller";
	X509_NAME_add_entry_by_txt(
	  name, "O", MBSTRING_UTF8, reinterpret_cast<const unsigned char *>(o.data()), static_cast<int>(o.size()), -1, 0);
	X509_NAME_add_entry_by_txt(name,
	  "CN",
	  MBSTRING_UTF8,
	  reinterpret_cast<const unsigned char *>(cn.data()),
	  static_cast<int>(cn.size()),
	  -1,
	  0);
	X509_set_subject_name(x.get(), name);
	X509_set_issuer_name(x.get(), name);
	X509_set_pubkey(x.get(), key.get());
	REQUIRE(X509_sign(x.get(), key.get(), EVP_sha256()) > 0);
	if (pem) {
		std::unique_ptr<BIO, decltype(&BIO_free)> out(BIO_new(BIO_s_mem()), BIO_free);
		REQUIRE(PEM_write_bio_X509(out.get(), x.get()) == 1);
		char *data = nullptr;
		const long size = BIO_get_mem_data(out.get(), &data);
		return std::string(data, static_cast<std::size_t>(size));
	}
	unsigned char *der = nullptr;
	const int size = i2d_X509(x.get(), &der);
	REQUIRE(size > 0);
	std::string out(reinterpret_cast<const char *>(der), static_cast<std::size_t>(size));
	OPENSSL_free(der);
	return out;
}

}// namespace

TEST_CASE("value kinds come from the syntax, else from well-known names")
{
	CHECK(value_kind_of("member", "") == value_kind::dn);
	CHECK(value_kind_of("seeAlso", "1.3.6.1.4.1.1466.115.121.1.12") == value_kind::dn);
	CHECK(value_kind_of("uniqueMember", "1.3.6.1.4.1.1466.115.121.1.34") == value_kind::dn);
	CHECK(value_kind_of("description", "1.3.6.1.4.1.1466.115.121.1.15") == value_kind::plain);
	CHECK(value_kind_of("member", "1.3.6.1.4.1.1466.115.121.1.15") == value_kind::plain);
	CHECK(value_kind_of("modifyTimestamp", "") == value_kind::time);
	CHECK(value_kind_of("x-expires", "1.3.6.1.4.1.1466.115.121.1.24") == value_kind::time);
	CHECK(value_kind_of("userCertificate;binary", "") == value_kind::certificate);
	CHECK(value_kind_of("cACertificate", "1.3.6.1.4.1.1466.115.121.1.8") == value_kind::certificate);
	CHECK(value_kind_of("objectSid", "1.3.6.1.4.1.1466.115.121.1.40") == value_kind::sid);
	CHECK(value_kind_of("objectGUID", "") == value_kind::guid);
	CHECK(value_kind_of("pwdLastSet", "1.2.840.113556.1.4.906") == value_kind::filetime);
	CHECK(value_kind_of("maxPwdAge", "") == value_kind::interval);
	CHECK(value_kind_of("userAccountControl", "") == value_kind::account_control);
	CHECK(value_kind_of("groupType", "") == value_kind::group_type);
	CHECK(value_kind_of("cn", "") == value_kind::plain);
}

TEST_CASE("DN values link to the entry they name")
{
	const auto now = chrono::system_clock::now();
	CHECK(describe_value(value_kind::dn, "member", "cn=Jürgen Müller,ou=people,dc=example,dc=org", now).link
		  == "cn=Jürgen Müller,ou=people,dc=example,dc=org");
	CHECK(describe_value(value_kind::dn, "uniqueMember", "cn=x,dc=example,dc=org#'0101'B", now).link
		  == "cn=x,dc=example,dc=org");
	CHECK(describe_value(value_kind::dn, "member", "not a DN", now).link.empty());
	CHECK(describe_value(value_kind::dn, "member", "", now).link.empty());
}

TEST_CASE("GeneralizedTime parses with fractions and offsets")
{
	using ms = chrono::milliseconds;
	const auto at = [](std::string_view s) { return parse_generalized_time(s); };
	REQUIRE(at("20261124100000Z"));
	CHECK(*at("20261124100000Z") == monday);
	CHECK(*at("20261124100000.5Z") == monday + ms(500));
	CHECK(*at("20261124100000,25Z") == monday + ms(250));
	CHECK(*at("202611241000Z") == monday);
	CHECK(*at("2026112410Z") == monday);
	CHECK(*at("2026112410.5Z") == monday + chrono::minutes(30));
	CHECK(*at("20261124120000+0200") == monday);
	CHECK(*at("20261124083000-0130") == monday);
	CHECK(*at("20261124120000+02") == monday);
	CHECK_FALSE(at("20261324100000Z"));
	CHECK_FALSE(at("20260230100000Z"));
	CHECK_FALSE(at("2026112410"));
	CHECK_FALSE(at("20261124100000Zjunk"));
	CHECK_FALSE(at("20261124250000Z"));
	CHECK_FALSE(at("2026112410000.Z"));
	CHECK_FALSE(at(""));
}

TEST_CASE("times read relative and absolute")
{
	CHECK(relative_time(monday, monday + chrono::seconds(20)) == "just now");
	CHECK(relative_time(monday, monday + chrono::minutes(5)) == "5 minutes ago");
	CHECK(relative_time(monday, monday + chrono::hours(1)) == "1 hour ago");
	CHECK(relative_time(monday, wednesday) == "2 days ago");
	CHECK(relative_time(wednesday, monday) == "in 2 days");
	CHECK(relative_time(monday, monday + chrono::days(90)) == "3 months ago");
	CHECK(relative_time(monday + chrono::days(800), monday) == "in 2 years");
	CHECK(utc_text(monday) == "2026-11-24 10:00:00 UTC");
	const auto stamp = describe_value(value_kind::time, "modifyTimestamp", "20261124100000Z", wednesday, paris);
	CHECK(stamp.summary.starts_with("2 days ago · " + monday_paris + " "));
	CHECK(stamp.details.ends_with("\nUTC: 2026-11-24 10:00:00 UTC"));
	CHECK(describe_value(value_kind::time, "modifyTimestamp", "yesterday", wednesday).summary.empty());
}

TEST_CASE("Active Directory SIDs and GUIDs in their string forms")
{
	const auto sid = bytes({ 0x01,
	  0x05,
	  0x00,
	  0x00,
	  0x00,
	  0x00,
	  0x00,
	  0x05,
	  0x15,
	  0x00,
	  0x00,
	  0x00,
	  0xdc,
	  0xf4,
	  0xdc,
	  0x3b,
	  0x83,
	  0x3d,
	  0x2b,
	  0x46,
	  0x82,
	  0x8b,
	  0xa6,
	  0x28,
	  0x00,
	  0x02,
	  0x00,
	  0x00 });
	CHECK(sid_text(sid) == "S-1-5-21-1004336348-1177238915-682003330-512");
	CHECK(sid_text(sid.substr(0, 10)).empty());
	const auto guid =
	  bytes({ 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f });
	CHECK(guid_text(guid) == "03020100-0504-0706-0809-0a0b0c0d0e0f");
	CHECK(guid_text("short").empty());
	CHECK(
	  describe_value(value_kind::sid, "objectSid", sid, {}).summary == "S-1-5-21-1004336348-1177238915-682003330-512");
}

TEST_CASE("Active Directory FILETIMEs with their sentinels, and intervals")
{
	const auto now = chrono::system_clock::time_point(wednesday);
	CHECK(filetime_text("lastLogon", "134399880000000000", now, paris).starts_with("2 days ago · " + monday_paris));
	CHECK(filetime_text("pwdLastSet", "0", now) == "Must change at next logon");
	CHECK(filetime_text("accountExpires", "9223372036854775807", now) == "Never expires");
	CHECK(filetime_text("accountExpires", "0", now) == "Never expires");
	CHECK(filetime_text("lockoutTime", "0", now) == "Not locked");
	CHECK(filetime_text("lastLogon", "0", now) == "Never");
	CHECK(filetime_text("lastLogon", "soon", now).empty());
	CHECK(interval_text("-36288000000000") == "42 days");
	CHECK(interval_text("-18000000000") == "30 minutes");
	CHECK(interval_text("-54000000000") == "1 hour 30 minutes");
	CHECK(interval_text("-9223372036854775808") == "Forever");
	CHECK(interval_text("0") == "None");
	CHECK(interval_text("x").empty());
}

TEST_CASE("userAccountControl and groupType flags by name")
{
	CHECK(account_control_flags(514) == std::vector<std::string>{ "Normal account", "Disabled" });
	CHECK(account_control_flags(0x10200) == std::vector<std::string>{ "Normal account", "Password never expires" });
	CHECK(account_control_flags(0x4000'0000) == std::vector<std::string>{ "0x40000000" });
	CHECK(group_type_flags(0x8000'0002U) == std::vector<std::string>{ "Security", "Global" });
	CHECK(group_type_flags(0x8) == std::vector<std::string>{ "Distribution", "Universal" });
	CHECK(group_type_flags(0x8000'0005U) == std::vector<std::string>{ "Security", "Domain local", "Built-in" });
	const auto uac = describe_value(value_kind::account_control, "userAccountControl", "514", {});
	CHECK(uac.summary == "Normal account, Disabled");
	CHECK(uac.details == "0x00000202\nNormal account\nDisabled");
	CHECK(describe_value(value_kind::group_type, "groupType", "-2147483646", {}).summary == "Security, Global");
	CHECK(describe_value(value_kind::group_type, "groupType", "many", {}).summary.empty());
}

TEST_CASE("certificates decode with subject, issuer, validity and fingerprint")
{
	for (const bool pem : { false, true }) {
		const auto c = decode_certificate(certificate(pem));
		REQUIRE(c);
		CHECK(c->subject == "CN=Jürgen Müller,O=Exemple");
		CHECK(c->issuer == c->subject);
		CHECK(c->not_before == monday);
		CHECK(c->not_after == monday + chrono::days(30));
		CHECK(c->serial == "1234");
		CHECK(c->sha256.size() == 32 * 3 - 1);
		CHECK(c->key == "EC 256 bits");
	}
	const auto in = describe_value(value_kind::certificate, "userCertificate", certificate(false), wednesday, paris);
	CHECK(in.summary == "CN=Jürgen Müller,O=Exemple · expires in 28 days");
	CHECK(in.details.find("Valid from: " + monday_paris) != std::string::npos);
	CHECK(in.details.find("(2026-11-24 10:00:00 UTC)\n") != std::string::npos);
	CHECK(describe_value(value_kind::certificate, "userCertificate", certificate(false), wednesday + chrono::days(40))
		.summary.ends_with("expired 12 days ago"));
	CHECK_FALSE(decode_certificate("not a certificate"));
	CHECK_FALSE(decode_certificate(""));
}

TEST_CASE("the describer fills attribute rows from the raw values")
{
	ldap::entry e;
	e.dn = "cn=admins,ou=groups,dc=example,dc=org";
	e.attributes.emplace_back(ldap::attribute_description::unchecked("member"),
	  std::initializer_list<std::string_view>{ "cn=Zoë\\, the second,ou=people,dc=example,dc=org" });
	e.attributes.emplace_back(
	  ldap::attribute_description::unchecked("modifyTimestamp"), std::initializer_list<std::string_view>{ "20261124100000Z" });
	e.attributes.emplace_back(ldap::attribute_description::unchecked("cn"), std::initializer_list<std::string_view>{ "admins" });
	const auto rows =
	  attribute_rows(e, nullptr, value_describer(nullptr, chrono::system_clock::time_point(wednesday), paris));
	const auto row = [&rows](std::string_view name) { return *std::ranges::find(rows, name, &attribute_row::name); };
	CHECK(row("member").link == "cn=Zoë\\, the second,ou=people,dc=example,dc=org");
	CHECK(row("modifyTimestamp").summary.starts_with("2 days ago · " + monday_paris));
	CHECK(row("cn").summary.empty());
	CHECK(row("cn").link.empty());
}

TEST_CASE("dates follow the zone and locale given")
{
	CHECK(paris.time_of_day(monday) == "11:00:00");
	CHECK(paris.date_time(monday).starts_with(monday_paris + " "));
	const date_formatter tokyo("Asia/Tokyo", "en_US");
	CHECK(tokyo.time_of_day(monday).starts_with("7:00:00"));
	CHECK(tokyo.date_time(monday).starts_with("11/24/26"));
	CHECK(icu_locale_id("fr_FR.UTF-8@euro") == "fr_FR");
	CHECK(icu_locale_id("C") == "en_US_POSIX");
	CHECK(icu_locale_id("de_DE") == "de_DE");
}
