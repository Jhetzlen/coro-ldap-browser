#include "connect_params.hpp"
#include "profiles.hpp"
#include "secret_store.hpp"
#include "window_settings.hpp"

#include <catch2/catch_test_macros.hpp>

#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <string>

using namespace browser;

TEST_CASE("validate checks the fields of the chosen combination")
{
	connect_params p{ .host = "ldap.example.org" };
	CHECK(validate(p).ok());

	p.host = "ldap://ldap.example.org";
	CHECK_FALSE(validate(p).host.empty());
	p.host = "ldap.example.org";
	p.port = "70000";
	CHECK_FALSE(validate(p).port.empty());
	p.port = "";

	p.auth = auth_method::simple;
	p.bind_dn = "cn=admin,dc=example,dc=org";
	CHECK_FALSE(validate(p).password.empty());
	p.password = "pw";
	CHECK_FALSE(validate(p).password.empty());// cleartext on plain ldap://
	p.allow_cleartext_passwords = true;
	CHECK(validate(p).ok());
	p.allow_cleartext_passwords = false;
	p.security = transport::start_tls;
	CHECK(validate(p).ok());
	p.bind_dn = "not a dn";
	CHECK(validate(p).bind_dn == "Not a valid DN");
	p.bind_dn = "cn=jdoe@corp.example.com,broken";
	CHECK(validate(p).bind_dn == "Not a valid DN");
	for (const auto *name : { "jdoe@corp.example.com", "CORP\\jdoe" }) {// Active Directory login names
		p.bind_dn = name;
		CHECK(validate(p).bind_dn.contains("NTLM"));
	}

	p = { .security = transport::plain, .host = "h", .auth = auth_method::external };
	CHECK_FALSE(validate(p).auth.empty());
	p.security = transport::ldaps;
	CHECK_FALSE(validate(p).tls.empty());
	p.cert_file = "client.pem";
	p.key_file = "client.key";
	CHECK(validate(p).ok());
	p = { .security = transport::ldapi, .host = "/run/slapd/ldapi", .auth = auth_method::external };
	CHECK(validate(p).ok());
	p.host = "";
	CHECK_FALSE(validate(p).host.empty());

	p = { .host = "h", .auth = auth_method::scram };
	CHECK_FALSE(validate(p).username.empty());
	CHECK_FALSE(validate(p).password.empty());
}

TEST_CASE("server_url builds the URL from the transport")
{
	CHECK(server_url({ .host = "ldap.example.org" }) == "ldap://ldap.example.org");
	CHECK(server_url({ .security = transport::ldaps, .host = "::1", .port = "1636" }) == "ldaps://[::1]:1636");
	CHECK(server_url({ .security = transport::ldapi, .host = "/run/slapd/ldapi" }) == "ldapi://%2Frun%2Fslapd%2Fldapi");
	CHECK(server_url({ .host = "h", .port = "x" }).empty());
	CHECK(connection_title({ .host = "ldap.example.org" }, "") == "ldap.example.org");
	CHECK(connection_title({ .host = "h" }, "Prod") == "Prod");
}

TEST_CASE("profiles round-trip and never hold a password")
{
	const auto file = std::filesystem::current_path() / "profile_tests" / "profiles.conf";
	std::filesystem::remove_all(file.parent_path());
	const std::vector<profile> saved{
		{
		  .name = "Prüfung «prod»",
		  .params = { .security = transport::start_tls,
			.host = "ldap.example.org",
			.port = "3389",
			.auth = auth_method::simple,
			.bind_dn = "cn=Jürgen Müller,dc=example,dc=org",
			.password = "very-secret-password",
			.ca_file = "/etc/ssl/ca.pem",
			.base_dn = "dc=example,dc=org" },
		  .remember_password = true,
		},
		{
		  .name = "AD",
		  .params = { .security = transport::ldaps,
			.host = "dc1.corp.example.com",
			.auth = auth_method::ntlm,
			.username = "CORP\\jdoe",
			.channel_binding = ntlm_binding::none,
			.mechanisms = { "GSSAPI", "GSS-SPNEGO" } },
		},
		{
		  .name = "socket\nwith newline",
		  .params = { .security = transport::ldapi,
			.host = "/run/slapd/ldapi",
			.auth = auth_method::external,
			.verify_certificate = false },
		},
	};
	REQUIRE(save_profiles(file, saved));
	{
		// Closed before remove_all below: Windows does not delete an open file.
		std::ifstream in(file);
		const std::string text{ std::istreambuf_iterator<char>(in), {} };
		CHECK(text.find("very-secret-password") == std::string::npos);
		CHECK(text.find("\npassword=") == std::string::npos);
	}
#ifndef _WIN32
	// POSIX mode bits only: on Windows, std::filesystem maps ACLs to read-only or not.
	CHECK((std::filesystem::status(file).permissions() & std::filesystem::perms::others_read)
		  == std::filesystem::perms::none);
#endif

	const auto loaded = load_profiles(file);
	REQUIRE(loaded.size() == 3);
	CHECK(loaded[0].name == "Prüfung «prod»");
	CHECK(loaded[0].remember_password);
	CHECK(loaded[0].params.security == transport::start_tls);
	CHECK(loaded[0].params.port == "3389");
	CHECK(loaded[0].params.auth == auth_method::simple);
	CHECK(loaded[0].params.bind_dn == "cn=Jürgen Müller,dc=example,dc=org");
	CHECK(loaded[0].params.password.empty());
	CHECK(loaded[0].params.ca_file == "/etc/ssl/ca.pem");
	CHECK(loaded[0].params.channel_binding == ntlm_binding::automatic);
	CHECK(loaded[1].params.auth == auth_method::ntlm);
	CHECK(loaded[1].params.username == "CORP\\jdoe");
	CHECK(loaded[1].params.channel_binding == ntlm_binding::none);
	CHECK(loaded[0].params.mechanisms.empty());
	CHECK(loaded[1].params.mechanisms == std::vector<std::string>{ "GSSAPI", "GSS-SPNEGO" });
	CHECK(loaded[2].name == "socket\nwith newline");
	CHECK(loaded[2].params.security == transport::ldapi);
	CHECK(loaded[2].params.auth == auth_method::external);
	CHECK_FALSE(loaded[2].params.verify_certificate);
	CHECK(load_profiles(file.parent_path() / "missing.conf").empty());
	std::filesystem::remove_all(file.parent_path());
}

TEST_CASE("memory_secret_store keys passwords by URL and identity")
{
	memory_secret_store store;
	const connect_params p{ .host = "h", .auth = auth_method::simple, .bind_dn = "cn=a", .password = "pw" };
	const auto id = secret_for(p);
	CHECK(id.url == "ldap://h");
	CHECK(id.user == "cn=a");
	REQUIRE(store.store(id, "pw"));
	CHECK(store.load(id).value() == "pw");
	CHECK(store.load({ .url = "ldap://h", .user = "cn=b" }).value() == std::nullopt);
	REQUIRE(store.erase(id));
	CHECK(store.load(id).value() == std::nullopt);
}

TEST_CASE("the system secret store, opt-in")
{
	const char *opt_in = std::getenv("BROWSER_TEST_SECRET_SERVICE");// NOLINT(concurrency-mt-unsafe)
	if (opt_in == nullptr || std::string_view(opt_in) != "1") {
		SKIP("set BROWSER_TEST_SECRET_SERVICE=1 to write and erase one test item in the real store");
	}
	const auto store = make_system_secret_store();
	const secret_id id{ .url = "ldap://coro-ldap-browser.test", .user = "cn=Prüfung,dc=test" };
	REQUIRE(store->store(id, "pässwörd"));
	CHECK(store->load(id).value() == "pässwörd");
	REQUIRE(store->erase(id));
	CHECK(store->load(id).value() == std::nullopt);
}

TEST_CASE("a new connection never takes the name of another saved one")
{
	connect_params p;
	p.host = "ldap.example.org";
	p.auth = auth_method::simple;
	p.bind_dn = "cn=admin,dc=example,dc=org";
	std::vector<profile> saved{ { .name = "Corp", .params = p } };
	CHECK(free_name(saved, "Corp", p) == "Corp");// the same one again
	auto other = p;
	other.bind_dn = "cn=reader,dc=example,dc=org";
	CHECK(free_name(saved, "Corp", other) == "Corp (2)");
	saved.push_back({ .name = "Corp (2)", .params = other });
	other.host = "ldap2.example.org";
	CHECK(free_name(saved, "Corp", other) == "Corp (3)");
	CHECK(free_name(saved, "Lab", other) == "Lab");
}

TEST_CASE("a server's URL pasted as the host fills in the form")
{
	connect_params p{ .security = transport::ldaps };
	CHECK_FALSE(apply_url(p, "ldap.example.org"));
	CHECK_FALSE(apply_url(p, "https://ldap.example.org"));
	CHECK(p.host.empty());

	CHECK(apply_url(p, " ldap://dc1.example.com:3389/dc=example,dc=com "));
	CHECK(p.security == transport::plain);
	CHECK(p.host == "dc1.example.com");
	CHECK(p.port == "3389");
	CHECK(p.base_dn == "dc=example,dc=com");

	// No port, no base: the default port, the base kept.
	CHECK(apply_url(p, "ldaps://dc2.example.com"));
	CHECK(p.security == transport::ldaps);
	CHECK(p.port.empty());
	CHECK(p.base_dn == "dc=example,dc=com");

	p.security = transport::start_tls;
	CHECK(apply_url(p, "ldap://dc2.example.com"));
	CHECK(p.security == transport::start_tls);

	CHECK(apply_url(p, "ldapi://%2Frun%2Fslapd%2Fldapi"));
	CHECK(p.security == transport::ldapi);
	CHECK(p.host == "/run/slapd/ldapi");
}

TEST_CASE("the window's settings are kept in a file, unreasonable ones left out")
{
	const auto dir = std::filesystem::temp_directory_path() / "coro-ldap-browser-window-test";
	std::filesystem::remove_all(dir);
	const auto file = window_settings_path(dir / "profiles.conf");
	CHECK(file == dir / "window.conf");

	const auto none = load_window_settings(file);
	CHECK_FALSE(none.width);
	CHECK_FALSE(none.dark);

	CHECK(save_window_settings(
	  file, { .width = 1500, .height = 900, .tree_width = 420, .maximized = true, .dark = true }));
	const auto back = load_window_settings(file);
	CHECK(back.width == 1500);
	CHECK(back.height == 900);
	CHECK(back.tree_width == 420);
	CHECK(back.maximized);
	CHECK(back.dark == true);

	std::ofstream(file) << "width=12\nheight=many\ntree_width=99999\ntheme=pink\n";
	const auto odd = load_window_settings(file);
	CHECK_FALSE(odd.width);
	CHECK_FALSE(odd.height);
	CHECK_FALSE(odd.tree_width);
	CHECK_FALSE(odd.dark);
	std::filesystem::remove_all(dir);
}

TEST_CASE("the sign-in methods offered are those the server lists")
{
	for (const auto a : { auth_method::anonymous, auth_method::simple, auth_method::external, auth_method::scram,
		   auth_method::ntlm, auth_method::gssapi }) {
		CHECK(auth_offered(a, {}));// not known: all
	}
	const std::vector<std::string> ad{ "GSSAPI", "GSS-SPNEGO", "EXTERNAL", "DIGEST-MD5" };
	CHECK(auth_offered(auth_method::gssapi, ad));
	CHECK(auth_offered(auth_method::ntlm, ad));
	CHECK_FALSE(auth_offered(auth_method::scram, ad));
	const std::vector<std::string> openldap{ "SCRAM-SHA-1", "scram-sha-256" };
	CHECK(auth_offered(auth_method::scram, openldap));
	CHECK_FALSE(auth_offered(auth_method::ntlm, openldap));
	CHECK_FALSE(auth_offered(auth_method::gssapi, openldap));
	// No SASL mechanisms, or listed only once a certificate is shown.
	CHECK(auth_offered(auth_method::simple, openldap));
	CHECK(auth_offered(auth_method::anonymous, openldap));
	CHECK(auth_offered(auth_method::external, openldap));
}
