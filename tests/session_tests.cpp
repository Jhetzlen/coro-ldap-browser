// Against the slapd of tests/run_test_server.sh; skipped without it.
#include "blocking_session.hpp"
#include "dump.hpp"
#include "session.hpp"
#include "runtime.hpp"

#include <catch2/catch_test_macros.hpp>

#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>
#endif

#include <algorithm>
#include <chrono>
#include <cstdlib>
#include <future>
#include <sstream>
#include <string>

using namespace browser;

namespace {

auto env(const char *name) -> std::string
{
	const char *v = std::getenv(name);// NOLINT(concurrency-mt-unsafe): read-only
	return v != nullptr ? v : "";
}

// Anonymous on plain ldap://.
auto server() -> connect_params
{
	connect_params p{ .host = env("BROWSER_TEST_HOST"), .port = env("BROWSER_TEST_PORT") };
	if (p.host.empty()) {
		SKIP("BROWSER_TEST_HOST not set: run under tests/run_test_server.sh");
	}
	return p;
}

// Entries in the generated BROWSER_TEST_LARGE_DN container, 0 without it.
auto large_count() -> std::size_t
{
	const auto n = env("BROWSER_TEST_LARGE");
	return n.empty() ? 0 : static_cast<std::size_t>(std::stoul(n));
}

auto admin() -> connect_params
{
	auto p = server();
	p.auth = auth_method::simple;
	p.bind_dn = env("BROWSER_TEST_BIND_DN");
	p.password = env("BROWSER_TEST_PASSWORD");
	p.allow_cleartext_passwords = true;
	return p;
}

auto tls(transport t) -> connect_params
{
	auto p = server();
	p.security = t;
	if (t == transport::ldaps) {
		p.port = env("BROWSER_TEST_TLS_PORT");
	}
	p.ca_file = env("BROWSER_TEST_CA");
	return p;
}

auto has(const std::vector<tree_child> &children, std::string_view dn) -> const tree_child *
{
	const auto it = std::ranges::find(children, dn, &tree_child::dn);
	return it != children.end() ? &*it : nullptr;
}

// Accepts connections (in the kernel's backlog) and never answers.
class silent_server
{
  public:
	silent_server() : fd_(open_socket())
	{
		REQUIRE(fd_ != invalid);
		sockaddr_in a{};
		a.sin_family = AF_INET;
		a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
		socklen_t size = sizeof a;
		REQUIRE(::bind(fd_, reinterpret_cast<sockaddr *>(&a), size) == 0);
		REQUIRE(::listen(fd_, 4) == 0);
		REQUIRE(::getsockname(fd_, reinterpret_cast<sockaddr *>(&a), &size) == 0);
		port_ = ntohs(a.sin_port);
	}
	silent_server(const silent_server &) = delete;
	auto operator=(const silent_server &) -> silent_server & = delete;
	~silent_server() { close(); }

	[[nodiscard]] auto port() const noexcept -> int { return port_; }
	// Resets the connections waiting in the backlog.
	void close()
	{
		if (fd_ != invalid) {
#ifdef _WIN32
			::closesocket(fd_);
#else
			::close(fd_);
#endif
			fd_ = invalid;
		}
	}

  private:
#ifdef _WIN32
	using socket_t = SOCKET;
	using socklen_t = int;
	static constexpr socket_t invalid = INVALID_SOCKET;
	static auto open_socket() -> socket_t
	{
		WSADATA data;
		::WSAStartup(MAKEWORD(2, 2), &data);// reference-counted; balanced by process exit
		return ::socket(AF_INET, SOCK_STREAM, 0);
	}
#else
	using socket_t = int;
	static constexpr socket_t invalid = -1;
	static auto open_socket() -> socket_t { return ::socket(AF_INET, SOCK_STREAM, 0); }
#endif
	socket_t fd_;
	int port_ = 0;
};

}// namespace

TEST_CASE("session reads the naming contexts from the root DSE")
{
	auto s = blocking_session::open(server());
	REQUIRE(s);
	CHECK(s->roots() == std::vector<std::string>{ "dc=example,dc=org" });
}

TEST_CASE("session lists children with hasSubordinates")
{
	auto p = admin();
	p.base_dn = "dc=example,dc=org";
	auto s = blocking_session::open(p);
	REQUIRE(s);
	auto children = s->children("dc=example,dc=org");
	REQUIRE(children);
	CHECK(children->size() == (large_count() > 0 ? 4 : 3));
	CHECK(has(*children, "ou=groups,dc=example,dc=org")->kind == entry_kind::unit);
	const auto *people = has(*children, "ou=people,dc=example,dc=org");
	REQUIRE(people != nullptr);
	CHECK(people->has_children == true);
	const auto *equipe = has(*children, "ou=Équipe,dc=example,dc=org");
	REQUIRE(equipe != nullptr);
	CHECK(equipe->has_children == false);
}

TEST_CASE("session reads UTF-8 and binary values")
{
	auto s = blocking_session::open(admin());
	REQUIRE(s);
	auto e = s->read("cn=Jürgen Müller,ou=people,dc=example,dc=org");
	REQUIRE(e);
	REQUIRE(e->user.find("sn") != nullptr);
	CHECK(e->user.find("sn")->front() == "Müller");
	CHECK(e->user.find("description")->front() == "日本語のテキスト, Ελληνικά, emoji 🌍");
	CHECK(e->user.find("entryUUID") == nullptr);
	CHECK(e->operational.find("entryUUID") != nullptr);
	CHECK(display_name(e->user) == "Jürgen Müller");

	auto jdoe = s->read("uid=jdoe,ou=people,dc=example,dc=org");
	REQUIRE(jdoe);
	const auto rows = attribute_rows(jdoe->user, &jdoe->operational);
	CHECK(rows.front().group == section::identity);
	CHECK(rows.back().group == section::operational);
	CHECK(std::ranges::count(rows, std::string("mail"), &attribute_row::name) == 2);
	const auto photo = std::ranges::find(rows, std::string("jpegPhoto"), &attribute_row::name);
	REQUIRE(photo != rows.end());
	CHECK(photo->binary);
	CHECK(photo->value.starts_with("image/jpeg · "));

	auto big = s->read("cn=binary,ou=people,dc=example,dc=org");
	REQUIRE(big);
	CHECK(format_value("audio", big->user.find("audio")->front()).text == "binary · 300 bytes");
}

TEST_CASE("session searches with a UTF-8 filter")
{
	auto s = blocking_session::open(admin());
	REQUIRE(s);
	auto hits = s->search("dc=example,dc=org", ldap::search_scope::whole_subtree, "(sn=müller)");
	REQUIRE(hits);
	REQUIRE(hits->entries.size() == 1);
	CHECK(hits->entries.front().dn == "cn=Jürgen Müller,ou=people,dc=example,dc=org");
	CHECK(hits->entries.front().kind == entry_kind::person);
	auto quick = s->search("dc=example,dc=org",
	  ldap::search_scope::whole_subtree,
	  build_quick_filter("MÜLL", s->search_attributes(), match_mode::contains));
	REQUIRE(quick);
	CHECK(quick->entries.size() == 1);
	CHECK(hits->note.empty());

	auto all = s->search("ou=people,dc=example,dc=org", ldap::search_scope::single_level, "");
	REQUIRE(all);
	CHECK(all->entries.size() == 9);

	auto bad = s->search("dc=example,dc=org", ldap::search_scope::whole_subtree, "(sn=");
	REQUIRE_FALSE(bad);
	CHECK(explain(bad.error()).summary == "Not a valid search filter");
}

TEST_CASE("session errors read as one sentence")
{
	auto s = blocking_session::open(admin());
	REQUIRE(s);
	auto missing = s->read("cn=nobody,dc=example,dc=org");
	REQUIRE_FALSE(missing);
	const auto why = explain(missing.error());
	CHECK(why.summary == "No such entry (the closest existing one is dc=example,dc=org)");
	CHECK(why.details.find("[ldap.result:32]") != std::string::npos);

	auto p = admin();
	p.password = "wrong";
	auto refused = blocking_session::open(p);
	REQUIRE_FALSE(refused);
	CHECK(explain(refused.error()).summary == "Wrong user or password (the server does not say which)");

	silent_server closed;
	p = server();
	p.host = "127.0.0.1";
	p.port = std::to_string(closed.port());
	closed.close();
	auto nobody = blocking_session::open(p);
	REQUIRE_FALSE(nobody);
	CHECK(explain(nobody.error()).summary == "Connection refused: nothing listens at that address and port. LDAP uses 389, LDAPS 636");
}

TEST_CASE("session refuses a cleartext password unless allowed")
{
	auto p = admin();
	p.allow_cleartext_passwords = false;
	auto s = blocking_session::open(p);
	REQUIRE_FALSE(s);
	CHECK(s.error().code == ldap::client_errc::tls_required);
}

TEST_CASE("session binds over StartTLS and ldaps, verifying the certificate")
{
	for (const auto t : { transport::start_tls, transport::ldaps }) {
		auto p = tls(t);
		p.auth = auth_method::simple;
		p.bind_dn = env("BROWSER_TEST_BIND_DN");
		p.password = env("BROWSER_TEST_PASSWORD");
		REQUIRE(validate(p).ok());
		auto s = blocking_session::open(p);
		REQUIRE(s);
		CHECK(s->read("dc=example,dc=org"));
	}
	auto untrusted = tls(transport::ldaps);
	untrusted.ca_file.clear();
	auto refused = blocking_session::open(untrusted);
	REQUIRE_FALSE(refused);
	CHECK(explain(refused.error()).summary.starts_with("TLS failure"));
	untrusted.verify_certificate = false;
	CHECK(blocking_session::open(untrusted));
}

TEST_CASE("session binds with SASL EXTERNAL over TLS and ldapi")
{
	auto p = tls(transport::ldaps);
	p.auth = auth_method::external;
	p.cert_file = env("BROWSER_TEST_CLIENT_CERT");
	p.key_file = env("BROWSER_TEST_CLIENT_KEY");
	REQUIRE(validate(p).ok());
	CHECK(blocking_session::open(p));

	// The ldapi socket, when the tests run where it is (not from Windows
	// against a slapd in WSL).
	if (env("BROWSER_TEST_LDAPI").empty()) {
		return;
	}
	connect_params local{
		.security = transport::ldapi, .host = env("BROWSER_TEST_LDAPI"), .auth = auth_method::external
	};
	REQUIRE(validate(local).ok());
	auto s = blocking_session::open(local);
	REQUIRE(s);
	CHECK(s->roots() == std::vector<std::string>{ "dc=example,dc=org" });
}

TEST_CASE("session binds with SASL SCRAM-SHA-256")
{
	auto p = server();
	p.auth = auth_method::scram;
	p.username = env("BROWSER_TEST_SCRAM_USER");
	p.password = env("BROWSER_TEST_SCRAM_PASSWORD");
	REQUIRE(validate(p).ok());
	auto s = blocking_session::open(p);
	if (!s) {
		FAIL(explain(s.error()).details);
	}
	p.password = "wrong";
	auto refused = blocking_session::open(p);
	REQUIRE_FALSE(refused);
	CHECK(explain(refused.error()).summary == "Wrong user or password (the server does not say which)");
}

TEST_CASE("session signs in with a Kerberos ticket (SASL GSSAPI)")
{
	auto p = server();
	const auto principal = env("BROWSER_TEST_KRB5_PRINCIPAL");
	if (!gssapi_available() || principal.empty()) {
		SKIP("needs a GSSAPI build, and the KDC of run_test_server.sh");
	}
	p.auth = auth_method::gssapi;
	const auto signs_in = [](const connect_params &with) {
		REQUIRE(validate(with).ok());
		auto s = blocking_session::open(with);
		if (!s) {
			FAIL(explain(s.error()).details);
		}
		CHECK(s->read("uid=jdoe,ou=people,dc=example,dc=org"));
	};
	SECTION("the default ticket, sealed by Kerberos on plain ldap://") { signs_in(p); }
	SECTION("the principal named, over TLS with channel binding")
	{
		p.username = principal;
		p.security = transport::ldaps;
		p.port = env("BROWSER_TEST_TLS_PORT");
		p.ca_file = env("BROWSER_TEST_CA");
		signs_in(p);
	}
	SECTION("a principal without a ticket is refused, saying so")
	{
		p.username = "nobody@EXAMPLE.ORG";
		auto refused = blocking_session::open(p);
		REQUIRE_FALSE(refused);
		INFO(explain(refused.error()).details);
		CHECK(explain(refused.error()).summary.contains("Kerberos"));
	}
}

TEST_CASE("sessions on the one I/O thread progress independently")
{
	silent_server hanging;
	auto slow = server();
	slow.host = "127.0.0.1";
	slow.port = std::to_string(hanging.port());
	auto bad = admin();
	bad.password = "wrong";
	const auto good = admin();

	std::promise<bool> slow_done;
	std::promise<std::string> bad_done;
	std::promise<std::size_t> good_done;
	std::promise<bool> on_io_thread;
	runtime().spawn(
	  [slow]() -> task<bool> { co_return (co_await session::open(slow)).has_value(); },
	  {},
	  [&](bool opened) { slow_done.set_value(opened); });
	runtime().spawn(
	  [bad]() -> task<std::string> {
		  auto s = co_await session::open(bad);
		  co_return s ? std::string("bound") : explain(s.error()).summary;
	  },
	  {},
	  [&](std::string why) { bad_done.set_value(std::move(why)); });
	runtime().spawn(
	  [good, &on_io_thread]() -> task<std::size_t> {
		  auto s = co_await session::open(good);
		  if (!s) {
			  co_return 0;
		  }
		  auto all = co_await s->search("ou=people,dc=example,dc=org", ldap::search_scope::whole_subtree, "");
		  on_io_thread.set_value(runtime().on_io_thread());
		  co_return all ? all->entries.size() : 0;
	  },
	  {},
	  [&](std::size_t n) { good_done.set_value(n); });
	auto slow_result = slow_done.get_future();
	CHECK(good_done.get_future().get() == 10);
	CHECK(on_io_thread.get_future().get());
	CHECK(bad_done.get_future().get() == "Wrong user or password (the server does not say which)");
	CHECK(slow_result.wait_for(std::chrono::milliseconds(200)) == std::future_status::timeout);
	hanging.close();
	REQUIRE(slow_result.wait_for(std::chrono::seconds(10)) == std::future_status::ready);
	CHECK_FALSE(slow_result.get());
}

TEST_CASE("dump prints the tree with its attributes")
{
	std::ostringstream out;
	std::ostringstream err;
	const auto p = admin();
	REQUIRE(dump(p, out, err) == 0);
	const std::string text = out.str();
	CHECK(text.find("dc=example,dc=org\n") == 0);
	CHECK(text.find("\n  ou=Équipe\n") != std::string::npos);
	CHECK(text.find("\n    cn=Zoë, the second\n") != std::string::npos);
	CHECK(text.find("description: 日本語のテキスト") != std::string::npos);
	CHECK(text.find("audio:: binary · 300 bytes") != std::string::npos);
	CHECK(err.str().empty());
}

TEST_CASE("quick search finds a word in any searchable attribute")
{
	auto s = blocking_session::open(admin());
	REQUIRE(s);
	const auto &attrs = s->search_attributes();
	CHECK_FALSE(s->active_directory());
	CHECK(std::ranges::find(attrs, std::string("cn")) != attrs.end());
	CHECK(std::ranges::find(attrs, std::string("mail")) != attrs.end());
	CHECK(std::ranges::find(attrs, std::string("description")) != attrs.end());
	CHECK(std::ranges::find(attrs, std::string("userPassword")) == attrs.end());

	const auto dns = [](const search_hits &h) {
		std::vector<std::string> out;
		for (const auto &e : h.entries) {
			out.push_back(e.dn);
		}
		std::ranges::sort(out);
		return out;
	};
	auto michel =
	  s->quick_search("dc=example,dc=org", ldap::search_scope::whole_subtree, "michel", match_mode::contains);
	REQUIRE(michel);
	CHECK(dns(*michel)
		  == std::vector<std::string>{ "cn=Anne Martin,ou=people,dc=example,dc=org",
			"cn=Michel Dupont,ou=people,dc=example,dc=org",
			"cn=Paul Bernard,ou=people,dc=example,dc=org" });
	for (const auto &hit : michel->entries) {
		CHECK_FALSE(hit.matched.empty());
		CHECK(find_folded(hit.match, "michel"));
	}
	const auto paul = std::ranges::find(michel->entries, std::string("Paul Bernard"), &search_hit::title);
	REQUIRE(paul != michel->entries.end());
	CHECK(paul->matched == std::vector<std::string>{ "description" });
	CHECK(paul->match == "MICHEL");

	auto accented =
	  s->quick_search("dc=example,dc=org", ldap::search_scope::whole_subtree, "MICHÈLE", match_mode::contains);
	REQUIRE(accented);
	REQUIRE(accented->entries.size() == 1);
	CHECK(accented->entries.front().match == "Michèle");

	auto both =
	  s->quick_search("dc=example,dc=org", ldap::search_scope::whole_subtree, "michel  dupont", match_mode::contains);
	REQUIRE(both);
	CHECK(dns(*both) == std::vector<std::string>{ "cn=Michel Dupont,ou=people,dc=example,dc=org" });

	auto starts =
	  s->quick_search("dc=example,dc=org", ldap::search_scope::whole_subtree, "mich", match_mode::starts_with);
	REQUIRE(starts);
	CHECK(dns(*starts)
		  == std::vector<std::string>{
			"cn=Michel Dupont,ou=people,dc=example,dc=org", "cn=Michèle Legrand,ou=people,dc=example,dc=org" });

	auto under =
	  s->quick_search("ou=groups,dc=example,dc=org", ldap::search_scope::whole_subtree, "michel", match_mode::contains);
	REQUIRE(under);
	CHECK(under->entries.empty());

	auto raw =
	  s->quick_search("dc=example,dc=org", ldap::search_scope::whole_subtree, "(sn=Dupont)", match_mode::contains);
	REQUIRE(raw);
	CHECK(raw->entries.size() == 1);
}

TEST_CASE("quick search stops at the size limit with a note, not an error")
{
	auto s = blocking_session::open(admin());
	REQUIRE(s);
	auto limited =
	  s->quick_search("dc=example,dc=org", ldap::search_scope::whole_subtree, "michel", match_mode::contains, {}, 2);
	REQUIRE(limited);
	CHECK(limited->limited);
	CHECK(limited->entries.size() == 2);
	CHECK(limited->note == "Showing the first 2 results — refine your search");
}

TEST_CASE("quick search is abandoned once stopped")
{
	auto s = blocking_session::open(admin());
	REQUIRE(s);
	std::stop_source stop;
	stop.request_stop();
	auto stopped = s->quick_search(
	  "dc=example,dc=org", ldap::search_scope::whole_subtree, "michel", match_mode::contains, stop.get_token());
	REQUIRE_FALSE(stopped);
	CHECK(stopped.error().code == ldap::cond::canceled);
	CHECK(s->quick_search("dc=example,dc=org", ldap::search_scope::whole_subtree, "michel", match_mode::contains));
}

TEST_CASE("a limited result's note counts what the caller shows")
{
	const search_hits hits{ .note = "Showing the first 200 results — refine your search", .limited = true };
	CHECK(hits.note_for(12) == "Showing the first 12 results — refine your search");
	const search_hits partial{ .note = "2 search references not followed" };
	CHECK(partial.note_for(5) == "2 search references not followed");
}

TEST_CASE("a password is never read, only whether there is one")
{
	auto s = blocking_session::open(admin());
	REQUIRE(s);
	const std::string dn = "uid=jdoe,ou=people,dc=example,dc=org";
	const auto e = s->read(dn);
	REQUIRE(e);
	CHECK(e->has_password);
	CHECK(e->user.find("userPassword") == nullptr);
	CHECK(e->operational.find("userPassword") == nullptr);
	// Not even asked for: what is requested instead of "*" and "+" leaves it out.
	REQUIRE(s->schema());
	const auto asked = s->schema()->readable_names(false);
	CHECK(asked.size() > 50);
	CHECK(std::ranges::find(asked, "userPassword") == asked.end());
	// The rest is all there, by name as by "*" and "+".
	CHECK(e->user.find("mail") != nullptr);
	CHECK(e->user.find("jpegPhoto") != nullptr);
	CHECK(e->user.find("objectClass") != nullptr);
	CHECK(e->operational.find("entryUUID") != nullptr);
	const auto unit = s->read("ou=people,dc=example,dc=org");
	REQUIRE(unit);
	CHECK_FALSE(unit->has_password);

	const auto exported = s->entries("ou=people,dc=example,dc=org", ldap::search_scope::whole_subtree);
	REQUIRE(exported);
	CHECK(exported->size() > 5);
	for (const auto &x : *exported) {
		CHECK(x.find("userPassword") == nullptr);
	}
}

TEST_CASE("the server's sign-in mechanisms are read without signing in")
{
	auto p = admin();
	p.password = "wrong";// never sent
	const auto found = runtime().block_on([&] { return published_mechanisms(p); });
	REQUIRE(found);
	const auto s = blocking_session::open(admin());
	REQUIRE(s);
	// The same with StartTLS and LDAPS: read once encrypted.
	for (const auto t : { transport::start_tls, transport::ldaps }) {
		const auto encrypted = runtime().block_on([&] { return published_mechanisms(tls(t)); });
		REQUIRE(encrypted);
		CHECK(encrypted->empty() == found->empty());
	}
	if (!env("BROWSER_TEST_SCRAM_USER").empty()) {
		CHECK(auth_offered(auth_method::scram, *found));
		CHECK(std::ranges::contains(*found, "SCRAM-SHA-256"));
	}
	p.port = "1";
	CHECK_FALSE(runtime().block_on([&] { return published_mechanisms(p); }));
}
