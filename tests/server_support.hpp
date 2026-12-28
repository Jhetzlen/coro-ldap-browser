// What the tests against a server share: where it is, how to sign in, a place of their
// own to write in, and what a live feed reported. Each skips its test without the server.
#pragma once

#include "blocking_session.hpp"
#include "edit.hpp"
#include "live_feed.hpp"
#include "model.hpp"
#include "session.hpp"

#include <catch2/catch_test_macros.hpp>

#include <algorithm>
#include <chrono>
#include <condition_variable>
#include <cstddef>
#include <cstdlib>
#include <format>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace browser {

inline auto env(const char *name) -> std::string
{
	const char *v = std::getenv(name);// NOLINT(concurrency-mt-unsafe): read-only
	return v != nullptr ? v : "";
}

// The slapd of tests/run_test_server.sh, anonymously on plain ldap://.
inline auto server() -> connect_params
{
	connect_params p{ .host = env("BROWSER_TEST_HOST"), .port = env("BROWSER_TEST_PORT") };
	if (p.host.empty()) {
		SKIP("BROWSER_TEST_HOST not set: run under tests/run_test_server.sh");
	}
	return p;
}

inline auto as(std::string dn, std::string password) -> connect_params
{
	auto p = server();
	p.auth = auth_method::simple;
	p.bind_dn = std::move(dn);
	p.password = std::move(password);
	p.allow_cleartext_passwords = true;
	return p;
}

inline auto admin() -> connect_params { return as(env("BROWSER_TEST_BIND_DN"), env("BROWSER_TEST_PASSWORD")); }

// The domain's DN on an Active Directory or Samba AD domain controller.
inline auto ad_base() -> std::string
{
	if (env("BROWSER_TEST_AD_HOST").empty()) {
		SKIP("BROWSER_TEST_AD_HOST not set: no Active Directory to test against");
	}
	return env("BROWSER_TEST_AD_BASE");
}

// Signed in there with NTLM; the names of the variables with the user and the password.
inline auto ad_as(const char *user, const char *password) -> connect_params
{
	(void)ad_base();// skips the test without a server
	return {
		.host = env("BROWSER_TEST_AD_HOST"),
		.port = env("BROWSER_TEST_AD_PORT"),
		.auth = auth_method::ntlm,
		.username = env(user),
		.password = env(password),
	};
}

// tests/fake_ranged_ad.py.
inline auto fake_ad() -> blocking_session
{
	const connect_params p{ .host = env("BROWSER_TEST_RANGED_HOST"), .port = env("BROWSER_TEST_RANGED_PORT") };
	if (p.host.empty()) {
		SKIP("BROWSER_TEST_RANGED_HOST not set: run tests/fake_ranged_ad.py");
	}
	auto s = blocking_session::open(p);
	REQUIRE(s);
	return std::move(*s);
}

inline void remove_tree(blocking_session &s, const std::string &dn)
{
	if (auto all = s.subtree(dn)) {
		(void)s.remove(*all);
	}
}

// An empty OU, whatever an earlier run left there.
inline auto fresh_unit(blocking_session &s, std::string_view name, std::string_view parent = "dc=example,dc=org")
  -> std::string
{
	auto dn = child_dn("ou", name, parent);
	remove_tree(s, dn);
	REQUIRE(s.add(dn,
	  add_attributes(template_classes(entry_template::unit), { { .name = "ou", .values = { std::string(name) } } })));
	return dn;
}

inline auto add_person(blocking_session &s,
  std::string_view cn,
  std::string_view parent,
  const std::vector<std::string> &classes = template_classes(entry_template::person)) -> std::string
{
	auto dn = child_dn("cn", cn, parent);
	REQUIRE(s.add(dn,
	  add_attributes(
		classes, { { .name = "cn", .values = { std::string(cn) } }, { .name = "sn", .values = { "Test" } } })));
	return dn;
}

inline void set_mail(blocking_session &s, const std::string &dn, std::string_view mail)
{
	auto read = s.read(dn);
	REQUIRE(read);
	entry_edit e(read->user, s.schema());
	if (const auto *old = read->user.find("mail"); old != nullptr && !old->empty()) {
		REQUIRE(e.set_value("mail", 0, std::string(mail)).empty());
	} else {
		REQUIRE(e.add_value("mail", std::string(mail)).empty());
	}
	REQUIRE(s.modify(dn, e.changes(), std::nullopt));
}

// ou=<name>,dc=example,dc=org for one test, removed with everything below.
class sandbox
{
  public:
	sandbox(blocking_session &s, std::string_view name) : s_(s), dn_(fresh_unit(s, name)) {}
	sandbox(const sandbox &) = delete;
	auto operator=(const sandbox &) -> sandbox & = delete;
	~sandbox() { remove_tree(s_, dn_); }

	[[nodiscard]] auto dn() const -> const std::string & { return dn_; }
	auto person(std::string_view cn) -> std::string { return add_person(s_, cn, dn_); }

  private:
	blocking_session &s_;
	std::string dn_;
};

// What a live feed reported, for the test thread to wait on.
class collector
{
  public:
	explicit collector(std::chrono::seconds patience) : patience_(patience) {}

	auto sink() -> live_feed::sink
	{
		return {
			.events =
			  [this](std::vector<live_event> events) {
				  const std::scoped_lock lock(mutex_);
				  for (auto &e : events) {
					  events_.push_back(std::move(e));
				  }
				  changed_.notify_all();
			  },
			.status =
			  [this](feed_status s) {
				  const std::scoped_lock lock(mutex_);
				  states_.push_back(s.state);
				  last_ = std::move(s);
				  changed_.notify_all();
			  },
		};
	}

	auto wait_state(feed_state state) -> bool
	{
		std::unique_lock lock(mutex_);
		return changed_.wait_for(lock, patience_, [this, state] { return reached(state); });
	}

	// False as soon as the feed fails.
	auto wait_live() -> bool
	{
		std::unique_lock lock(mutex_);
		(void)changed_.wait_for(
		  lock, patience_, [this] { return reached(feed_state::live) || reached(feed_state::failed); });
		return reached(feed_state::live);
	}

	// The first `n` events, once there.
	auto wait_events(std::size_t n) -> std::vector<live_event>
	{
		std::unique_lock lock(mutex_);
		(void)changed_.wait_for(lock, patience_, [this, n] { return events_.size() >= n; });
		return events_;
	}

	// The first event of `kind` about `dn` after `from`, once there.
	auto wait_event(change_kind kind, std::string_view dn, std::size_t from = 0) -> std::optional<live_event>
	{
		std::unique_lock lock(mutex_);
		std::optional<live_event> found;
		(void)changed_.wait_for(lock, patience_, [&] {
			for (std::size_t i = from; i < events_.size(); ++i) {
				if (events_[i].kind == kind && same_dn(events_[i].dn, dn)) {
					found = events_[i];
					return true;
				}
			}
			return false;
		});
		return found;
	}

	// Every event so far, one per line, for a failure message.
	auto describe() -> std::string
	{
		const std::scoped_lock lock(mutex_);
		std::string out;
		for (const auto &e : events_) {
			out += std::format("{} {} (from {})\n", static_cast<int>(e.kind), e.dn, e.old_dn);
		}
		return out;
	}

	auto count() -> std::size_t
	{
		const std::scoped_lock lock(mutex_);
		return events_.size();
	}

	auto last() -> feed_status
	{
		const std::scoped_lock lock(mutex_);
		return last_;
	}

  private:
	// With the mutex held.
	[[nodiscard]] auto reached(feed_state state) const -> bool { return std::ranges::contains(states_, state); }

	std::chrono::seconds patience_;
	std::mutex mutex_;
	std::condition_variable changed_;
	std::vector<live_event> events_;
	std::vector<feed_state> states_;
	feed_status last_;
};

}// namespace browser
