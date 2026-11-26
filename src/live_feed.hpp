// The live feed: its own connection, on a thread of its own, running a
// syncrepl refreshAndPersist search, or DirSync polls woken by change
// notifications on Active Directory, reconnecting with backoff until stopped.
#pragma once

#include "connect_params.hpp"
#include "live.hpp"

#include "jhetz/ldap/sync.hpp"

#include <condition_variable>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <mutex>
#include <stop_token>
#include <string>
#include <thread>
#include <vector>

namespace browser {

struct live_query
{
	std::string base{};
	ldap::search_scope scope = ldap::search_scope::whole_subtree;
	std::string filter{};// empty: (objectClass=*)

	friend auto operator==(const live_query &, const live_query &) -> bool = default;
};

enum class feed_state : std::uint8_t { connecting, loading, live, waiting, failed, stopped };

struct feed_status
{
	feed_state state = feed_state::connecting;
	std::string message{};
	std::string details{};
	std::string mode{};// "syncrepl" or "DirSync" once known
	std::size_t entries = 0;
};

// What a feed continues from: the cookie and the cached entries. Touched
// only by the feed's thread while it runs.
struct feed_resume
{
	live_query query{};
	sync_tracker sync{};
	dirsync_tracker dirsync{};
};

// The feed's connect timeout, so that stopping never waits long.
inline constexpr std::chrono::seconds feed_connect_timeout{ 10 };

class live_feed
{
  public:
	// Called on the feed's thread; `status` with feed_state::stopped last.
	struct sink
	{
		std::function<void(std::vector<live_event>)> events{};
		std::function<void(feed_status)> status{};
	};

	// Starts at once.
	live_feed(connect_params p, std::shared_ptr<feed_resume> resume, sink out);
	live_feed(const live_feed &) = delete;
	auto operator=(const live_feed &) -> live_feed & = delete;
	// Stops and joins.
	~live_feed() = default;

	// Closes the connection and wakes the thread; does not wait.
	void stop() { thread_.request_stop(); }

  private:
	enum class outcome : std::uint8_t { stopped, retry, again, failed };

	void run(const std::stop_token &stop);
	[[nodiscard]] auto watch(ldap::sync::connection &c, const std::stop_token &stop, int &attempt) -> outcome;
	[[nodiscard]] auto syncrepl(ldap::sync::connection &c, const std::stop_token &stop, int &attempt) -> outcome;
	[[nodiscard]] auto dirsync(ldap::sync::connection &c, const std::stop_token &stop, int &attempt) -> outcome;
	[[nodiscard]] auto failed(const ldap::error &e, const std::stop_token &stop) -> outcome;
	void report(feed_status s);
	void emit(std::vector<live_event> events);
	// False when stopped first.
	auto wait(const std::stop_token &stop, std::chrono::seconds delay) -> bool;
	void close_current();

	connect_params params_;
	std::shared_ptr<feed_resume> resume_;
	sink out_;
	std::string mode_{};
	ldap::error last_error_{};

	std::mutex mutex_;
	std::condition_variable_any wake_;
	ldap::sync::connection current_{};// a handle for stop() to close
	// Last: joined first.
	std::jthread thread_;
};

}// namespace browser
