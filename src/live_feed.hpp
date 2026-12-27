// The live feed: its own connection, a coroutine on the app's I/O thread
// (runtime.hpp), running a syncrepl refreshAndPersist search, or DirSync
// polls woken by change notifications on Active Directory, reconnecting with
// backoff until stopped.
#pragma once

#include "connect_params.hpp"
#include "live.hpp"

#include <chrono>
#include <condition_variable>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <mutex>
#include <stop_token>
#include <string>
#include <vector>

namespace browser {

struct live_query
{
	std::string base{};
	ldap::search_scope scope = ldap::search_scope::whole_subtree;
	std::string filter{};// empty: (objectClass=*)
	std::vector<std::string> attributes{};// what to read: every attribute but the passwords; none: "*"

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
// only by the feed, on the I/O thread, while it runs.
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
	// Called on the I/O thread; `status` with feed_state::stopped last.
	struct sink
	{
		std::function<void(std::vector<live_event>)> events{};
		std::function<void(feed_status)> status{};
	};

	// Starts at once.
	live_feed(connect_params p, std::shared_ptr<feed_resume> resume, sink out);
	live_feed(const live_feed &) = delete;
	auto operator=(const live_feed &) -> live_feed & = delete;
	// Stops, then waits for the feed's last status unless detached; not on
	// the I/O thread then.
	~live_feed();

	// Cancels the feed's operations and its wait; does not wait.
	void stop() noexcept;
	// The destructor no longer waits: the feed ends on its own, its sink
	// called until then.
	void detach() noexcept { detached_ = true; }

  private:
	struct core;
	std::shared_ptr<core> core_;
	bool detached_ = false;
};

}// namespace browser
