// A thread running posted jobs one at a time, in order.
#pragma once

#include <condition_variable>
#include <deque>
#include <functional>
#include <mutex>
#include <thread>

namespace browser {

class worker
{
  public:
	worker();
	worker(const worker &) = delete;
	auto operator=(const worker &) -> worker & = delete;
	// Drops the jobs not started, waits for the running one.
	~worker();

	void post(std::function<void()> job);

  private:
	void run(const std::stop_token &stop);

	std::mutex mutex_;
	std::condition_variable_any ready_;
	std::deque<std::function<void()>> jobs_;
	std::jthread thread_;
};

}// namespace browser
