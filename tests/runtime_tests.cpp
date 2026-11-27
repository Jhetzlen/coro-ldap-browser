// The app's one I/O thread: every task runs there, concurrently.
#include "runtime.hpp"

#include <boost/corosio/delay.hpp>

#include <catch2/catch_test_macros.hpp>

#include <atomic>
#include <chrono>
#include <future>
#include <thread>
#include <vector>

using namespace browser;

TEST_CASE("tasks spawned from any thread run on the one I/O thread, at once")
{
	auto &rt = runtime();
	constexpr int count = 64;
	std::atomic<int> elsewhere{ 0 };
	std::atomic<int> left{ count };
	std::promise<void> all_done;
	const auto start = std::chrono::steady_clock::now();
	std::vector<std::jthread> posters;
	for (int i = 0; i < 4; ++i) {
		posters.emplace_back([&] {
			for (int k = 0; k < count / 4; ++k) {
				rt.spawn(
				  [&]() -> task<void> {
					  (void)co_await boost::corosio::delay(std::chrono::milliseconds(200));
					  if (std::this_thread::get_id() != rt.thread_id()) {
						  ++elsewhere;
					  }
				  },
				  {},
				  [&] {
					  if (--left == 0) {
						  all_done.set_value();
					  }
				  });
			}
		});
	}
	posters.clear();
	all_done.get_future().get();
	const auto took = std::chrono::steady_clock::now() - start;
	CHECK(elsewhere == 0);
	CHECK(rt.thread_id() != std::this_thread::get_id());
	// 64 waits of 200 ms overlap on the one thread.
	CHECK(took < std::chrono::seconds(3));
}

TEST_CASE("block_on returns the task's value, and a stop token cancels a wait")
{
	CHECK(runtime().block_on([]() -> task<int> { co_return 42; }) == 42);
	std::stop_source stop;
	std::promise<std::chrono::steady_clock::duration> waited;
	const auto start = std::chrono::steady_clock::now();
	runtime().spawn(
	  []() -> task<void> { (void)co_await boost::corosio::delay(std::chrono::seconds(30)); },
	  stop.get_token(),
	  [&] { waited.set_value(std::chrono::steady_clock::now() - start); });
	stop.request_stop();
	CHECK(waited.get_future().get() < std::chrono::seconds(5));
}
