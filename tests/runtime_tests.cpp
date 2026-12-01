// The app's one I/O thread: every task runs there, concurrently.
#include "fan_out.hpp"
#include "request_slots.hpp"
#include "runtime.hpp"

#include <boost/capy/ex/run.hpp>
#include <boost/corosio/delay.hpp>

#include <catch2/catch_test_macros.hpp>

#include <algorithm>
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

TEST_CASE("request_slots lets n holders in at a time, the others in line")
{
	for (const std::size_t n : { std::size_t{ 1 }, std::size_t{ 2 } }) {
		const auto [peak, finished] = runtime().block_on([n]() -> task<std::pair<std::size_t, int>> {
			request_slots slots(n);
			std::size_t active = 0;
			std::size_t peak = 0;
			int finished = 0;
			const auto holder = [&]() -> task<int> {
				auto slot = co_await slots.take();
				if (!slot) {
					co_return -1;
				}
				peak = std::max(peak, ++active);
				(void)co_await boost::corosio::delay(std::chrono::milliseconds(20));
				--active;
				co_return ++finished;
			};
			[[maybe_unused]] auto [ec, a, b, c, d] =
			  co_await boost::capy::when_all(settle(holder()), settle(holder()), settle(holder()), settle(holder()));
			co_return std::pair{ peak, ec ? -1 : finished };
		});
		CHECK(peak == n);
		CHECK(finished == 4);
	}
}

TEST_CASE("a stopped wait for a slot gives up, the slot unharmed")
{
	const bool ok = runtime().block_on([]() -> task<bool> {
		request_slots slots(1);
		auto held = co_await slots.take();
		if (!held) {
			co_return false;
		}
		std::stop_source stop;
		stop.request_stop();
		auto waited = co_await boost::capy::run(stop.get_token())(slots.take());
		*held = request_slots::hold();// given back
		auto again = co_await slots.take();
		co_return !waited && again.has_value() && slots.free() == 0;
	});
	CHECK(ok);
}
