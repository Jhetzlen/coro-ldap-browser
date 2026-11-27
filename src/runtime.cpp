#include "runtime.hpp"

#include <chrono>
#include <cstdio>
#include <exception>

namespace browser {

namespace detail {

	void unhandled(std::exception_ptr e) noexcept
	{
		try {
			std::rethrow_exception(std::move(e));
		} catch (const std::exception &x) {
			std::fprintf(stderr, "coro-ldap-browser: unhandled exception on the I/O thread: %s\n", x.what());
		} catch (...) {
			std::fprintf(stderr, "coro-ldap-browser: unhandled exception on the I/O thread\n");
		}
		std::terminate();
	}

}// namespace detail

io_runtime::io_runtime()
{
	guard_.emplace(ioc_.get_executor());
	thread_ = std::thread([this] {
		ioc_.run();
		finished_ = true;
	});
	id_ = thread_.get_id();
}

io_runtime::~io_runtime() { shutdown(); }

void io_runtime::shutdown() noexcept
{
	if (!thread_.joinable()) {
		return;
	}
	if (on_io_thread()) {
		std::fprintf(stderr, "coro-ldap-browser: the I/O runtime cannot be shut down from its own thread\n");
		std::terminate();
	}
	// Closing connections send their unbinds and TLS close_notify; an idle
	// pool's timers would keep run() going, hence the deadline.
	guard_.reset();
	const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(1);
	while (!finished_ && std::chrono::steady_clock::now() < deadline) {
		std::this_thread::sleep_for(std::chrono::milliseconds(10));
	}
	if (!finished_) {
		ioc_.stop();
	}
	thread_.join();
}

auto runtime() -> io_runtime &
{
	static io_runtime r;
	return r;
}

}// namespace browser
