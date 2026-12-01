#include "runtime.hpp"

#include <chrono>
#include <cstdio>
#include <exception>
#include <boost/capy/detail/config.hpp>

#include <latch>
#include <system_error>

#ifdef _WIN32
#include <process.h>
#include <windows.h>
#else
#include <pthread.h>
#endif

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

namespace {

#if BOOST_CAPY_SYMMETRIC_TRANSFER_WORKAROUND
	// Reserved address space, committed only as the stack grows: room for a
	// few hundred thousand nested resumptions (see native_thread).
	constexpr std::size_t io_stack_reserve = std::size_t{ 256 } << 20;
#else
	// Real symmetric transfer: the platform's default stack.
	constexpr std::size_t io_stack_reserve = 0;
#endif

#ifdef _WIN32
	auto __stdcall thread_main(void *body) -> unsigned
	{
		(*static_cast<std::function<void()> *>(body))();
		return 0;
	}
#else
	auto thread_main(void *body) -> void *
	{
		(*static_cast<std::function<void()> *>(body))();
		return nullptr;
	}
#endif

}// namespace

void io_runtime::native_thread::start(std::function<void()> body, std::size_t stack_reserve)
{
	body_ = std::move(body);
#ifdef _WIN32
	const auto h = _beginthreadex(
	  nullptr, static_cast<unsigned>(stack_reserve), &thread_main, &body_, STACK_SIZE_PARAM_IS_A_RESERVATION, nullptr);
	if (h == 0) {
		throw std::system_error(errno, std::generic_category(), "starting the I/O thread");
	}
	handle_ = h;
#else
	pthread_attr_t attr;
	pthread_attr_init(&attr);
	if (stack_reserve != 0) {
		pthread_attr_setstacksize(&attr, stack_reserve);
	}
	pthread_t t{};
	const int err = pthread_create(&t, &attr, &thread_main, &body_);
	pthread_attr_destroy(&attr);
	if (err != 0) {
		throw std::system_error(err, std::generic_category(), "starting the I/O thread");
	}
	handle_ = (std::uintptr_t)t;// NOLINT: pthread_t (an integer or a pointer) kept opaque
#endif
	started_ = true;
}

void io_runtime::native_thread::join() noexcept
{
	if (!started_) {
		return;
	}
#ifdef _WIN32
	const auto h = reinterpret_cast<HANDLE>(handle_);// NOLINT: the _beginthreadex handle
	WaitForSingleObject(h, INFINITE);
	CloseHandle(h);
#else
	pthread_join((pthread_t)handle_, nullptr);// NOLINT: see start()
#endif
	started_ = false;
}

io_runtime::io_runtime()
{
	guard_.emplace(ioc_.get_executor());
	std::latch named(1);
	thread_.start(
	  [this, &named] {
		  id_ = std::this_thread::get_id();
		  named.count_down();
		  ioc_.run();
		  finished_ = true;
	  },
	  io_stack_reserve);
	named.wait();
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
