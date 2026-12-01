// The one io_context and I/O thread every tab, live feed and connection of
// the app runs on: coro-ldap's async client, its coroutines resumed there.
// Results reach the UI thread through slint::invoke_from_event_loop (app).
#pragma once

#include <boost/capy/ex/run_async.hpp>
#include <boost/capy/ex/work_guard.hpp>
#include <boost/capy/task.hpp>
#include <boost/corosio/io_context.hpp>

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <exception>
#include <future>
#include <optional>
#include <stop_token>
#include <thread>
#include <type_traits>
#include <utility>

namespace browser {

template<class T> using task = boost::capy::task<T>;

namespace detail {
	template<class> struct task_value
	{
	};
	template<class T> struct task_value<boost::capy::task<T>>
	{
		using type = T;
	};
	template<class T> inline constexpr bool is_task = false;
	template<class T> inline constexpr bool is_task<boost::capy::task<T>> = true;

	// The T of the task<T> make(args...) returns.
	template<class F, class... Args> using made_value_t = task_value<std::invoke_result_t<F &, Args...>>::type;

	// Calls make() once running, on the executor the task was started on, so
	// that its frames are allocated there; `make` lives in this frame.
	template<class F> auto invoke_made(F make) -> task<made_value_t<F>>
	{
		if constexpr (std::is_void_v<made_value_t<F>>) {
			co_await make();
		} else {
			co_return co_await make();
		}
	}

	[[noreturn]] void unhandled(std::exception_ptr e) noexcept;
}// namespace detail

class io_runtime
{
  public:
	io_runtime();
	io_runtime(const io_runtime &) = delete;
	auto operator=(const io_runtime &) -> io_runtime & = delete;
	~io_runtime();

	[[nodiscard]] auto context() noexcept -> boost::corosio::io_context & { return ioc_; }
	[[nodiscard]] auto thread_id() const noexcept -> std::thread::id { return id_; }
	[[nodiscard]] auto on_io_thread() const noexcept -> bool { return std::this_thread::get_id() == id_; }

	// From any thread: calls make_task() on the I/O thread and runs its task
	// there, its operations stopped by `stop`; then done(value) on the I/O
	// thread. An exception out of the task terminates, as one out of a
	// worker thread's job did.
	template<class F, class Done> void spawn(F make_task, std::stop_token stop, Done done)
	{
		using T = detail::made_value_t<F>;
		if constexpr (std::is_void_v<T>) {
			boost::capy::run_async(ioc_.get_executor(),
			  std::move(stop),
			  [done = std::move(done)]() mutable { done(); },
			  [](std::exception_ptr e) { detail::unhandled(std::move(e)); })(detail::invoke_made(std::move(make_task)));
		} else {
			boost::capy::run_async(ioc_.get_executor(),
			  std::move(stop),
			  [done = std::move(done)](T v) mutable { done(std::move(v)); },
			  [](std::exception_ptr e) { detail::unhandled(std::move(e)); })(detail::invoke_made(std::move(make_task)));
		}
	}
	template<class F> void spawn(F make_task, std::stop_token stop = {})
	{
		using T = detail::made_value_t<F>;
		if constexpr (std::is_void_v<T>) {
			spawn(std::move(make_task), std::move(stop), [] {});
		} else {
			spawn(std::move(make_task), std::move(stop), [](T) {});
		}
	}

	// Runs make_task()'s task on the I/O thread and waits for its value: for
	// the tests and --dump, never from the I/O thread itself.
	template<class F> auto block_on(F make_task) -> detail::made_value_t<F>
	{
		using T = detail::made_value_t<F>;
		std::promise<T> done;
		auto value = done.get_future();
		if constexpr (std::is_void_v<T>) {
			boost::capy::run_async(
			  ioc_.get_executor(),
			  [&done] { done.set_value(); },
			  [&done](std::exception_ptr e) { done.set_exception(std::move(e)); })(
			  detail::invoke_made(std::move(make_task)));
		} else {
			boost::capy::run_async(
			  ioc_.get_executor(),
			  [&done](T v) { done.set_value(std::move(v)); },
			  [&done](std::exception_ptr e) { done.set_exception(std::move(e)); })(
			  detail::invoke_made(std::move(make_task)));
		}
		return value.get();
	}

	// Lets the work left finish (a second at most), then stops and joins the
	// thread. Idempotent; main() calls it once the app is gone, before the
	// libraries' own exit handlers (OpenSSL's) run.
	void shutdown() noexcept;

  private:
	// The I/O thread, with a large stack reserved (io_stack_reserve) where
	// capy's BOOST_CAPY_SYMMETRIC_TRANSFER_WORKAROUND is on (MSVC before
	// 19.50; MSVC on ARM64 / ARM64EC): there capy resumes an awaited task
	// that completes at once nested rather than by symmetric transfer, so a
	// loop over results already received (thousands of search entries in
	// one read) deepens the stack until it next waits. Elsewhere, the
	// platform's default stack.
	class native_thread
	{
	  public:
		void start(std::function<void()> body, std::size_t stack_reserve);
		void join() noexcept;
		[[nodiscard]] auto joinable() const noexcept -> bool { return started_; }

	  private:
		std::function<void()> body_{};
		std::uintptr_t handle_ = 0;
		bool started_ = false;
	};

	boost::corosio::io_context ioc_{};
	std::optional<boost::capy::work_guard<boost::corosio::io_context::executor_type>> guard_;
	std::atomic<bool> finished_{ false };
	native_thread thread_;
	std::thread::id id_;
};

// The app's runtime, started on first use.
[[nodiscard]] auto runtime() -> io_runtime &;

}// namespace browser
