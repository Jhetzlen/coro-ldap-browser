// At most n coroutines at a time in a section, the others waiting in line:
// the session's paged searches (session.hpp). Coroutines of the one I/O
// thread only; capy's async_event wakes the waiters, which then take a
// free slot in turn.
#pragma once

#include "runtime.hpp"

#include "jhetz/ldap/error.hpp"

#include <boost/capy/ex/async_event.hpp>

#include <cstddef>
#include <utility>

namespace browser {

namespace ldap = jhetz::ldap;

class request_slots
{
  public:
	explicit request_slots(std::size_t n) noexcept : free_(n) {}
	request_slots(const request_slots &) = delete;
	auto operator=(const request_slots &) -> request_slots & = delete;

	// A slot taken: given back when destroyed.
	class hold
	{
	  public:
		hold() noexcept = default;
		explicit hold(request_slots *s) noexcept : s_(s) {}
		hold(hold &&o) noexcept : s_(std::exchange(o.s_, nullptr)) {}
		auto operator=(hold &&o) noexcept -> hold &
		{
			if (this != &o) {
				release();
				s_ = std::exchange(o.s_, nullptr);
			}
			return *this;
		}
		hold(const hold &) = delete;
		auto operator=(const hold &) -> hold & = delete;
		~hold() { release(); }

	  private:
		void release() noexcept
		{
			if (auto *s = std::exchange(s_, nullptr)) {
				++s->free_;
				s->freed_.set();
			}
		}
		request_slots *s_ = nullptr;
	};

	// A slot, once one is free; canceled when the awaiting task is stopped
	// while it waits.
	[[nodiscard]] auto take() -> task<ldap::result<hold>>
	{
		while (free_ == 0) {
			freed_.clear();
			auto [ec] = co_await freed_.wait();
			if (ec) {
				co_return ldap::fail(ec, "waiting for the connection's paged search");
			}
		}
		--free_;
		co_return hold(this);
	}

	[[nodiscard]] auto free() const noexcept -> std::size_t { return free_; }

  private:
	std::size_t free_;
	boost::capy::async_event freed_{};
};

}// namespace browser
