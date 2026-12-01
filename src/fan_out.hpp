// Many requests at once on the session's one connection: coro-ldap
// multiplexes them by message ID, capy's when_all waits for them together.
#pragma once

#include "runtime.hpp"

#include "jhetz/ldap/error.hpp"

#include <boost/capy/when_all.hpp>

#include <algorithm>
#include <cstddef>
#include <system_error>
#include <utility>
#include <vector>

namespace browser {

namespace ldap = jhetz::ldap;

// Requests a fan_out keeps in flight. Below Active Directory's
// MaxResultSetsPerConn (10 by default) for the paged ones too.
inline constexpr std::size_t request_window = 8;

namespace detail {
	// One request whose LDAP failure is a value, so that when_all does not
	// stop its siblings: fan_out picks the error to report.
	template<class T, class F, class In>
	auto settled(F &f, const In &item) -> task<boost::capy::results<ldap::result<T>>>
	{
		co_return boost::capy::results<ldap::result<T>>{ std::error_code(), co_await f(item) };
	}
}// namespace detail

// `t` for capy's variadic when_all: its value, failure included, as the
// payload of an error-free capy::results, so that siblings run to the end.
//   auto [ec, a, b] = co_await boost::capy::when_all(settle(x()), settle(y()));
template<class T> auto settle(task<T> t) -> task<boost::capy::results<T>>
{
	co_return boost::capy::results<T>{ std::error_code(), co_await std::move(t) };
}

// f(item) -> task<ldap::result<T>> for every item, `window` of them in flight
// at a time. The values in item order, or the first failure in item order.
template<class T, class In, class F>
auto fan_out(std::vector<In> items, F f, std::size_t window = request_window) -> task<ldap::result<std::vector<T>>>
{
	std::vector<T> out;
	out.reserve(items.size());
	window = std::max<std::size_t>(window, 1);
	for (std::size_t i = 0; i < items.size(); i += window) {
		const std::size_t end = std::min(items.size(), i + window);
		std::vector<task<boost::capy::results<ldap::result<T>>>> batch;
		batch.reserve(end - i);
		for (std::size_t k = i; k < end; ++k) {
			batch.push_back(detail::settled<T>(f, items[k]));
		}
		auto [ec, values] = co_await boost::capy::when_all(std::move(batch));
		if (ec) {
			co_return ldap::fail(ec, "a request was stopped");
		}
		for (auto &v : values) {
			if (!v) {
				co_return std::unexpected(std::move(v.error()));
			}
			out.push_back(std::move(*v));
		}
	}
	co_return out;
}

}// namespace browser
