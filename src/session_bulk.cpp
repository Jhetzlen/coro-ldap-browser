// session's side of bulk edits: the entries (and the group) read before a
// plan, in one batched pass, and the plan's modify requests.
#include "session.hpp"

#include "text.hpp"

#include <utility>

namespace browser {

auto session::bulk_state(bulk_request request, std::vector<std::string> dns) -> task<ldap::result<bulk_context>>
{
	bulk_context out;
	out.accounts = accounts().value_or(account_kind::active_directory);
	std::unordered_map<std::string, ldap::error> failed;
	auto read = co_await read_entries(std::move(dns), bulk_read_attributes(request, active_directory()), &failed);
	if (!read) {
		co_return std::unexpected(std::move(read.error()));
	}
	out.entries = std::move(*read);
	for (const auto &[key, e] : failed) {
		out.unreadable.emplace(key, explain(e, active_directory()).summary);
	}
	if (request.op == bulk_op::add_to_group || request.op == bulk_op::remove_from_group) {
		// membership_state(): the group's classes and every member value, ranges completed.
		auto group = co_await membership_state({ std::string(text::trim(request.group)) }, {});
		if (!group) {
			co_return std::unexpected(std::move(group.error()));
		}
		if (!group->groups.empty()) {
			out.group = std::move(group->groups.front());
		}
	}
	co_return out;
}

auto session::apply_bulk(const bulk_plan &plan, std::stop_token stop, std::function<void(std::size_t)> progress)
  -> task<std::vector<bulk_outcome>>
{
	const auto batch = together("Bulk edit");
	co_return co_await send_bulk(
	  plan,
	  [this](const bulk_item &item) -> task<ldap::result<void>> {
		  co_return co_await modify(item.record.dn, modify_changes(item.record.modifications), item.guard);
	  },
	  std::move(stop),
	  std::move(progress),
	  bulk_window(plan.request));
}

}// namespace browser
