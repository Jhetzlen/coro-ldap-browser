// Bulk edits of search results: one change (set or clear an attribute, add
// to or remove from a group, enable or disable Active Directory accounts)
// planned for every entry chosen from what was read of it, a preview of
// each entry's before and after, the plan as LDIF, and the writes sent in
// order with each entry's outcome. The membership changes are
// membership.hpp's, the account ones ad_account.hpp's. No I/O but the
// sending loop, which takes the request to make as a function.
#pragma once

#include "ad_account.hpp"
#include "fan_out.hpp"
#include "ldif.hpp"
#include "membership.hpp"
#include "runtime.hpp"

#include "jhetz/ldap/entry.hpp"
#include "jhetz/ldap/error.hpp"
#include "jhetz/ldap/message.hpp"

#include <cstddef>
#include <cstdint>
#include <functional>
#include <optional>
#include <span>
#include <stop_token>
#include <string>
#include <string_view>
#include <unordered_map>
#include <utility>
#include <vector>

namespace browser {

enum class bulk_op : std::uint8_t {
	set_attribute,// replace its values with `values`
	clear_attribute,// delete it
	add_to_group,
	remove_from_group,
	enable,// AD userAccountControl: ACCOUNTDISABLE cleared
	disable,// ... set
};

// What to do to every entry chosen.
struct bulk_request
{
	bulk_op op = bulk_op::set_attribute;
	std::string attribute{};// set, clear
	std::vector<std::string> values{};// set
	std::string group{};// add to, remove from: the group's DN
};

// Why the request cannot be planned (no attribute, no value, no group...); empty when it can.
[[nodiscard]] auto bulk_input_error(const bulk_request &r) -> std::string;
// The attributes plan_bulk() needs of each entry chosen (not of the group).
[[nodiscard]] auto bulk_read_attributes(const bulk_request &r, bool active_directory) -> std::vector<std::string>;
// The request's verb for buttons and headlines: "Set title", "Disable"...
[[nodiscard]] auto bulk_action_label(const bulk_request &r) -> std::string;

// An entry chosen: its DN and the title the results show.
struct bulk_target
{
	std::string dn{};
	std::string title{};
};

// What the entries were read as (session::bulk_state()).
struct bulk_context
{
	std::unordered_map<std::string, ldap::entry> entries{};// by dn_key()
	std::unordered_map<std::string, std::string> unreadable{};// by dn_key(): why the server would not say
	std::optional<group_state> group{};// add to, remove from
	account_kind accounts = account_kind::active_directory;// enable, disable
	// Whether the entry is the connection's own identity (ad_account.hpp's
	// bound_to()): never disabled in bulk. None: no entry is.
	std::function<bool(std::string_view dn, const ldap::entry &e)> is_self{};
};

enum class bulk_status : std::uint8_t {
	change,// a modify will be sent
	unchanged,// already so: nothing to send
	blocked,// cannot be done: not sent
};

// One entry's line of the plan.
struct bulk_item
{
	std::string dn{};
	std::string title{};
	bulk_status status = bulk_status::change;
	std::string before{};// as read
	std::string after{};// once changed
	std::string note{};// unchanged, blocked: why
	// The modify to send (change): of the entry itself, or of the group for
	// a membership; its assertion (attribute, value as read), if any.
	ldif_record record{};
	std::optional<std::pair<std::string, std::string>> guard{};
};

struct bulk_plan
{
	bulk_request request{};
	std::string group_title{};// add to, remove from: the group as read
	std::vector<bulk_item> items{};// the targets' order
	std::vector<std::string> warnings{};// said before applying (the last member of a groupOfNames...)

	[[nodiscard]] auto changes() const -> std::size_t;
	[[nodiscard]] auto count(bulk_status s) const -> std::size_t;
};

// Each target's item, from what was read of it.
[[nodiscard]] auto
  plan_bulk(const bulk_request &request, std::span<const bulk_target> targets, const bulk_context &read) -> bulk_plan;

// "Disable 200 accounts", "Set title on 3 entries", "Add 5 entries to Admins";
// "Nothing to change" when no item is a change.
[[nodiscard]] auto bulk_headline(const bulk_plan &plan) -> std::string;

// The changes as LDIF change records (version: 1), in order, each after a
// comment with the entry's before and after; unchanged and blocked entries
// as comments alone. The assertions are not in it (LDIF has no place for them).
[[nodiscard]] auto bulk_ldif(const bulk_plan &plan) -> std::string;

// A modify's changes, as session::apply() sends an LDIF record's.
[[nodiscard]] auto modify_changes(std::span<const ldif_modification> modifications) -> std::vector<ldap::modify_change>;

enum class bulk_result : std::uint8_t {
	not_sent,// cancelled before it was sent (or the connection went first)
	done,
	failed,
	unchanged,// planned as unchanged: nothing sent
	blocked,// planned as blocked: nothing sent
};

struct bulk_outcome
{
	bulk_result result = bulk_result::not_sent;
	std::optional<ldap::error> error{};
};

// Requests a bulk edit keeps in flight: one at a time on a group (each
// modify is of the same entry), request_window otherwise.
[[nodiscard]] auto bulk_window(const bulk_request &r) -> std::size_t;

// Sends each change of `plan`, send(item) -> task<ldap::result<void>>,
// `window` at a time; the outcomes in the plan's order. Once `stop` is
// requested no further request is sent (not_sent); those sent are let
// finish, never abandoned. `progress` gets the count of requests answered.
template<class Send>
auto send_bulk(const bulk_plan &plan,
  Send send,
  std::stop_token stop = {},
  std::function<void(std::size_t)> progress = {},
  std::size_t window = request_window) -> task<std::vector<bulk_outcome>>;

// A line of the preview or the result: kind 0 change (made), 1 note
// (unchanged), 2 not sent, 3 failed or blocked.
struct bulk_line
{
	std::string title{};
	std::string dn{};
	int kind = 0;
	std::string text{};
};

[[nodiscard]] auto preview_lines(const bulk_plan &plan) -> std::vector<bulk_line>;

struct bulk_summary
{
	std::string headline{};
	std::vector<bulk_line> lines{};// the plan's order
	std::size_t done = 0;
	std::size_t failed = 0;
	std::size_t not_sent = 0;
	std::size_t unchanged = 0;// planned so, or found so (already a member...)
	std::size_t blocked = 0;
};

// What came of each entry, in friendly words: on a membership,
// attributeOrValueExists (add) and noSuchAttribute (remove) are notes; an
// account's errors in explain_account_error()'s words; `explain_error`
// words any other.
[[nodiscard]] auto summarize_bulk(const bulk_plan &plan,
  std::span<const bulk_outcome> outcomes,
  std::string (*explain_error)(const ldap::error &)) -> bulk_summary;

// ---- implementation of the template

template<class Send>
auto send_bulk(const bulk_plan &plan,
  Send send,
  std::stop_token stop,
  std::function<void(std::size_t)> progress,
  std::size_t window) -> task<std::vector<bulk_outcome>>
{
	std::vector<bulk_outcome> out(plan.items.size());
	std::vector<std::size_t> order;
	for (std::size_t i = 0; i < plan.items.size(); ++i) {
		switch (plan.items[i].status) {
		case bulk_status::change:
			order.push_back(i);// not_sent until it is
			break;
		case bulk_status::unchanged:
			out[i].result = bulk_result::unchanged;
			break;
		case bulk_status::blocked:
			out[i].result = bulk_result::blocked;
			break;
		}
	}
	std::size_t answered = 0;
	// Each request's failure kept as its outcome: fan_out's own result is never one.
	(void)co_await fan_out<bool>(
	  std::move(order),
	  [&](std::size_t i) -> task<ldap::result<bool>> {
		  if (stop.stop_requested()) {
			  co_return false;
		  }
		  auto done = co_await send(plan.items[i]);
		  out[i] = done ? bulk_outcome{ .result = bulk_result::done }
						: bulk_outcome{ .result = bulk_result::failed, .error = std::move(done.error()) };
		  ++answered;
		  if (progress) {
			  progress(answered);
		  }
		  co_return true;
	  },
	  window);
	co_return out;
}

}// namespace browser
