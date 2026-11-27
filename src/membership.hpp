// Group membership changes: which attribute and value each group class
// takes, one modify per group, the notes before (already a member, the last
// member of a groupOfNames, an Active Directory primary group) and what came
// of it. No I/O.
#pragma once

#include "model.hpp"

#include "jhetz/ldap/error.hpp"
#include "jhetz/ldap/message.hpp"

#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace browser {

// How a group lists its members.
enum class member_style : std::uint8_t {
	none,// not a group class this browser changes
	member,// group (Active Directory), groupOfNames: member, a DN
	unique_member,// groupOfUniqueNames: uniqueMember, a DN
	member_uid,// posixGroup (RFC 2307): memberUid, the member's uid
};

// From a group's objectClass values. A posixGroup that is also a
// groupOfNames (RFC 2307bis) takes member.
[[nodiscard]] auto member_style_of(std::span<const std::string> object_classes) -> member_style;
[[nodiscard]] auto member_attribute(member_style s) -> std::string_view;

// The groups the pickers look for: group, groupOfNames, groupOfUniqueNames, posixGroup.
[[nodiscard]] auto group_class_filter() -> std::string;
// A quick-search filter, narrowed to those groups when `groups_only`.
[[nodiscard]] auto picker_filter(std::string_view quick, bool groups_only) -> std::string;

// Whether a picker searches for `text` as typed: a raw filter, or two code points at least.
[[nodiscard]] auto picker_ready(std::string_view text) -> bool;

// A group as read before a change.
struct group_state
{
	std::string dn{};
	std::string title{};
	bool found = true;// false: no such entry, or not readable
	std::vector<std::string> classes{};
	std::vector<std::string> members{};// member values
	std::vector<std::string> unique_members{};// uniqueMember values, as stored
	std::vector<std::string> member_uids{};
	std::string primary_token{};// Active Directory primaryGroupToken
};

// An entry joining or leaving groups.
struct member_subject
{
	std::string dn{};// empty: a memberUid naming no entry (uids holds it)
	std::string title{};
	std::vector<std::string> uids{};
	std::string primary_group_id{};// Active Directory primaryGroupID
};

// What a change is planned from.
struct membership_context
{
	std::vector<group_state> groups{};
	std::vector<member_subject> subjects{};
};

enum class membership_op : std::uint8_t { add, remove };
// entry: one entry, groups picked for it ("Add to group…", Member of);
// group: one group, members picked for it ("Add members…", Members).
enum class membership_side : std::uint8_t { entry, group };

enum class note_kind : std::uint8_t {
	skipped,// nothing to do for it (already a member, no uid...)
	warning,// sent, but likely refused (the last member of a groupOfNames)
	blocked,// not sent: cannot be done this way
};

struct membership_note
{
	std::string group_title{};
	std::string subject{};// the member's title; empty when about the group
	note_kind kind = note_kind::skipped;
	std::string text{};
};

struct attribute_values
{
	std::string attribute{};
	std::vector<std::string> values{};
};

// One modify request on one group.
struct membership_change
{
	std::string group{};
	std::string group_title{};
	std::vector<attribute_values> attributes{};
	std::vector<std::string> subjects{};// titles of the members added or removed
	bool empties_required = false;// removes the last value of a required member / uniqueMember
};

struct membership_plan
{
	membership_op op = membership_op::add;
	membership_side side = membership_side::entry;
	std::vector<membership_change> changes{};
	std::vector<membership_note> notes{};

	[[nodiscard]] auto warns() const -> bool;
};

// Each group's change: `subjects` added to, or removed from, `groups`, as
// read. An add uses the group's member_style; a remove takes the values
// where they are (member, uniqueMember as stored, memberUid by uid).
[[nodiscard]] auto plan_membership(membership_op op,
  membership_side side,
  std::span<const group_state> groups,
  std::span<const member_subject> subjects) -> membership_plan;

// The modify's changes for `c`.
[[nodiscard]] auto to_modify(const membership_change &c, membership_op op) -> std::vector<ldap::modify_change>;

// A line of the confirmation: what each change will send.
[[nodiscard]] auto describe_change(const membership_change &c, membership_op op) -> std::string;
// "Add Jane Doe to 3 groups", "Remove 2 members from Admins"; "Nothing to change" without changes.
[[nodiscard]] auto plan_headline(const membership_plan &plan, std::string_view subject_or_group) -> std::string;

// What one modify came to: no error, it went through.
struct membership_outcome
{
	std::string group{};
	std::optional<ldap::error> error{};
};

enum class line_kind : std::uint8_t { done, note, failed };

struct summary_line
{
	std::string group_title{};
	line_kind kind = line_kind::done;
	std::string text{};
};

struct membership_summary
{
	std::string headline{};
	std::vector<summary_line> lines{};
	std::size_t done = 0;// memberships added or removed
	std::size_t failed = 0;// modify requests refused
};

// The plan's notes and each change's outcome, in friendly words:
// attributeOrValueExists on an add and noSuchAttribute on a remove are
// notes (already a member, no longer one), not failures. `explain_error`
// words any other error.
[[nodiscard]] auto summarize(const membership_plan &plan,
  std::span<const membership_outcome> outcomes,
  std::string (*explain_error)(const ldap::error &)) -> membership_summary;

}// namespace browser
