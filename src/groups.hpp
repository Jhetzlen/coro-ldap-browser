// Group membership: a group's members with nested groups expanded, and the
// groups an entry belongs to, directly or through other groups. Cycle-safe,
// with caps on depth, rows and lookups. No I/O: the lookups are given, as
// coroutines.
#pragma once

#include "model.hpp"
#include "runtime.hpp"

#include "jhetz/ldap/error.hpp"

#include <cstddef>
#include <functional>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace browser {

struct group_ref
{
	std::string dn{};
	std::string title{};
	entry_kind kind = entry_kind::group;
};

// A member as read: a group lists its members.
struct member_info
{
	std::string title{};
	entry_kind kind = entry_kind::other;
	bool group = false;
	std::vector<std::string> members{};// DNs
	std::vector<std::string> unresolved{};// memberUid values naming no entry
};

struct group_row
{
	std::string dn{};// empty for an unresolved memberUid
	std::string title{};
	entry_kind kind = entry_kind::other;
	int depth = 0;// 0: direct
	std::string via{};// the group it comes through, when nested
	bool group = false;
	bool repeated = false;// a group listed above: not expanded again
	bool missing = false;// not found or not readable
};

struct group_listing
{
	std::vector<group_row> rows{};
	std::size_t direct = 0;
	std::size_t nested = 0;
	std::string note{};// why the listing is incomplete; empty if complete
};

struct group_limits
{
	int depth = 8;// nesting levels followed below the direct ones
	std::size_t rows = 2000;
	std::size_t lookups = 500;
};

// nullopt: no such entry, or not readable.
using member_lookup = std::function<task<ldap::result<std::optional<member_info>>>(const std::string &dn)>;
// The groups that list `dn` as a member.
using parent_lookup = std::function<task<ldap::result<std::vector<group_ref>>>(const std::string &dn)>;

// Depth first, a nested group's members right under it.
[[nodiscard]] auto expand_members(std::string group, member_lookup lookup, group_limits limits = {})
  -> task<ldap::result<group_listing>>;
// Breadth first: the direct groups, then the groups those are in...
[[nodiscard]] auto expand_memberships(std::string dn, parent_lookup parents, group_limits limits = {})
  -> task<ldap::result<group_listing>>;

// A uniqueMember value without its optional #'bits'B UID.
[[nodiscard]] auto strip_unique_id(std::string_view value) -> std::string_view;
// member and uniqueMember values (memberUid names, not DNs, are left out).
[[nodiscard]] auto member_dns(const ldap::entry &e) -> std::vector<std::string>;
// A group class, or member, uniqueMember or memberUid values.
[[nodiscard]] auto is_group(const ldap::entry &e) -> bool;

}// namespace browser
