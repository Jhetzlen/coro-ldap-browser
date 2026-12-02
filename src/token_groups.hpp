// Active Directory's effective membership as the server resolves it:
// tokenGroups, the constructed attribute a base read returns when asked by
// name, holds the SID of every security group an account is in, nesting
// included (MS-ADTS 3.1.1.4.5.19); the SIDs are then named by searches on
// objectSid. And LDAP_MATCHING_RULE_IN_CHAIN filters, for "is X in Y,
// nested or not?". tokenGroups leaves out distribution groups. No I/O.
#pragma once

#include "groups.hpp"

#include "jhetz/ldap/ad/sid.hpp"
#include "jhetz/ldap/entry.hpp"
#include "jhetz/ldap/filter.hpp"

#include <cstddef>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace browser {

// LDAP_MATCHING_RULE_IN_CHAIN (MS-ADTS 3.1.1.3.4.4.1): a DN-valued attribute
// followed transitively.
inline constexpr std::string_view matching_rule_in_chain = "1.2.840.113556.1.4.1941";

// SIDs per objectSid search filter.
inline constexpr std::size_t sid_batch = 100;

// The SIDs of tokenGroups values (their binary form), distinct, in order.
struct token_sids
{
	std::vector<ldap::ad::sid> sids{};
	std::size_t malformed = 0;// values that are no SID
};
[[nodiscard]] auto token_group_sids(std::span<const std::string> values) -> token_sids;

// The primary group's SID: the domain's (the account's objectSid, its RID
// dropped) and primaryGroupID. Nullopt unless both are there.
[[nodiscard]] auto primary_group_sid(const ldap::entry &e) -> std::optional<ldap::ad::sid>;

// (objectSid=s) for one, (|(objectSid=s1)(objectSid=s2)...) for more, at
// most `per_filter` SIDs to a filter; none for no SID.
[[nodiscard]] auto sid_filters(std::span<const ldap::ad::sid> sids, std::size_t per_filter = sid_batch)
  -> std::vector<ldap::filter>;

// (member:1.2.840.113556.1.4.1941:=dn): on a group (a base search), whether
// `member_dn` is in it, directly or through other groups.
[[nodiscard]] auto nested_member_filter(std::string_view member_dn) -> ldap::filter;
// (memberOf:1.2.840.113556.1.4.1941:=dn): the entries in `group_dn`,
// directly or through other groups.
[[nodiscard]] auto nested_member_of_filter(std::string_view group_dn) -> ldap::filter;

// What a listing by tokenGroups is made of.
struct token_reading
{
	token_sids token{};
	// The entry's memberOf: its direct groups, distribution groups included.
	std::vector<std::string> member_of{};
	std::optional<ldap::ad::sid> primary{};
	// The groups the objectSid searches found.
	std::vector<std::pair<ldap::ad::sid, group_ref>> by_sid{};
	// The groups of memberOf read by DN, as no SID matched them: distribution groups.
	std::vector<group_ref> by_dn{};
};

// The memberOf DNs no group of `by_sid` is: to read by DN.
[[nodiscard]] auto unmatched_direct(const token_reading &r) -> std::vector<std::string>;

// The groups, flat: the direct ones (memberOf, the primary group) at depth
// 0, then the others of the token at depth 1 (nested, no via), each part by
// title. A memberOf DN not read is listed as missing. The note says that
// distribution groups are listed only when direct, and how many SIDs named
// no group found (another domain's, or not readable).
[[nodiscard]] auto token_listing(const token_reading &r, const group_limits &limits = {}) -> group_listing;

}// namespace browser
