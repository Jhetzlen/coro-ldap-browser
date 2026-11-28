// Active Directory's ranged retrieval (MS-ADTS 3.1.1.3.1.3.3): past
// MaxValRange (1500) values, AD returns a multi-valued attribute as one
// window, `member;range=0-1499`, next to a value-less `member`. Which
// attributes of an entry came back so, and the entry with each completed.
// No I/O: the reads are ldap::ad::read_all_values (session.cpp).
#pragma once

#include "jhetz/ldap/ad/range.hpp"
#include "jhetz/ldap/entry.hpp"
#include "jhetz/ldap/message.hpp"

#include <string>
#include <vector>

namespace browser {

namespace ldap = jhetz::ldap;

struct ranged_attribute
{
	std::string type{};// the description without the range option ("member")
	ldap::ad::value_range range{};
	// The window holds every value (range=0-*): nothing more to read.
	[[nodiscard]] auto complete() const noexcept -> bool { return range.low == 0 && !range.high; }
};

// The attributes of `e` described with a range option, in entry order; a
// malformed range is left alone (shown as sent).
[[nodiscard]] auto ranged_attributes(const ldap::entry &e) -> std::vector<ranged_attribute>;

// `type`'s windows and value-less plain attribute replaced with one plain
// attribute (named as the server spelled the window) holding `values`, where the first of them was; nothing when `e` has
// no window of `type`.
void merge_values(ldap::entry &e, std::string_view type, ldap::string_list values);

// Each window already complete (range=0-*) as a plain attribute; the others
// are left for a read.
void merge_complete(ldap::entry &e);

}// namespace browser
