// Entries for the tests, as a server would return them.
#pragma once

#include "fan_out.hpp"

#include "jhetz/ldap/entry.hpp"

#include <initializer_list>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace browser {

using entry_attributes = std::initializer_list<std::pair<std::string_view, std::vector<std::string_view>>>;

inline auto make_entry(std::string_view dn, entry_attributes attributes) -> ldap::entry
{
	ldap::entry e;
	e.dn = dn;
	for (const auto &[name, values] : attributes) {
		auto &a = e.attributes.emplace_back(
		  ldap::attribute_description::unchecked(name), std::initializer_list<std::string_view>{});
		for (const auto &v : values) {
			a.values.emplace_back(v);
		}
	}
	return e;
}

}// namespace browser
