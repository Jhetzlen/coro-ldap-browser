#include "ranged.hpp"

#include <algorithm>
#include <iterator>
#include <utility>

namespace browser {

namespace {

	auto iequals(std::string_view a, std::string_view b) noexcept -> bool
	{
		return a.size() == b.size()
			   && std::ranges::equal(a, b, [](char x, char y) { return (x | 0x20) == (y | 0x20); });
	}

	// `a` is a window of `type`, or `type` itself without values.
	auto part_of(const ldap::attribute &a, std::string_view type) -> bool
	{
		const auto description = a.type.text();
		if (iequals(description, type)) {
			return a.values.empty();
		}
		auto ranged = ldap::ad::parse_range(description);
		return ranged && *ranged && iequals((*ranged)->type, type);
	}

}// namespace

auto ranged_attributes(const ldap::entry &e) -> std::vector<ranged_attribute>
{
	std::vector<ranged_attribute> out;
	for (const auto &a : e.attributes) {
		auto ranged = ldap::ad::parse_range(a.type.text());
		if (!ranged || !*ranged) {
			continue;
		}
		const bool listed = std::ranges::any_of(out, [&](const auto &r) { return iequals(r.type, (*ranged)->type); });
		if (!listed) {
			out.push_back({ .type = std::move((*ranged)->type), .range = (*ranged)->range });
		}
	}
	return out;
}

void merge_values(ldap::entry &e, std::string_view type, ldap::string_list values)
{
	auto &list = e.attributes;
	const auto window = std::ranges::find_if(list, [type](const ldap::attribute &a) {
		auto ranged = ldap::ad::parse_range(a.type.text());
		return ranged && *ranged && iequals((*ranged)->type, type);
	});
	if (window == list.end()) {
		return;
	}
	auto named = ldap::ad::parse_range(window->type.text());// the server's spelling, kept
	const std::string name = std::move((*named)->type);
	const auto plain = std::ranges::find_if(list, [type](const ldap::attribute &a) { return part_of(a, type); });
	const auto at = std::distance(list.begin(), plain);// the first part: before or at the window
	ldap::attribute merged(list.get_allocator());
	merged.type = ldap::attribute_description::unchecked(name, list.get_allocator());
	merged.values.assign(std::make_move_iterator(values.begin()), std::make_move_iterator(values.end()));
	std::erase_if(list, [type](const ldap::attribute &a) { return part_of(a, type); });
	list.insert(list.begin() + std::min(at, static_cast<std::ptrdiff_t>(list.size())), std::move(merged));
}

void merge_complete(ldap::entry &e)
{
	for (const auto &r : ranged_attributes(e)) {
		if (!r.complete()) {
			continue;
		}
		const auto window = std::ranges::find_if(e.attributes, [&r](const ldap::attribute &a) {
			auto ranged = ldap::ad::parse_range(a.type.text());
			return ranged && *ranged && iequals((*ranged)->type, r.type);
		});
		ldap::string_list values(std::move(window->values), e.attributes.get_allocator());
		merge_values(e, r.type, std::move(values));
	}
}

}// namespace browser
