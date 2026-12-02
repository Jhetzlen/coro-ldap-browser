#include "token_groups.hpp"

#include "model.hpp"
#include "text.hpp"

#include <algorithm>
#include <charconv>
#include <cstdint>
#include <format>
#include <set>
#include <unordered_map>
#include <unordered_set>

namespace browser {

auto token_group_sids(std::span<const std::string> values) -> token_sids
{
	token_sids out;
	std::set<ldap::ad::sid> seen;
	for (const auto &v : values) {
		auto s = ldap::ad::sid::from_binary(v);
		if (!s) {
			++out.malformed;
		} else if (seen.insert(*s).second) {
			out.sids.push_back(*s);
		}
	}
	return out;
}

auto primary_group_sid(const ldap::entry &e) -> std::optional<ldap::ad::sid>
{
	const auto sid = first_of(e, "objectSid");
	const auto rid = first_of(e, "primaryGroupID");
	std::uint32_t id = 0;
	if (!sid || !rid || std::from_chars(rid->data(), rid->data() + rid->size(), id).ec != std::errc{}) {
		return std::nullopt;
	}
	auto account = ldap::ad::sid::from_binary(*sid);
	if (!account || account->sub_authorities().empty()) {
		return std::nullopt;
	}
	std::vector<std::uint32_t> subs(account->sub_authorities().begin(), account->sub_authorities().end());
	subs.back() = id;
	auto group = ldap::ad::sid::make(account->identifier_authority(), subs);
	return group ? std::optional(*group) : std::nullopt;
}

auto sid_filters(std::span<const ldap::ad::sid> sids, std::size_t per_filter) -> std::vector<ldap::filter>
{
	per_filter = std::max<std::size_t>(per_filter, 1);
	const ldap::filters::attr object_sid("objectSid");
	std::vector<ldap::filter> out;
	for (std::size_t i = 0; i < sids.size(); i += per_filter) {
		ldap::filter f = object_sid == sids[i].to_binary();
		for (std::size_t k = i + 1; k < sids.size() && k < i + per_filter; ++k) {
			f = std::move(f) || object_sid == sids[k].to_binary();
		}
		out.push_back(std::move(f));
	}
	return out;
}

auto nested_member_filter(std::string_view member_dn) -> ldap::filter
{
	return ldap::filters::attr("member").matches(matching_rule_in_chain, member_dn);
}

auto nested_member_of_filter(std::string_view group_dn) -> ldap::filter
{
	return ldap::filters::attr("memberOf").matches(matching_rule_in_chain, group_dn);
}

auto unmatched_direct(const token_reading &r) -> std::vector<std::string>
{
	std::unordered_set<std::string> found;
	for (const auto &[sid, g] : r.by_sid) {
		found.insert(dn_key(g.dn));
	}
	std::vector<std::string> out;
	for (const auto &dn : r.member_of) {
		if (found.insert(dn_key(dn)).second) {
			out.push_back(dn);
		}
	}
	return out;
}

auto token_listing(const token_reading &r, const group_limits &limits) -> group_listing
{
	std::unordered_set<std::string> direct;
	for (const auto &dn : r.member_of) {
		direct.insert(dn_key(dn));
	}
	std::vector<group_row> first;
	std::vector<group_row> nested;
	std::unordered_set<std::string> listed;
	std::set<ldap::ad::sid> named;
	const auto row = [](const group_ref &g, int depth, bool missing = false) {
		return group_row{
			.dn = g.dn, .title = g.title, .kind = g.kind, .depth = depth, .group = true, .missing = missing
		};
	};
	for (const auto &[sid, g] : r.by_sid) {
		named.insert(sid);
		auto key = dn_key(g.dn);
		if (!listed.insert(key).second) {
			continue;
		}
		const bool is_direct = direct.contains(key) || (r.primary && *r.primary == sid);
		(is_direct ? first : nested).push_back(row(g, is_direct ? 0 : 1));
	}
	std::unordered_map<std::string, const group_ref *> read;
	for (const auto &g : r.by_dn) {
		read.emplace(dn_key(g.dn), &g);
	}
	for (const auto &dn : r.member_of) {
		auto key = dn_key(dn);
		if (!listed.insert(key).second) {
			continue;
		}
		if (const auto it = read.find(key); it != read.end()) {
			first.push_back(row(*it->second, 0));
		} else {
			first.push_back(row({ .dn = dn, .title = rdn_label(dn) }, 0, true));
		}
	}
	const auto by_title = [](const group_row &a, const group_row &b) {
		return text::ascii_lower(a.title) < text::ascii_lower(b.title);
	};
	std::ranges::stable_sort(first, by_title);
	std::ranges::stable_sort(nested, by_title);

	group_listing out;
	const auto all = first.size() + nested.size();
	for (auto *part : { &first, &nested }) {
		for (auto &g : *part) {
			if (out.rows.size() >= limits.rows) {
				break;
			}
			(g.depth == 0 ? out.direct : out.nested) += 1;
			out.rows.push_back(std::move(g));
		}
	}

	std::vector<std::string> notes;
	if (out.rows.size() < all) {
		notes.push_back(std::format("Showing the first {} of {} groups — the rest is not listed", limits.rows, all));
	}
	const auto unnamed = r.token.malformed
						 + static_cast<std::size_t>(std::ranges::count_if(
						   r.token.sids, [&named](const ldap::ad::sid &s) { return !named.contains(s); }));
	if (unnamed > 0) {
		notes.push_back(
		  std::format("{} group {} of tokenGroups matched no group here (another domain's, or not readable)",
			unnamed,
			unnamed == 1 ? "SID" : "SIDs"));
	}
	notes.emplace_back(
	  "Nesting resolved by the server (tokenGroups), which lists security groups only: "
	  "distribution groups appear when direct — Show paths walks memberOf for the rest");
	out.note = text::joined(notes, ". ");
	return out;
}

}// namespace browser
