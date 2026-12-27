#include "compare.hpp"

#include "model.hpp"
#include "text.hpp"

#include "jhetz/ldap/dn.hpp"
#include "jhetz/ldap/matching.hpp"

#include <algorithm>
#include <format>
#include <utility>

namespace browser {

namespace {

	auto is_rule(std::string_view rule, std::string_view name, std::string_view oid) -> bool
	{
		return rule == oid || text::iequals(rule, name);
	}

	auto prepared(std::string_view value, const ldap::prep_options &options) -> std::string
	{
		auto p = ldap::prepare_string(value, options);
		return p ? std::string(*p) : std::string(value);
	}

}// namespace

auto equality_key(std::string_view rule, std::string_view value) -> std::string
{
	using ldap::insignificant_handling;
	if (is_rule(rule, "caseIgnoreMatch", "2.5.13.2")
		|| is_rule(rule, "caseIgnoreIA5Match", "1.3.6.1.4.1.1466.109.114.2")
		|| is_rule(rule, "caseIgnoreListMatch", "2.5.13.11") || is_rule(rule, "objectIdentifierMatch", "2.5.13.0")) {
		return prepared(value, { .case_fold = true });
	}
	if (is_rule(rule, "caseExactMatch", "2.5.13.5")
		|| is_rule(rule, "caseExactIA5Match", "1.3.6.1.4.1.1466.109.114.1")) {
		return prepared(value, {});
	}
	if (is_rule(rule, "numericStringMatch", "2.5.13.8")) {
		return prepared(value, { .handling = insignificant_handling::numeric_string });
	}
	if (is_rule(rule, "telephoneNumberMatch", "2.5.13.20")) {
		return prepared(value, { .case_fold = true, .handling = insignificant_handling::telephone_number });
	}
	if (is_rule(rule, "distinguishedNameMatch", "2.5.13.1") || is_rule(rule, "uniqueMemberMatch", "2.5.13.23")) {
		return dn_key(value);
	}
	if (is_rule(rule, "integerMatch", "2.5.13.14")) {
		return std::string(text::trim(value));
	}
	return std::string(value);
}

auto ignore_list(std::string_view text) -> std::set<std::string>
{
	std::set<std::string> out;
	std::size_t start = 0;
	while (start <= text.size()) {
		const auto end = std::min(text.find_first_of(", ;\t\n", start), text.size());
		if (const auto name = text::trim(text.substr(start, end - start)); !name.empty()) {
			out.insert(text::ascii_lower(name));
		}
		start = end + 1;
	}
	return out;
}

auto make_compared(const ldap::entry &e,
  std::string_view base,
  const directory_schema *schema,
  const std::set<std::string> &ignored,
  compared_entry &out) -> bool
{
	auto dn = ldap::dn::parse(e.dn);
	auto base_dn = ldap::dn::parse(base);
	if (!dn || !base_dn || dn->rdns().size() < base_dn->rdns().size()) {
		return false;
	}
	const auto &rdns = dn->rdns();
	const std::size_t below = rdns.size() - base_dn->rdns().size();
	for (std::size_t i = 0; i < base_dn->rdns().size(); ++i) {
		if (dn_key(std::string(rdns[below + i].to_string())) != dn_key(std::string(base_dn->rdns()[i].to_string()))) {
			return false;
		}
	}
	out = compared_entry{ .dn = std::string(e.dn) };
	for (std::size_t i = 0; i < below; ++i) {
		const std::string text(rdns[i].to_string());
		const std::string key = dn_key(text);
		out.key += (i == 0 ? "" : ",") + key;
		out.relative += (i == 0 ? "" : ",") + text;
		out.order = key + (out.order.empty() ? "" : "\x01") + out.order;
	}
	for (const auto &a : e.attributes) {
		const std::string name = schema != nullptr ? schema->canonical(a.type.text()) : std::string(a.type.text());
		if (ignored.contains(text::ascii_lower(name)) || ignored.contains(text::ascii_lower(a.type.text()))) {
			continue;
		}
		const std::string rule = schema != nullptr ? schema->equality(a.type.text()) : std::string();
		auto it = std::ranges::find_if(
		  out.attributes, [&name](const compared_attribute &x) { return text::iequals(x.name, name); });
		if (it == out.attributes.end()) {
			out.attributes.push_back({ .name = name });
			it = out.attributes.end() - 1;
		}
		for (const auto &v : a.values) {
			it->values.push_back({ .key = equality_key(rule, v), .text = std::string(v) });
		}
	}
	for (auto &a : out.attributes) {
		std::ranges::sort(a.values, {}, &compared_value::key);
		const auto [first, last] = std::ranges::unique(a.values, {}, &compared_value::key);
		a.values.erase(first, last);
	}
	std::ranges::sort(out.attributes, {}, [](const compared_attribute &a) { return text::ascii_lower(a.name); });
	return true;
}

auto compare_attributes(const compared_entry &left, const compared_entry &right) -> std::vector<attribute_diff>
{
	std::vector<attribute_diff> out;
	auto l = left.attributes.begin();
	auto r = right.attributes.begin();
	const auto texts = [](const compared_attribute &a) {
		std::vector<std::string> v;
		for (const auto &x : a.values) {
			v.push_back(x.text);
		}
		return v;
	};
	while (l != left.attributes.end() || r != right.attributes.end()) {
		const int order = l == left.attributes.end() ? 1
						  : r == right.attributes.end()
							? -1
							: text::ascii_lower(l->name).compare(text::ascii_lower(r->name));
		if (order < 0) {
			out.push_back({ .name = l->name, .kind = diff_kind::only_left, .left = texts(*l) });
			++l;
			continue;
		}
		if (order > 0) {
			out.push_back({ .name = r->name, .kind = diff_kind::only_right, .right = texts(*r) });
			++r;
			continue;
		}
		attribute_diff d{ .name = l->name };
		auto lv = l->values.begin();
		auto rv = r->values.begin();
		while (lv != l->values.end() || rv != r->values.end()) {
			if (rv == r->values.end() || (lv != l->values.end() && lv->key < rv->key)) {
				d.left.push_back((lv++)->text);
			} else if (lv == l->values.end() || rv->key < lv->key) {
				d.right.push_back((rv++)->text);
			} else {
				d.common.push_back(lv->text);
				++lv;
				++rv;
			}
		}
		d.kind = d.left.empty() && d.right.empty() ? diff_kind::same : diff_kind::different;
		out.push_back(std::move(d));
		++l;
		++r;
	}
	std::ranges::stable_sort(out, {}, [](const attribute_diff &d) { return d.kind == diff_kind::same; });
	return out;
}

auto subtree_compare::add(compare_side side, std::vector<compared_entry> entries) -> bool
{
	auto &count = side == compare_side::left ? left_count_ : right_count_;
	for (auto &e : entries) {
		if (count >= cap_) {
			capped_ = true;
			return false;
		}
		auto &s = by_key_[e.key];
		auto &where = side == compare_side::left ? s.left : s.right;
		if (!where) {
			++count;
		}
		where = std::move(e);
	}
	if (count >= cap_) {
		capped_ = true;
		return false;
	}
	return true;
}

auto subtree_compare::rows() const -> std::vector<compare_row>
{
	std::vector<std::pair<std::string_view, compare_row>> sorted;
	sorted.reserve(by_key_.size());
	for (const auto &[key, s] : by_key_) {
		const compared_entry &any = s.left ? *s.left : *s.right;
		compare_row row{
			.key = key,
			.relative = any.relative,
			.left_dn = s.left ? s.left->dn : std::string(),
			.right_dn = s.right ? s.right->dn : std::string(),
		};
		if (!s.right) {
			row.kind = diff_kind::only_left;
		} else if (!s.left) {
			row.kind = diff_kind::only_right;
		} else {
			const auto diffs = compare_attributes(*s.left, *s.right);
			row.attributes = static_cast<std::size_t>(
			  std::ranges::count_if(diffs, [](const attribute_diff &d) { return d.kind != diff_kind::same; }));
			row.kind = row.attributes == 0 ? diff_kind::same : diff_kind::different;
		}
		sorted.emplace_back(any.order, std::move(row));
	}
	std::ranges::sort(sorted, [](const auto &a, const auto &b) { return a.first < b.first; });
	std::vector<compare_row> out;
	out.reserve(sorted.size());
	for (auto &[order, row] : sorted) {
		out.push_back(std::move(row));
	}
	return out;
}

auto subtree_compare::find(compare_side side, std::string_view key) const -> const compared_entry *
{
	const auto it = by_key_.find(key);
	if (it == by_key_.end()) {
		return nullptr;
	}
	const auto &where = side == compare_side::left ? it->second.left : it->second.right;
	return where ? &*where : nullptr;
}

auto matching_base(std::string_view base, const std::vector<std::string> &roots) -> std::string
{
	if (roots.empty() || std::ranges::any_of(roots, [base](const std::string &r) { return dn_within(base, r); })) {
		return std::string(base);
	}
	return roots.front();
}

auto compare_report(const subtree_compare &result,
  const std::vector<compare_row> &rows,
  const std::array<bool, diff_kinds> &shown) -> std::string
{
	std::string out;
	const auto lines = [&out](char sign, const std::string &name, const std::vector<std::string> &values) {
		for (const auto &v : values) {
			out += std::format("  {} {}: {}\n", sign, name, format_value(name, v).text);
		}
	};
	for (const auto &r : rows) {
		if (!shown[static_cast<std::size_t>(r.kind)]) {
			continue;
		}
		const auto *left = result.find(compare_side::left, r.key);
		const auto *right = result.find(compare_side::right, r.key);
		switch (r.kind) {
		case diff_kind::only_left:
			out += std::format("Only on the left: {}\n", r.left_dn);
			break;
		case diff_kind::only_right:
			out += std::format("Only on the right: {}\n", r.right_dn);
			break;
		case diff_kind::same:
			out += std::format("Same: {}\n", r.left_dn);
			break;
		case diff_kind::different:
			out += std::format("Different: {}\n", r.left_dn);
			if (left != nullptr && right != nullptr) {
				for (const auto &d : compare_attributes(*left, *right)) {
					lines('-', d.name, d.left);
					lines('+', d.name, d.right);
				}
			}
			break;
		}
	}
	return out;
}

}// namespace browser
