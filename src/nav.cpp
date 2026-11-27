#include "nav.hpp"

#include "search.hpp"

#include "jhetz/ldap/dn.hpp"

#include <algorithm>
#include <unordered_map>
#include <utility>

namespace browser {

void entry_history::visit(std::string_view dn)
{
	if (dn.empty()) {
		return;
	}
	if (!entries_.empty() && same_dn(entries_[position_], dn)) {
		return;
	}
	if (!entries_.empty()) {
		entries_.erase(entries_.begin() + static_cast<std::ptrdiff_t>(position_) + 1, entries_.end());
	}
	entries_.emplace_back(dn);
	if (entries_.size() > cap_) {
		entries_.erase(entries_.begin(), entries_.begin() + static_cast<std::ptrdiff_t>(entries_.size() - cap_));
	}
	position_ = entries_.size() - 1;
}

auto entry_history::peek(int step) const -> std::optional<std::string>
{
	if (entries_.empty()) {
		return std::nullopt;
	}
	const auto target = static_cast<std::ptrdiff_t>(position_) + step;
	if (step == 0 || target < 0 || target >= static_cast<std::ptrdiff_t>(entries_.size())) {
		return std::nullopt;
	}
	return entries_[static_cast<std::size_t>(target)];
}

auto entry_history::go(int step) -> bool
{
	if (!peek(step)) {
		return false;
	}
	position_ = static_cast<std::size_t>(static_cast<std::ptrdiff_t>(position_) + step);
	return true;
}

auto entry_history::current() const -> std::optional<std::string>
{
	if (entries_.empty()) {
		return std::nullopt;
	}
	return entries_[position_];
}

auto entry_history::recent() const -> std::vector<std::string>
{
	std::vector<std::string> out;
	std::vector<std::string> keys;
	// The current entry first, then back from it, then what is ahead of it.
	const auto add = [&](const std::string &dn) {
		auto key = dn_key(dn);
		if (std::ranges::find(keys, key) == keys.end()) {
			keys.push_back(std::move(key));
			out.push_back(dn);
		}
	};
	for (std::size_t i = position_ + 1; i-- > 0 && !entries_.empty();) {
		add(entries_[i]);
	}
	for (std::size_t i = position_ + 1; i < entries_.size(); ++i) {
		add(entries_[i]);
	}
	return out;
}

void entry_history::clear()
{
	entries_.clear();
	position_ = 0;
}

auto is_bookmarked(std::span<const std::string> bookmarks, std::string_view dn) -> bool
{
	return std::ranges::any_of(bookmarks, [dn](const std::string &b) { return same_dn(b, dn); });
}

auto remove_bookmark(std::vector<std::string> &bookmarks, std::string_view dn) -> bool
{
	return std::erase_if(bookmarks, [dn](const std::string &b) { return same_dn(b, dn); }) > 0;
}

auto toggle_bookmark(std::vector<std::string> &bookmarks, std::string_view dn) -> bool
{
	if (dn.empty() || remove_bookmark(bookmarks, dn)) {
		return false;
	}
	bookmarks.emplace_back(dn);
	return true;
}

auto looks_like_dn(std::string_view text) -> bool
{
	if (text.find('=') == std::string_view::npos) {
		return false;
	}
	const auto parsed = ldap::dn::parse(text);
	return parsed && !parsed->empty();
}

auto rdn_name(std::string_view dn) -> std::string
{
	std::string label = rdn_label(dn);
	if (dn.empty()) {
		return label;
	}
	const auto eq = label.find('=');
	return eq == std::string::npos || !looks_like_dn(dn) ? label : label.substr(eq + 1);
}

namespace {

	auto trim(std::string_view s) -> std::string_view
	{
		const auto space = [](char c) { return c == ' ' || c == '\t' || c == '\r' || c == '\n'; };
		while (!s.empty() && space(s.front())) {
			s.remove_prefix(1);
		}
		while (!s.empty() && space(s.back())) {
			s.remove_suffix(1);
		}
		return s;
	}

	auto starts_folded(std::string_view text, std::string_view needle) -> bool
	{
		return find_folded(text, needle, match_mode::starts_with).has_value();
	}

	auto contains_folded(std::string_view text, std::string_view needle) -> bool
	{
		return find_folded(text, needle).has_value();
	}

	auto equals_folded(std::string_view text, std::string_view needle) -> bool
	{
		const auto r = find_folded(text, needle, match_mode::starts_with);
		return r && r->begin == 0 && r->end == text.size();
	}

	// A word of the name starts with `needle` (after a space, -, _, . or @).
	auto word_starts_folded(std::string_view name, std::string_view needle) -> bool
	{
		for (std::size_t i = 1; i < name.size(); ++i) {
			const char before = name[i - 1];
			if ((before == ' ' || before == '-' || before == '_' || before == '.' || before == '@')
				&& starts_folded(name.substr(i), needle)) {
				return true;
			}
		}
		return false;
	}

	auto dn_score(std::string_view dn, std::string_view query) -> int
	{
		if (same_dn(dn, query)) {
			return 1000;
		}
		if (starts_folded(dn, query)) {
			return 800;
		}
		return contains_folded(dn, query) ? 500 : 0;
	}

	constexpr int typed_score = 600;

	auto name_score(std::string_view dn, std::string_view name, std::string_view query, std::span<const std::string> words)
	  -> int
	{
		if (equals_folded(name, query)) {
			return 900;
		}
		if (starts_folded(name, query)) {
			return 700;
		}
		if (word_starts_folded(name, query)) {
			return 600;
		}
		if (contains_folded(name, query)) {
			return 400;
		}
		if (contains_folded(dn, query)) {
			return 200;
		}
		if (words.size() > 1
			&& std::ranges::all_of(words, [dn](const std::string &w) { return contains_folded(dn, w); })) {
			return 100;
		}
		return 0;
	}

	auto source_bonus(palette_source s) -> int
	{
		switch (s) {
		case palette_source::bookmark:
			return 30;
		case palette_source::history:
			return 20;
		case palette_source::typed:
		case palette_source::tree:
			return 0;
		}
		return 0;
	}

}// namespace

auto palette_matches(std::string_view query, std::span<const palette_candidate> candidates, std::size_t limit)
  -> std::vector<palette_hit>
{
	query = trim(query);
	const bool as_dn = query.find('=') != std::string_view::npos;
	const auto words = split_words(query);

	struct ranked
	{
		palette_hit hit;
		std::size_t index = 0;
	};
	std::vector<ranked> out;
	std::unordered_map<std::string, std::size_t> seen;// dn_key -> position in out
	bool exact = false;
	for (std::size_t i = 0; i < candidates.size(); ++i) {
		const auto &c = candidates[i];
		if (query.empty() && c.source == palette_source::tree) {
			continue;
		}
		const std::string name = rdn_name(c.dn);
		int score = 0;
		if (!query.empty()) {
			score = as_dn ? dn_score(c.dn, query) : name_score(c.dn, name, query, words);
			if (score == 0) {
				continue;
			}
			exact = exact || (as_dn && score == 1000);
			score += source_bonus(c.source);
		}
		auto key = dn_key(c.dn);
		if (const auto it = seen.find(key); it != seen.end()) {
			auto &kept = out[it->second];
			if (c.source < kept.hit.source) {
				kept.hit.source = c.source;
				kept.hit.score = score;
			}
			if (kept.hit.kind == entry_kind::other) {
				kept.hit.kind = c.kind;
			}
			continue;
		}
		seen.emplace(std::move(key), out.size());
		out.push_back({ .hit = { .dn = c.dn, .name = name, .kind = c.kind, .source = c.source, .score = score },
		  .index = i });
	}
	if (as_dn && !exact && looks_like_dn(query)) {
		out.push_back({ .hit = { .dn = std::string(query),
						  .name = rdn_name(query),
						  .kind = kind_of_dn(query),
						  .source = palette_source::typed,
						  .score = typed_score },
		  .index = candidates.size() });
	}
	std::ranges::stable_sort(out, [](const ranked &a, const ranked &b) {
		if (a.hit.score != b.hit.score) {
			return a.hit.score > b.hit.score;
		}
		if (a.hit.source != b.hit.source) {
			return a.hit.source < b.hit.source;
		}
		// Matches (not the empty query's list, kept in its order): shorter DNs first.
		if (a.hit.score > 0 && a.hit.source != palette_source::history && a.hit.dn.size() != b.hit.dn.size()) {
			return a.hit.dn.size() < b.hit.dn.size();
		}
		return a.index < b.index;
	});
	std::vector<palette_hit> hits;
	hits.reserve(std::min(limit, out.size()));
	for (auto &r : out) {
		if (hits.size() == limit) {
			break;
		}
		hits.push_back(std::move(r.hit));
	}
	return hits;
}

}// namespace browser
