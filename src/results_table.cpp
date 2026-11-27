#include "results_table.hpp"

#include "values.hpp"

#include <unicode/coll.h>
#include <unicode/locid.h>
#include <unicode/stringpiece.h>

#include <algorithm>
#include <array>
#include <cctype>
#include <charconv>
#include <cstdint>
#include <cstdlib>
#include <format>
#include <optional>

namespace browser {

struct text_collator::impl
{
	std::unique_ptr<icu::Collator> collator{};
};

namespace {

	auto lower(std::string_view s) -> std::string
	{
		std::string out(s);
		std::ranges::transform(out, out.begin(), [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
		return out;
	}

	auto collation_locale() -> std::string
	{
		for (const auto *name : { "LC_ALL", "LC_COLLATE", "LANG" }) {
			const char *v = std::getenv(name);// NOLINT(concurrency-mt-unsafe): read-only
			if (v != nullptr && *v != '\0') {
				return v;
			}
		}
		return {};
	}

	auto csv_cell(std::string_view text) -> std::string
	{
		if (text.find_first_of(",\"\r\n") == std::string_view::npos) {
			return std::string(text);
		}
		std::string out = "\"";
		for (const char c : text) {
			out += c;
			if (c == '"') {
				out += '"';
			}
		}
		return out + '"';
	}

	// At most `most` bytes, cut on a UTF-8 boundary, with "…".
	auto shortened(std::string text, std::size_t most) -> std::string
	{
		if (text.size() <= most) {
			return text;
		}
		std::size_t cut = most;
		while (cut > 0 && (static_cast<unsigned char>(text[cut]) & 0xC0U) == 0x80U) {
			--cut;
		}
		text.resize(cut);
		return text + "…";
	}

	auto integer(std::string_view text) -> std::optional<std::int64_t>
	{
		std::int64_t v = 0;
		const auto [end, ec] = std::from_chars(text.data(), text.data() + text.size(), v);
		if (text.empty() || ec != std::errc{} || end != text.data() + text.size()) {
			return std::nullopt;
		}
		return v;
	}

}// namespace

text_collator::text_collator(std::string_view locale) : impl_(std::make_shared<impl>())
{
	const std::string id = locale.empty() ? collation_locale() : std::string(locale);
	const icu::Locale where = id.empty() ? icu::Locale::getDefault() : icu::Locale(icu_locale_id(id).c_str());
	UErrorCode status = U_ZERO_ERROR;
	impl_->collator.reset(icu::Collator::createInstance(where, status));
	if (U_FAILURE(status)) {
		impl_->collator.reset();
	}
}

auto text_collator::compare(std::string_view a, std::string_view b) const -> int
{
	if (impl_->collator) {
		UErrorCode status = U_ZERO_ERROR;
		const auto r = impl_->collator->compareUTF8(icu::StringPiece(a.data(), static_cast<std::int32_t>(a.size())),
		  icu::StringPiece(b.data(), static_cast<std::int32_t>(b.size())),
		  status);
		if (U_SUCCESS(status)) {
			return r == UCOL_LESS ? -1 : r == UCOL_GREATER ? 1 : 0;
		}
	}
	return a < b ? -1 : a > b ? 1 : 0;
}

auto cell_text(std::string_view column,
  std::span<const std::string> values,
  const directory_schema *schema,
  std::chrono::system_clock::time_point now,
  const date_formatter &dates) -> std::string
{
	constexpr std::size_t most_bytes = 200;
	const std::string syntax = schema != nullptr ? schema->syntax(column) : std::string();
	const bool binary = schema != nullptr && schema->binary(column);
	const value_kind kind = column == "Password expires" ? value_kind::time : value_kind_of(column, syntax);
	std::string out;
	for (std::size_t i = 0; i < values.size() && i < cell_values; ++i) {
		const std::string &v = values[i];
		std::string text;
		if (binary || !is_text(v)) {
			text = kind == value_kind::sid || kind == value_kind::guid ? describe_value(kind, column, v, now, dates).summary
																		: std::string();
			if (text.empty()) {
				text = std::format("{} bytes", v.size());
			}
		} else {
			text = describe_value(kind, column, v, now, dates).summary;
			if (text.empty()) {
				text = v;
			}
		}
		if (!out.empty()) {
			out += "; ";
		}
		out += shortened(std::move(text), most_bytes);
	}
	if (values.size() > cell_values) {
		out += std::format(" +{}", values.size() - cell_values);
	}
	for (auto &c : out) {
		if (c == '\n' || c == '\r' || c == '\t') {
			c = ' ';
		}
	}
	return out;
}

auto table_order(std::span<const search_hit> hits,
  std::span<const std::vector<std::string>> texts,
  int column,
  bool ascending,
  const text_collator &collator) -> std::vector<std::size_t>
{
	std::vector<std::size_t> order(hits.size());
	for (std::size_t i = 0; i < order.size(); ++i) {
		order[i] = i;
	}
	const auto raw = [&](std::size_t i) -> std::string_view {
		if (column < 0) {
			return hits[i].title;
		}
		const auto c = static_cast<std::size_t>(column);
		if (c >= hits[i].cells.size() || hits[i].cells[c].empty()) {
			return {};
		}
		return hits[i].cells[c].front();
	};
	const auto shown = [&](std::size_t i) -> std::string_view {
		if (column < 0) {
			return hits[i].title;
		}
		const auto c = static_cast<std::size_t>(column);
		return i < texts.size() && c < texts[i].size() ? std::string_view(texts[i][c]) : std::string_view();
	};
	// The column's kind: numbers, dates or text.
	bool numbers = column >= 0;
	bool times = column >= 0;
	for (std::size_t i = 0; i < hits.size() && (numbers || times); ++i) {
		const auto v = raw(i);
		if (v.empty()) {
			continue;
		}
		numbers = numbers && integer(v).has_value();
		times = times && parse_generalized_time(v).has_value();
	}
	struct key
	{
		bool empty = true;
		std::int64_t number = 0;
	};
	std::vector<key> keys(hits.size());
	for (std::size_t i = 0; i < hits.size(); ++i) {
		const auto v = raw(i);
		keys[i].empty = v.empty();
		if (keys[i].empty) {
			continue;
		}
		if (numbers) {
			keys[i].number = *integer(v);
		} else if (times) {
			keys[i].number = parse_generalized_time(v)->time_since_epoch().count();
		}
	}
	std::ranges::stable_sort(order, [&](std::size_t a, std::size_t b) {
		if (keys[a].empty || keys[b].empty) {
			return !keys[a].empty && keys[b].empty;// empty cells last, either way
		}
		int c = 0;
		if (numbers || times) {
			c = keys[a].number < keys[b].number ? -1 : keys[a].number > keys[b].number ? 1 : 0;
		} else {
			c = collator.compare(shown(a), shown(b));
		}
		return ascending ? c < 0 : c > 0;
	});
	return order;
}

auto table_entry(const search_hit &hit, std::span<const std::string> columns) -> ldap::entry
{
	ldap::entry e;
	e.dn = hit.dn;
	for (std::size_t c = 0; c < columns.size(); ++c) {
		if (c >= hit.cells.size() || hit.cells[c].empty()) {
			continue;
		}
		auto &a = e.attributes.emplace_back(
		  ldap::attribute_description::unchecked(columns[c]), std::initializer_list<std::string_view>{});
		for (const auto &v : hit.cells[c]) {
			a.values.emplace_back(std::string_view(v));
		}
	}
	return e;
}

auto table_csv(std::span<const ldap::entry> entries, std::span<const std::string> columns) -> std::string
{
	std::string out = "\xEF\xBB\xBF";
	out += "dn";
	for (const auto &c : columns) {
		out += ',' + csv_cell(c);
	}
	out += "\r\n";
	for (const auto &e : entries) {
		out += csv_cell(e.dn);
		for (const auto &c : columns) {
			std::string cell;
			if (const auto *values = e.find(c)) {
				for (const auto &v : *values) {
					if (!cell.empty()) {
						cell += '\n';
					}
					cell += is_text(v) ? std::string(v) : base64(v);
				}
			}
			out += ',' + csv_cell(cell);
		}
		out += "\r\n";
	}
	return out;
}

auto column_choices(std::span<const std::string> shown,
  std::span<const std::string> seen,
  const directory_schema *schema,
  std::string_view filter) -> std::vector<column_choice>
{
	std::vector<column_choice> out;
	std::vector<std::string> listed;
	const std::string wanted = lower(filter);
	const auto offer = [&](const std::string &name, std::string detail, bool checked) {
		if (out.size() >= max_column_choices || name.empty() || std::ranges::contains(listed, lower(name))) {
			return;
		}
		if (!wanted.empty() && !lower(name).contains(wanted)) {
			return;
		}
		listed.push_back(lower(name));
		out.push_back({ .name = name, .detail = std::move(detail), .checked = checked });
	};
	const auto hint = [schema](const std::string &name) {
		return schema != nullptr ? schema->syntax_hint(name) : std::string();
	};
	for (const auto &s : shown) {
		offer(schema != nullptr ? schema->canonical(s) : s, "shown", true);
	}
	std::vector<std::string> sorted(seen.begin(), seen.end());
	std::ranges::sort(sorted, [](const std::string &a, const std::string &b) { return lower(a) < lower(b); });
	for (const auto &s : sorted) {
		const auto h = hint(s);
		offer(s, h.empty() ? std::string("in these results") : std::format("in these results · {}", h), false);
	}
	if (schema != nullptr) {
		auto names = schema->attribute_names();
		std::ranges::sort(names, [](const std::string &a, const std::string &b) { return lower(a) < lower(b); });
		for (const auto &n : names) {
			offer(n, hint(n), false);
		}
	}
	const auto first = filter.find_first_not_of(' ');
	const auto typed = first == std::string_view::npos
						 ? std::string()
						 : std::string(filter.substr(first, filter.find_last_not_of(' ') + 1 - first));
	if (valid_column_name(typed) && !std::ranges::contains(listed, lower(typed))) {
		out.push_back({ .name = typed, .detail = "add as typed", .checked = false });
	}
	return out;
}

auto valid_column_name(std::string_view name) -> bool
{
	if (name.empty() || name.size() > 128) {
		return false;
	}
	const bool oid = std::isdigit(static_cast<unsigned char>(name.front())) != 0;
	for (const char c : name) {
		const auto u = static_cast<unsigned char>(c);
		const bool ok = oid ? (std::isdigit(u) != 0 || c == '.') : (std::isalnum(u) != 0 || c == '-' || c == ';');
		if (!ok) {
			return false;
		}
	}
	return oid || std::isalpha(static_cast<unsigned char>(name.front())) != 0;
}

}// namespace browser
