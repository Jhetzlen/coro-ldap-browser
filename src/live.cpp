#include "live.hpp"

#include "directory_schema.hpp"
#include "search.hpp"
#include "text.hpp"

#include <algorithm>
#include <format>
#include <system_error>
#include <utility>

namespace browser {

namespace {

	auto by_name(const cached_attribute &a, const cached_attribute &b) -> bool
	{
		return text::ascii_lower(a.name) < text::ascii_lower(b.name);
	}

	void sort_attributes(cached_entry &e) { std::ranges::sort(e.attributes, by_name); }

	auto hex(std::string_view bytes) -> std::string
	{
		std::string out;
		for (const char c : bytes) {
			out += std::format("{:02x}", static_cast<unsigned char>(c));
		}
		return out;
	}

	// What `after` has that `before` lacks, in `after`'s order.
	auto missing(const std::vector<std::string> &after, const std::vector<std::string> &before)
	  -> std::vector<std::string>
	{
		std::vector<std::string> out;
		for (const auto &v : after) {
			if (std::ranges::find(before, v) == before.end()) {
				out.push_back(v);
			}
		}
		return out;
	}

	auto added_event(const cached_entry &e) -> live_event
	{
		live_event out{ .kind = change_kind::added, .dn = e.dn, .entry = kind_of(e) };
		for (const auto &a : e.attributes) {
			out.changes.push_back({ .name = a.name, .after = a.values });
		}
		return out;
	}

	// Renamed if the DN changed, else modified if any value did, else nothing.
	auto changed_event(const cached_entry &before, const cached_entry &after) -> std::optional<live_event>
	{
		live_event out{ .dn = after.dn, .entry = kind_of(after), .changes = diff_entries(before, after) };
		if (!same_dn(before.dn, after.dn)) {
			out.kind = change_kind::renamed;
			out.old_dn = before.dn;
			return out;
		}
		if (out.changes.empty()) {
			return std::nullopt;
		}
		out.kind = change_kind::modified;
		return out;
	}

	void json_string(std::string &out, std::string_view s)
	{
		out += '"';
		for (const char c : s) {
			const auto u = static_cast<unsigned char>(c);
			switch (c) {
			case '"':
				out += "\\\"";
				break;
			case '\\':
				out += "\\\\";
				break;
			case '\n':
				out += "\\n";
				break;
			case '\r':
				out += "\\r";
				break;
			case '\t':
				out += "\\t";
				break;
			default:
				if (u < 0x20) {
					out += std::format("\\u{:04x}", u);
				} else {
					out += c;
				}
			}
		}
		out += '"';
	}

	void json_values(std::string &out, const std::vector<std::string> &values)
	{
		out += '[';
		for (std::size_t i = 0; i < values.size(); ++i) {
			if (i > 0) {
				out += ", ";
			}
			if (is_text(values[i])) {
				json_string(out, values[i]);
			} else {
				out += "{\"base64\": ";
				json_string(out, base64(values[i]));
				out += '}';
			}
		}
		out += ']';
	}

}// namespace

auto change_label(change_kind k) noexcept -> std::string_view
{
	switch (k) {
	case change_kind::added:
		return "add";
	case change_kind::modified:
		return "modify";
	case change_kind::renamed:
		return "rename";
	case change_kind::deleted:
		return "delete";
	}
	return {};
}

auto cached_entry::find(std::string_view name) const -> const cached_attribute *
{
	const auto key = text::ascii_lower(name);
	const auto it =
	  std::ranges::find_if(attributes, [&key](const auto &a) { return text::ascii_lower(a.name) == key; });
	return it != attributes.end() ? &*it : nullptr;
}

auto cache_entry(const ldap::entry &e) -> cached_entry
{
	cached_entry out{ .dn = std::string(e.dn) };
	for (const auto &a : e.attributes) {
		if (secret_attribute(a.type.text())) {
			continue;
		}
		cached_attribute c{ .name = std::string(a.type.text()) };
		for (const auto &v : a.values) {
			c.values.emplace_back(v);
		}
		out.attributes.push_back(std::move(c));
	}
	sort_attributes(out);
	return out;
}

auto kind_of(const cached_entry &e) -> entry_kind
{
	const auto *oc = e.find("objectClass");
	if (oc == nullptr) {
		return kind_of_dn(e.dn);
	}
	std::pmr::vector<std::pmr::string> classes;
	for (const auto &v : oc->values) {
		classes.emplace_back(v);
	}
	return kind_of(&classes);
}

auto diff_entries(const cached_entry &before, const cached_entry &after) -> std::vector<attribute_change>
{
	std::vector<attribute_change> out;
	for (const auto &a : after.attributes) {
		const auto *b = before.find(a.name);
		const std::vector<std::string> none;
		const auto &old = b != nullptr ? b->values : none;
		auto gone = missing(old, a.values);
		auto came = missing(a.values, old);
		if (!gone.empty() || !came.empty()) {
			out.push_back({ .name = a.name, .before = std::move(gone), .after = std::move(came) });
		}
	}
	for (const auto &b : before.attributes) {
		if (after.find(b.name) == nullptr && !b.values.empty()) {
			out.push_back({ .name = b.name, .before = b.values });
		}
	}
	std::ranges::sort(
	  out, [](const auto &x, const auto &y) { return text::ascii_lower(x.name) < text::ascii_lower(y.name); });
	return out;
}

// ---------------------------------------------------------------- syncrepl

void sync_tracker::begin_refresh()
{
	refreshing_ = true;
	seen_.clear();
	silent_ = cache_.empty() && !cookie_;
}

auto sync_tracker::find(const std::string &uuid) const -> const cached_entry *
{
	const auto it = cache_.find(uuid);
	return it != cache_.end() ? &it->second : nullptr;
}

auto sync_tracker::removed(const std::string &uuid, std::string_view dn) -> std::optional<live_event>
{
	const auto it = cache_.find(uuid);
	if (it == cache_.end()) {
		if (dn.empty() || silent_) {
			return std::nullopt;
		}
		return live_event{ .kind = change_kind::deleted, .dn = std::string(dn), .entry = kind_of_dn(dn) };
	}
	live_event out{ .kind = change_kind::deleted, .dn = it->second.dn, .entry = kind_of(it->second) };
	out.snapshot = std::move(it->second);
	cache_.erase(it);
	if (silent_) {
		return std::nullopt;
	}
	return out;
}

auto sync_tracker::on_entry(const ldap::sync_state &state, cached_entry e) -> std::optional<live_event>
{
	const auto uuid = to_string(state.entry_uuid);
	if (state.cookie) {
		cookie_ = std::string(*state.cookie);
	}
	if (refreshing_) {
		seen_.insert(uuid);
	}
	switch (state.state) {
	case ldap::sync_state_type::present:
		return std::nullopt;
	case ldap::sync_state_type::del:
		return removed(uuid, e.dn);
	case ldap::sync_state_type::add:
	case ldap::sync_state_type::modify:
		break;
	}
	const auto it = cache_.find(uuid);
	if (it == cache_.end()) {
		auto out = silent_ ? std::optional<live_event>{} : std::optional<live_event>{ added_event(e) };
		cache_.emplace(uuid, std::move(e));
		return out;
	}
	auto out = silent_ ? std::nullopt : changed_event(it->second, e);
	it->second = std::move(e);
	return out;
}

auto sync_tracker::on_info(const ldap::sync_info &info) -> std::vector<live_event>
{
	if (info.cookie) {
		cookie_ = std::string(*info.cookie);
	}
	std::vector<live_event> out;
	switch (info.type) {
	case ldap::sync_info_type::new_cookie:
		break;
	case ldap::sync_info_type::refresh_present:
		// The entries not reported present are gone.
		if (refreshing_) {
			std::vector<std::string> gone;
			for (const auto &[uuid, e] : cache_) {
				if (!seen_.contains(uuid)) {
					gone.push_back(uuid);
				}
			}
			for (const auto &uuid : gone) {
				if (auto ev = removed(uuid, {})) {
					out.push_back(std::move(*ev));
				}
			}
		}
		[[fallthrough]];
	case ldap::sync_info_type::refresh_delete:
		if (info.refresh_done) {
			refreshing_ = false;
			silent_ = false;
		}
		break;
	case ldap::sync_info_type::sync_id_set:
		for (const auto &u : info.sync_uuids) {
			const auto uuid = to_string(u);
			if (info.refresh_deletes) {
				if (auto ev = removed(uuid, {})) {
					out.push_back(std::move(*ev));
				}
			} else if (refreshing_) {
				seen_.insert(uuid);
			}
		}
		break;
	}
	return out;
}

void sync_tracker::refresh_required(std::optional<std::string> cookie)
{
	cookie_ = std::move(cookie);
	refreshing_ = false;
}

void sync_tracker::set_cookie(std::optional<std::string> cookie)
{
	if (cookie) {
		cookie_ = std::move(cookie);
	}
}

// ---------------------------------------------------------------- DirSync

auto dirsync_tracker::apply(const ldap::entry &e) -> std::optional<live_event>
{
	const auto *guid = e.find("objectGUID");
	const std::string key = guid != nullptr && !guid->empty() ? hex(guid->front()) : text::ascii_lower(e.dn);
	const auto it = cache_.find(key);
	if (it == cache_.end() && !base_.empty() && !dn_within(e.dn, base_)) {
		return std::nullopt;// elsewhere in the naming context
	}
	if (const auto *deleted = e.find("isDeleted"); deleted != nullptr && !deleted->empty()) {
		if (it == cache_.end()) {
			return loaded_ ? std::optional<live_event>{ live_event{
							   .kind = change_kind::deleted, .dn = std::string(e.dn), .entry = kind_of_dn(e.dn) } }
						   : std::nullopt;
		}
		live_event out{ .kind = change_kind::deleted, .dn = it->second.dn, .entry = kind_of(it->second) };
		out.snapshot = std::move(it->second);
		cache_.erase(it);
		return loaded_ ? std::optional<live_event>{ std::move(out) } : std::nullopt;
	}
	auto changed = cache_entry(e);
	std::erase_if(changed.attributes, [](const auto &a) {
		const auto n = text::ascii_lower(a.name);
		return n == "objectguid" || n == "parentguid" || n == "instancetype";
	});
	if (it == cache_.end()) {
		std::erase_if(changed.attributes, [](const auto &a) { return a.values.empty(); });
		auto out = loaded_ ? std::optional<live_event>{ added_event(changed) } : std::nullopt;
		cache_.emplace(key, std::move(changed));
		return out;
	}
	// Only the attributes sent changed; one with no values was cleared.
	cached_entry merged = it->second;
	merged.dn = changed.dn;
	for (auto &a : changed.attributes) {
		std::erase_if(merged.attributes, [&a](const auto &m) { return text::iequals(m.name, a.name); });
		if (!a.values.empty()) {
			merged.attributes.push_back(std::move(a));
		}
	}
	sort_attributes(merged);
	auto out = loaded_ ? changed_event(it->second, merged) : std::nullopt;
	it->second = std::move(merged);
	return out;
}

auto dirsync_tracker::vanished(std::span<const ldap::entry> present) -> std::vector<live_event>
{
	std::vector<live_event> out;
	if (!loaded_) {
		return out;
	}
	std::unordered_set<std::string> keys;
	for (const auto &e : present) {
		const auto *guid = e.find("objectGUID");
		keys.insert(guid != nullptr && !guid->empty() ? hex(guid->front()) : text::ascii_lower(e.dn));
	}
	for (auto it = cache_.begin(); it != cache_.end();) {
		if (keys.contains(it->first)) {
			++it;
			continue;
		}
		live_event gone{ .kind = change_kind::deleted, .dn = it->second.dn, .entry = kind_of(it->second) };
		gone.snapshot = std::move(it->second);
		out.push_back(std::move(gone));
		it = cache_.erase(it);
	}
	return out;
}

void dirsync_tracker::finish_poll(std::string cookie, bool more_results)
{
	cookie_ = std::move(cookie);
	if (!more_results) {
		loaded_ = true;
	}
}

auto missing_replication_right(const ldap::error &e) -> bool
{
	if (e.code.category() != ldap::result_category()) {
		return false;
	}
	return e.code == ldap::errc::insufficient_access_rights
		   || (e.code == ldap::errc::unwilling_to_perform && e.diagnostic_message.starts_with("00000005"));
}

auto worth_retrying(const ldap::error &e) -> bool
{
	if (e.code == ldap::cond::connection_lost || e.code == ldap::cond::timeout
		|| e.code == ldap::cond::busy_or_unavailable || e.code == std::errc::connection_refused) {
		return true;
	}
	if (e.code.category() == ldap::result_category()) {
		return e.code == ldap::errc::other;
	}
	return e.code.category() == std::system_category() || e.code.category() == std::generic_category()
		   || e.code == ldap::client_errc::not_sent;
}

auto backoff_delay(int attempt) noexcept -> std::chrono::seconds
{
	constexpr int max_seconds = 60;
	int s = 1;
	for (int i = 0; i < attempt && s < max_seconds; ++i) {
		s *= 2;
	}
	return std::chrono::seconds(std::min(s, max_seconds));
}

auto matches(const live_event &e, const live_filter &f) -> bool
{
	if (!f.kinds[static_cast<std::size_t>(e.kind)]) {
		return false;
	}
	if (split_words(f.text).empty()) {
		return true;
	}
	const auto words = split_words(f.text);
	const auto has = [&e](std::string_view w) {
		if (find_folded(e.dn, w) || find_folded(e.old_dn, w)) {
			return true;
		}
		return std::ranges::any_of(e.changes, [w](const attribute_change &c) {
			const auto in = [w](const std::vector<std::string> &values) {
				return std::ranges::any_of(values, [w](const std::string &v) { return find_folded(v, w).has_value(); });
			};
			return find_folded(c.name, w) || in(c.before) || in(c.after);
		});
	};
	return std::ranges::all_of(words, has);
}

auto clock_time(std::chrono::system_clock::time_point t, const date_formatter &dates) -> std::string
{
	return dates.time_of_day(std::chrono::floor<std::chrono::seconds>(t));
}

auto to_json(std::span<const live_event> events) -> std::string
{
	std::string out = "[";
	for (std::size_t i = 0; i < events.size(); ++i) {
		const auto &e = events[i];
		out += i == 0 ? "\n  {" : ",\n  {";
		out += "\"type\": ";
		json_string(out, change_label(e.kind));
		out += ", \"time\": ";
		json_string(out, std::format("{:%FT%TZ}", std::chrono::floor<std::chrono::milliseconds>(e.time)));
		out += ", \"dn\": ";
		json_string(out, e.dn);
		if (!e.old_dn.empty()) {
			out += ", \"oldDn\": ";
			json_string(out, e.old_dn);
		}
		out += ", \"changes\": [";
		for (std::size_t j = 0; j < e.changes.size(); ++j) {
			const auto &c = e.changes[j];
			out += j == 0 ? "{" : ", {";
			out += "\"attribute\": ";
			json_string(out, c.name);
			out += ", \"before\": ";
			json_values(out, c.before);
			out += ", \"after\": ";
			json_values(out, c.after);
			out += '}';
		}
		out += "]}";
	}
	out += events.empty() ? "]\n" : "\n]\n";
	return out;
}

auto resolve_target(const std::deque<live_event> &newest_first, std::uint64_t serial) -> std::optional<event_target>
{
	const auto it = std::ranges::find(newest_first, serial, &live_event::serial);
	if (it == newest_first.end()) {
		return std::nullopt;
	}
	event_target out{ .dn = it->dn };
	if (it->kind == change_kind::deleted) {
		out.deleted = true;
		out.deletion = &*it;
		return out;
	}
	for (auto later = std::make_reverse_iterator(it); later != newest_first.rend(); ++later) {
		if (later->kind == change_kind::renamed && same_dn(later->old_dn, out.dn)) {
			out.dn = later->dn;
		} else if (later->kind == change_kind::deleted && same_dn(later->dn, out.dn)) {
			out.deleted = true;
			out.deletion = &*later;
			return out;
		}
	}
	return out;
}

auto lost_memberships(const std::deque<live_event> &newest_first,
  const live_event &deletion,
  std::chrono::seconds window) -> std::vector<lost_membership>
{
	std::vector<std::string> uids;
	if (deletion.snapshot) {
		if (const auto *uid = deletion.snapshot->find("uid")) {
			uids = uid->values;
		}
	}
	const auto names_deleted = [&](std::string_view attribute, std::string_view value) {
		const auto a = text::ascii_lower(attribute);
		if (a == "memberuid") {
			return std::ranges::find(uids, value) != uids.end();
		}
		if (a == "uniquemember") {
			const auto hash = value.rfind("#'");
			return same_dn(hash == std::string_view::npos ? value : value.substr(0, hash), deletion.dn);
		}
		return a == "member" && same_dn(value, deletion.dn);
	};
	std::vector<lost_membership> out;
	for (const auto &e : newest_first) {
		if (e.kind != change_kind::modified || &e == &deletion) {
			continue;
		}
		const auto gap = e.time > deletion.time ? e.time - deletion.time : deletion.time - e.time;
		if (gap > window) {
			continue;
		}
		for (const auto &c : e.changes) {
			for (const auto &v : c.before) {
				if (names_deleted(c.name, v) && std::ranges::find(c.after, v) == c.after.end()
					&& std::ranges::none_of(out, [&](const lost_membership &m) {
						   return same_dn(m.group, e.dn) && text::iequals(m.attribute, c.name) && m.value == v;
					   })) {
					out.push_back({ .group = e.dn, .attribute = c.name, .value = v });
				}
			}
		}
	}
	return out;
}

auto to_entry(const cached_entry &e) -> ldap::entry
{
	ldap::entry out;
	out.dn = e.dn;
	for (const auto &a : e.attributes) {
		auto &added =
		  out.attributes.emplace_back(ldap::attribute_description::unchecked(a.name), std::initializer_list<std::string_view>{});
		added.values.assign(a.values.begin(), a.values.end());
	}
	return out;
}

}// namespace browser
