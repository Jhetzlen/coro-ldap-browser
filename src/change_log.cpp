#include "change_log.hpp"

#include "file_io.hpp"
#include "ldif.hpp"
#include "model.hpp"
#include "text.hpp"

#include "jhetz/ldap/dn.hpp"
#include "jhetz/ldap/operations.hpp"

#include <algorithm>
#include <array>
#include <charconv>
#include <chrono>
#include <format>
#include <fstream>
#include <optional>
#include <utility>

namespace browser {

namespace {

	using strings = std::vector<std::string>;

	// The same value, as far as can be told without the matching rule: a
	// server may give back a DN or a name spelled its own way.
	auto same_value(std::string_view a, std::string_view b) -> bool
	{
		return a == b || text::iequals(a, b) || (a.find('=') != std::string_view::npos && same_dn(a, b));
	}

	auto position(const strings &list, std::string_view value) -> strings::const_iterator
	{
		const auto exact = std::ranges::find(list, value);
		return exact != list.end() ? exact
								   : std::ranges::find_if(list, [&](const std::string &v) { return same_value(v, value); });
	}

	auto holds(const strings &list, std::string_view value) -> bool { return position(list, value) != list.end(); }

	// Active Directory gave only a window of the values ("member;range=0-1499").
	auto windowed(const ldap::entry &e, std::string_view name) -> bool
	{
		return std::ranges::any_of(e.attributes, [name](const auto &a) {
			const std::string_view type = a.type.text();
			return type.size() > name.size() && text::iequals(type.substr(0, name.size()), name)
				   && text::ascii_lower(type.substr(name.size())).starts_with(";range=");
		});
	}

	// Attributes only the server may set to anything but "now" or 0.
	auto one_way(std::string_view name) -> bool
	{
		return text::iequals(name, "lockoutTime") || text::iequals(name, "pwdLastSet");
	}

	auto whole(const ldap::modify_change &c) -> bool
	{
		return c.operation == ldap::modify_operation::replace || c.operation == ldap::modify_operation::increment
			   || (c.operation == ldap::modify_operation::delete_ && c.modification.values.empty());
	}

	auto to_number(std::string_view text) -> std::optional<std::int64_t>
	{
		std::int64_t n = 0;
		const auto [end, ec] = std::from_chars(text.data(), text.data() + text.size(), n);
		return !text.empty() && ec == std::errc{} && end == text.data() + text.size() ? std::optional(n) : std::nullopt;
	}

	auto to_id(std::string_view text) -> std::uint64_t
	{
		std::uint64_t n = 0;
		(void)std::from_chars(text.data(), text.data() + text.size(), n);
		return n;
	}

	// `dn`, at or below `from`, with `to` in its place; nullopt when it is not.
	auto moved_dn(const std::string &dn, const std::string &from, const std::string &to) -> std::optional<std::string>
	{
		std::string head;
		std::string rest = dn;
		while (!rest.empty()) {
			if (same_dn(rest, from)) {
				return head + to;
			}
			const auto parent = parent_text(rest);
			if (parent.empty() || parent.size() >= rest.size()) {
				break;
			}
			head = dn.substr(0, dn.size() - parent.size());
			rest = parent;
		}
		return std::nullopt;
	}

	constexpr std::array<std::string_view, 5> kinds{ "modify", "add", "rename", "remove", "password" };
	constexpr std::array<std::string_view, 4> states{ "done", "started", "undone", "dropped" };

	template<std::size_t N> auto index_of(const std::array<std::string_view, N> &names, std::string_view name)
	  -> std::optional<std::size_t>
	{
		const auto it = std::ranges::find(names, name);
		return it != names.end() ? std::optional(static_cast<std::size_t>(it - names.begin())) : std::nullopt;
	}

	// "key value", the value in base64: any byte, on one line.
	void put(std::string &out, std::string_view key, std::string_view value)
	{
		out += key;
		out += ' ';
		out += base64(value);
		out += '\n';
	}

	auto who_only(const std::filesystem::path &file) -> std::error_code
	{
		std::error_code ec;
		std::filesystem::permissions(
		  file, std::filesystem::perms::owner_read | std::filesystem::perms::owner_write, ec);
		return ec;
	}

}// namespace

auto secret_attribute(std::string_view name) -> bool
{
	static constexpr std::string_view secrets[] = {
		"userpassword",
		"unicodepwd",
		"authpassword",
		"dbcspwd",
		"sambantpassword",
		"sambalmpassword",
		"krbprincipalkey",
	};
	const auto type = text::ascii_lower(name.substr(0, std::min(name.find(';'), name.size())));
	return std::ranges::find(secrets, type) != std::end(secrets);
}

auto needs_before(std::span<const ldap::modify_change> changes) -> bool
{
	return std::ranges::any_of(
	  changes, [](const auto &c) { return whole(c) && !secret_attribute(std::string_view(c.modification.type)); });
}

auto deltas_of(std::span<const ldap::modify_change> changes, const ldap::entry *before)
  -> std::expected<std::vector<value_delta>, std::string>
{
	std::vector<value_delta> out;
	for (const auto &c : changes) {
		const std::string name(std::string_view(c.modification.type));
		if (secret_attribute(name)) {
			return std::unexpected("it set a password, which is never recorded");
		}
		if (one_way(name)) {
			return std::unexpected(std::format("Active Directory does not let {} be set back", name));
		}
		auto it = std::ranges::find_if(out, [&name](const value_delta &d) { return text::iequals(d.attribute, name); });
		if (it == out.end()) {
			out.push_back({ .attribute = name });
			it = std::prev(out.end());
		}
		auto &d = *it;
		const strings given(c.modification.values.begin(), c.modification.values.end());
		const auto take = [&d](const std::string &v) {
			if (const auto at = position(d.added, v); at != d.added.end()) {
				d.added.erase(at);
			} else {
				d.removed.push_back(v);
			}
		};
		const auto give = [&d](const std::string &v) {
			// Back to exactly what it was: no change. Another spelling is one.
			if (const auto at = std::ranges::find(d.removed, v); at != d.removed.end()) {
				d.removed.erase(at);
			} else {
				d.added.push_back(v);
			}
		};
		if (!whole(c)) {
			const strings stored = before != nullptr ? values_of(*before, name) : strings{};
			for (const auto &v : given) {
				if (c.operation == ldap::modify_operation::add) {
					give(v);
				} else {
					const auto at = position(stored, v);// as the server spells it
					take(at != stored.end() ? *at : v);
				}
			}
			continue;
		}
		if (before == nullptr || windowed(*before, name)) {
			return std::unexpected(std::format("the values {} had could not be read", name));
		}
		// The values at this point of the request.
		strings current;
		for (const auto &v : values_of(*before, name)) {
			if (!holds(d.removed, v)) {
				current.push_back(v);
			}
		}
		current.insert(current.end(), d.added.begin(), d.added.end());
		strings wanted = given;
		if (c.operation == ldap::modify_operation::increment) {
			const auto from = current.size() == 1 ? to_number(current.front()) : std::nullopt;
			const auto by = given.size() == 1 ? to_number(given.front()) : std::nullopt;
			if (!from || !by) {
				return std::unexpected(std::format("the value {} had could not be read", name));
			}
			wanted = { std::to_string(*from + *by) };
		}
		for (const auto &v : current) {
			if (std::ranges::find(wanted, v) == wanted.end()) {
				take(v);
			}
		}
		for (const auto &v : wanted) {
			if (std::ranges::find(current, v) == current.end()) {
				give(v);
			}
		}
	}
	std::erase_if(out, [](const value_delta &d) { return d.removed.empty() && d.added.empty(); });
	return out;
}

auto undo_changes(std::span<const value_delta> deltas, const ldap::entry &now)
  -> std::expected<std::vector<ldap::modify_change>, std::string>
{
	std::vector<ldap::modify_change> out;
	std::string changed;
	for (const auto &d : deltas) {
		if (windowed(now, d.attribute)) {
			// Too many values to compare: the server refuses the request if one is not as expected.
			if (!d.added.empty()) {
				out.push_back(ldap::mod::remove(d.attribute, d.added));
			}
			if (!d.removed.empty()) {
				out.push_back(ldap::mod::add(d.attribute, d.removed));
			}
			continue;
		}
		const auto current = values_of(now, d.attribute);
		// A value only respelled is in both lists: the exact spelling tells.
		const auto there = [&current](const std::string &v) { return std::ranges::find(current, v) != current.end(); };
		const auto loosely = [&current](const std::string &v) { return holds(current, v); };
		const auto respelled = [&d](const std::string &v) { return holds(d.added, v); };
		if (std::ranges::none_of(d.added, there) && std::ranges::all_of(d.removed, there)) {
			continue;// as it was already
		}
		const bool intact = std::ranges::all_of(d.added, loosely)
							&& std::ranges::none_of(d.removed, [&](const std::string &v) {
								   return respelled(v) ? there(v) : loosely(v);
							   });
		if (!intact) {
			changed += (changed.empty() ? "" : ", ") + d.attribute;
			continue;
		}
		if (current.size() == d.added.size()) {
			// Nothing else in it. A replace also works for attributes whose
			// values cannot be compared (a photo).
			out.push_back(d.removed.empty() ? ldap::mod::remove(d.attribute, strings{})
											: ldap::mod::replace(d.attribute, d.removed));
			continue;
		}
		if (!d.added.empty()) {
			strings stored;
			for (const auto &v : d.added) {
				stored.push_back(*position(current, v));
			}
			out.push_back(ldap::mod::remove(d.attribute, stored));
		}
		if (!d.removed.empty()) {
			out.push_back(ldap::mod::add(d.attribute, d.removed));
		}
	}
	if (!changed.empty()) {
		return std::unexpected(std::format("{} was changed again since", changed));
	}
	return out;
}

auto change_title(const change_record &r) -> std::string
{
	switch (r.kind) {
	case write_kind::modify: {
		std::string names;
		constexpr std::size_t shown = 3;
		for (std::size_t i = 0; i < std::min(shown, r.values.size()); ++i) {
			names += (names.empty() ? "" : ", ") + r.values[i].attribute;
		}
		if (r.values.size() > shown) {
			names += std::format(" and {} more", r.values.size() - shown);
		}
		return names.empty() ? std::string("Changed") : "Changed " + names;
	}
	case write_kind::add:
		return r.undoes != 0 ? "Created again" : "Created";
	case write_kind::rename:
		return same_dn(parent_text(r.dn), parent_text(r.new_dn)) ? std::format("Renamed to {}", rdn_label(r.new_dn))
																 : std::format("Moved to {}", parent_text(r.new_dn));
	case write_kind::remove:
		return r.entries.size() > 1
				 ? std::format("Deleted with {} {} below", r.entries.size() - 1, r.entries.size() == 2 ? "entry" : "entries")
				 : std::string("Deleted");
	case write_kind::password:
		return "Password changed";
	}
	return {};
}

auto change_lines(const change_record &r, std::size_t limit) -> std::vector<diff_line>
{
	std::vector<diff_line> out;
	const auto line = [&out](char kind, const std::string &attribute, std::string_view value) {
		out.push_back({ .kind = kind,
		  .attribute = attribute,
		  .text = secret_attribute(attribute) ? std::string("(kept, not shown)") : show_value(attribute, value) });
	};
	for (const auto &d : r.values) {
		if (d.removed.size() == 1 && d.added.size() == 1) {
			out.push_back({ .kind = '~',
			  .attribute = d.attribute,
			  .text = std::format(
				"{} → {}", show_value(d.attribute, d.removed.front()), show_value(d.attribute, d.added.front())) });
			continue;
		}
		for (const auto &v : d.removed) {
			line('-', d.attribute, v);
		}
		for (const auto &v : d.added) {
			line('+', d.attribute, v);
		}
	}
	if (r.kind == write_kind::rename) {
		out.push_back({ .kind = '~', .attribute = "DN", .text = std::format("{} → {}", r.dn, r.new_dn) });
	}
	if (r.entries.size() == 1) {
		for (const auto &a : r.entries.front().attributes) {
			for (const auto &v : a.values) {
				line(r.kind == write_kind::add ? '+' : '-', a.name, v);
			}
		}
	} else {
		for (auto it = r.entries.rbegin(); it != r.entries.rend(); ++it) {
			out.push_back({ .kind = '-', .attribute = "entry", .text = it->dn });
		}
	}
	for (const auto &m : r.memberships) {
		out.push_back({ .kind = '-', .attribute = "member of", .text = m.group });
	}
	if (out.size() > limit) {
		const auto more = out.size() - limit;
		out.resize(limit);
		out.push_back({ .kind = '~', .attribute = "", .text = std::format("and {} more", more) });
	}
	return out;
}

// ---- the file

auto change_log_file(const std::filesystem::path &directory, std::string_view server) -> std::filesystem::path
{
	// Readable, and still one file per server whatever its address holds (a socket's path).
	std::string name;
	std::uint32_t hash = 2166136261U;// FNV-1a
	for (const char c : text::ascii_lower(server)) {
		hash = (hash ^ static_cast<unsigned char>(c)) * 16777619U;
		const bool plain = (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '.' || c == '-';
		name += plain ? c : '_';
	}
	constexpr std::size_t longest = 80;
	return directory / std::format("{}-{:08x}.log", name.substr(0, longest), hash);
}

auto to_text(const change_record &r) -> std::string
{
	std::string out = std::format("change {}\ntime {}\nkind {}\nstate {}\n",
	  r.id,
	  r.time,
	  kinds.at(static_cast<std::size_t>(r.kind)),
	  states.at(static_cast<std::size_t>(r.state)));
	if (r.group != 0) {
		out += std::format("group {}\n", r.group);
	}
	if (r.undoes != 0) {
		out += std::format("undoes {}\n", r.undoes);
	}
	if (r.keep_new_rdn) {
		out += "keep-new-rdn 1\n";
	}
	const std::pair<std::string_view, const std::string *> texts[] = { { "dn", &r.dn },
		{ "who", &r.who },
		{ "label", &r.label },
		{ "blocked", &r.blocked },
		{ "new-dn", &r.new_dn },
		{ "note", &r.note } };
	for (const auto &[key, value] : texts) {
		if (!value->empty()) {
			put(out, key, *value);
		}
	}
	for (const auto &d : r.values) {
		put(out, "attribute", d.attribute);
		for (const auto &v : d.removed) {
			put(out, "-", v);
		}
		for (const auto &v : d.added) {
			put(out, "+", v);
		}
	}
	for (const auto &e : r.entries) {
		put(out, "entry", e.dn);
		for (const auto &a : e.attributes) {
			put(out, "has", a.name);
			for (const auto &v : a.values) {
				put(out, "=", v);
			}
		}
	}
	for (const auto &m : r.memberships) {
		put(out, "in-group", m.group);
		put(out, "in-as", m.attribute);
		put(out, "in-value", m.value);
	}
	out += "end\n";
	return out;
}

auto to_text(std::uint64_t id, change_state state) -> std::string
{
	return std::format("mark {} {}\n", id, states.at(static_cast<std::size_t>(state)));
}

auto parse_changes(std::string_view text) -> std::vector<change_record>
{
	std::vector<change_record> out;
	std::optional<change_record> r;
	bool sound = true;// the record being read
	while (!text.empty()) {
		const auto newline = text.find('\n');
		if (newline == std::string_view::npos) {
			break;// cut short
		}
		const auto line = text.substr(0, newline);
		text.remove_prefix(newline + 1);
		const auto space = std::min(line.find(' '), line.size());
		const auto key = line.substr(0, space);
		const auto value = line.substr(std::min(space + 1, line.size()));
		if (key == "change") {
			r = change_record{ .id = to_id(value) };
			sound = r->id != 0;
			continue;
		}
		if (key == "mark") {
			// A record cut short before it stays out.
			r.reset();
			const auto gap = std::min(value.find(' '), value.size());
			const auto id = to_id(value.substr(0, gap));
			const auto state = index_of(states, value.substr(std::min(gap + 1, value.size())));
			const auto it = std::ranges::find(out, id, &change_record::id);
			if (state && it != out.end()) {
				it->state = static_cast<change_state>(*state);
			}
			continue;
		}
		if (!r) {
			continue;
		}
		if (key == "end") {
			if (sound) {
				out.push_back(std::move(*r));
			}
			r.reset();
			continue;
		}
		if (key == "time") {
			r->time = to_number(value).value_or(0);
		} else if (key == "kind") {
			const auto k = index_of(kinds, value);
			sound = sound && k.has_value();
			r->kind = static_cast<write_kind>(k.value_or(0));
		} else if (key == "state") {
			const auto s = index_of(states, value);
			sound = sound && s.has_value();
			r->state = static_cast<change_state>(s.value_or(0));
		} else if (key == "group") {
			r->group = to_id(value);
		} else if (key == "undoes") {
			r->undoes = to_id(value);
		} else if (key == "keep-new-rdn") {
			r->keep_new_rdn = value == "1";
		} else {
			auto bytes = base64_decode(value);
			const auto last_values = [&]() -> strings * {
				return r->entries.empty() || r->entries.back().attributes.empty() ? nullptr
																				 : &r->entries.back().attributes.back().values;
			};
			if (!bytes) {
				sound = false;
			} else if (key == "dn") {
				r->dn = std::move(*bytes);
			} else if (key == "who") {
				r->who = std::move(*bytes);
			} else if (key == "label") {
				r->label = std::move(*bytes);
			} else if (key == "blocked") {
				r->blocked = std::move(*bytes);
			} else if (key == "new-dn") {
				r->new_dn = std::move(*bytes);
			} else if (key == "note") {
				r->note = std::move(*bytes);
			} else if (key == "attribute") {
				r->values.push_back({ .attribute = std::move(*bytes) });
			} else if ((key == "-" || key == "+") && !r->values.empty()) {
				(key == "-" ? r->values.back().removed : r->values.back().added).push_back(std::move(*bytes));
			} else if (key == "entry") {
				r->entries.push_back({ .dn = std::move(*bytes) });
			} else if (key == "has" && !r->entries.empty()) {
				r->entries.back().attributes.push_back({ .name = std::move(*bytes) });
			} else if (key == "=" && last_values() != nullptr) {
				last_values()->push_back(std::move(*bytes));
			} else if (key == "in-group") {
				r->memberships.push_back({ .group = std::move(*bytes) });
			} else if (key == "in-as" && !r->memberships.empty()) {
				r->memberships.back().attribute = std::move(*bytes);
			} else if (key == "in-value" && !r->memberships.empty()) {
				r->memberships.back().value = std::move(*bytes);
			}
			// Any other key: a later version's, ignored.
		}
	}
	return out;
}

// ---- the log

change_log::change_log(std::filesystem::path file) : file_(std::move(file)) {}

void change_log::load()
{
	if (std::exchange(loaded_, true) || file_.empty()) {
		return;
	}
	std::error_code ec;
	if (!std::filesystem::exists(file_, ec)) {
		return;
	}
	// Twice the limit: what other windows appended since it was last trimmed.
	const auto text = read_file(file_, 2 * max_file_size);
	if (!text) {
		problem_ = std::format("The history in {} could not be read", file_.string());
		file_.clear();// left alone, not written over
		return;
	}
	for (auto &r : parse_changes(*text)) {
		last_id_ = std::max(last_id_, r.id);
		if (r.state != change_state::dropped) {
			records_.push_back(std::make_shared<const change_record>(std::move(r)));
		}
	}
	if (records_.size() > max_records || text->size() > max_file_size) {
		trim();
	}
}

void change_log::trim()
{
	std::size_t size = 0;
	std::size_t first = records_.size();
	while (first > 0 && records_.size() - first < max_records) {
		size += to_text(*records_[first - 1]).size();
		if (size > max_file_size / 2) {
			break;
		}
		--first;
	}
	// Half a batch would be undone by halves.
	while (first > 0 && first < records_.size() && records_[first]->group != 0
		   && records_[first]->group == records_[first - 1]->group) {
		++first;
	}
	records_.erase(records_.begin(), records_.begin() + static_cast<std::ptrdiff_t>(first));
	rewrite();
}

void change_log::append(std::string_view text)
{
	if (file_.empty()) {
		return;
	}
	if (text.size() > max_file_size / 2) {
		problem_ = "The last change was too large to save: it can be undone until the app closes";
		return;
	}
	std::error_code ec;
	std::filesystem::create_directories(file_.parent_path(), ec);
	const bool fresh = !std::filesystem::exists(file_, ec);
	if (fresh) {
		// Private before it holds anything.
		std::ofstream create(file_, std::ios::binary | std::ios::app);
		create.close();
		ec = who_only(file_);
	}
	std::ofstream out(file_, std::ios::binary | std::ios::app);
	out.write(text.data(), static_cast<std::streamsize>(text.size()));
	out.close();
	problem_ = ec || !out ? std::format("The history could not be saved to {}: it lasts until the app closes", file_.string())
						  : std::string();
}

void change_log::rewrite()
{
	std::string text;
	for (const auto &r : records_) {
		text += to_text(*r);
	}
	auto temporary = file_;
	temporary += ".new";
	std::error_code ec;
	std::filesystem::remove(temporary, ec);
	{
		const std::ofstream create(temporary, std::ios::binary);
	}
	if (who_only(temporary) || !write_file(temporary, text)) {
		std::filesystem::remove(temporary, ec);
		return;// the longer file stays
	}
	std::filesystem::rename(temporary, file_, ec);
}

void change_log::notify()
{
	std::function<void()> changed;
	{
		const std::scoped_lock lock(mutex_);
		changed = changed_;
	}
	if (changed) {
		changed();
	}
}

auto change_log::next_id() -> std::uint64_t
{
	const std::scoped_lock lock(mutex_);
	load();
	// The time, so that two windows on one file do not give the same number.
	const auto now = std::chrono::duration_cast<std::chrono::microseconds>(
	  std::chrono::system_clock::now().time_since_epoch())
						 .count();
	last_id_ = std::max(last_id_ + 1, static_cast<std::uint64_t>(now));
	return last_id_;
}

auto change_log::add(change_record r) -> std::uint64_t
{
	r.id = next_id();
	if (r.time == 0) {
		r.time = std::chrono::duration_cast<std::chrono::seconds>(std::chrono::system_clock::now().time_since_epoch()).count();
	}
	const auto id = r.id;
	{
		const std::scoped_lock lock(mutex_);
		append(to_text(r));
		records_.push_back(std::make_shared<const change_record>(std::move(r)));
		std::error_code ec;
		if (!file_.empty() && std::filesystem::file_size(file_, ec) > max_file_size && !ec) {
			trim();
		}
	}
	notify();
	return id;
}

void change_log::set_state(std::uint64_t id, change_state state)
{
	{
		const std::scoped_lock lock(mutex_);
		load();
		const auto it = std::ranges::find_if(records_, [id](const record_ptr &r) { return r->id == id; });
		if (it == records_.end() || (*it)->state == state) {
			return;
		}
		append(to_text(id, state));
		if (state == change_state::dropped) {
			records_.erase(it);
		} else {
			auto copy = std::make_shared<change_record>(**it);
			copy->state = state;
			*it = std::move(copy);
		}
	}
	notify();
}

auto change_log::records() -> std::vector<record_ptr>
{
	const std::scoped_lock lock(mutex_);
	load();
	return records_;
}

auto change_log::find(std::uint64_t id) -> record_ptr
{
	const std::scoped_lock lock(mutex_);
	load();
	const auto it = std::ranges::find_if(records_, [id](const record_ptr &r) { return r->id == id; });
	return it != records_.end() ? *it : nullptr;
}

auto change_log::current_dn(std::string dn, std::uint64_t id) -> std::string
{
	for (const auto &r : records()) {
		if (r->id > id && r->kind == write_kind::rename) {
			if (auto moved = moved_dn(dn, r->dn, r->new_dn)) {
				dn = std::move(*moved);
			}
		}
	}
	return dn;
}

void change_log::clear()
{
	{
		const std::scoped_lock lock(mutex_);
		load();
		records_.clear();
		if (!file_.empty()) {
			std::error_code ec;
			std::filesystem::remove(file_, ec);
			problem_ = ec ? std::format("{} could not be removed", file_.string()) : std::string();
		}
	}
	notify();
}

auto change_log::problem() -> std::string
{
	const std::scoped_lock lock(mutex_);
	load();
	return problem_;
}

void change_log::listen(std::function<void()> changed)
{
	const std::scoped_lock lock(mutex_);
	changed_ = std::move(changed);
}

}// namespace browser
