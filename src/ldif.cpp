#include "ldif.hpp"

#include "model.hpp"
#include "server_info.hpp"
#include "text.hpp"

#include "jhetz/ldap/controls.hpp"

#include <charconv>
#include <algorithm>
#include <array>
#include <expected>
#include <format>
#include <utility>

namespace browser {

namespace {

	constexpr std::size_t fold_width = 76;

	struct logical_line
	{
		std::size_t number = 0;
		std::string text{};
	};

	// Unfolded lines grouped by record, comments dropped.
	auto records_of(std::string_view text) -> std::vector<std::vector<logical_line>>
	{
		std::vector<std::vector<logical_line>> out(1);
		bool in_comment = false;
		std::size_t number = 0;
		while (!text.empty() || number == 0) {
			const auto nl = text.find('\n');
			std::string_view line = text.substr(0, nl);
			text = nl == std::string_view::npos ? std::string_view() : text.substr(nl + 1);
			++number;
			if (line.ends_with('\r')) {
				line.remove_suffix(1);
			}
			if (line.empty()) {
				in_comment = false;
				if (!out.back().empty()) {
					out.emplace_back();
				}
			} else if (line.front() == ' ') {
				if (!in_comment && !out.back().empty()) {
					out.back().back().text += line.substr(1);
				}
			} else if (line.front() == '#') {
				in_comment = true;
			} else {
				in_comment = false;
				out.back().push_back({ .number = number, .text = std::string(line) });
			}
			if (nl == std::string_view::npos) {
				break;
			}
		}
		if (out.back().empty()) {
			out.pop_back();
		}
		return out;
	}

	struct attr_value
	{
		std::string name{};
		std::string value{};
	};

	struct bad_record
	{
		std::size_t line;
		std::string message;
	};

	// Whether the line is "name:", with any value; keywords ignore case (RFC 2849).
	auto is_named(std::string_view line, std::string_view name) -> bool
	{
		const auto colon = line.find(':');
		return colon != std::string_view::npos && text::iequals(line.substr(0, colon), name);
	}

	void skip_spaces(std::string_view &text)
	{
		text.remove_prefix(std::min(text.find_first_not_of(' '), text.size()));
	}

	// What a value-spec (RFC 2849) holds: `rest` is the line `number` after
	// the colon that follows `name`.
	auto read_value(std::string_view rest, std::string_view name, std::size_t number, const ldif_url_loader &load)
	  -> std::expected<std::string, bad_record>
	{
		char kind = ' ';
		if (!rest.empty() && (rest.front() == ':' || rest.front() == '<')) {
			kind = rest.front();
			rest.remove_prefix(1);
		}
		skip_spaces(rest);
		if (kind == ':') {
			auto bytes = base64_decode(rest);
			if (!bytes) {
				return std::unexpected(bad_record{ number, std::format("{}: not valid base64", name) });
			}
			return std::move(*bytes);
		}
		if (kind == '<') {
			auto bytes = load ? load(rest) : std::nullopt;
			if (!bytes) {
				return std::unexpected(bad_record{ number, std::format("{}: cannot read {}", name, rest) });
			}
			return std::move(*bytes);
		}
		return std::string(rest);
	}

	auto split(const logical_line &l, const ldif_url_loader &load) -> std::expected<attr_value, bad_record>
	{
		const auto colon = l.text.find(':');
		if (colon == std::string::npos || colon == 0) {
			return std::unexpected(bad_record{ l.number, std::format("\"{}\" is not \"name: value\"", l.text) });
		}
		std::string name = l.text.substr(0, colon);
		auto value = read_value(std::string_view(l.text).substr(colon + 1), name, l.number, load);
		if (!value) {
			return std::unexpected(std::move(value.error()));
		}
		return attr_value{ .name = std::move(name), .value = std::move(*value) };
	}

	void add_value(std::vector<edit_attribute> &attributes, std::string name, std::string value)
	{
		const auto it =
		  std::ranges::find_if(attributes, [&name](const auto &a) { return text::iequals(a.name, name); });
		if (it != attributes.end()) {
			it->values.push_back(std::move(value));
			return;
		}
		attributes.push_back({ .name = std::move(name), .values = { std::move(value) } });
	}

	// The lines of one record, taken in order.
	struct record_reader
	{
		const std::vector<logical_line> &lines;
		const ldif_url_loader &load;
		std::size_t i = 0;

		[[nodiscard]] auto done() const -> bool { return i >= lines.size(); }
		[[nodiscard]] auto line() const -> const logical_line & { return lines[i]; }
		auto next() -> std::expected<attr_value, bad_record> { return split(lines[i++], load); }
	};

	auto read_dn(record_reader &in) -> std::expected<std::string, bad_record>
	{
		const std::size_t at = in.line().number;
		auto dn = in.next();
		if (!dn) {
			return std::unexpected(dn.error());
		}
		if (!text::iequals(dn->name, "dn")) {
			return std::unexpected(bad_record{ at, std::format("expected \"dn:\", found \"{}\"", dn->name) });
		}
		if (!is_text(dn->value)) {
			return std::unexpected(bad_record{ at, "the DN is not UTF-8 text" });
		}
		return std::move(dn->value);
	}

	// Digits in groups separated by single dots.
	auto is_oid(std::string_view text) -> bool
	{
		return !text.empty() && !text.starts_with('.') && !text.ends_with('.') && !text.contains("..")
			   && text.find_first_not_of("0123456789.") == std::string_view::npos;
	}

	// "control: OID", " true" or " false" (the default), and a value-spec, the
	// last two optional.
	auto read_control(record_reader &in) -> std::expected<ldif_control, bad_record>
	{
		const auto &[number, line] = in.line();
		++in.i;
		std::string_view rest = std::string_view(line).substr(line.find(':') + 1);
		skip_spaces(rest);
		const auto oid = rest.substr(0, rest.find_first_of(" :"));
		if (!is_oid(oid)) {
			return std::unexpected(bad_record{ number, std::format("\"{}\" does not name a control by its OID", line) });
		}
		ldif_control out{ .oid = std::string(oid) };
		rest.remove_prefix(oid.size());
		if (rest.starts_with(' ')) {
			skip_spaces(rest);
			const auto word = rest.substr(0, rest.find(':'));
			out.critical = text::iequals(word, "true");
			if (!out.critical && !text::iequals(word, "false")) {
				return std::unexpected(bad_record{
				  number, std::format("control {}: expected true or false, found \"{}\"", out.oid, word) });
			}
			rest.remove_prefix(word.size());
		}
		if (!rest.empty()) {
			auto value = read_value(rest.substr(1), std::format("control {}", out.oid), number, in.load);
			if (!value) {
				return std::unexpected(std::move(value.error()));
			}
			out.value = std::move(*value);
		}
		return out;
	}

	auto read_changetype(record_reader &in) -> std::expected<ldif_change, bad_record>
	{
		const std::size_t at = in.line().number;
		const auto type = in.next();
		if (!type) {
			return std::unexpected(type.error());
		}
		if (text::iequals(type->value, "add")) {
			return ldif_change::add;
		}
		if (text::iequals(type->value, "delete")) {
			return ldif_change::remove;
		}
		if (text::iequals(type->value, "modify")) {
			return ldif_change::modify;
		}
		if (text::iequals(type->value, "modrdn") || text::iequals(type->value, "moddn")) {
			return ldif_change::modrdn;
		}
		return std::unexpected(bad_record{ at, std::format("unknown changetype \"{}\"", type->value) });
	}

	auto read_attributes(record_reader &in, ldif_record &r) -> std::expected<void, bad_record>
	{
		while (!in.done()) {
			auto v = in.next();
			if (!v) {
				return std::unexpected(v.error());
			}
			add_value(r.attributes, std::move(v->name), std::move(v->value));
		}
		if (r.attributes.empty()) {
			return std::unexpected(bad_record{ r.line, "an entry to add needs attributes" });
		}
		return {};
	}

	auto read_modrdn(record_reader &in, ldif_record &r) -> std::expected<void, bad_record>
	{
		while (!in.done()) {
			const std::size_t at = in.line().number;
			auto v = in.next();
			if (!v) {
				return std::unexpected(v.error());
			}
			if (text::iequals(v->name, "newrdn")) {
				r.new_rdn = std::move(v->value);
			} else if (text::iequals(v->name, "deleteoldrdn")) {
				if (v->value != "0" && v->value != "1") {
					return std::unexpected(bad_record{ at, "deleteoldrdn is 0 or 1" });
				}
				r.delete_old_rdn = v->value == "1";
			} else if (text::iequals(v->name, "newsuperior")) {
				r.new_superior = std::move(v->value);
			} else {
				return std::unexpected(bad_record{ at, std::format("unexpected \"{}\" in a modrdn", v->name) });
			}
		}
		if (r.new_rdn.empty()) {
			return std::unexpected(bad_record{ r.line, "a modrdn needs newrdn" });
		}
		return {};
	}

	auto operation_named(std::string_view name) -> std::optional<ldif_operation>
	{
		if (text::iequals(name, "add")) {
			return ldif_operation::add;
		}
		if (text::iequals(name, "delete")) {
			return ldif_operation::remove;
		}
		if (text::iequals(name, "replace")) {
			return ldif_operation::replace;
		}
		if (text::iequals(name, "increment")) {
			return ldif_operation::increment;
		}
		return std::nullopt;
	}

	// One operation of a modify, its "-" included.
	auto read_modification(record_reader &in) -> std::expected<ldif_modification, bad_record>
	{
		const std::size_t at = in.line().number;
		const auto op = in.next();
		if (!op) {
			return std::unexpected(op.error());
		}
		const auto operation = operation_named(op->name);
		if (!operation) {
			return std::unexpected(
			  bad_record{ at, std::format("expected add, delete, replace or increment, found \"{}\"", op->name) });
		}
		ldif_modification m{ .operation = *operation, .attribute = op->value };
		while (!in.done() && in.line().text != "-") {
			const std::size_t value_at = in.line().number;
			auto v = in.next();
			if (!v) {
				return std::unexpected(v.error());
			}
			if (!text::iequals(v->name, m.attribute)) {
				return std::unexpected(bad_record{
				  value_at, std::format("\"{}\" in the {} of {}: end it with \"-\"", v->name, op->name, m.attribute) });
			}
			m.values.push_back(std::move(v->value));
		}
		if (!in.done()) {
			++in.i;// "-"
		}
		if (m.operation == ldif_operation::add && m.values.empty()) {
			return std::unexpected(bad_record{ at, std::format("add: {} needs a value", m.attribute) });
		}
		return m;
	}

	auto read_modifications(record_reader &in, ldif_record &r) -> std::expected<void, bad_record>
	{
		while (!in.done()) {
			auto m = read_modification(in);
			if (!m) {
				return std::unexpected(m.error());
			}
			r.modifications.push_back(std::move(*m));
		}
		if (r.modifications.empty()) {
			return std::unexpected(bad_record{ r.line, "a modify needs changes" });
		}
		return {};
	}

	// What follows the DN and the changetype, as `r.change` has it.
	auto read_body(record_reader &in, ldif_record &r) -> std::expected<void, bad_record>
	{
		switch (r.change) {
		case ldif_change::add:
			return read_attributes(in, r);
		case ldif_change::remove:
			if (!in.done()) {
				return std::unexpected(bad_record{ in.line().number, "nothing may follow \"changetype: delete\"" });
			}
			break;
		case ldif_change::modrdn:
			return read_modrdn(in, r);
		case ldif_change::modify:
			return read_modifications(in, r);
		}
		return {};
	}

	auto parse_record(const std::vector<logical_line> &lines, const ldif_url_loader &load)
	  -> std::expected<ldif_record, bad_record>
	{
		record_reader in{ .lines = lines, .load = load };
		auto dn = read_dn(in);
		if (!dn) {
			return std::unexpected(dn.error());
		}
		ldif_record r{ .dn = std::move(*dn), .content = true, .line = lines[0].number };
		while (!in.done() && is_named(in.line().text, "control")) {
			auto c = read_control(in);
			if (!c) {
				return std::unexpected(std::move(c.error()));
			}
			r.controls.push_back(std::move(*c));
		}
		if (!in.done() && is_named(in.line().text, "changetype")) {
			const auto change = read_changetype(in);
			if (!change) {
				return std::unexpected(change.error());
			}
			r.content = false;
			r.change = *change;
		}
		if (auto body = read_body(in, r); !body) {
			return std::unexpected(body.error());
		}
		return r;
	}

	constexpr std::string_view alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

	auto operation_name(ldif_operation op) -> std::string_view
	{
		switch (op) {
		case ldif_operation::add:
			return "add";
		case ldif_operation::remove:
			return "delete";
		case ldif_operation::replace:
			return "replace";
		case ldif_operation::increment:
			return "increment";
		}
		return "add";
	}

	auto control_line(const ldif_control &c) -> std::string
	{
		const auto head = std::format("control: {}{}", c.oid, c.critical ? " true" : "");
		return c.value ? ldif_line(head, *c.value) : ldif_fold(head) + '\n';
	}

	auto changes_text(const ldif_record &r) -> std::string
	{
		switch (r.change) {
		case ldif_change::add: {
			std::size_t values = 0;
			for (const auto &a : r.attributes) {
				values += a.values.size();
			}
			return std::format("{} attribute{}, {} value{}",
			  r.attributes.size(),
			  r.attributes.size() == 1 ? "" : "s",
			  values,
			  values == 1 ? "" : "s");
		}
		case ldif_change::modify: {
			std::string out;
			for (const auto &m : r.modifications) {
				out += std::format("{}{} {}", out.empty() ? "" : ", ", operation_name(m.operation), m.attribute);
			}
			return out;
		}
		case ldif_change::remove:
			return "the entry";
		case ldif_change::modrdn:
			return r.new_superior.empty() ? std::format("to {}", r.new_rdn)
										  : std::format("to {} under {}", r.new_rdn, r.new_superior);
		}
		return {};
	}

	// Would a spreadsheet run it? "+33 1 23" and "-5" are only numbers.
	auto formula(std::string_view text) -> bool
	{
		if (text.empty()) {
			return false;
		}
		const char first = text.front();
		return first == '=' || first == '@' || first == '\t'
			   || ((first == '+' || first == '-') && text.find_first_not_of("0123456789+-.,()/ \r\n") != std::string_view::npos);
	}

	auto csv_cell(std::string_view value) -> std::string
	{
		// Anyone who may edit their own entry chooses these values.
		std::string text = formula(value) ? "'" + std::string(value) : std::string(value);
		const bool quote =
		  text.find_first_of(",\"\r\n") != std::string_view::npos || text.starts_with(' ') || text.ends_with(' ');
		if (!quote) {
			return text;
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

}// namespace

auto has_control(std::span<const ldif_control> controls, std::string_view oid) -> bool
{
	return std::ranges::contains(controls, oid, &ldif_control::oid);
}

auto deletes_tree(std::span<const ldif_control> controls) -> bool
{
	return has_control(controls, tree_delete_control) || has_control(controls, tree_delete_ex_control);
}

auto undeleted_dn(const ldif_record &r) -> std::string
{
	for (const auto &m : r.modifications) {
		if (m.operation == ldif_operation::replace && m.values.size() == 1
			&& text::iequals(m.attribute, "distinguishedName")) {
			return m.values.front();
		}
	}
	return {};
}

auto base64_decode(std::string_view text) -> std::optional<std::string>
{
	std::string out;
	out.reserve(text.size() * 3 / 4);
	std::uint32_t bits = 0;
	int count = 0;
	std::size_t padding = 0;
	for (const char c : text) {
		if (c == '=') {
			++padding;
			continue;
		}
		if (padding > 0) {
			return std::nullopt;
		}
		const auto at = alphabet.find(c);
		if (at == std::string_view::npos) {
			return std::nullopt;
		}
		bits = (bits << 6U) | static_cast<std::uint32_t>(at);
		count += 6;
		if (count >= 8) {
			count -= 8;
			out.push_back(static_cast<char>((bits >> static_cast<unsigned>(count)) & 0xFFU));
		}
	}
	if (padding > 2 || count >= 6) {
		return std::nullopt;
	}
	return out;
}

auto parse_ldif(std::string_view text, const ldif_url_loader &load) -> ldif_document
{
	ldif_document doc;
	auto groups = records_of(text);
	if (!groups.empty() && is_named(groups.front().front().text, "version")) {
		const auto &v = groups.front().front();
		if (!text::iequals(v.text, "version: 1") && !text::iequals(v.text, "version:1")) {
			doc.problems.push_back({ .line = v.number, .message = "only LDIF version 1 is known" });
		}
		groups.front().erase(groups.front().begin());
		if (groups.front().empty()) {
			groups.erase(groups.begin());
		}
	}
	for (const auto &lines : groups) {
		auto r = parse_record(lines, load);
		if (r) {
			doc.records.push_back(std::move(*r));
		} else {
			doc.problems.push_back({ .line = r.error().line, .message = std::move(r.error().message) });
		}
	}
	return doc;
}

auto ldif_safe(std::string_view value) noexcept -> bool
{
	if (value.empty()) {
		return true;
	}
	const auto first = static_cast<unsigned char>(value.front());
	if (first == ' ' || first == ':' || first == '<' || value.back() == ' ') {
		return false;
	}
	return std::ranges::none_of(value, [](char ch) {
		const auto c = static_cast<unsigned char>(ch);
		return c == 0 || c == '\n' || c == '\r' || c >= 0x80;
	});
}

auto ldif_fold(std::string_view line) -> std::string
{
	if (line.size() <= fold_width) {
		return std::string(line);
	}
	std::string out(line.substr(0, fold_width));
	for (std::size_t at = fold_width; at < line.size(); at += fold_width - 1) {
		out += "\n ";
		out += line.substr(at, fold_width - 1);
	}
	return out;
}

auto ldif_line(std::string_view name, std::string_view value) -> std::string
{
	std::string line(name);
	if (value.empty()) {
		line += ':';
	} else if (ldif_safe(value)) {
		line += ": ";
		line += value;
	} else {
		line += ":: ";
		line += base64(value);
	}
	return ldif_fold(line) + '\n';
}

auto to_ldif(const ldap::entry &e) -> std::string
{
	std::string out = ldif_line("dn", e.dn);
	for (const auto &a : e.attributes) {
		for (const auto &v : a.values) {
			out += ldif_line(a.type.text(), v);
		}
	}
	return out + '\n';
}

auto to_ldif(const ldif_record &r) -> std::string
{
	std::string out = ldif_line("dn", r.dn);
	for (const auto &c : r.controls) {
		out += control_line(c);
	}
	if (!r.content) {
		constexpr std::array types{ "add", "modify", "delete", "modrdn" };
		out += std::format("changetype: {}\n", types[static_cast<std::size_t>(r.change)]);
	}
	switch (r.change) {
	case ldif_change::add:
		for (const auto &a : r.attributes) {
			for (const auto &v : a.values) {
				out += ldif_line(a.name, v);
			}
		}
		break;
	case ldif_change::remove:
		break;
	case ldif_change::modrdn:
		out += ldif_line("newrdn", r.new_rdn);
		out += std::format("deleteoldrdn: {}\n", r.delete_old_rdn ? 1 : 0);
		if (!r.new_superior.empty()) {
			out += ldif_line("newsuperior", r.new_superior);
		}
		break;
	case ldif_change::modify:
		for (const auto &m : r.modifications) {
			out += ldif_fold(std::format("{}: {}", operation_name(m.operation), m.attribute)) + '\n';
			for (const auto &v : m.values) {
				out += ldif_line(m.attribute, v);
			}
			out += "-\n";
		}
		break;
	}
	return out + '\n';
}

auto to_ldif(std::span<const ldap::entry> entries) -> std::string
{
	std::string out(ldif_version);
	out += '\n';
	for (const auto &e : entries) {
		out += to_ldif(e);
	}
	return out;
}

auto file_url_path(std::string_view url) -> std::optional<std::string>
{
	constexpr std::string_view scheme = "file://";
	if (!text::iequals(url.substr(0, scheme.size()), scheme)) {
		return std::nullopt;
	}
	url.remove_prefix(scheme.size());
	std::string path;
	for (std::size_t i = 0; i < url.size(); ++i) {
		if (url[i] == '%' && i + 2 < url.size()) {
			int v = 0;
			const auto [p, ec] = std::from_chars(url.data() + i + 1, url.data() + i + 3, v, 16);
			if (ec == std::errc{} && p == url.data() + i + 3) {
				path.push_back(static_cast<char>(v));
				i += 2;
				continue;
			}
		}
		path.push_back(url[i]);
	}
	const auto slash = [&path](std::size_t i) { return i < path.size() && (path[i] == '/' || path[i] == '\\'); };
	if (!slash(0) || slash(1)) {
		return std::nullopt;
	}
#ifdef _WIN32
	path.erase(0, 1);// "/C:/x"
#endif
	return path;
}

auto to_csv(std::span<const ldap::entry> entries) -> std::string
{
	std::vector<std::string> columns;
	for (const auto &e : entries) {
		for (const auto &a : e.attributes) {
			if (std::ranges::none_of(columns, [&a](const std::string &c) { return text::iequals(c, a.type.text()); })) {
				columns.emplace_back(a.type.text());
			}
		}
	}
	return to_csv(entries, columns);
}

auto to_csv(std::span<const ldap::entry> entries, std::span<const std::string> columns) -> std::string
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

auto change_label(ldif_change c) -> std::string_view
{
	switch (c) {
	case ldif_change::add:
		return "Add";
	case ldif_change::modify:
		return "Modify";
	case ldif_change::remove:
		return "Delete";
	case ldif_change::modrdn:
		return "Rename";
	}
	return "Add";
}

auto record_summary(const ldif_record &r) -> std::string
{
	std::string out = changes_text(r);
	std::string_view before = ", with ";
	for (const auto &c : r.controls) {
		out += before;
		out += control_name(c.oid);
		if (c.oid == ldap::proxied_authorization_oid && c.value) {
			out += c.value->empty() ? std::string(" as anonymous") : std::format(" as {:?}", *c.value);
		}
		before = ", ";
	}
	return out;
}

}// namespace browser
