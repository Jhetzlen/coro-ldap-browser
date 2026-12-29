// LDIF (RFC 2849): content and change records read and written, and CSV
// export. No I/O.
#pragma once

#include "edit.hpp"

#include "jhetz/ldap/entry.hpp"

#include <cstddef>
#include <cstdint>
#include <functional>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace browser {

enum class ldif_change : std::uint8_t { add, modify, remove, modrdn };

enum class ldif_operation : std::uint8_t { add, remove, replace, increment };

struct ldif_modification
{
	ldif_operation operation = ldif_operation::add;
	std::string attribute{};
	std::vector<std::string> values{};// none: the whole attribute (remove), or empty it (replace)

	friend auto operator==(const ldif_modification &, const ldif_modification &) -> bool = default;
};

// A control the record asks to be sent with (RFC 4511 section 4.1.11).
struct ldif_control
{
	std::string oid{};
	bool critical = false;
	std::optional<std::string> value{};

	friend auto operator==(const ldif_control &, const ldif_control &) -> bool = default;
};

struct ldif_record
{
	std::string dn{};
	ldif_change change = ldif_change::add;
	bool content = false;// no changetype: a content record, added on import
	std::vector<edit_attribute> attributes{};// add
	std::vector<ldif_modification> modifications{};// modify
	std::string new_rdn{};// modrdn
	bool delete_old_rdn = true;
	std::string new_superior{};// empty: the same parent
	std::vector<ldif_control> controls{};
	std::size_t line = 0;// where the record starts, from 1; 0 when made, not read

	friend auto operator==(const ldif_record &, const ldif_record &) -> bool = default;
};

struct ldif_problem
{
	std::size_t line = 0;
	std::string message{};
};

struct ldif_document
{
	std::vector<ldif_record> records{};
	std::vector<ldif_problem> problems{};// records left out, with why
};

// The bytes an "attr:< URL" names; nullopt if they cannot be read.
using ldif_url_loader = std::function<std::optional<std::string>(std::string_view url)>;
// The local path of a file:// URL, percent-decoded. None for another scheme,
// or for a host ("file://server/x", "file:////server/x"): Windows would sign
// in to it with the user's own account.
[[nodiscard]] auto file_url_path(std::string_view url) -> std::optional<std::string>;

// Every record that parses; the others in `problems`. Without a loader, URL
// values are problems.
[[nodiscard]] auto parse_ldif(std::string_view text, const ldif_url_loader &load = {}) -> ldif_document;

// SAFE-STRING (RFC 2849): ASCII without NUL, CR or LF, not starting with a
// space, ':' or '<', and not ending with a space. Anything else (UTF-8
// included) is written base64.
[[nodiscard]] auto ldif_safe(std::string_view value) noexcept -> bool;
// "name: value" or "name:: base64", folded at 76 columns, with its newline.
[[nodiscard]] auto ldif_line(std::string_view name, std::string_view value) -> std::string;
// A line longer than 76 columns split, continuations starting with a space.
[[nodiscard]] auto ldif_fold(std::string_view line) -> std::string;

inline constexpr std::string_view ldif_version = "version: 1\n";

// A content record of the entry, blank line after.
[[nodiscard]] auto to_ldif(const ldap::entry &e) -> std::string;
// Any record, blank line after.
[[nodiscard]] auto to_ldif(const ldif_record &r) -> std::string;
// version: 1, then every entry.
[[nodiscard]] auto to_ldif(std::span<const ldap::entry> entries) -> std::string;

// RFC 4180, UTF-8 with a byte order mark: a dn column, then `columns` in
// order; values of one attribute on separate lines of a cell, binary ones
// base64. A cell with a comma, quote, line break or leading or trailing
// space is quoted; one a spreadsheet would run as a formula gets a "'" first.
[[nodiscard]] auto to_csv(std::span<const ldap::entry> entries, std::span<const std::string> columns) -> std::string;
// As above with each attribute as a column, in the order first seen.
[[nodiscard]] auto to_csv(std::span<const ldap::entry> entries) -> std::string;

// Whether `oid` is among them.
[[nodiscard]] auto has_control(std::span<const ldif_control> controls, std::string_view oid) -> bool;
// Whether one asks a delete to take everything below the entry too.
[[nodiscard]] auto deletes_tree(std::span<const ldif_control> controls) -> bool;
// The DN an undelete (MS-ADTS 3.1.1.5.3.7.2) gives the entry back; empty for another record.
[[nodiscard]] auto undeleted_dn(const ldif_record &r) -> std::string;

[[nodiscard]] auto base64_decode(std::string_view text) -> std::optional<std::string>;

// "Add", "Modify", "Delete", "Rename"; a one-line summary of what it changes,
// its controls by name, Proxied authorization with the identity it asks for.
[[nodiscard]] auto change_label(ldif_change c) -> std::string_view;
[[nodiscard]] auto record_summary(const ldif_record &r) -> std::string;

}// namespace browser
