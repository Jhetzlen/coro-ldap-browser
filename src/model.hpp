// The browser's display model: value formatting, attribute rows and the lazily
// loaded DIT tree. No LDAP I/O and no UI.
#pragma once

#include "jhetz/ldap/entry.hpp"

#include <cstddef>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace browser {

namespace ldap = jhetz::ldap;

// Well-formed UTF-8 with no control characters other than tab, CR and LF.
[[nodiscard]] auto is_text(std::string_view value) noexcept -> bool;
[[nodiscard]] auto base64(std::string_view bytes) -> std::string;

struct display_value
{
	std::string text{};
	bool binary = false;
};

// Values up to this size are shown as base64, larger ones as "<n bytes>".
inline constexpr std::size_t max_base64_bytes = 96;

[[nodiscard]] auto format_value(std::string_view type, std::string_view value) -> display_value;

// One row per value; `first` marks an attribute's first value.
struct attribute_row
{
	std::string name{};
	std::string value{};
	bool binary = false;
	bool first = true;
};

[[nodiscard]] auto attribute_rows(const ldap::entry &e) -> std::vector<attribute_row>;

// The leftmost RDN with its values unescaped ("cn=Jürgen Müller"); the text
// itself if it does not parse, "Root DSE" for the empty DN.
[[nodiscard]] auto rdn_label(std::string_view dn) -> std::string;

// A child found by a one-level search; nullopt: the server did not say whether
// it has children.
struct tree_child
{
	std::string dn{};
	std::optional<bool> has_children{};
};

struct tree_row
{
	std::string dn{};
	std::string label{};
	int depth = 0;
	bool expandable = false;
	bool expanded = false;
	bool loading = false;
};

enum class toggle_result {
	none,// no such node, or a leaf
	expanded,
	collapsed,
	needs_load,// marked loading: search its children, then set_children()
};

// The DIT as loaded so far, roots first.
class dit_tree
{
  public:
	// Roots are labelled with their whole DN.
	void reset(const std::vector<std::string> &roots);
	void clear() { roots_.clear(); }

	[[nodiscard]] auto toggle(std::string_view dn) -> toggle_result;
	// Expands `dn` with these children, sorted by label.
	void set_children(std::string_view dn, std::vector<tree_child> children);
	// Ends a failed load: collapsed, to be retried on the next toggle.
	void set_failed(std::string_view dn);

	// The visible rows, depth first.
	[[nodiscard]] auto rows() const -> std::vector<tree_row>;

  private:
	struct node
	{
		std::string dn{};
		std::string label{};
		std::optional<bool> has_children{};
		bool loaded = false;
		bool expanded = false;
		bool loading = false;
		std::vector<std::unique_ptr<node>> children{};
	};

	[[nodiscard]] auto find(std::string_view dn) const -> node *;
	static void flatten(const node &n, int depth, std::vector<tree_row> &out);

	std::vector<std::unique_ptr<node>> roots_{};
};

}// namespace browser
