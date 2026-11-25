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

// What a binary value looks like ("image/jpeg"), empty if unknown.
[[nodiscard]] auto sniff_media_type(std::string_view bytes) noexcept -> std::string_view;

// `text` fits one line: the first line of a text value, cut at
// max_line_chars code points, or "<n bytes, image/jpeg>" for a binary one.
// `full` is the whole text, or the base64 of a binary value.
struct display_value
{
	std::string text{};
	std::string full{};
	bool binary = false;
};

inline constexpr std::size_t max_line_chars = 200;

[[nodiscard]] auto format_value(std::string_view type, std::string_view value) -> display_value;

// One row per value; `first` marks an attribute's first value.
struct attribute_row
{
	std::string name{};
	std::string value{};
	std::string full{};
	bool binary = false;
	bool first = true;
};

[[nodiscard]] auto attribute_rows(const ldap::entry &e) -> std::vector<attribute_row>;
// The rows whose attribute name contains `needle`, ignoring ASCII case.
[[nodiscard]] auto filter_rows(const std::vector<attribute_row> &rows, std::string_view needle)
  -> std::vector<attribute_row>;

// The same DN, compared on its RFC 4514 form ignoring ASCII case.
[[nodiscard]] auto same_dn(std::string_view a, std::string_view b) -> bool;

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

// What reveal() did: `load` is the node to search next (now loading), empty
// when there is nothing to load; `visible` once the DN's row is shown.
struct reveal_result
{
	bool visible = false;
	std::string load{};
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
	// Forgets the children of `dn` and marks it loading; false if unknown.
	[[nodiscard]] auto reload(std::string_view dn) -> bool;
	// Expands the loaded ancestors of `dn` under its root; call again after
	// loading `load`. Neither visible nor a load: not under any root, or gone.
	[[nodiscard]] auto reveal(std::string_view dn) -> reveal_result;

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
