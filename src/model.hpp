// The browser's display model: value formatting, attribute rows and the lazily
// loaded DIT tree. No LDAP I/O and no UI.
#pragma once

#include "jhetz/ldap/entry.hpp"

#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace browser {

namespace ldap = jhetz::ldap;

// What an entry is, from its objectClass values, for its icon.
enum class entry_kind : std::uint8_t { other, person, group, unit, domain };

[[nodiscard]] auto kind_of(const std::pmr::vector<std::pmr::string> *object_classes) -> entry_kind;
// Whether to offer setting a password on an entry without one: a person, or
// what is no container (a service account, a device). The schema alone allows
// userPassword on organizational units, domains and Unix groups too.
[[nodiscard]] auto password_fits(entry_kind kind) noexcept -> bool;
// From the leftmost RDN's type alone (dc, ou, o, c...), when objectClass is unknown.
[[nodiscard]] auto kind_of_dn(std::string_view dn) -> entry_kind;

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

// The sections of the entry view, in display order.
enum class section : std::uint8_t { identity, contact, membership, security, other, operational };

[[nodiscard]] auto section_of(std::string_view attribute) noexcept -> section;
[[nodiscard]] auto section_title(section s) noexcept -> std::string_view;

// One row per value; `first` marks an attribute's first value.
struct attribute_row
{
	std::string name{};
	std::string value{};
	std::string full{};
	bool binary = false;
	bool first = true;
	std::size_t index = 0;// the value's position within its attribute
	std::size_t count = 1;// the attribute's values
	section group = section::other;
	std::string summary{};// what the value means ("3 days ago · …"), empty: none
	std::string details{};// more of it, for the value panel
	std::string link{};// a DN the value names
};

// Fills a row's summary, details and link from the raw value.
using row_describer = std::function<void(attribute_row &row, std::string_view raw)>;

// The rows of `user` (objectClass left out) then of `operational`, ordered by
// section, attributes in server order within one.
[[nodiscard]] auto attribute_rows(const ldap::entry &user,
  const ldap::entry *operational = nullptr,
  const row_describer &describe = {}) -> std::vector<attribute_row>;

// The values of `type` in `e`; none when it is absent.
[[nodiscard]] auto values_of(const ldap::entry &e, std::string_view type) -> std::vector<std::string>;
// The first value of `type` in `e`; nullopt when it has none.
[[nodiscard]] auto first_of(const ldap::entry &e, std::string_view type) -> std::optional<std::string>;
// displayName, else cn, else the leftmost RDN's value.
[[nodiscard]] auto display_name(const ldap::entry &e) -> std::string;
// Up to two capital initials of `name`'s words ("JM" for "Jürgen Müller").
[[nodiscard]] auto initials(std::string_view name) -> std::string;
// A stable colour slot in 0..7 for `name`.
[[nodiscard]] auto avatar_slot(std::string_view name) noexcept -> int;
// The parent's DN text, empty for a single RDN.
[[nodiscard]] auto parent_text(std::string_view dn) -> std::string;

// The rows whose attribute name contains `needle`, ignoring ASCII case.
[[nodiscard]] auto filter_rows(const std::vector<attribute_row> &rows, std::string_view needle)
  -> std::vector<attribute_row>;

// The same DN: equal dn_key()s.
[[nodiscard]] auto same_dn(std::string_view a, std::string_view b) -> bool;
// `dn` is `base` or below it.
[[nodiscard]] auto dn_within(std::string_view dn, std::string_view base) -> bool;

// A DN as a lookup key: types in lower case, values case folded with
// LDAPprep (RFC 4518), each RDN's AVAs sorted; the text in ASCII lower case
// when it does not parse. Equal keys name the same entry.
[[nodiscard]] auto dn_key(std::string_view dn) -> std::string;

// The leftmost RDN with its values unescaped ("cn=Jürgen Müller"); the text
// itself if it does not parse, "Root DSE" for the empty DN.
[[nodiscard]] auto rdn_label(std::string_view dn) -> std::string;

// A child found by a one-level search; nullopt: the server did not say whether
// it has children.
struct tree_child
{
	std::string dn{};
	std::optional<bool> has_children{};
	entry_kind kind = entry_kind::other;
};

// Where the next page of a long list starts.
struct page_token
{
	std::string cookie{};// Simple Paged Results (RFC 2696)
	std::int32_t offset = 0;// Virtual List View: the next entry's position, from 1; 0: paged
	std::string context{};// VLV contextID
	std::string sort_key{};// server-side sort (RFC 2891) on this attribute; empty: none
	std::size_t loaded = 0;// entries received so far
	std::int32_t total = -1;// the server's count of them all; -1: unknown

	friend auto operator==(const page_token &, const page_token &) -> bool = default;
};

// One page of a one-level search; `next` while more are left.
struct children_page
{
	std::vector<tree_child> children{};
	std::optional<page_token> next{};
	bool sorted = false;// in the server's order (sorted there): kept as is
};

// A "more" row stands for the children of `dn` not loaded yet; its label
// says how many are.
struct tree_row
{
	std::string dn{};
	std::string label{};
	int depth = 0;
	entry_kind kind = entry_kind::other;
	bool expandable = false;
	bool expanded = false;
	bool loading = false;
	bool more = false;
	bool match = false;// a search result, in the filtered tree
};

// What reveal() did: `load` is the node to search next (now loading), empty
// when there is nothing to load; `visible` once the DN's row is shown.
struct reveal_result
{
	bool visible = false;
	std::string load{};
	std::string dn{};// once visible: the DN as the tree spells it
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
	// Expands `dn` with these children, sorted by label unless `sorted`;
	// `more`: where the rest starts.
	void set_children(std::string_view dn,
	  std::vector<tree_child> children,
	  std::optional<page_token> more = std::nullopt,
	  bool sorted = false);
	// The next page of `dn`'s children, after those loaded (duplicates dropped).
	void append_children(std::string_view dn,
	  std::vector<tree_child> children,
	  std::optional<page_token> more,
	  bool sorted);
	// Where the children of `dn` not loaded yet start; null if none are left.
	[[nodiscard]] auto more(std::string_view dn) const -> const page_token *;
	// Marks the "more" row of `dn` loading; false if it has none or is loading.
	[[nodiscard]] auto load_more(std::string_view dn) -> bool;
	// Ends a failed "more" load: the row stays, to be retried.
	void more_failed(std::string_view dn);
	// Ends a failed load: collapsed, to be retried on the next toggle.
	void set_failed(std::string_view dn);
	// Its children were read (and not forgotten since).
	[[nodiscard]] auto loaded(std::string_view dn) const -> bool;
	// Forgets the children of `dn` and marks it loading; false if unknown.
	[[nodiscard]] auto reload(std::string_view dn) -> bool;
	// Expands the loaded ancestors of `dn` under its root; call again after
	// loading `load`. Neither visible nor a load: not under any root, or gone.
	[[nodiscard]] auto reveal(std::string_view dn) -> reveal_result;

	// Live changes: `dn` under its parent, if that parent's children are
	// loaded (else the parent only becomes expandable). False if nothing shows.
	auto insert(std::string_view dn, entry_kind kind, std::optional<bool> has_children = false) -> bool;
	// Forgets `dn` and what is below it; false if it was not in the tree.
	auto erase(std::string_view dn) -> bool;

	// The visible rows, depth first.
	[[nodiscard]] auto rows() const -> std::vector<tree_row>;

	// For each DN, the loaded node of that DN (compared ignoring ASCII case),
	// as the tree spells it; one walk over the loaded nodes.
	[[nodiscard]] auto known(const std::vector<std::string> &dns) const -> std::vector<std::optional<tree_child>>;
	// Every node loaded, collapsed ones' children included, depth first.
	[[nodiscard]] auto nodes() const -> std::vector<tree_child>;

  private:
	struct node
	{
		std::string dn{};
		std::string label{};
		std::optional<bool> has_children{};
		entry_kind kind = entry_kind::other;
		bool loaded = false;
		bool expanded = false;
		bool loading = false;
		std::optional<page_token> more{};
		bool loading_more = false;
		bool server_order = false;
		std::vector<std::unique_ptr<node>> children{};
	};

	[[nodiscard]] auto find(std::string_view dn) const -> node *;
	// As find(), comparing DNs with same_dn().
	[[nodiscard]] auto find_same(std::string_view dn) const -> node *;
	static void flatten(const node &n, int depth, std::vector<tree_row> &out);

	std::vector<std::unique_ptr<node>> roots_{};
};

}// namespace browser
