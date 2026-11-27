// The Directory tree while a search is shown: the result entries and the
// path from their tree root down to each, expanded. Built from the DNs
// alone (no container is listed); the loaded tree lends its spelling and
// icons, and the ancestors it does not know are left to read one by one.
// No LDAP I/O and no UI.
#pragma once

#include "model.hpp"

#include <cstddef>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

namespace browser {

// A search result, for the filtered tree.
struct filter_match
{
	std::string dn{};
	entry_kind kind = entry_kind::other;
};

class filtered_tree
{
  public:
	// Empty, under these roots (as dit_tree::reset()).
	void reset(const std::vector<std::string> &roots);
	void clear();

	// Adds results, the first page or the next, each with its path from the
	// deepest root it is under (or alone at the top when under none),
	// expanded; repeated DNs are ignored. `full`: the loaded tree, whose
	// nodes give their spelling and kind. Returns the ancestors added whose
	// kind is only guessed from their RDN (at most `max_unknown`), to read.
	auto add(std::span<const filter_match> matches, const dit_tree *full = nullptr, std::size_t max_unknown = 64)
	  -> std::vector<std::string>;
	// The kind read for an ancestor.
	void set_kind(std::string_view dn, entry_kind kind);

	// Collapses or expands a node with filtered children; none for a leaf.
	[[nodiscard]] auto toggle(std::string_view dn) -> toggle_result;
	// The DN as the filtered tree spells it, if it has that node.
	[[nodiscard]] auto find(std::string_view dn) const -> std::optional<std::string>;
	[[nodiscard]] auto matches() const noexcept -> std::size_t { return matches_; }
	[[nodiscard]] auto empty() const noexcept -> bool { return top_.empty(); }

	// The visible rows, depth first; results have `match` set.
	[[nodiscard]] auto rows() const -> std::vector<tree_row>;

  private:
	struct node
	{
		std::string dn{};
		std::string label{};
		entry_kind kind = entry_kind::other;
		bool match = false;
		bool expanded = true;
		bool guessed = false;// kind from the RDN only
		std::vector<std::unique_ptr<node>> children{};
	};

	// The node for `dn` under `parent` (a top node when null), made if new.
	auto child(node *parent, const std::string &dn, bool root, bool &made) -> node *;
	[[nodiscard]] auto lookup(std::string_view dn) const -> node *;
	static void flatten(const node &n, int depth, std::vector<tree_row> &out);

	std::vector<std::string> roots_{};
	std::vector<std::unique_ptr<node>> top_{};// in roots_ order, then the others
	std::unordered_map<std::string, node *> index_{};// by dn_key()
	std::size_t matches_ = 0;
};

}// namespace browser
