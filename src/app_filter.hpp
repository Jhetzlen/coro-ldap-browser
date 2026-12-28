// The Directory tree filtered to the search results.
// The rows shown: the filtered tree's while it is on, else the full one's.
#pragma once

#include "app_page.hpp"

namespace browser {

class tree_filtering : public app_page
{
  public:
	explicit tree_filtering(app &a) : app_page(a) {}
	[[nodiscard]] static auto tree_rows(const tab &t) -> std::vector<tree_row>;
	void push(const tab &t);
	// New results (`append`: the next page): the filtered tree built or
	// grown when the toggle is on.
	void show(const std::shared_ptr<tab> &t, const std::vector<search_hit> &hits, bool append);
	// The toggle changed: the filter on, from the results shown, or off.
	void toggled(const std::shared_ptr<tab> &t);
	// Back to the full tree; `restore`: and to the entry selected before.
	void leave(const std::shared_ptr<tab> &t, bool restore);
	// reveal_target in the filtered tree: selected there (true), else the
	// filter turned off for the full tree to show it (false).
	[[nodiscard]] auto reveal(const std::shared_ptr<tab> &t) -> bool;

  private:
	// Reads the kind of the filtered tree's ancestors it only guessed.
	void read_ancestors(const std::shared_ptr<tab> &t, std::vector<std::string> dns);
};

}// namespace browser
