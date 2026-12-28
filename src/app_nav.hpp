// Back and forward, bookmarks, the Ctrl+K palette.
#pragma once

#include "app_page.hpp"

namespace browser {

class navigation : public app_page
{
  public:
	explicit navigation(app &a) : app_page(a) {}
	// Opens `dn` (read even when the tree has not loaded it) and shows it in the tree.
	void go_to(const std::shared_ptr<tab> &t, const std::string &dn);
	// The saved connection of the tab (by its title), else none.
	[[nodiscard]] auto saved_profile(const tab &t) const -> const profile *;
	[[nodiscard]] auto saved_profile(const tab &t) -> profile *;
	void connect_callbacks();
	void push(const tab &t);
	// `dn` selected in t: a step of its history (none for a back or forward step).
	void visited(tab &t, const std::string &dn);

  private:
	// Back (-1) or forward (1), once pending edits are settled.
	void step_history(const std::shared_ptr<tab> &t, int step);
	// The saved connection's bookmarks (by the tab's title), else the tab's own.
	[[nodiscard]] auto bookmarks_of(tab &t) -> std::vector<std::string> &;
	[[nodiscard]] auto bookmarks_of(const tab &t) const -> const std::vector<std::string> &;
	void save_bookmarks(tab &t);
	void open_palette(const std::shared_ptr<tab> &t);
	void match_palette();

	// The palette: what it matches, read when it opens.
	std::vector<palette_candidate> palette_candidates_{};
	std::vector<palette_hit> palette_hits_{};
	std::shared_ptr<slint::VectorModel<NavBookmark>> bookmark_model_ = std::make_shared<slint::VectorModel<NavBookmark>>();
	std::shared_ptr<slint::VectorModel<PaletteRow>> palette_model_ = std::make_shared<slint::VectorModel<PaletteRow>>();
};

}// namespace browser
