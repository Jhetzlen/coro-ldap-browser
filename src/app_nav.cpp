// Getting around: back and forward through the entries a tab showed, the
// bookmarks of its saved connection (profiles.conf) and the Ctrl+K palette.

#include "app_nav.hpp"
#include "app_edit.hpp"
#include <algorithm>
#include <format>
#include <utility>

namespace browser {

using detail::assign;
using detail::to_string;

namespace {

	// The palette lists this many suggestions.
	constexpr std::size_t palette_rows = 12;
	constexpr int page_browse = 2;

}// namespace

void navigation::connect_callbacks()
{
	const auto &nav = ui_->global<Nav>();
	nav.set_bookmarks(bookmark_model_);
	nav.set_matches(palette_model_);
	// Only while a connection's page is shown (not over the form or the welcome page).
	const auto with_browsing = [this](auto f) {
		return with_active(std::move(f), [this](const tab &) { return ui_->global<Browser>().get_page() == page_browse; });
	};
	nav.on_back(with_browsing([this](const auto &t) { step_history(t, -1); }));
	nav.on_forward(with_browsing([this](const auto &t) { step_history(t, 1); }));
	nav.on_bookmark_toggled(with_browsing([this](const auto &t) {
		if (t->selected.empty() || t->deleted) {
			return;
		}
		const bool pinned = toggle_bookmark(bookmarks_of(*t), t->selected);
		save_bookmarks(*t);
		ui_->global<Browser>().set_toast(pinned ? "Bookmarked" : "Bookmark removed");
	}));
	nav.on_bookmark_add(with_browsing([this](const auto &t, const slint::SharedString &text) {
		const std::string dn = to_string(text);
		auto &pinned = bookmarks_of(*t);
		if (std::ranges::any_of(pinned, [&dn](const std::string &b) { return same_dn(b, dn); })) {
			ui_->global<Browser>().set_toast("Already bookmarked");
			return;
		}
		(void)toggle_bookmark(pinned, dn);
		save_bookmarks(*t);
		ui_->global<Browser>().set_toast("Bookmarked");
	}));
	nav.on_bookmark_opened(
	  with_browsing([this](const auto &t, const slint::SharedString &dn) { go_to(t, to_string(dn)); }));
	nav.on_bookmark_removed(with_browsing([this](const auto &t, const slint::SharedString &dn) {
		if (remove_bookmark(bookmarks_of(*t), std::string_view(dn))) {
			save_bookmarks(*t);
		}
	}));
	nav.on_palette_requested(with_browsing([this](const auto &t) {
		if (ui_->global<Nav>().get_palette_open()) {
			ui_->global<Nav>().set_palette_open(false);
		} else if (std::string_view(ui_->global<Browser>().get_dialog()).empty()) {
			open_palette(t);
		}
	}));
	nav.on_query_changed([this] { match_palette(); });
	nav.on_palette_accepted(with_browsing([this](const auto &t, const slint::SharedString &dn) {
		ui_->global<Nav>().set_palette_open(false);
		const std::string target = to_string(dn);
		if (!target.empty()) {
			go_to(t, target);
		}
	}));
}

auto navigation::saved_profile(const tab &t) const -> const profile *
{
	const auto it = std::ranges::find(app_.profiles(), t.title, &profile::name);
	return it == app_.profiles().end() ? nullptr : &*it;
}

auto navigation::saved_profile(const tab &t) -> profile *
{
	const auto it = std::ranges::find(app_.profiles(), t.title, &profile::name);
	return it == app_.profiles().end() ? nullptr : &*it;
}

auto navigation::bookmarks_of(const tab &t) const -> const std::vector<std::string> &
{
	const profile *p = saved_profile(t);
	return p != nullptr ? p->bookmarks : t.bookmarks;
}

auto navigation::bookmarks_of(tab &t) -> std::vector<std::string> &
{
	profile *p = saved_profile(t);
	return p != nullptr ? p->bookmarks : t.bookmarks;
}

void navigation::save_bookmarks(tab &t)
{
	if (saved_profile(t) != nullptr) {
		if (auto saved = app_.save_profiles(); !saved) {
			set_status(t, std::format("The bookmarks were not saved: {}", saved.error()), true);
		}
	}
	// Every tab of the same saved connection shows them; the active one is redrawn.
	if (const auto a = active()) {
		push(*a);
	}
}

void navigation::visited(tab &t, const std::string &dn)
{
	t.history.visit(dn);
	push(t);
}

void navigation::push(const tab &t)
{
	if (active().get() != &t) {
		return;
	}
	const auto &list = bookmarks_of(t);
	const auto known = t.tree.known(list);
	std::vector<NavBookmark> rows;
	rows.reserve(list.size());
	for (std::size_t i = 0; i < list.size(); ++i) {
		const entry_kind kind = known[i] ? known[i]->kind : kind_of_dn(list[i]);
		rows.push_back({ .dn = slint::SharedString(list[i]),
		  .name = slint::SharedString(rdn_name(list[i])),
		  .kind = static_cast<int>(kind) });
	}
	assign(*bookmark_model_, std::move(rows));
	const auto &nav = ui_->global<Nav>();
	nav.set_can_back(t.history.can_back());
	nav.set_can_forward(t.history.can_forward());
	nav.set_bookmarked(!t.selected.empty() && is_bookmarked(list, t.selected));
	nav.set_saved(saved_profile(t) != nullptr);
}

void navigation::step_history(const std::shared_ptr<tab> &t, int step)
{
	const auto target = t->history.peek(step);
	if (!target) {
		return;
	}
	app_.editor().leave_entry(t, [this, step, dn = *target](const std::shared_ptr<tab> &t) {
		// Settled after a prompt: still the step asked for.
		if (t->history.peek(step) != dn) {
			return;
		}
		(void)t->history.go(step);
		app_.show_browse(*t);
		select(t, dn);
		push(*t);
	});
}

void navigation::go_to(const std::shared_ptr<tab> &t, const std::string &dn)
{
	app_.editor().leave_entry(t, [this, dn](const std::shared_ptr<tab> &t) {
		app_.show_browse(*t);
		// Opened first: shown even if the tree cannot reach it (not loaded on a
		// page yet, or outside its roots).
		if (!same_dn(dn, t->selected)) {
			select(t, dn);
		}
		t->reveal_target = dn;
		app_.continue_reveal(t);
	});
}

void navigation::open_palette(const std::shared_ptr<tab> &t)
{
	palette_candidates_.clear();
	const auto add = [this, t](const std::vector<std::string> &dns, palette_source source) {
		const auto known = t->tree.known(dns);
		for (std::size_t i = 0; i < dns.size(); ++i) {
			palette_candidates_.push_back(
			  { .dn = dns[i], .kind = known[i] ? known[i]->kind : kind_of_dn(dns[i]), .source = source });
		}
	};
	add(bookmarks_of(*t), palette_source::bookmark);
	add(t->history.recent(), palette_source::history);
	for (auto &n : t->tree.nodes()) {
		palette_candidates_.push_back({ .dn = std::move(n.dn), .kind = n.kind, .source = palette_source::tree });
	}
	const auto &nav = ui_->global<Nav>();
	nav.set_query("");
	nav.set_cursor(0);
	match_palette();
	nav.set_palette_open(true);
}

void navigation::match_palette()
{
	const auto &nav = ui_->global<Nav>();
	palette_hits_ = palette_matches(std::string_view(nav.get_query()), palette_candidates_, palette_rows);
	std::vector<PaletteRow> rows;
	rows.reserve(palette_hits_.size());
	for (const auto &h : palette_hits_) {
		rows.push_back({ .dn = slint::SharedString(h.dn),
		  .name = slint::SharedString(h.name),
		  .kind = static_cast<int>(h.kind),
		  .source = static_cast<int>(h.source) });
	}
	assign(*palette_model_, std::move(rows));
	nav.set_cursor(std::clamp(nav.get_cursor(), 0, std::max(0, static_cast<int>(palette_hits_.size()) - 1)));
}

}// namespace browser
