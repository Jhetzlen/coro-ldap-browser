// Getting around a connection: the entries visited (back and forward), the
// bookmarked DNs of a saved connection, and the Ctrl+K palette's matching of
// a typed name or DN against them and the loaded tree. No I/O, no UI.
#pragma once

#include "model.hpp"

#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace browser {

// A tab's visited entries, oldest first, and where it is among them: visiting
// drops what was ahead (as a web browser does), the oldest go past `cap`.
class entry_history
{
  public:
	static constexpr std::size_t default_cap = 100;

	explicit entry_history(std::size_t cap = default_cap) : cap_(cap == 0 ? 1 : cap) {}

	// Nothing when `dn` is the current entry (same_dn), else it becomes the
	// current one; empty DNs are not recorded.
	void visit(std::string_view dn);
	[[nodiscard]] auto can_back() const noexcept -> bool { return position_ > 0; }
	[[nodiscard]] auto can_forward() const noexcept -> bool { return position_ + 1 < entries_.size(); }
	// The entry `step` away (-1 back, 1 forward), without moving.
	[[nodiscard]] auto peek(int step) const -> std::optional<std::string>;
	// Moves `step` away; false (and no move) past either end.
	auto go(int step) -> bool;
	[[nodiscard]] auto current() const -> std::optional<std::string>;
	[[nodiscard]] auto entries() const noexcept -> const std::vector<std::string> & { return entries_; }
	[[nodiscard]] auto position() const noexcept -> std::size_t { return position_; }
	// Each entry once (same_dn), the most recently visited first.
	[[nodiscard]] auto recent() const -> std::vector<std::string>;
	void clear();

  private:
	std::size_t cap_;
	std::vector<std::string> entries_{};
	std::size_t position_ = 0;
};

// Bookmarks: DNs in the order pinned, each once (same_dn).
[[nodiscard]] auto is_bookmarked(std::span<const std::string> bookmarks, std::string_view dn) -> bool;
// Pins `dn` at the end, or unpins it; true when it is now pinned. Empty DNs are not pinned.
auto toggle_bookmark(std::vector<std::string> &bookmarks, std::string_view dn) -> bool;
// Unpins `dn`; false if it was not pinned.
auto remove_bookmark(std::vector<std::string> &bookmarks, std::string_view dn) -> bool;

// The palette: where a suggestion comes from, in the order they are preferred.
enum class palette_source : std::uint8_t {
	typed,// the text typed, a DN not known otherwise
	bookmark,
	history,
	tree,
};

struct palette_candidate
{
	std::string dn{};
	entry_kind kind = entry_kind::other;
	palette_source source = palette_source::tree;
};

struct palette_hit
{
	std::string dn{};
	std::string name{};// the leftmost RDN's value ("Jürgen Müller")
	entry_kind kind = entry_kind::other;
	palette_source source = palette_source::tree;
	int score = 0;
};

// The text parses as a DN with at least one RDN ("cn=x,dc=y").
[[nodiscard]] auto looks_like_dn(std::string_view text) -> bool;
// The leftmost RDN's value, unescaped; the text itself if it does not parse.
[[nodiscard]] auto rdn_name(std::string_view dn) -> std::string;

// Most suggestions the palette lists.
inline constexpr std::size_t palette_limit = 50;

// The candidates that match `query`, best first, each DN once (the
// preferred source kept). Empty query: bookmarks then history, as given.
// A DN typed (or pasted) matches the same DN first, then DNs that start with
// it, then those that contain it; one that no candidate has comes first as a
// `typed` hit. A name matches the RDN's value whole, then at its start, at a
// word's start, anywhere, then anywhere in the DN; with several words, each
// must be somewhere in the DN. Unicode case folding throughout. Ties go to
// bookmarks, then history (the order given: recent first), then shorter DNs.
[[nodiscard]] auto palette_matches(std::string_view query,
  std::span<const palette_candidate> candidates,
  std::size_t limit = palette_limit) -> std::vector<palette_hit>;

}// namespace browser
