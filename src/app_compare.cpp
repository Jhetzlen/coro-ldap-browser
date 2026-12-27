// The compare page: the active tab's entries (left) against another tab's
// (right), read a page at a time on each tab's worker.
#include "app_detail.hpp"

#include <format>
#include <utility>

namespace browser {

namespace {

	using detail::patch;
	using detail::to_string;

	constexpr int view_compare = 3;
	constexpr std::int32_t compare_page_size = 500;
	constexpr std::size_t compare_cap = 10000;

	struct compared_page
	{
		std::vector<compared_entry> entries{};
		std::optional<page_token> next{};
		bool limited = false;
	};

	auto side_name(compare_side side) -> std::string_view { return side == compare_side::left ? "Left" : "Right"; }

	auto row_detail(const compare_row &r) -> std::string
	{
		switch (r.kind) {
		case diff_kind::different:
			return r.attributes == 1 ? std::string("1 attribute differs")
									 : std::format("{} attributes differ", r.attributes);
		case diff_kind::only_left:
			return "Only on the left";
		case diff_kind::only_right:
			return "Only on the right";
		case diff_kind::same:
			break;
		}
		return "Same";
	}

	auto texts(std::string_view name, const std::vector<std::string> &values)
	  -> std::shared_ptr<slint::VectorModel<slint::SharedString>>
	{
		auto m = std::make_shared<slint::VectorModel<slint::SharedString>>();
		for (const auto &v : values) {
			m->push_back(slint::SharedString(format_value(name, v).text));
		}
		return m;
	}

	// One side's attributes, all only on that side.
	auto one_sided(const compared_entry &e, diff_kind kind) -> std::vector<attribute_diff>
	{
		std::vector<attribute_diff> out;
		for (const auto &a : e.attributes) {
			attribute_diff d{ .name = a.name, .kind = kind };
			for (const auto &v : a.values) {
				(kind == diff_kind::only_left ? d.left : d.right).push_back(v.text);
			}
			out.push_back(std::move(d));
		}
		return out;
	}

}// namespace

void app::connect_compare_callbacks()
{
	const auto &b = ui_->global<Browser>();
	b.on_compare_edited(with_active([this](const auto &t) { stash_compare(*t); }));
	b.on_compare_start(with_active([this](const auto &t) {
		stash_compare(*t);
		start_compare(t);
	}));
	b.on_compare_stop(with_active([this](const auto &t) {
		stop_compare(*t);
		t->compare.note = "Stopped: the results are partial";
		push_compare(*t);
	}));
	b.on_compare_right_picked(with_active([this](const auto &t) {
		stash_compare(*t);
		if (const auto right = t->compare.right.lock()) {
			t->compare.right_base = matching_base(t->compare.right_base.empty() ? t->compare.left_base : t->compare.right_base, right->roots);
			push_compare(*t);
		}
	}));
	b.on_compare_copied(with_active([this](const auto &t) {
		const auto &c = t->compare;
		if (c.result) {
			const auto &b = ui_->global<Browser>();
			b.set_copy_text(slint::SharedString(compare_report(*c.result, c.rows, c.shown)));
			b.set_copy_serial(b.get_copy_serial() + 1);
		}
	}));
	b.on_compare_toggle(with_active([this](const auto &t, int kind) {
		if (kind >= 0 && static_cast<std::size_t>(kind) < diff_kinds) {
			auto &shown = t->compare.shown[static_cast<std::size_t>(kind)];
			shown = !shown;
			push_compare_rows(*t);
		}
	}));
	b.on_compare_select(with_active([this](const auto &t, const slint::SharedString &key) {
		t->compare.selected = to_string(key);
		t->compare.has_selection = true;
		push_compare_detail(*t);
	}));
	b.on_compare_open(with_active(
	  [this](const auto &t, int side) { open_compared(t, side == 0 ? compare_side::left : compare_side::right); }));
	b.on_compare_from(with_active([this](const auto &t, const slint::SharedString &dn) {
		auto &c = t->compare;
		c.left_base = to_string(dn);
		if (c.right.expired() || c.right.lock() == t || c.right_base.empty()) {
			c.right_base = c.left_base;
		}
		default_compare_side(*t);
		t->view = view_compare;
		push_view(*t);
	}));
}

void app::stash_compare(tab &t)
{
	if (!shown(t)) {
		return;
	}
	const auto &b = ui_->global<Browser>();
	auto &c = t.compare;
	c.left_base = to_string(b.get_compare_left_base());
	c.right_base = to_string(b.get_compare_right_base());
	c.scope = std::clamp(b.get_compare_scope(), 0, 2);
	c.ignore = to_string(b.get_compare_ignore());
	const int right = b.get_compare_right();
	if (right >= 0 && static_cast<std::size_t>(right) < tabs_.size()) {
		c.right = tabs_[static_cast<std::size_t>(right)];
	}
}

void app::init_compare(tab &t)
{
	auto &c = t.compare;
	if (c.left_base.empty()) {
		c.left_base = !t.selected.empty() ? t.selected : t.roots.empty() ? std::string() : t.roots.front();
	}
	if (c.right_base.empty()) {
		c.right_base = c.left_base;
	}
	default_compare_side(t);
}

// The right side is another connection when one is open: an entry compared
// with itself shows nothing. One chosen, or a base of its own, is kept.
void app::default_compare_side(tab &t)
{
	auto &c = t.compare;
	const auto right = c.right.lock();
	const bool chosen = right && std::ranges::contains(tabs_, right) && (right.get() != &t || c.right_base != c.left_base);
	if (chosen || c.running) {
		return;
	}
	const auto other = std::ranges::find_if(tabs_, [&t](const auto &p) { return p.get() != &t; });
	if (other != tabs_.end()) {
		c.right = *other;
		c.right_base = matching_base(c.left_base, (*other)->roots);
	}
}

void app::start_compare(const std::shared_ptr<tab> &t)
{
	auto &c = t->compare;
	stop_compare(*t);
	c.note.clear();
	c.selected.clear();
	c.has_selection = false;
	c.rows.clear();
	c.done = false;
	const auto right = c.right.lock();
	if (!right || std::ranges::find(tabs_, right) == tabs_.end()) {
		c.error = "Pick the connection to compare with";
		push_compare(*t);
		return;
	}
	if (c.left_base.empty() || c.right_base.empty()) {
		c.error = "Give a base DN on each side";
		push_compare(*t);
		return;
	}
	c.error.clear();
	c.result = std::make_shared<subtree_compare>(compare_cap);
	c.stop = std::stop_source();
	c.running = true;
	c.sides_running = 2;
	++c.generation;
	// One connection: one paged search at a time.
	c.right_queued = right == t;
	push_compare(*t);
	fetch_compare(t, t, compare_side::left, std::nullopt);
	if (!c.right_queued) {
		fetch_compare(t, right, compare_side::right, std::nullopt);
	}
}

void app::stop_compare(tab &t, std::string error)
{
	auto &c = t.compare;
	if (c.running) {
		c.stop.request_stop();
		++c.generation;
		c.running = false;
		c.sides_running = 0;
		c.right_queued = false;
		if (c.result) {
			c.rows = c.result->rows();
			c.done = true;
		}
	}
	if (!error.empty()) {
		c.error = std::move(error);
	}
}

void app::fetch_compare(const std::shared_ptr<tab> &owner,
  const std::shared_ptr<tab> &source,
  compare_side side,
  std::optional<page_token> from)
{
	const auto &c = owner->compare;
	std::string base = side == compare_side::left ? c.left_base : c.right_base;
	const auto scope = detail::scope_of(c.scope);
	run(
	  source,
	  [base, scope, from = std::move(from), stop = c.stop.get_token(), ignored = ignore_list(c.ignore)](
		std::unique_ptr<session> &s) -> task<ldap::result<compared_page>> {
		  auto page = co_await s->entries_page(base, scope, from ? &*from : nullptr, compare_page_size, stop);
		  if (!page) {
			  co_return std::unexpected(std::move(page.error()));
		  }
		  compared_page out{ .next = std::move(page->next), .limited = page->limited };
		  out.entries.reserve(page->entries.size());
		  for (const auto &e : page->entries) {
			  compared_entry x;
			  if (make_compared(e, base, s->schema().get(), ignored, x)) {
				  out.entries.push_back(std::move(x));
			  }
		  }
		  co_return out;
	  },
	  [this, weak = std::weak_ptr<tab>(owner), side, generation = c.generation](
		const std::shared_ptr<tab> &source, ldap::result<compared_page> page) {
		  const auto owner = weak.lock();
		  if (!owner || owner->compare.generation != generation) {
			  return;
		  }
		  auto &c = owner->compare;
		  if (!page) {
			  const auto base = side == compare_side::left ? c.left_base : c.right_base;
			  stop_compare(*owner, std::format("{} ({}): {}", side_name(side), base, explain(page.error()).summary));
			  push_compare(*owner);
			  return;
		  }
		  const bool more = c.result->add(side, std::move(page->entries));
		  if (page->limited) {
			  c.note = std::format(
				"{}: the server's size or time limit cut the read short; the results are partial", side_name(side));
		  }
		  if (more && page->next) {
			  fetch_compare(owner, source, side, std::move(page->next));
			  push_compare(*owner);
			  return;
		  }
		  if (c.result->capped()) {
			  c.note = std::format(
				"Stopped at {} entries per side: entries past that are not compared and may show as only on one "
				"side. Compare a smaller subtree.",
				compare_cap);
		  }
		  if (--c.sides_running > 0) {
			  if (c.right_queued) {
				  c.right_queued = false;
				  fetch_compare(owner, source, compare_side::right, std::nullopt);
			  }
			  push_compare(*owner);
			  return;
		  }
		  c.running = false;
		  c.done = true;
		  c.rows = c.result->rows();
		  if (c.rows.size() == 1) {
			  c.selected = c.rows.front().key;
			  c.has_selection = true;
		  }
		  push_compare(*owner);
	  },
	  { .read = true });
}

void app::compare_lost(const std::shared_ptr<tab> &closed)
{
	for (const auto &t : tabs_) {
		if (t->compare.running && t->compare.right.lock() == closed) {
			stop_compare(*t, "The other connection was closed");
			push_compare(*t);
		}
	}
}

void app::open_compared(const std::shared_ptr<tab> &t, compare_side side)
{
	const auto &c = t->compare;
	if (!c.result) {
		return;
	}
	const auto *e = c.result->find(side, c.selected);
	const auto target = side == compare_side::left ? t : c.right.lock();
	const auto it = std::ranges::find(tabs_, target);
	if (e == nullptr || !target || it == tabs_.end()) {
		return;
	}
	std::string dn = e->dn;
	if (target != t) {
		activate(static_cast<std::size_t>(it - tabs_.begin()));
	}
	target->view = 0;
	push_view(*target);
	reveal(std::move(dn));
}

void app::push_compare(const tab &t)
{
	if (active().get() != &t) {
		return;
	}
	const auto &b = ui_->global<Browser>();
	const auto &c = t.compare;
	b.set_compare_left_base(slint::SharedString(c.left_base));
	b.set_compare_right_base(slint::SharedString(c.right_base));
	b.set_compare_scope(c.scope);
	b.set_compare_ignore(slint::SharedString(c.ignore));
	const auto right = c.right.lock();
	const auto it = std::ranges::find(tabs_, right ? right : active());
	b.set_compare_right(it == tabs_.end() ? active_ : static_cast<int>(it - tabs_.begin()));
	b.set_compare_running(c.running);
	b.set_compare_done(c.done);
	b.set_compare_error(slint::SharedString(c.error));
	b.set_compare_note(slint::SharedString(c.note));
	std::string progress;
	if (c.result) {
		progress = std::format(
		  "Left {} · Right {} entries", c.result->count(compare_side::left), c.result->count(compare_side::right));
	}
	b.set_compare_progress(slint::SharedString(progress));
	push_compare_rows(t);
}

void app::push_compare_rows(const tab &t)
{
	const auto &c = t.compare;
	std::vector<int> counts(diff_kinds, 0);
	std::vector<CompareRow> rows;
	for (const auto &r : c.rows) {
		const auto k = static_cast<std::size_t>(r.kind);
		++counts[k];
		if (c.shown[k]) {
			rows.push_back({
			  .detail = slint::SharedString(row_detail(r)),
			  .key = slint::SharedString(r.key),
			  .kind = static_cast<int>(r.kind),
			  .title = slint::SharedString(r.key.empty() ? std::string("The base entry") : r.relative),
			});
		}
	}
	patch(*c.model, std::move(rows));
	if (active().get() != &t) {
		return;
	}
	const auto &b = ui_->global<Browser>();
	b.set_compare_rows(c.model);
	b.set_compare_counts(std::make_shared<slint::VectorModel<int>>(std::move(counts)));
	b.set_compare_shown(std::make_shared<slint::VectorModel<bool>>(std::vector<bool>(c.shown.begin(), c.shown.end())));
	push_compare_detail(t);
}

void app::push_compare_detail(const tab &t)
{
	if (active().get() != &t) {
		return;
	}
	const auto &b = ui_->global<Browser>();
	const auto &c = t.compare;
	const auto *left = c.result && c.has_selection ? c.result->find(compare_side::left, c.selected) : nullptr;
	const auto *right = c.result && c.has_selection ? c.result->find(compare_side::right, c.selected) : nullptr;
	b.set_compare_selected(slint::SharedString(c.selected));
	b.set_compare_has_detail(left != nullptr || right != nullptr);
	b.set_compare_detail_left(slint::SharedString(left != nullptr ? left->dn : std::string()));
	b.set_compare_detail_right(slint::SharedString(right != nullptr ? right->dn : std::string()));
	std::vector<attribute_diff> diffs;
	if (left != nullptr && right != nullptr) {
		diffs = compare_attributes(*left, *right);
	} else if (left != nullptr) {
		diffs = one_sided(*left, diff_kind::only_left);
	} else if (right != nullptr) {
		diffs = one_sided(*right, diff_kind::only_right);
	}
	std::vector<AttributeDiff> rows;
	for (const auto &d : diffs) {
		rows.push_back({
		  .common = texts(d.name, d.common),
		  .kind = static_cast<int>(d.kind),
		  .left = texts(d.name, d.left),
		  .name = slint::SharedString(d.name),
		  .right = texts(d.name, d.right),
		});
	}
	b.set_compare_attributes(std::make_shared<slint::VectorModel<AttributeDiff>>(std::move(rows)));
}

}// namespace browser
