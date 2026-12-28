// The Directory tree filtered to the search results: built from the result
// DNs (filtered_tree), shown in place of the full tree, which is kept as it
// was (expansion, pages loaded) for when the search is cleared or the
// "Filter tree" toggle turned off.
#include "app_detail.hpp"

#include <span>
#include <utility>

namespace browser {

using detail::to_string;

auto app::tree_rows(const tab &t) -> std::vector<tree_row> { return t.filtered ? t.filter.rows() : t.tree.rows(); }

void app::push_filter(const tab &t)
{
	if (active().get() != &t) {
		return;
	}
	const auto &b = ui_->global<Browser>();
	b.set_filter_tree(t.filter_on);
	b.set_tree_filtered(t.filtered);
}

void app::filter_results(const std::shared_ptr<tab> &t, const std::vector<search_hit> &hits, bool append)
{
	if (!t->filter_on) {
		return;
	}
	std::vector<filter_match> matches;
	if (append && t->filtered) {
		matches.reserve(hits.size());
		for (const auto &h : hits) {
			matches.push_back({ .dn = h.dn, .kind = h.kind });
		}
	} else {
		// Every result shown, from the first page on.
		if (!t->filtered) {
			t->filtered = true;
		}
		t->filter.reset(t->roots);
		const std::size_t n = t->result_model->row_count();
		matches.reserve(n);
		for (std::size_t i = 0; i < n; ++i) {
			const auto row = t->result_model->row_data(i);
			if (row) {
				matches.push_back({ .dn = to_string(row->dn), .kind = static_cast<entry_kind>(row->kind) });
			}
		}
	}
	auto unknown = t->filter.add(matches, &t->tree);
	push_tree(*t);
	push_filter(*t);
	if (!unknown.empty()) {
		read_ancestors(t, std::move(unknown));
	}
}

void app::filter_toggled(const std::shared_ptr<tab> &t)
{
	stash(*t);
	if (t->filter_on && t->searched) {
		filter_results(t, {}, false);
	} else {
		leave_filter(t, true);
	}
}

void app::leave_filter(const std::shared_ptr<tab> &t, bool restore)
{
	if (!t->filtered) {
		return;
	}
	t->filtered = false;
	t->filter.clear();
	push_tree(*t);
	push_filter(*t);
	// The entry open stays open; the full tree shows where it is.
	if (restore && !t->selected.empty() && !t->deleted) {
		t->reveal_target = t->selected;
		t->reveal_quiet = true;
		continue_reveal(t);
	}
}

void app::read_ancestors(const std::shared_ptr<tab> &t, std::vector<std::string> dns)
{
	run(
	  t,
	  [dns = std::move(dns)](std::unique_ptr<session> &s) -> task<std::vector<std::pair<std::string, entry_kind>>> {
		  // Read together (batched on AD); one not read keeps its guess.
		  std::vector<std::pair<std::string, entry_kind>> out;
		  auto read = co_await s->read_entries(dns, { "objectClass" });
		  if (!read) {
			  co_return out;
		  }
		  for (const auto &dn : dns) {
			  if (const auto it = read->find(dn_key(dn)); it != read->end()) {
				  out.emplace_back(dn, kind_of(it->second.find("objectClass")));
			  }
		  }
		  co_return out;
	  },
	  [this, query = t->query](const std::shared_ptr<tab> &t, const std::vector<std::pair<std::string, entry_kind>> &kinds) {
		  if (query != t->query || !t->filtered) {
			  return;
		  }
		  for (const auto &[dn, kind] : kinds) {
			  t->filter.set_kind(dn, kind);
		  }
		  push_tree(*t);
	  },
	  { .read = true });
}

auto app::reveal_filtered(const std::shared_ptr<tab> &t) -> bool
{
	if (const auto dn = t->filter.find(t->reveal_target)) {
		t->reveal_target.clear();
		t->left_tab = 0;
		if (*dn != t->selected) {
			select(t, *dn);
		}
		push_status(*t);
		return true;
	}
	// Not a result: the full tree, to show it there.
	t->filter_on = false;
	leave_filter(t, false);
	push_filter(*t);
	return false;
}

}// namespace browser
