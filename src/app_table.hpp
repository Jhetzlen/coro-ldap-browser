// The Results tab as a table, saved searches.
#pragma once

#include "app_page.hpp"

namespace browser {

class results_view : public app_page
{
  public:
	explicit results_view(app &a) : app_page(a) {}
	void connect_callbacks();
	// The table, its columns and the saved searches, for the tab shown.
	void push(tab &t);
	// New results (`append`: the next page), already through prepare_hits().
	void show(tab &t, const std::vector<search_hit> &hits, bool append);
	// A search's hits, read with `requested`: a report's checks, then the
	// cells in the order of the columns shown.
	void prepare_hits(tab &t, std::vector<search_hit> &hits, const std::vector<std::string> &requested);
	// The results of a query run from here (a report, or the search again
	// with new columns), as search() shows them.
	void show_query(const std::shared_ptr<tab> &t,
	  int query,
	  ldap::result<search_hits> hits,
	  const std::vector<std::string> &requested);
	// A new search or report: the one running stopped and its answer
	// ignored; the new one's number (tab::query).
	static auto new_query(tab &t) -> int;
	// No results shown and the tree unfiltered. `failed`: a search or report
	// that failed, still the one shown (searched, its report kept).
	void clear(const std::shared_ptr<tab> &t, bool failed = false);
	// Writes the results as the table shows them (columns, order); false when
	// the Results tab is not a table.
	[[nodiscard]] auto export_shown(tab &t, const std::string &path, bool csv) -> bool;
	void push_column_choices(tab &t);

  private:
	// The results are gone (and the report with them).
	void clear_rows(tab &t);
	// The search or report shown, again (a column added).
	void requery(const std::shared_ptr<tab> &t);
	void push_rows(tab &t, bool reset);
	void push_columns(const tab &t);
	void toggle_column(const std::shared_ptr<tab> &t, const std::string &name);
	void remove_column(const std::shared_ptr<tab> &t, int index);
	void save_settings(tab &t);
	void push_saved_searches(const tab &t);
	void confirm_saved_search(const std::shared_ptr<tab> &t);
	void run_saved_search(const std::shared_ptr<tab> &t, int index);
	void delete_saved_search(const std::shared_ptr<tab> &t, int index);
};

}// namespace browser
