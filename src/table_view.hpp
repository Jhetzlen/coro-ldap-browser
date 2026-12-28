// A tab's Results table, saved-search editing and Reports page state
// (src/app_table.cpp, src/app_reports.cpp).
#pragma once

#include "app.h"
#include "app_report_request.hpp"
#include "reports.hpp"
#include "results_table.hpp"
#include "search.hpp"

#include <cstddef>
#include <memory>
#include <optional>
#include <string>
#include <vector>

namespace browser {

struct table_view
{
	bool loaded = false;// the saved connection's settings read
	bool table = false;// the Results tab as a table
	std::vector<std::string> columns{};// the user's, kept with the saved connection
	// The results shown, their cells in the order of the columns shown (the
	// report's while one is shown), and the cells' text.
	std::vector<search_hit> hits{};
	std::vector<std::vector<std::string>> texts{};
	std::vector<std::size_t> order{};// the rows: indexes into hits
	int sort = -2;// -2 none, -1 the Name column, else a column
	bool ascending = true;

	// The report shown in the results, if any.
	struct report_run
	{
		report_kind kind = report_kind::empty_groups;
		int days = 0;
		std::string title{};
		report_query query{};// as built: its attributes are always requested
		std::vector<std::string> columns{};// shown: the query's, as the user changed them
		report_context context{};
	};
	std::optional<report_run> report{};

	// What the server is, read once for the Reports page.
	bool kind_known = false;
	bool kind_loading = false;
	bool active_directory = false;
	std::shared_ptr<const directory_schema> schema{};
	std::vector<report_definition> reports{};
	int running = -1;// the report being run
	int report_serial = 0;// the run `running` is about; Stop moves it on
	std::string report_error{};

	bool picker_open = false;
	std::string picker_filter{};
	int saved_editing = -2;// SavedSearches.editing
	std::string saved_draft{};
	std::string saved_error{};

	std::shared_ptr<slint::VectorModel<TableRow>> model = std::make_shared<slint::VectorModel<TableRow>>();
	std::shared_ptr<slint::VectorModel<TableColumn>> column_model = std::make_shared<slint::VectorModel<TableColumn>>();
	std::shared_ptr<slint::VectorModel<Choice>> choice_model = std::make_shared<slint::VectorModel<Choice>>();
	std::shared_ptr<slint::VectorModel<SavedSearchItem>> saved_model =
	  std::make_shared<slint::VectorModel<SavedSearchItem>>();
	std::shared_ptr<slint::VectorModel<ReportItem>> report_model = std::make_shared<slint::VectorModel<ReportItem>>();

	// The columns shown: the report's, else the user's.
	[[nodiscard]] auto shown() -> std::vector<std::string> & { return report ? report->columns : columns; }
	[[nodiscard]] auto shown() const -> const std::vector<std::string> & { return report ? report->columns : columns; }
	// The attributes a search of the results asks for.
	[[nodiscard]] auto requested() const -> std::vector<std::string>
	{
		return report ? report_request(report->query, report->columns) : columns;
	}
};

}// namespace browser
