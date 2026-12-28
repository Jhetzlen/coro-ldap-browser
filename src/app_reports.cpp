// The Reports page: the ready-made searches that apply to the server, run
// into the Results tab's table.

#include "app_reports.hpp"
#include "app_info.hpp"
#include "app_table.hpp"
#include <charconv>
#include <chrono>
#include <format>
#include <optional>
#include <utility>

namespace browser {

namespace {

	using detail::assign;

	constexpr int view_browse = 0;
	constexpr int results_tab = 1;

	auto now_seconds() -> std::chrono::sys_seconds
	{
		return std::chrono::floor<std::chrono::seconds>(std::chrono::system_clock::now());
	}

	// "Not logged on for N days" with the days typed in place of N.
	auto titled(std::string_view title, int days) -> std::string
	{
		std::string out(title);
		if (const auto n = out.find("N days"); n != std::string::npos) {
			out.replace(n, 1, std::to_string(days));
		}
		return out;
	}

	struct report_answer
	{
		std::vector<password_policy> policies{};
		std::expected<report_query, std::string> query{};
		std::optional<ldap::result<search_hits>> hits{};// none when the query could not be made
	};

}// namespace

void reports_page::connect_callbacks()
{
	const auto &r = ui_->global<Reports>();
	r.on_opened(with_active([this](const auto &t) {
		if (!t->table.kind_known) {
			read_server_kind(t);
		}
		push(*t);
	}));
	r.on_run(with_active([this](const auto &t, int index, const slint::SharedString &days) {
		start(t, index, detail::to_string(days));
	}));
	r.on_stop(with_active([this](const auto &t) {
		// Its searches are reads: abandoned, the result dropped (another query).
		if (t->table.running >= 0) {
			(void)app_.results().new_query(*t);
			t->table.running = -1;
			++t->table.report_serial;// its late done() leaves the next run alone
			set_status(*t, "Report stopped");
			push(*t);
		}
	}));
}

void reports_page::read_server_kind(const std::shared_ptr<tab> &t)
{
	if (t->table.kind_loading || t->table.kind_known) {
		return;
	}
	t->table.kind_loading = true;
	push(*t);
	run(
	  t,
	  [](std::unique_ptr<session> &s) { return std::pair{ s->active_directory(), s->schema() }; },
	  [this](const std::shared_ptr<tab> &t, std::pair<bool, std::shared_ptr<const directory_schema>> kind) {
		  auto &v = t->table;
		  v.kind_loading = false;
		  v.kind_known = true;
		  v.active_directory = kind.first;
		  v.schema = std::move(kind.second);
		  v.reports = available_reports(v.active_directory, v.schema.get());
		  push(*t);
		  if (v.picker_open) {
			  app_.results().push_column_choices(*t);
		  }
	  },
	  { .read = true });
}

void reports_page::push(const tab &t)
{
	if (active().get() != &t) {
		return;
	}
	const auto &v = t.table;
	const report_context context{ .now = now_seconds() };
	std::vector<ReportItem> items;
	for (const auto &d : v.reports) {
		auto q = build_report(d.kind, d.default_days, context);
		std::string filter = q ? q->filter : std::string("(pwdChangedTime<=now + N days − pwdMaxAge)");
		items.push_back({
		  .days = slint::SharedString(d.takes_days ? std::to_string(d.default_days) : std::string()),
		  .description = slint::SharedString(d.description),
		  .filter = slint::SharedString(filter),
		  .takes_days = d.takes_days,
		  .title = slint::SharedString(d.title),
		});
	}
	assign(*v.report_model, std::move(items));
	const auto &r = ui_->global<Reports>();
	r.set_items(v.report_model);
	const auto server = server_kind_name(t.server_type);
	r.set_server(slint::SharedString(!v.kind_known	   ? std::string_view()
									 : !server.empty() ? server
													   : std::string_view("LDAP server")));
	r.set_base(slint::SharedString(t.roots.empty() ? std::string("the root") : t.roots.front()));
	r.set_loading(!v.kind_known);
	r.set_running(v.running);
	r.set_error(slint::SharedString(v.report_error));
}

void reports_page::start(const std::shared_ptr<tab> &t, int index, const std::string &days_text)
{
	auto &v = t->table;
	if (v.running >= 0 || index < 0 || static_cast<std::size_t>(index) >= v.reports.size() || t->roots.empty()) {
		return;
	}
	const report_definition d = v.reports[static_cast<std::size_t>(index)];
	int days = 0;
	if (d.takes_days) {
		const auto [end, ec] = std::from_chars(days_text.data(), days_text.data() + days_text.size(), days);
		if (ec != std::errc{} || end != days_text.data() + days_text.size() || days < 1 || days > max_report_days) {
			v.report_error = std::format("Type a number of days from 1 to {}", max_report_days);
			push(*t);
			return;
		}
	}
	v.report_error.clear();
	v.running = index;
	const int serial = ++v.report_serial;
	push(*t);
	const int query = app_.results().new_query(*t);
	const report_context context{ .now = now_seconds() };
	const std::string base = t->roots.front();
	run(
	  t,
	  [kind = d.kind, days, context, base, stop = t->query_stop.get_token()](
		std::unique_ptr<session> &s) -> task<report_answer> {
		  report_answer out;
		  auto ctx = context;
		  if (needs_policies(kind)) {
			  // Stop (the query's) abandons this read too.
			  auto policies = co_await ldap::with_stop(stop, s->password_policies());
			  if (stop.stop_requested()) {
				  co_return out;// dropped: the query is no longer this one
			  }
			  if (!policies) {
				  out.query = std::unexpected(
					std::format("The password policies could not be read: {}", explain(policies.error()).summary));
				  co_return out;
			  }
			  ctx.policies = std::move(*policies);
			  out.policies = ctx.policies;
		  }
		  out.query = build_report(kind, days, ctx);
		  if (!out.query) {
			  co_return out;
		  }
		  out.hits = co_await s->quick_search(base,
			ldap::search_scope::whole_subtree,
			out.query->filter,
			match_mode::contains,
			stop,
			search_size_limit,
			nullptr,
			out.query->attributes);
		  co_return out;
	  },
	  [this, d, days, context, base, query, serial](const std::shared_ptr<tab> &t, report_answer answer) {
		  auto &v = t->table;
		  if (serial == v.report_serial) {
			  v.running = -1;
		  }
		  if (query != t->query) {
			  push(*t);// another search or report since
			  return;
		  }
		  if (!answer.query || !answer.hits) {
			  v.report_error = answer.query ? std::string("The report could not be run") : answer.query.error();
			  push(*t);
			  return;
		  }
		  auto ctx = context;
		  ctx.policies = std::move(answer.policies);
		  v.report = table_view::report_run{
			  .kind = d.kind,
			  .days = days,
			  .title = titled(d.title, days),
			  .query = *answer.query,
			  .columns = answer.query->columns,
			  .context = std::move(ctx),
		  };
		  v.sort = -2;
		  v.table = true;
		  t->results = { .base = base, .scope = 2, .text = answer.query->filter, .mode = 0 };
		  t->view = view_browse;
		  t->left_tab = results_tab;
		  app_.pages().push(*t);
		  app_.results().push(*t);
		  push(*t);
		  app_.results().show_query(t, query, std::move(*answer.hits), answer.query->attributes);
	  },
	  { .read = true });
}

}// namespace browser
