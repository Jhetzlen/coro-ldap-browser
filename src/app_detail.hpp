// What app.cpp and app_edit.cpp share: a tab's state and small helpers.
#pragma once

#include "app.hpp"
#include "app_table.hpp"
#include "edit.hpp"
#include "live_feed.hpp"
#include "tree_filter.hpp"

#include "jhetz/ldap/cancel.hpp"

#include <algorithm>
#include <array>
#include <cstdlib>
#include <deque>
#include <format>
#include <functional>
#include <memory>
#include <optional>
#include <set>
#include <stop_token>
#include <string>
#include <string_view>
#include <type_traits>
#include <vector>

namespace browser::detail {

inline auto to_string(const slint::SharedString &s) -> std::string { return std::string(std::string_view(s)); }

// Stops what `source` was handed to and starts a new one.
inline void restart(std::stop_source &source)
{
	source.request_stop();
	source = std::stop_source();
}

// The search scope of a UI index: 0 base, 1 one level, 2 subtree.
constexpr auto scope_of(int index) -> ldap::search_scope
{
	constexpr ldap::search_scope scopes[] = {
		ldap::search_scope::base_object,
		ldap::search_scope::single_level,
		ldap::search_scope::whole_subtree,
	};
	return scopes[std::clamp(index, 0, 2)];
}

// "~/x" under the home directory.
inline auto expand_home(std::string path) -> std::string
{
	if (!path.starts_with("~/")) {
		return path;
	}
#ifdef _WIN32
	const char *home = std::getenv("USERPROFILE");// NOLINT(concurrency-mt-unsafe): read-only
#else
	const char *home = std::getenv("HOME");// NOLINT(concurrency-mt-unsafe): read-only
#endif
	return home != nullptr ? std::string(home) + path.substr(1) : path;
}

template<class T> void assign(slint::VectorModel<T> &model, std::vector<T> rows)
{
	const std::size_t common = std::min(model.row_count(), rows.size());
	for (std::size_t i = 0; i < common; ++i) {
		model.set_row_data(i, std::move(rows[i]));
	}
	while (model.row_count() > rows.size()) {
		model.erase(model.row_count() - 1);
	}
	for (std::size_t i = common; i < rows.size(); ++i) {
		model.push_back(std::move(rows[i]));
	}
}

// Changes only the rows between the common head and tail of `model` and
// `rows`; a larger change than `max_moves` rows resets the model at once.
template<class T> void patch(slint::VectorModel<T> &model, std::vector<T> rows, std::size_t max_moves = 256)
{
	const std::size_t old_size = model.row_count();
	std::size_t head = 0;
	while (head < old_size && head < rows.size() && model.row_data(head) == rows[head]) {
		++head;
	}
	std::size_t tail = 0;
	while (tail < old_size - head && tail < rows.size() - head
		   && model.row_data(old_size - 1 - tail) == rows[rows.size() - 1 - tail]) {
		++tail;
	}
	const std::size_t old_middle = old_size - head - tail;
	const std::size_t new_middle = rows.size() - head - tail;
	if (std::max(old_middle, new_middle) > max_moves) {
		model.set_vector(std::move(rows));
		return;
	}
	const std::size_t common = std::min(old_middle, new_middle);
	for (std::size_t i = 0; i < common; ++i) {
		model.set_row_data(head + i, rows[head + i]);
	}
	for (std::size_t i = common; i < old_middle; ++i) {
		model.erase(head + common);
	}
	for (std::size_t i = common; i < new_middle; ++i) {
		model.insert(head + i, rows[head + i]);
	}
}

// The window's pages (Browser.page).
constexpr int page_welcome = 0;
constexpr int page_form = 1;
constexpr int page_browse = 2;

// SASL GSSAPI: on Windows, SSPI's Kerberos with the Windows sign-in.
#ifdef _WIN32
constexpr std::string_view sso_label = "Windows";
#else
constexpr std::string_view sso_label = "Kerberos";
#endif

// Who the connection binds as, for the header and the sidebar.
inline auto identity(const connect_params &p) -> std::string
{
	switch (p.auth) {
	case auth_method::anonymous:
		return "anonymous";
	case auth_method::simple:
		return p.bind_dn;
	case auth_method::external:
		return "SASL EXTERNAL";
	case auth_method::scram:
		return std::format("{} (SCRAM-SHA-256)", p.username);
	case auth_method::ntlm:
		return std::format("{} (NTLM)", p.username);
	case auth_method::gssapi:
		return p.username.empty() ? std::string(sso_label) : std::format("{} ({})", p.username, sso_label);
	}
	return {};
}

}// namespace browser::detail

namespace browser {

// A tab's session and its jobs, coroutines on the I/O thread; shared with
// them, so that it ends there. Jobs start in order: reads together (their
// requests multiplexed on the one connection), anything else alone, once
// the jobs before it have ended (a write, then the read that shows it; a
// connect or reconnect, which replaces `conn` under the others).
struct app::backend
{
	using job = std::move_only_function<task<void>()>;
	struct queued
	{
		job run;
		bool read = false;
	};

	// Touched only on the I/O thread.
	std::unique_ptr<session> conn{};
	std::deque<queued> jobs{};
	int reading = 0;// read jobs running
	bool barrier = false;// a job that runs alone is running
	bool pumping = false;// pump() on the stack: a job ending inline asks it to look again
	bool again = false;
	// Stops the tab's operations when it closes.
	std::stop_source stop{};

	// From the UI thread: queues `j`, started as said above.
	static void post(const std::shared_ptr<backend> &io, job j, bool read = false)
	{
		runtime().spawn(
		  [io, j = std::move(j), read]() mutable -> task<void> {
			  io->jobs.push_back({ .run = std::move(j), .read = read });
			  pump(io);
			  co_return;
		  },
		  io->stop.get_token());
	}

	// On the I/O thread: starts the jobs at the front that may run now. Not
	// re-entered: a job that ends while being started (a skipped one, say)
	// has the loop look again instead of recursing.
	static void pump(const std::shared_ptr<backend> &io)
	{
		if (io->pumping) {
			io->again = true;
			return;
		}
		io->pumping = true;
		do {
			io->again = false;
			start_ready(io);
		} while (io->again);
		io->pumping = false;
	}

	static void start_ready(const std::shared_ptr<backend> &io)
	{
		while (!io->jobs.empty() && !io->barrier && (io->jobs.front().read || io->reading == 0)) {
			auto next = std::move(io->jobs.front());
			io->jobs.pop_front();
			if (next.read) {
				++io->reading;
			} else {
				io->barrier = true;
			}
			runtime().spawn([j = std::move(next.run)]() mutable { return j(); },
			  io->stop.get_token(),
			  [io, read = next.read] {
				  if (read) {
					  --io->reading;
				  } else {
					  io->barrier = false;
				  }
				  pump(io);
			  });
		}
	}
};

// A tab's live feed and timeline.
struct live_view
{
	bool available = true;// session::live_changes(), as connecting read it: false hides the Live tab
	std::unique_ptr<live_feed> feed{};
	int generation = 0;
	bool running = false;// from start to the feed's last status
	std::shared_ptr<feed_resume> resume{};
	feed_status status{ .state = feed_state::stopped };
	std::deque<live_event> events{};// newest first
	std::array<int, change_kinds> counts{};
	live_filter filter{};
	std::uint64_t next_serial = 1;
	bool paused = false;
	int unseen = 0;
	std::string base{};
	int scope = 2;
	std::string query_filter{};
	std::string export_path{};
	std::shared_ptr<slint::VectorModel<LiveRow>> model = std::make_shared<slint::VectorModel<LiveRow>>();
};

struct app::tab
{
	std::string title{};
	connect_params params{};
	std::string password{};// kept for the live feed's own bind
	std::shared_ptr<backend> io = std::make_shared<backend>();
	int generation = 0;
	int pending = 0;
	// The connection was lost: reconnecting, attempt by attempt (backoff).
	bool reconnecting = false;
	int reconnect_attempt = 0;
	int reconnect_serial = 0;// the scheduled attempt still wanted

	std::vector<std::string> roots{};
	dit_tree tree{};
	std::vector<attribute_row> rows{};
	std::string selected{};
	std::string reveal_target{};
	// The reveal follows a link: the tree shows the entry if it can, quietly
	// (no tab switch, no error when it is not under the tree).
	bool reveal_quiet = false;
	int tree_scroll_row = -1;
	int tree_scroll_serial = 0;
	bool entry_loading = false;
	bool operational_open = false;
	// Stopped when another entry is selected: that entry's reads, queued or in
	// flight, are skipped or abandoned (job_options::stop).
	std::stop_source entry_stop{};
	// The groups view's listing: stopped as well when the view is left.
	std::stop_source groups_stop{};

	std::string entry_title{};
	std::string entry_initials{};
	int entry_slot = 0;
	entry_kind entry_kind_ = entry_kind::other;
	slint::Image entry_photo{};
	bool entry_has_photo = false;
	std::vector<std::string> entry_classes{};

	std::string status{};
	std::string error{};
	std::string details{};
	bool searched = false;
	std::string note{};

	std::string search_text{};
	// The search shown, for its next page.
	struct result_pages
	{
		std::string base{};
		int scope = 2;
		std::string text{};
		int mode = 0;
		std::optional<page_token> next{};
		bool loading = false;
	} results{};
	int search_mode = 0;
	int scope = 2;
	std::string scope_dn{};// empty: the first root
	int result_cursor = -1;
	int query = 0;
	std::stop_source query_stop{};
	int left_tab = 0;
	std::string attribute_filter{};

	std::shared_ptr<slint::VectorModel<TreeRow>> tree_model = std::make_shared<slint::VectorModel<TreeRow>>();
	std::shared_ptr<slint::VectorModel<AttrRow>> attribute_model = std::make_shared<slint::VectorModel<AttrRow>>();
	std::shared_ptr<slint::VectorModel<ResultRow>> result_model = std::make_shared<slint::VectorModel<ResultRow>>();
	std::shared_ptr<slint::VectorModel<slint::SharedString>> class_model =
	  std::make_shared<slint::VectorModel<slint::SharedString>>();

	// Editing
	std::shared_ptr<const directory_schema> schema{};
	// The server, as connecting read it: on AD (ad_family()) its errors in ldap::ad::explain()'s
	// words; whether the root DSE lists Password Modify.
	server_kind server_type = server_kind::unknown;
	bool password_modify = false;
	entry_data current{};// the selected entry as last read
	bool has_current = false;
	bool editing = false;
	std::optional<entry_edit> edit{};
	bool applying = false;
	bool conflict = false;
	std::string edit_error{};

	// The groups view of the entry
	int entry_view = 0;
	std::string groups_for{};// the DN the rows are of
	bool groups_loading = false;
	std::string groups_summary{};
	std::string groups_note{};
	// Member of on Active Directory: tokenGroups (flat) unless the paths are
	// asked for (the memberOf walk, levels and via); pathable once the server
	// has resolved a listing.
	bool groups_paths = false;
	bool groups_pathable = false;
	std::shared_ptr<slint::VectorModel<GroupRow>> group_model = std::make_shared<slint::VectorModel<GroupRow>>();

	// The schema and server pages
	int view = 0;
	std::shared_ptr<const schema_catalog> catalog{};
	bool schema_loading = false;
	std::string schema_error{};
	int schema_kind = 0;
	std::string schema_filter{};
	std::optional<std::pair<int, std::string>> schema_shown{};
	std::shared_ptr<slint::VectorModel<SchemaItem>> schema_model = std::make_shared<slint::VectorModel<SchemaItem>>();
	std::optional<server_info> server{};
	bool server_loading = false;
	std::string server_error{};

	// The compare page; this tab is the left side
	struct compare_state
	{
		std::string left_base{};
		std::string right_base{};
		std::weak_ptr<tab> right{};
		int scope = 2;
		std::string ignore{};
		int generation = 0;
		bool running = false;
		int sides_running = 0;
		bool right_queued = false;// the same tab: right after left
		bool done = false;
		std::shared_ptr<subtree_compare> result{};
		std::vector<compare_row> rows{};
		std::array<bool, diff_kinds> shown{ true, true, true, false };
		std::string selected{};
		bool has_selection = false;
		std::string error{};
		std::string note{};
		std::stop_source stop{};
		std::shared_ptr<slint::VectorModel<CompareRow>> model = std::make_shared<slint::VectorModel<CompareRow>>();
	} compare{};

	// A deleted entry shown from the live feed's copy
	struct deleted_view
	{
		std::string dn{};
		std::string note{};
		std::optional<cached_entry> copy{};
		std::vector<lost_membership> memberships{};
	};
	std::optional<deleted_view> deleted{};
	// The account state of the entry shown (app_account.cpp)
	struct account_view
	{
		std::string dn{};
		account_state state{};
		bool encrypted = false;// unicodePwd can be written
		bool self = false;// the connection's identity
	};
	std::optional<account_view> account{};
	bool account_busy = false;
	// What the bound identity may do on the entry shown (app_rights.cpp)
	std::shared_ptr<const entry_rights> rights{};

	live_view live{};
	std::set<std::string> flashing{};// tree rows highlighted for a moment

	// The Directory tree filtered to the search results (app_filter.cpp)
	filtered_tree filter{};
	bool filter_on = true;// the "Filter tree" toggle
	bool filtered = false;// the filtered tree is shown
	std::string unfiltered_selection{};// selected when the filter came on

	// Back and forward (app_nav.cpp); bookmarks of a connection not saved
	entry_history history{};
	std::vector<std::string> bookmarks{};
	// The Results table, saved searches, reports (app_table.cpp, app_reports.cpp)
	table_view table{};
	// The changes made on this server, the History page (app_history.cpp)
	std::shared_ptr<change_log> log{};
	struct history_view
	{
		std::uint64_t selected = 0;// a change's first record
		std::string filter{};
		std::string result{};// of the last undo
		bool failed = false;
		bool busy = false;
	} changes{};
	// Active Directory's deleted objects, the Deleted page (app_recycle.cpp)
	recycle_view recycle{};
};

inline auto app::unsaved(const tab &t) -> bool { return t.editing && t.edit && !t.applying && t.edit->dirty(); }

inline auto app::results_page(const tab &t, bool next, std::vector<std::string> columns)
{
	return [r = t.results, next, stop = t.query_stop.get_token(), columns = std::move(columns)](
			 std::unique_ptr<session> &s) {
		return s->quick_search(r.base,
		  detail::scope_of(r.scope),
		  r.text,
		  static_cast<match_mode>(r.mode),
		  stop,
		  search_size_limit,
		  next && r.next ? &*r.next : nullptr,
		  columns);
	};
}

namespace detail {
	// What a tab's work returns, a task's value when it is a coroutine.
	template<class Work, class Made = std::invoke_result_t<Work &, std::unique_ptr<session> &>> struct work_value
	{
		using type = Made;
	};
	template<class Work, class T> struct work_value<Work, task<T>>
	{
		using type = T;
	};
	template<class Work> using work_value_t = work_value<Work>::type;

	template<class Work> auto run_work(Work &work, std::unique_ptr<session> &s) -> task<work_value_t<Work>>
	{
		if constexpr (is_task<std::invoke_result_t<Work &, std::unique_ptr<session> &>>) {
			co_return co_await work(s);
		} else {
			co_return work(s);
		}
	}
}// namespace detail

// Runs work(session) on the I/O thread as `options` says (a coroutine when
// it returns a task, awaited there), then done(tab, result) on the UI thread
// if the tab still exists, was not reconnected in between and options.stop
// was not requested.
template<class Work, class Done> void app::run(const std::shared_ptr<tab> &t, Work work, Done done, job_options options)
{
	++t->pending;
	refresh_tabs();
	push_status(*t);
	backend *io = t->io.get();
	backend::post(
	  t->io,
	  [this,
		io,
		weak = std::weak_ptr<tab>(t),
		work = std::move(work),
		done = std::move(done),
		stop = std::move(options.stop),
		generation = t->generation]() mutable -> task<void> {
		  using result_type = detail::work_value_t<Work>;
		  std::optional<result_type> r;
		  if (!stop.stop_requested()) {
			  if (stop.stop_possible()) {
				  r.emplace(co_await ldap::with_stop(stop, detail::run_work(work, io->conn)));
			  } else {
				  r.emplace(co_await detail::run_work(work, io->conn));
			  }
		  }
		  const bool wanted = r.has_value() && !stop.stop_requested();
		  // done goes back to the UI thread either way: it may hold its models.
		  slint::invoke_from_event_loop(
			[this, weak, r = std::move(r), done = std::move(done), generation, wanted]() mutable {
				const auto t = weak.lock();
				if (!t) {
					return;
				}
				--t->pending;
				if (wanted && generation == t->generation) {
					done(t, std::move(*r));
				}
				refresh_tabs();
				push_status(*t);
			});
	  },
	  options.read);
}

template<class Work, class Done> void app::run_secret(Work work, Done done)
{
	++secret_jobs_;
	secrets_worker_.post([this, work = std::move(work), done = std::move(done)]() mutable {
		if constexpr (std::is_void_v<std::invoke_result_t<Work &, secret_store &>>) {
			work(*secrets_);
			slint::invoke_from_event_loop([this, done]() mutable {
				--secret_jobs_;
				done();
			});
		} else {
			auto r = work(*secrets_);
			slint::invoke_from_event_loop([this, r = std::move(r), done]() mutable {
				--secret_jobs_;
				done(std::move(r));
			});
		}
	});
}

template<class F, class When> auto app::with_active(F f, When when)
{
	return [this, f = std::move(f), when = std::move(when)](auto... args) {
		if (auto t = active(); t && when(*t)) {
			f(t, args...);
		}
	};
}

}// namespace browser
