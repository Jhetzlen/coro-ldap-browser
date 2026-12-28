// The UI thread's side of the browser: one tab per connection, each with its
// own session, plus the connect form and saved profiles. Every tab's LDAP
// calls are coroutines on the app's one I/O thread (runtime.hpp), the
// secret-store calls on a worker thread of their own; their results come
// back through slint::invoke_from_event_loop. The app keeps the tabs, the
// tree and the entry selected; each page, panel and dialog is a class of its
// own (app_page.hpp).
#pragma once

#include "change_log.hpp"
#include "app.h"
#include "compare.hpp"
#include "connect_params.hpp"
#include "ldif.hpp"
#include "live_feed.hpp"
#include "nav.hpp"
#include "profiles.hpp"
#include "cert_store.hpp"
#include "secret_store.hpp"
#include "session.hpp"
#include "worker.hpp"

#include <cstddef>
#include <expected>
#include <filesystem>
#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <stop_token>
#include <string>
#include <string_view>
#include <thread>
#include <utility>
#include <vector>

namespace browser {

// How app::run() runs a job; see there.
struct job_options
{
	bool read = false;
	std::stop_token stop{};
};

// A connection's tab, and its session with the jobs on it (app_detail.hpp).
struct tab;
struct backend;

class app_page;
class account_panel;
class bulk_editor;
class compare_page;
class connection_manager;
class entry_editor;
class file_paths;
class history_page;
class ldif_dialogs;
class live_page;
class membership_editor;
class navigation;
class photo_editor;
class reconnector;
class recycle_page;
class reports_page;
class results_view;
class rights_panel;
class server_pages;
class tree_filtering;

class app
{
  public:
	app(slint::ComponentHandle<AppWindow> ui,
	  std::filesystem::path profiles_file,
	  std::unique_ptr<secret_store> secrets);
	app(const app &) = delete;
	auto operator=(const app &) -> app & = delete;
	~app();

	[[nodiscard]] auto window() -> slint::ComponentHandle<AppWindow> & { return ui_; }
	// No LDAP or secret-store work in flight.
	[[nodiscard]] auto idle() const -> bool;
	[[nodiscard]] auto tab_count() const noexcept -> std::size_t { return tabs_.size(); }

	void activate(std::size_t index);
	// typed: from the search box's debounce, ignored under two letters.
	void search(bool typed = false);
	void reveal(std::string dn);
	void set_search_text(std::string_view text);
	// An Active Directory user in a tab of its own, without a server (--screenshot).
	void show_account_demo();
	// The active tab's entry given made-up Active Directory rights (--screenshot):
	// some attributes locked, `tip`'s tooltip shown.
	void show_rights_demo(std::string_view tip);
	// The window's close button: asks first about pending edits.
	[[nodiscard]] auto close_requested() -> slint::CloseRequestResponse;
	// Called as the window closes, while it still has its size.
	void on_closing(std::function<void()> f) { closing_ = std::move(f); }

	// ---- the pages, panels and dialogs (app_page.hpp), each with its own state
	[[nodiscard]] auto account() -> account_panel & { return *account_page_; }
	[[nodiscard]] auto bulk() -> bulk_editor & { return *bulk_page_; }
	[[nodiscard]] auto compare() -> compare_page & { return *compare_page_; }
	[[nodiscard]] auto connections() -> connection_manager & { return *connections_page_; }
	[[nodiscard]] auto editor() -> entry_editor & { return *editor_page_; }
	[[nodiscard]] auto files() -> file_paths & { return *files_page_; }
	[[nodiscard]] auto filtering() -> tree_filtering & { return *filtering_page_; }
	[[nodiscard]] auto history() -> history_page & { return *history_page_; }
	[[nodiscard]] auto ldif() -> ldif_dialogs & { return *ldif_page_; }
	[[nodiscard]] auto live() -> live_page & { return *live_page_; }
	[[nodiscard]] auto membership() -> membership_editor & { return *membership_page_; }
	[[nodiscard]] auto nav() -> navigation & { return *nav_page_; }
	[[nodiscard]] auto pages() -> server_pages & { return *pages_page_; }
	[[nodiscard]] auto photo() -> photo_editor & { return *photo_page_; }
	[[nodiscard]] auto reconnection() -> reconnector & { return *reconnection_page_; }
	[[nodiscard]] auto recycle() -> recycle_page & { return *recycle_page_; }
	[[nodiscard]] auto reports() -> reports_page & { return *reports_page_; }
	[[nodiscard]] auto results() -> results_view & { return *results_page_; }
	[[nodiscard]] auto rights() -> rights_panel & { return *rights_page_; }

	// ---- what they share
	// How a tab's job runs (run()). A read runs alongside the other reads on
	// the multiplexed connection; anything else (a write, a connect or
	// reconnect, which replace the session) waits for the jobs before it to
	// end and holds back the ones after it. `stop`, once requested, skips the
	// job if it has not started, abandons its requests if it has, and drops
	// its done(): for work nobody wants any more (another entry selected).
	template<class Work, class Done>
	void run(const std::shared_ptr<tab> &t, Work work, Done done, job_options options = {});
	// Runs work(secret store) on the secrets worker, then done(its result)
	// on the UI thread; idle() waits for it.
	template<class Work, class Done> void run_secret(Work work, Done done);

	struct always
	{
		auto operator()(const tab & /*unused*/) const noexcept -> bool { return true; }
	};
	// A UI callback's handler: f(active tab, args...) when a tab is active
	// and `when(tab)` holds, else nothing.
	template<class F, class When = always> auto with_active(F f, When when = {});

	// A new operation: its own stop source (the earlier one's left running) and serial.
	auto start_operation() -> std::pair<std::stop_token, int>
	{
		operation_stop_ = std::stop_source();
		return { operation_stop_.get_token(), ++operation_serial_ };
	}
	// The latest operation: an earlier one's done leaves the dialog alone.
	[[nodiscard]] auto operation() const noexcept -> int { return operation_serial_; }
	void stop_operation() { operation_stop_.request_stop(); }
	[[nodiscard]] auto tabs() const noexcept -> const std::vector<std::shared_ptr<tab>> & { return tabs_; }
	void add_tab(std::shared_ptr<tab> t) { tabs_.push_back(std::move(t)); }
	[[nodiscard]] auto active_index() const noexcept -> int { return active_; }
	[[nodiscard]] auto profiles() noexcept -> std::vector<profile> & { return profiles_; }
	[[nodiscard]] auto profiles_file() const noexcept -> const std::filesystem::path & { return profiles_file_; }
	[[nodiscard]] auto save_profiles() const -> std::expected<void, std::string>
	{
		return browser::save_profiles(profiles_file_, profiles_);
	}
	[[nodiscard]] auto active() const -> std::shared_ptr<tab>;
	[[nodiscard]] auto shown(const tab &t) const -> bool;
	void stash(tab &t);
	void push_tree(tab &t);
	void push_entry(const tab &t);
	void push_groups(const tab &t);
	void set_status(tab &t, std::string text, bool error = false, std::string details = {});
	void select(const std::shared_ptr<tab> &t, const std::string &dn);
	void push_status(const tab &t);
	void push_scope(const tab &t);
	// The groups view of the selected entry, when shown and not loaded yet.
	void load_groups(const std::shared_ptr<tab> &t);
	void fail(tab &t, const ldap::error &e);
	void push_results(tab &t, const std::vector<search_hit> &hits, bool append);
	void continue_reveal(const std::shared_ptr<tab> &t);
	void set_page(int page);
	void show(tab &t);
	void show_browse(tab &t);
	void refresh_tabs();
	void toggle(const std::shared_ptr<tab> &t, const std::string &dn);
	void load_children(const std::shared_ptr<tab> &t, const std::string &dn);
	void more_results(const std::shared_ptr<tab> &t);
	void refresh(const std::shared_ptr<tab> &t);
	// After leave_entry(); to_form (the header's Disconnect): then the form,
	// filled in with the connection's settings (a saved one's, as when opened).
	void close_tab(std::size_t index, bool to_form = false);
	void retire(const std::shared_ptr<tab> &t);

  private:
	void load_more(const std::shared_ptr<tab> &t, const std::string &dn);
	// A link followed: `dn` shown at once, then found in the tree and scrolled to.
	void follow_link(const std::shared_ptr<tab> &t, const std::string &dn);
	// The tree scrolled to `dn`'s row when it is listed and out of sight.
	void scroll_tree_to(tab &t, const std::string &dn);
	void tree_key(const std::shared_ptr<tab> &t, std::string_view key);
	void close_tab_now(const std::shared_ptr<tab> &t);

	slint::ComponentHandle<AppWindow> ui_;
	std::filesystem::path profiles_file_;
	std::vector<profile> profiles_;
	std::vector<std::shared_ptr<tab>> tabs_;
	int active_ = -1;
	std::shared_ptr<slint::VectorModel<ConnectionInfo>> tab_model_;
	std::shared_ptr<slint::VectorModel<slint::SharedString>> tab_titles_ =
	  std::make_shared<slint::VectorModel<slint::SharedString>>();

	// The dialog's long operation (delete, export, import): its Cancel stops
	// it between requests; a write already sent is let finish.
	std::stop_source operation_stop_{};// the latest operation's own; Cancel stops it alone
	int operation_serial_ = 0;// the latest operation: an earlier one's done leaves the dialog alone
	std::function<void()> closing_{};
	// Ended before what they use above.
	std::unique_ptr<history_page> history_page_;
	std::unique_ptr<recycle_page> recycle_page_;
	std::unique_ptr<compare_page> compare_page_;
	std::unique_ptr<live_page> live_page_;
	std::unique_ptr<bulk_editor> bulk_page_;
	std::unique_ptr<membership_editor> membership_page_;
	std::unique_ptr<account_panel> account_page_;
	std::unique_ptr<server_pages> pages_page_;
	std::unique_ptr<results_view> results_page_;
	std::unique_ptr<reports_page> reports_page_;
	std::unique_ptr<tree_filtering> filtering_page_;
	std::unique_ptr<ldif_dialogs> ldif_page_;
	std::unique_ptr<file_paths> files_page_;
	std::unique_ptr<photo_editor> photo_page_;
	std::unique_ptr<rights_panel> rights_page_;
	std::unique_ptr<navigation> nav_page_;
	std::unique_ptr<entry_editor> editor_page_;
	std::unique_ptr<reconnector> reconnection_page_;
	std::unique_ptr<connection_manager> connections_page_;
	// Touched only on secrets_worker_.
	std::unique_ptr<secret_store> secrets_;
	int secret_jobs_ = 0;
	// Last: joined first.
	worker secrets_worker_;
};

}// namespace browser
