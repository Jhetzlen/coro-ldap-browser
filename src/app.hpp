// The UI thread's side of the browser: one tab per connection, each with its
// own session, plus the connect form and saved profiles. Every tab's LDAP
// calls are coroutines on the app's one I/O thread (runtime.hpp), the
// secret-store calls on a worker thread of their own; their results come
// back through slint::invoke_from_event_loop.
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

	void fill_form(const connect_params &p, std::string_view name);
	void new_connection();
	auto check_form(const connect_params &p) -> bool;// the fields' messages; whether all are fine
	void submit();
	void activate(std::size_t index);
	// typed: from the search box's debounce, ignored under two letters.
	void search(bool typed = false);
	void reveal(std::string dn);
	void set_search_text(std::string_view text);
	// The welcome page, as with no connection open.
	void show_welcome();
	// An Active Directory user in a tab of its own, without a server (--screenshot).
	void show_account_demo();
	// The active tab's entry given made-up Active Directory rights (--screenshot):
	// some attributes locked, `tip`'s tooltip shown.
	void show_rights_demo(std::string_view tip);
	// The window's close button: asks first about pending edits.
	[[nodiscard]] auto close_requested() -> slint::CloseRequestResponse;
	// Called as the window closes, while it still has its size.
	void on_closing(std::function<void()> f) { closing_ = std::move(f); }


	// ---- what the pages share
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
	[[nodiscard]] auto active_index() const noexcept -> int { return active_; }
	[[nodiscard]] auto profiles() noexcept -> std::vector<profile> & { return profiles_; }
	[[nodiscard]] auto profiles_file() const noexcept -> const std::filesystem::path & { return profiles_file_; }
	[[nodiscard]] auto save_profiles() const -> std::expected<void, std::string>
	{
		return browser::save_profiles(profiles_file_, profiles_);
	}

  private:
	[[nodiscard]] auto active() const -> std::shared_ptr<tab>;
	[[nodiscard]] auto shown(const tab &t) const -> bool;
	void set_page(int page);
	void show(tab &t);
	void stash(tab &t);
	void push_status(const tab &t);
	void push_tree(tab &t);
	void push_attributes(tab &t);
	void push_entry(const tab &t);
	void push_scope(const tab &t);
	void push_edit(const tab &t);
	void push_groups(const tab &t);
	// The groups view of the selected entry, when shown and not loaded yet.
	void load_groups(const std::shared_ptr<tab> &t);

	// app_edit.cpp: editing and its dialogs.
	void connect_edit_callbacks();
	void set_editing(const std::shared_ptr<tab> &t, bool on);
	void focus_value(const tab &t, const std::string &attribute);
	// `then` runs once the changes are applied.
	void apply_edit(const std::shared_ptr<tab> &t, std::function<void()> then = {});
	// Runs `proceed` now, or once the user applies or discards t's pending
	// edits ("unsaved" dialog); never if they cancel.
	void leave_entry(const std::shared_ptr<tab> &t, std::function<void(const std::shared_ptr<tab> &)> proceed);
	// select() behind leave_entry(); nothing for the entry already shown.
	void open_entry(const std::shared_ptr<tab> &t, const std::string &dn);
	// The entry read again and the pending edits put on top (entry_edit::rebase).
	void reload_entry(const std::shared_ptr<tab> &t);
	void push_classes(const tab &t);
	void open_dialog(const std::shared_ptr<tab> &t, std::string kind, std::string dn);
	void close_dialog();
	void dialog_failed(const ldap::error &e);
	void push_addable(const tab &t);
	void build_new_entry(const tab &t, bool reset);
	void create_entry(const std::shared_ptr<tab> &t);
	void rename_entry(const std::shared_ptr<tab> &t, bool move);
	void delete_entry(const std::shared_ptr<tab> &t);
	void set_password(const std::shared_ptr<tab> &t);
	void preview_file();
	void use_file(const std::shared_ptr<tab> &t);
	// Reloads `parent`'s children in the tree, then shows `dn` there.
	void refresh_and_reveal(const std::shared_ptr<tab> &t, const std::string &parent, const std::string &dn);
	void show_browse(tab &t);

	// app_photo.cpp: the entry's photo (thumbnailPhoto / jpegPhoto), set or removed in edit mode.
	void connect_photo_callbacks();
	// The card's avatar from the pending edits, and the photo actions offered.
	void push_photo(const tab &t);
	void pick_photo(const std::shared_ptr<tab> &t);
	void use_photo(const std::shared_ptr<tab> &t);

	// app_membership.cpp: group membership changes, in edit mode.
	void connect_membership_callbacks();
	// "Add to group…" (an entry) or "Add members…" (a group): the picker.
	void open_membership_picker(const std::shared_ptr<tab> &t);
	// A direct row's × in the groups view: that membership, confirmed first.
	void open_membership_removal(const std::shared_ptr<tab> &t, std::string dn, std::string title);
	void search_membership(const std::shared_ptr<tab> &t, bool typed);
	void push_membership_choices();
	// Reads the groups and members, then shows the plan to confirm.
	void review_membership(const std::shared_ptr<tab> &t);
	void run_membership(const std::shared_ptr<tab> &t);
	// app_bulk.cpp: bulk edit of the search results (bulk_edit.hpp).
	struct bulk_dialog;
	void connect_bulk_callbacks();
	void open_bulk(const std::shared_ptr<tab> &t);
	void push_bulk_choices();
	void suggest_bulk_attributes(const tab &t);
	void search_bulk_group(const std::shared_ptr<tab> &t);
	// Reads the entries chosen (and the rest of the search if asked), then previews the plan.
	void review_bulk(const std::shared_ptr<tab> &t);
	void export_bulk();
	// Sends the plan; the dialog's Cancel stops it between requests.
	void run_bulk(const std::shared_ptr<tab> &t);
	// app_account.cpp: account state and actions (AD, AD LDS, ppolicy), AD passwords.
	void connect_account_callbacks();
	// The selected entry's account state, read when it may be an account.
	void load_account(const std::shared_ptr<tab> &t);
	// The account read of entry `dn` (none: no account), shown if still selected.
	void show_account(const std::shared_ptr<tab> &t,
	  const std::string &dn,
	  ldap::result<std::optional<account_read>> read);
	void push_account(const tab &t);
	void run_account_change(const std::shared_ptr<tab> &t, account_action action, account_change change);
	// The entry read again after an account change (only its state while edits are pending).
	void refresh_account_entry(const std::shared_ptr<tab> &t);
	void open_account_password(const tab &t);
	void clear_account_dialog();
	void submit_account_password(const std::shared_ptr<tab> &t);
	// The saved connection's remembered password replaced with the changed one.
	void update_saved_password(const std::shared_ptr<tab> &t);

	// app_nav.cpp: back and forward, bookmarks, the Ctrl+K palette.
	void connect_nav_callbacks();
	void push_nav(const tab &t);
	// `dn` selected in t: a step of its history (none for a back or forward step).
	void visited(tab &t, const std::string &dn);
	// Back (-1) or forward (1), once pending edits are settled.
	void step_history(const std::shared_ptr<tab> &t, int step);
	// The saved connection's bookmarks (by the tab's title), else the tab's own.
	[[nodiscard]] auto bookmarks_of(tab &t) -> std::vector<std::string> &;
	[[nodiscard]] auto bookmarks_of(const tab &t) const -> const std::vector<std::string> &;
	// The saved connection of the tab (by its title), else none.
	[[nodiscard]] auto saved_profile(const tab &t) const -> const profile *;
	[[nodiscard]] auto saved_profile(const tab &t) -> profile *;
	void save_bookmarks(tab &t);
	void open_palette(const std::shared_ptr<tab> &t);
	void match_palette();
	// Opens `dn` (read even when the tree has not loaded it) and shows it in the tree.
	void go_to(const std::shared_ptr<tab> &t, const std::string &dn);

	// app_rights.cpp: what the bound identity may do on the entry shown.
	// Read after the entry; unknown (and today's behaviour) without AD or the control.
	void load_rights(const std::shared_ptr<tab> &t);
	// The rights read of entry `dn`, shown if still selected.
	void show_rights(const std::shared_ptr<tab> &t, const std::string &dn, ldap::result<entry_rights> read);
	void push_rights(const tab &t);
	// The tab's edit locks what its rights refuse.
	static void attach_rights(tab &t);
	// The new-entry dialog's classes of `kind` below `parent`: the schema's,
	// only those the rights allow as children when known.
	[[nodiscard]] static auto new_entry_classes(const tab &t, const std::string &parent, ldap::object_class_kind kind)
	  -> std::vector<std::string>;
	// Why `action` ("delete", "rename", "move", "create") on `dn` is refused; empty when not known to be.
	[[nodiscard]] static auto rights_refusal(const tab &t, const std::string &dn, std::string_view action) -> std::string;
	// The new-entry dialog's note when its classes may not be created below its parent.
	void check_new_entry_rights(const tab &t, const std::vector<std::string> &classes);

	// app_table.cpp: the Results tab as a table, saved searches.
	void connect_table_callbacks();
	// The table, its columns and the saved searches, for the tab shown.
	void push_table(tab &t);
	// New results (`append`: the next page), already through prepare_hits().
	void table_results(tab &t, const std::vector<search_hit> &hits, bool append);
	// The results are gone (and the report with them).
	void clear_table(tab &t);
	// A search's hits, read with `requested`: a report's checks, then the
	// cells in the order of the columns shown.
	void prepare_hits(tab &t, std::vector<search_hit> &hits, const std::vector<std::string> &requested);
	// The results of a query run from here (a report, or the search again
	// with new columns), as search() shows them.
	void show_query_results(const std::shared_ptr<tab> &t,
	  int query,
	  ldap::result<search_hits> hits,
	  const std::vector<std::string> &requested);
	// The search or report shown, again (a column added).
	void requery(const std::shared_ptr<tab> &t);
	// A new search or report: the one running stopped and its answer
	// ignored; the new one's number (tab::query).
	static auto new_query(tab &t) -> int;
	// No results shown and the tree unfiltered. `failed`: a search or report
	// that failed, still the one shown (searched, its report kept).
	void clear_results(const std::shared_ptr<tab> &t, bool failed = false);
	// Writes the results as the table shows them (columns, order); false when
	// the Results tab is not a table.
	[[nodiscard]] auto export_table(tab &t, const std::string &path, bool csv) -> bool;
	void push_table_rows(tab &t, bool reset);
	void push_table_columns(const tab &t);
	void push_column_choices(tab &t);
	void toggle_column(const std::shared_ptr<tab> &t, const std::string &name);
	void remove_column(const std::shared_ptr<tab> &t, int index);
	void save_table_settings(tab &t);
	void push_saved_searches(const tab &t);
	void confirm_saved_search(const std::shared_ptr<tab> &t);
	void run_saved_search(const std::shared_ptr<tab> &t, int index);
	void delete_saved_search(const std::shared_ptr<tab> &t, int index);
	// app_reports.cpp: the Reports page.
	void connect_report_callbacks();
	void push_reports(const tab &t);
	// What the server is (Active Directory, its schema), read once.
	void read_server_kind(const std::shared_ptr<tab> &t);
	void run_report(const std::shared_ptr<tab> &t, int index, const std::string &days);

	// app_history.cpp: the History page, the changes made and their undo.
	void connect_history_callbacks();
	// The history of the server `p` connects to, shared by its tabs.
	[[nodiscard]] auto history_for(const connect_params &p) -> std::shared_ptr<change_log>;
	void push_history(const tab &t);
	// The change selected, or the newest one that can be undone.
	void undo_change(const std::shared_ptr<tab> &t, bool last);

	// app_recycle.cpp: the Deleted page, Active Directory's deleted objects.
	void connect_recycle_callbacks();
	void push_recycle(const tab &t);
	// Lists them again (a listing running is dropped).
	void load_deleted(const std::shared_ptr<tab> &t);
	// The restore dialog for the deleted object `dn`.
	void open_recycle_restore(const std::shared_ptr<tab> &t, const std::string &dn);
	void push_recycle_restore(const tab &t);
	// Undeletes the dialog's object, then re-adds the memberships chosen.
	void restore_deleted(const std::shared_ptr<tab> &t);

	// app_io.cpp: LDIF and CSV export, LDIF import.
	void connect_io_callbacks();
	// "Browse…" (app_files.cpp): `kind` names the path, see Files in state.slint.
	void connect_file_callbacks();
	[[nodiscard]] auto typed_path(const std::string &kind) const -> std::string;
	void browse_file(const std::string &kind);
	void file_chosen(const std::string &kind, const std::string &path);
	// False when the file exists: the form then asks, and the next call for the
	// same path is the answer.
	[[nodiscard]] auto may_write(const std::string &typed) -> bool;
	void forget_replace();
	void prepare_export(const tab &t, const std::string &dn, bool subtree);
	void run_export(const std::shared_ptr<tab> &t);
	void export_rest(const std::shared_ptr<tab> &t);
	void load_rest(const std::shared_ptr<tab> &t, const std::stop_token &stop, int op);
	void read_import(const std::shared_ptr<tab> &t);
	void run_import(const std::shared_ptr<tab> &t, bool dry);
	// Reloads the loaded tree nodes that hold `dns`, and the entry shown if it is one.
	void refresh_after(const std::shared_ptr<tab> &t, const std::vector<std::string> &dns);

	// app_info.cpp: the schema and server pages.
	void connect_info_callbacks();
	// Loads what the page shown needs; `force`: again.
	void load_view(const std::shared_ptr<tab> &t, bool force = false);
	void push_view(const tab &t);
	void push_schema_list(tab &t);
	void push_schema_info(const tab &t);
	void push_server(const tab &t);

	// app_compare.cpp: the compare page.
	void connect_compare_callbacks();
	void stash_compare(tab &t);
	// The bases from the entry selected, the first time.
	void init_compare(tab &t);
	void default_compare_side(tab &t);
	void start_compare(const std::shared_ptr<tab> &t);
	void stop_compare(tab &t, std::string error = {});
	void fetch_compare(const std::shared_ptr<tab> &owner,
	  const std::shared_ptr<tab> &source,
	  compare_side side,
	  std::optional<page_token> from);
	// Compares waiting on `closed` stop with a note.
	void compare_lost(const std::shared_ptr<tab> &closed);
	void open_compared(const std::shared_ptr<tab> &t, compare_side side);
	void push_compare(const tab &t);
	void push_compare_rows(const tab &t);
	void push_compare_detail(const tab &t);

	// app_live.cpp: the Live tab.
	void connect_live_callbacks();
	void push_live(const tab &t, bool fields = false);
	void stash_live(tab &t);
	void start_live(const std::shared_ptr<tab> &t);
	void stop_live(tab &t);
	void live_status(const std::shared_ptr<tab> &t, feed_status s);
	void live_events(const std::shared_ptr<tab> &t, std::vector<live_event> events);
	void rebuild_live(tab &t);
	void export_live(tab &t);
	void flash(const std::shared_ptr<tab> &t, const std::string &dn);
	// A live event's entry: where it is now, or its last copy once deleted.
	void open_live_event(const std::shared_ptr<tab> &t, std::uint64_t serial, bool reveal);
	void show_deleted(const std::shared_ptr<tab> &t, const live_event &deletion, std::vector<lost_membership> lost);
	void push_deleted(const tab &t);
	void restore_entry(const std::shared_ptr<tab> &t);
	void refresh_tabs();
	void set_status(tab &t, std::string text, bool error = false, std::string details = {});
	void fail(tab &t, const ldap::error &e);

	void toggle(const std::shared_ptr<tab> &t, const std::string &dn);
	void load_children(const std::shared_ptr<tab> &t, const std::string &dn);
	void load_more(const std::shared_ptr<tab> &t, const std::string &dn);
	void more_results(const std::shared_ptr<tab> &t);
	void push_results(tab &t, const std::vector<search_hit> &hits, bool append);
	void select(const std::shared_ptr<tab> &t, const std::string &dn);
	// A link followed: `dn` shown at once, then found in the tree and scrolled to.
	void follow_link(const std::shared_ptr<tab> &t, const std::string &dn);
	// The tree scrolled to `dn`'s row when it is listed and out of sight.
	void scroll_tree_to(tab &t, const std::string &dn);
	void continue_reveal(const std::shared_ptr<tab> &t);

	// app_filter.cpp: the Directory tree filtered to the search results.
	// The rows shown: the filtered tree's while it is on, else the full one's.
	[[nodiscard]] static auto tree_rows(const tab &t) -> std::vector<tree_row>;
	void push_filter(const tab &t);
	// New results (`append`: the next page): the filtered tree built or
	// grown when the toggle is on.
	void filter_results(const std::shared_ptr<tab> &t, const std::vector<search_hit> &hits, bool append);
	// The toggle changed: the filter on, from the results shown, or off.
	void filter_toggled(const std::shared_ptr<tab> &t);
	// Back to the full tree; `restore`: and to the entry selected before.
	void leave_filter(const std::shared_ptr<tab> &t, bool restore);
	// Reads the kind of the filtered tree's ancestors it only guessed.
	void read_ancestors(const std::shared_ptr<tab> &t, std::vector<std::string> dns);
	// reveal_target in the filtered tree: selected there (true), else the
	// filter turned off for the full tree to show it (false).
	[[nodiscard]] auto reveal_filtered(const std::shared_ptr<tab> &t) -> bool;
	void tree_key(const std::shared_ptr<tab> &t, std::string_view key);
	void refresh(const std::shared_ptr<tab> &t);
	// After leave_entry(); to_form (the header's Disconnect): then the form,
	// filled in with the connection's settings (a saved one's, as when opened).
	void close_tab(std::size_t index, bool to_form = false);
	void close_tab_now(const std::shared_ptr<tab> &t);
	void retire(const std::shared_ptr<tab> &t);

	// The form's and the sidebar's callbacks, from the constructor.
	void connect_form_callbacks();
	[[nodiscard]] auto read_form() const -> connect_params;
	void reset_form();
	void cancel_form();
	void test_form();
	void push_auth_choices();
	void forget_mechanisms();
	void learn_mechanisms(std::vector<std::string> mechanisms);
	void detect_mechanisms();
	void host_edited();
	void connected(const std::shared_ptr<tab> &t, const std::vector<std::string> &roots);
	void select_profile(int index);
	// The form filled in as saved connection `index` (with `params`, its
	// settings and perhaps a password); the form's new generation.
	auto fill_saved_form(int index, const connect_params &params) -> int;
	void open_profile(int index);
	void delete_profile(int index);
	void save_profile(
	  const std::shared_ptr<tab> &t, const std::string &previous, const connect_params &p, const std::string &name, bool remember);
	// Saves `p` as `name` in place of the saved connection named `previous`
	// (a rename), else of the one named `name`, else as a new one; the
	// password goes to the secret store when remembered and given.
	[[nodiscard]] auto store_profile(const std::string &previous,
	  const connect_params &p,
	  const std::string &name,
	  bool remember,
	  std::function<void(std::string)> secret_failed) -> std::expected<void, std::string>;
	// The form's Save and Delete for a saved connection.
	void save_form_profile();
	void delete_form_profile();
	void push_profiles();
	// A sidebar row: show its open connection, or reconnect its saved one.
	void sidebar_selected(int row);
	void sidebar_activated(int row);
	// A plain ldap:// connection, encrypted in place: StartTLS, else LDAPS on
	// 636 when it uses the default port; a saved connection is updated.
	void upgrade_tls(const std::shared_ptr<tab> &t);
	// The tab's connection was lost: a new session after a backoff delay,
	// again until it works or is refused; then the view reloads.
	void schedule_reconnect(const std::shared_ptr<tab> &t, std::string why);
	void reconnect_tab(const std::shared_ptr<tab> &t);
	// The session pool's reconnection news, to the tab's status line.
	[[nodiscard]] auto notices_for(const std::shared_ptr<tab> &t) -> std::function<void(std::string)>;
	void sidebar_closed(int row);
	// Connects the saved connection straight away, with its remembered
	// password; the form, filled in, when one is missing or connecting fails.
	void reconnect(int index);
	void connect_saved(int index, std::string password);
	// The certificate dropdowns: the stores and personal certificates, read
	// on a worker whenever the form opens, and the choices built from them.
	void load_certificates();
	void push_certificate_choices();

	slint::ComponentHandle<AppWindow> ui_;
	std::filesystem::path profiles_file_;
	std::vector<profile> profiles_;
	std::vector<std::shared_ptr<tab>> tabs_;
	std::map<std::filesystem::path, std::shared_ptr<change_log>> histories_;
	std::shared_ptr<tab> connecting_;
	// connecting_ started from the sidebar, not the form: on failure, show the form.
	bool reconnecting_ = false;
	int active_ = -1;
	int form_generation_ = 0;
	std::shared_ptr<slint::VectorModel<ConnectionInfo>> tab_model_;
	std::shared_ptr<slint::VectorModel<ConnectionInfo>> sidebar_model_ =
	  std::make_shared<slint::VectorModel<ConnectionInfo>>();
	std::shared_ptr<slint::VectorModel<ProfileCard>> profile_model_;
	std::vector<trust_store> trust_stores_;
	std::vector<client_certificate> client_certificates_;
	bool certificates_loaded_ = false;
	std::shared_ptr<slint::VectorModel<DropChoice>> ca_choices_ = std::make_shared<slint::VectorModel<DropChoice>>();
	std::shared_ptr<slint::VectorModel<DropChoice>> cert_choices_ = std::make_shared<slint::VectorModel<DropChoice>>();
	std::shared_ptr<slint::VectorModel<slint::SharedString>> tab_titles_ =
	  std::make_shared<slint::VectorModel<slint::SharedString>>();

	// The open dialog's state.
	struct new_field
	{
		std::string name;
		std::string value;
		bool required = false;
	};
	std::string dialog_dn_{};
	std::vector<std::string> new_classes_{};// custom template: chosen classes
	std::vector<new_field> new_fields_{};
	std::vector<std::string> new_rdn_choices_{};
	std::string file_attribute_{};
	int file_index_ = -1;
	// The photo dialog's attribute; the last pending photo shown, decoded once.
	std::string photo_attribute_{};
	std::string photo_shown_bytes_{};
	slint::Image photo_shown_{};
	std::vector<std::string> delete_list_{};
	// The dialog's long operation (delete, export, import): its Cancel stops
	// it between requests; a write already sent is let finish.
	std::stop_source operation_stop_{};// the latest operation's own; Cancel stops it alone
	int operation_serial_ = 0;// the latest operation: an earlier one's done leaves the dialog alone
	// The restore dialog: the memberships to re-add, and whether each is chosen.
	std::vector<std::pair<lost_membership, bool>> restore_groups_{};
	// The membership dialog: what is added or removed, and the plan confirmed.
	struct membership_dialog
	{
		membership_op op = membership_op::add;
		membership_side side = membership_side::entry;
		std::string entry{};// the selected entry: the member, or the group
		std::string entry_title{};
		std::vector<search_hit> results{};
		std::vector<std::pair<std::string, std::string>> chosen{};// DN (empty: a memberUid alone), title
		std::vector<std::string> present{};// dn_key of the groups it is in, or of the members
		std::optional<membership_plan> plan{};
		int generation = 0;// one per dialog opened: older answers are dropped
		int query = 0;
		std::stop_source stop{};
	} membership_;
	// The bulk edit dialog (app_bulk.cpp).
	std::shared_ptr<bulk_dialog> bulk_{};
	std::function<void()> closing_{};
	std::string replace_agreed_{};// the existing file the user agreed to replace
	int picker_serial_ = 0;
	std::vector<std::string> form_mechanisms_{};// the form's connect_params::mechanisms
	std::vector<int> form_auths_{};// the auth method of each choice shown
	// The "unsaved" dialog: whose edits, and what to do once they are settled.
	std::weak_ptr<tab> guarded_{};
	std::function<void(const std::shared_ptr<tab> &)> after_guard_{};
	// The import dialog: the records read, one row each.
	std::vector<ldif_record> import_records_{};
	std::shared_ptr<slint::VectorModel<ImportRow>> import_model_ = std::make_shared<slint::VectorModel<ImportRow>>();
	int import_generation_ = 0;
	// The palette: what it matches, read when it opens.
	std::vector<palette_candidate> palette_candidates_{};
	std::vector<palette_hit> palette_hits_{};
	std::shared_ptr<slint::VectorModel<NavBookmark>> bookmark_model_ = std::make_shared<slint::VectorModel<NavBookmark>>();
	std::shared_ptr<slint::VectorModel<PaletteRow>> palette_model_ = std::make_shared<slint::VectorModel<PaletteRow>>();
	// The password dialog: the identity's changed password, until the user
	// says whether the saved connection keeps it.
	std::string saved_password_{};
	// Touched only on secrets_worker_.
	std::unique_ptr<secret_store> secrets_;
	int secret_jobs_ = 0;
	// Last: joined first.
	worker secrets_worker_;
	// Last: joined before what its result would touch.
	std::jthread picker_{};
};

}// namespace browser
