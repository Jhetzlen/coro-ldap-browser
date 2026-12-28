#include "app.hpp"
#include "app_connect.hpp"
#include "screenshot.hpp"

#include <slint-platform.h>

#ifdef _WIN32
#include <windows.h>
// After windows.h.
#include <tlhelp32.h>
#endif

#include <chrono>
#include <condition_variable>
#include <cstdio>
#include <deque>
#include <fstream>
#include <functional>
#include <iostream>
#include <memory>
#include <mutex>
#include <string>
#include <string_view>
#include <vector>

namespace browser::headless {

#ifdef SLINT_FEATURE_RENDERER_SOFTWARE

namespace {

	class headless_window : public slint::platform::WindowAdapter
	{
	  public:
		explicit headless_window(slint::PhysicalSize size) : size_(size) {}

		auto renderer() -> slint::platform::AbstractRenderer & override { return renderer_; }
		auto size() -> slint::PhysicalSize override { return size_; }

		void set_visible(bool visible) override
		{
			if (visible) {
				this->window().dispatch_scale_factor_change_event(1.0F);
				this->window().dispatch_resize_event(
				  slint::LogicalSize({ static_cast<float>(size_.width), static_cast<float>(size_.height) }));
			}
		}

		auto render() const -> std::vector<slint::Rgb8Pixel>
		{
			std::vector<slint::Rgb8Pixel> pixels(static_cast<std::size_t>(size_.width) * size_.height);
			renderer_.render(pixels, size_.width);
			return pixels;
		}

		[[nodiscard]] auto width() const noexcept -> std::uint32_t { return size_.width; }
		[[nodiscard]] auto height() const noexcept -> std::uint32_t { return size_.height; }

	  private:
		slint::PhysicalSize size_;
		slint::platform::SoftwareRenderer renderer_{ slint::platform::SoftwareRenderer::RepaintBufferType::NewBuffer };
	};

	headless_window *the_window = nullptr;

	class platform : public slint::platform::Platform
	{
	  public:
		explicit platform(slint::PhysicalSize size) : size_(size) {}

		auto create_window_adapter() -> std::unique_ptr<slint::platform::WindowAdapter> override
		{
			auto w = std::make_unique<headless_window>(size_);
			the_window = w.get();
			return w;
		}

		void run_event_loop() override
		{
			while (true) {
				slint::platform::update_timers_and_animations();
				std::deque<Task> tasks;
				{
					std::unique_lock lock(mutex_);
					if (quit_) {
						return;
					}
					tasks.swap(tasks_);
				}
				for (auto &t : tasks) {
					std::move(t).run();
				}
				std::unique_lock lock(mutex_);
				const auto wait =
				  slint::platform::duration_until_next_timer_update().value_or(std::chrono::milliseconds(100));
				wake_.wait_for(lock, wait, [this] { return quit_ || !tasks_.empty(); });
			}
		}

		void quit_event_loop() override
		{
			{
				const std::scoped_lock lock(mutex_);
				quit_ = true;
			}
			wake_.notify_one();
		}

		void run_in_event_loop(Task task) override
		{
			{
				const std::scoped_lock lock(mutex_);
				tasks_.push_back(std::move(task));
			}
			wake_.notify_one();
		}

	  private:
		slint::PhysicalSize size_;
		std::mutex mutex_;
		std::condition_variable wake_;
		std::deque<Task> tasks_;
		bool quit_ = false;
	};

}// namespace

auto install(int width, int height) -> bool
{
	slint::platform::set_platform(std::make_unique<platform>(
	  slint::PhysicalSize({ static_cast<std::uint32_t>(width), static_cast<std::uint32_t>(height) })));
	return true;
}

auto save_ppm(const std::filesystem::path &file) -> bool
{
	if (the_window == nullptr) {
		return false;
	}
	const auto pixels = the_window->render();
	std::ofstream out(file, std::ios::binary);
	out << "P6\n" << the_window->width() << ' ' << the_window->height() << "\n255\n";
	for (const auto &p : pixels) {
		out.put(static_cast<char>(p.r)).put(static_cast<char>(p.g)).put(static_cast<char>(p.b));
	}
	return static_cast<bool>(out);
}

#else

auto install(int, int) -> bool { return false; }
auto save_ppm(const std::filesystem::path &) -> bool { return false; }

#endif

auto thread_count() -> std::size_t
{
#ifdef _WIN32
	const HANDLE snapshot = ::CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
	if (snapshot == INVALID_HANDLE_VALUE) {
		return 0;
	}
	const DWORD self = ::GetCurrentProcessId();
	std::size_t n = 0;
	THREADENTRY32 t{};
	t.dwSize = sizeof(t);
	for (BOOL more = ::Thread32First(snapshot, &t); more != FALSE; more = ::Thread32Next(snapshot, &t)) {
		n += t.th32OwnerProcessID == self ? 1 : 0;
	}
	::CloseHandle(snapshot);
	return n;
#else
	std::error_code ec;
	std::size_t n = 0;
	for (std::filesystem::directory_iterator it("/proc/self/task", ec), end; !ec && it != end; it.increment(ec)) {
		++n;
	}
	return n;
#endif
}

// ---- the scenes

namespace {

	// Screenshot scenes: no step before this time (a step may wait for the world).
	std::chrono::steady_clock::time_point scene_resume_at{};

	void scene_sleep(std::chrono::seconds d) { scene_resume_at = std::chrono::steady_clock::now() + d; }

	// The --screenshot scenes, each step once the previous one's work is done.
	// welcome: the start page; connect: a filled-in form; browse: the given
	// connection and a second, anonymous one, with --select shown in the first;
	// disconnect: the same, then the header's Disconnect on the first (the form
	// with its settings); home: connected, then the sidebar's title (saved ones);
	// search: --select shown in the tree (narrowing the search to its parent),
	// then a search for --search; search-tree: the same, on the Directory tab
	// (the tree filtered to the results); edit, new-entry, delete: --select in edit
	// mode with pending changes, the new-entry dialog under it, its delete
	// confirmation.
	auto screenshot_steps(browser::app &a, const scene_options &o) -> std::vector<std::function<void()>>
	{
		using step = std::function<void()>;
		if (o.scene == "welcome") {
			return { [&a] { a.connections().show_welcome(); } };
		}
		if (o.scene == "connect") {
			return { [&a] {
				a.connections().new_connection();
				a.connections().fill_form(
				  {
					.security = transport::ldaps,
					.host = "ldap.staging.example.org",
					.auth = auth_method::simple,
					.bind_dn = "cn=Jürgen Müller,ou=people,dc=example,dc=org",
					.password = "correct horse",
					.ca_file = "/etc/ssl/certs/example-ca.pem",
					.base_dn = "dc=example,dc=org",
				  },
				  "Staging");
			} };
		}
		if (o.scene == "ad-account" || o.scene == "ad-password" || o.scene == "ad-rights") {
			// An Active Directory user, made up (no server): its account state,
			// in edit mode its actions; "ad-password" opens Set password with a
			// generated one; "ad-rights" gives the identity a helpdesk's rights
			// on it (attributes locked, the rights popover open).
			std::vector<step> steps{
				[&a] { a.show_account_demo(); },
				[&a] { a.window()->global<Browser>().invoke_edit_toggled(); },
			};
			if (o.scene == "ad-rights") {
				steps.emplace_back([&a] { a.show_rights_demo("sn"); });
				// Rendered once first: the badge is made when first drawn, its popover after.
				steps.emplace_back([&o] { (void)browser::headless::save_ppm(o.screenshot); });
				steps.emplace_back([&a] { a.window()->global<Rights>().set_open_popover(true); });
			}
			if (o.scene == "ad-password") {
				steps.emplace_back([&a] {
					a.window()->global<Browser>().invoke_open_dialog("password", "");
					const auto &account = a.window()->global<Account>();
					account.set_generate(true);
					account.invoke_regenerate();
					account.set_must_change_next(true);
				});
			}
			return steps;
		}
		if (o.scene == "form") {
			// The form filled in from the command line, not submitted.
			return { [&a, &o] {
				a.connections().new_connection();
				a.connections().fill_form(o.params, o.name);
			} };
		}
		const auto press = [&a](std::string_view text) {
			a.window()->window().dispatch_key_press_event(slint::SharedString(text));
			a.window()->window().dispatch_key_release_event(slint::SharedString(text));
		};
		constexpr std::string_view tab_key = "\t";
		constexpr std::string_view enter_key = "\n";
		constexpr std::string_view down_key = "\uF701";
		if (o.scene == "form-test") {
			// The form filled in, then "Test connection".
			return { [&a, &o] {
						a.connections().new_connection();
						a.connections().fill_form(o.params, o.name);
					},
				[&a] { a.window()->global<Browser>().invoke_form_test(); } };
		}
		if (o.scene == "form-detect") {
			// The form filled in, then the server asked for its sign-in methods; or
			// as if it had listed --search alone.
			if (!o.search.empty()) {
				return { [&a, &o] {
					a.connections().new_connection();
					auto p = o.params;
					p.mechanisms = { o.search };
					a.connections().fill_form(p, o.name);
				} };
			}
			return { [&a, &o] {
						a.connections().new_connection();
						a.connections().fill_form(o.params, o.name);
					},
				[&a] { a.window()->global<Browser>().invoke_form_auth_detect(); } };
		}
		if (o.scene == "form-keys") {
			// The new-connection form by the keyboard: Tab to the first button after
			// the sidebar's, the ring shown; what each Tab reaches is drawn in turn.
			std::vector<step> tabs{ [&a] { a.connections().new_connection(); } };
			for (int i = 0; i < o.tabs; ++i) {
				tabs.emplace_back([press, tab_key] { press(tab_key); });
			}
			return tabs;
		}
		std::vector<step> steps{
			[&a, &o] {
				a.connections().fill_form(o.params, o.name);
				a.connections().submit();
			},
		};
		if (o.scene == "browse" || o.scene == "disconnect") {
			for (int i = 1; i < o.tabs; ++i) {
				steps.emplace_back([&a, &o, i] {
					a.connections().new_connection();
					auto anonymous = o.params;
					anonymous.auth = auth_method::anonymous;
					anonymous.bind_dn.clear();
					anonymous.password.clear();
					a.connections().fill_form(anonymous, i == 1 ? std::string("Public directory") : std::format("Public directory {}", i));
					a.connections().submit();
				});
			}
			steps.emplace_back([&a] { a.activate(0); });
		}
		steps.emplace_back([&a, &o] {
			if (!o.select.empty()) {
				a.reveal(o.select);
			}
		});
		if (o.scene == "search" || o.scene == "search-tree") {
			steps.emplace_back([&a, &o] {
				a.set_search_text(o.search);
				a.search();
			});
		}
		const auto browser = [&a]() -> const Browser & { return a.window()->global<Browser>(); };
		if (o.scene == "search-tree") {
			steps.emplace_back([browser] { browser().set_left_tab(0); });
		}
		if (o.scene == "follow-link") {
			// --select's Members view, then a click on the member --search names:
			// the entry shown, its row found and scrolled to in the tree.
			steps.emplace_back([browser] {
				browser().set_entry_view(1);
				browser().invoke_entry_view_changed();
			});
			steps.emplace_back([browser, &o] { browser().invoke_open_dn(slint::SharedString(o.search)); });
		}
		if (o.scene == "groups") {
			// --select's Members / Member of view: nested groups, a level at a time.
			steps.emplace_back([browser] {
				browser().set_entry_view(1);
				browser().invoke_entry_view_changed();
			});
		}
		if (o.scene == "results-table") {
			// The search for --search as a table: telephoneNumber out, sn and uid in,
			// sorted by sn; then saved as "Martins" (a saved connection only).
			const auto table = [&a]() -> const ResultsTable & { return a.window()->global<ResultsTable>(); };
			steps.emplace_back([&a, &o] {
				a.set_search_text(o.search);
				a.search();
			});
			steps.emplace_back([table] {
				table().set_view(1);
				table().invoke_view_toggled();
				table().invoke_column_removed(1);
				table().invoke_column_toggled("sn");
			});
			steps.emplace_back([table] { table().invoke_column_toggled("uid"); });
			steps.emplace_back([table, &a] {
				table().invoke_sort_clicked(1);
				const auto &saved = a.window()->global<SavedSearches>();
				if (saved.get_can_save()) {
					saved.invoke_save_clicked();
					saved.set_draft("Martins");
					saved.invoke_confirmed();
				}
			});
		}
		if (o.scene == "results-keys") {
			// The table sorted by its first column, the search box focused, Down
			// twice and Enter: the second row as sorted is opened.
			steps.emplace_back([&a, &o] {
				a.set_search_text(o.search);
				a.search();
			});
			steps.emplace_back([&a] {
				const auto &table = a.window()->global<ResultsTable>();
				table.set_view(1);
				table.invoke_view_toggled();
				table.invoke_sort_clicked(-1);
				table.invoke_sort_clicked(-1);// descending
				const auto &nav = a.window()->global<Nav>();
				nav.set_search_serial(nav.get_search_serial() + 1);
			});
			steps.emplace_back([press, down_key] {
				press(down_key);
				press(down_key);
			});
			steps.emplace_back([&a, press, enter_key] {
				press(enter_key);
				const auto rows = a.window()->global<ResultsTable>().get_rows();
				std::cerr << "second row: " << std::string_view(rows->row_data(1)->dn) << '\n';
			});
			steps.emplace_back([&a] {
				std::cerr << "opened: " << std::string_view(a.window()->global<Browser>().get_selected_dn()) << '\n';
			});
		}
		if (o.scene == "bulk-group" || o.scene == "bulk-attribute") {
			// The bulk edit of a search's results: a group looked up by name, or
			// an attribute's name begun (--select).
			steps.front() = [&a, &o] {
				a.connections().fill_form(o.params, o.name);
				a.connections().submit();
			};
			steps.back() = [&a] { a.set_search_text("martin"); a.search(); };
			steps.emplace_back([&a] { a.window()->global<BulkEdit>().invoke_opened(); });
			steps.emplace_back([&a, &o] {
				const auto &bulk = a.window()->global<BulkEdit>();
				if (o.scene == "bulk-group") {
					bulk.set_op(2);
					bulk.set_group(slint::SharedString(o.search));
					bulk.invoke_group_edited();
				} else {
					bulk.set_attribute(slint::SharedString(o.search));
					bulk.invoke_attribute_edited();
				}
			});
		}
		if (o.scene == "compare") {
			// A second connection open: the compare page picks it, then compares.
			steps.emplace_back([&a, &o] {
				a.connections().new_connection();
				a.connections().fill_form(o.params, "Second");
				a.connections().submit();
			});
			steps.emplace_back([&a, browser] {
				a.activate(0);
				browser().set_view(3);
				browser().invoke_view_changed();
				std::cerr << "right: " << browser().get_compare_right() << '\n';
			});
			steps.emplace_back([browser] { browser().invoke_compare_start(); });
		}
		if (o.scene == "reports" || o.scene == "report") {
			// The Reports page; "report": then the one whose title has --search, with its default days.
			const auto reports = [&a]() -> const Reports & { return a.window()->global<Reports>(); };
			steps.emplace_back([browser, reports] {
				browser().set_view(4);
				browser().invoke_view_changed();
				reports().invoke_opened();
			});
			if (o.scene == "report") {
				steps.emplace_back([reports, &o] {
					const auto items = reports().get_items();
					for (std::size_t i = 0; i < items->row_count(); ++i) {
						const auto r = items->row_data(i);
						if (r && std::string_view(r->title).find(o.search) != std::string_view::npos) {
							reports().invoke_run(static_cast<int>(i), r->days);
							break;
						}
					}
				});
			}
		}
		if (o.scene == "lost") {
			// Connected; the server stops (outside, within 8 s), an entry is opened:
			// the connection is found lost; the server comes back (within 25 s).
			steps.emplace_back([] { scene_sleep(std::chrono::seconds(8)); });
			steps.emplace_back([browser] { browser().invoke_open_dn("dc=example,dc=org"); });
			steps.emplace_back([] { scene_sleep(std::chrono::seconds(25)); });
		}
		if (o.scene == "palette") {
			// --select and its parent bookmarked (the sidebar lists them), visited
			// in turn, then back at --select: Ctrl+K's palette with --search typed.
			const auto nav = [&a]() -> const Nav & { return a.window()->global<Nav>(); };
			steps.emplace_back([nav] { nav().invoke_bookmark_toggled(); });
			steps.emplace_back([browser, &o] { browser().invoke_open_dn(slint::SharedString(browser::parent_text(o.select))); });
			steps.emplace_back([nav] { nav().invoke_bookmark_toggled(); });
			steps.emplace_back([nav] { nav().invoke_back(); });
			steps.emplace_back([nav, &o] {
				nav().invoke_palette_requested();
				nav().set_query(slint::SharedString(o.search));
				nav().invoke_query_changed();
			});
		}
		if (o.scene == "disconnect") {
			// The given connection, not saved by this run (saved only if --profiles
			// has it), and a second one; the header's Disconnect on the first: the
			// form, with its settings.
			steps.front() = [&a, &o, browser] {
				a.connections().fill_form(o.params, o.name);
				browser().set_form_save(false);
				a.connections().submit();
			};
			steps.emplace_back([browser] { browser().invoke_disconnect_requested(0); });
		}
		if (o.scene == "home") {
			// Connected, then a click on the sidebar's title: the saved connections.
			steps.emplace_back([browser] { browser().invoke_welcome_requested(); });
		}
		if (o.scene == "upgrade") {
			// Connected over plain LDAP, then a click on "Not encrypted".
			steps.emplace_back([browser] { browser().invoke_upgrade_tls(); });
		}
		if (o.scene == "settings" || o.scene == "delete-saved") {
			// Saved, disconnected, then a click on its row: its settings. "settings"
			// renames it and saves without connecting; "delete-saved" deletes it.
			steps.emplace_back([browser] { browser().invoke_sidebar_closed(0); });
			steps.emplace_back([browser] { browser().invoke_sidebar_selected(0); });
			if (o.scene == "settings") {
				steps.emplace_back([browser] {
					browser().set_form_name("Renamed connection");
					browser().invoke_profile_saved();
				});
			} else {
				steps.emplace_back([browser] { browser().invoke_profile_delete_confirmed(); });
			}
		}
		if (o.scene == "disconnected" || o.scene == "reconnect") {
			// Saved with the password remembered, then disconnected: the sidebar
			// keeps its row, offline; "reconnect" double-clicks it.
			steps.front() = [&a, &o, browser] {
				a.connections().fill_form(o.params, o.name);
				browser().set_form_remember_password(true);
				a.connections().submit();
			};
			steps.emplace_back([browser] { browser().invoke_sidebar_closed(0); });
			if (o.scene == "reconnect") {
				steps.emplace_back([browser] { browser().invoke_sidebar_activated(0); });
			}
		}
		if (o.scene == "edit") {
			steps.emplace_back([browser] { browser().invoke_edit_toggled(); });
			steps.emplace_back([browser] {
				browser().invoke_value_edited("title", 0, "Senior Directory Engineer");
				browser().invoke_value_added("mail");
				browser().invoke_value_edited("mail", 2, "j.doe@example.org");
				browser().invoke_value_removed("mobile", 0);
			});
		}
		if (o.scene == "classes" || o.scene == "classes-pending") {
			// --select's auxiliary classes, --search's one added.
			steps.emplace_back([browser] { browser().invoke_edit_toggled(); });
			steps.emplace_back([browser, &o] {
				browser().invoke_open_dialog("classes", "");
				browser().invoke_class_toggled(slint::SharedString(o.search));
				if (o.scene == "classes-pending") {
					browser().invoke_dialog_closed();
				}
			});
		}
		if (o.scene == "conflict") {
			// The entry edited here and, from a second connection, by someone else before Apply.
			steps.emplace_back([browser] { browser().invoke_edit_toggled(); });
			steps.emplace_back([browser] {
				browser().invoke_value_edited("title", 0, "Senior Directory Engineer");
				browser().invoke_value_added("mail");
				browser().invoke_value_edited("mail", 2, "j.doe@example.org");
			});
			steps.emplace_back([&a, &o] {
				a.connections().new_connection();
				a.connections().fill_form(o.params, "Someone else");
				a.connections().submit();
			});
			steps.emplace_back([&a, &o] { a.reveal(o.select); });
			steps.emplace_back([browser] { browser().invoke_edit_toggled(); });
			steps.emplace_back([browser] {
				browser().invoke_value_edited("title", 0, "Principal Engineer");
				browser().invoke_value_removed("mobile", 0);
				browser().invoke_apply();
			});
			steps.emplace_back([&a] { a.activate(0); });
			steps.emplace_back([browser] { browser().invoke_apply(); });
		}
		if (o.scene == "history") {
			// --select edited, then --search deleted and brought back; the edit's details.
			const auto history = [&a]() -> const ChangeHistory & { return a.window()->global<ChangeHistory>(); };
			steps.emplace_back([browser] { browser().invoke_edit_toggled(); });
			steps.emplace_back([browser] {
				browser().invoke_value_edited("title", 0, "Lead Directory Engineer");
				browser().invoke_value_added("mail");
				browser().invoke_value_edited("mail", 2, "lead@example.org");
				browser().invoke_apply();
			});
			steps.emplace_back([browser, &o] { browser().invoke_open_dialog("delete", slint::SharedString(o.search)); });
			steps.emplace_back([browser] {
				browser().set_delete_confirmed_subtree(true);
				browser().invoke_delete_entry();
			});
			steps.emplace_back([browser] {
				browser().set_view(6);
				browser().invoke_view_changed();
			});
			steps.emplace_back([history] { history().invoke_undo_last(); });
			steps.emplace_back([history] {
				const auto rows = history().get_rows();
				if (rows->row_count() > 0) {
					history().invoke_select(rows->row_data(rows->row_count() - 1)->id);
				}
			});
		}
		if (o.scene == "add-attribute") {
			// --select in edit mode, its "Add attribute" picker filtered by --search.
			steps.emplace_back([browser] { browser().invoke_edit_toggled(); });
			steps.emplace_back([browser, &o] {
				browser().invoke_open_dialog("add-attribute", "");
				if (!o.search.empty()) {
					browser().set_picker_filter(slint::SharedString(o.search));
					browser().invoke_picker_filter_changed();
				}
			});
		}
		if (o.scene == "attribute-added") {
			// --select in edit mode, --search added: its empty field in view and focused.
			steps.emplace_back([browser] { browser().invoke_edit_toggled(); });
			steps.emplace_back([browser, &o] {
				browser().invoke_open_dialog("add-attribute", "");
				browser().invoke_attribute_added(slint::SharedString(o.search));
			});
			steps.insert(steps.end(), 4, [] {});// some frames more
		}
		if (o.scene == "new-entry") {
			steps.emplace_back([browser] {
				browser().invoke_open_dialog("new-entry", "");
				browser().invoke_new_field_edited(0, "Camille Lefèvre");
				browser().invoke_new_field_edited(1, "Lefèvre");
				browser().invoke_new_field_edited(2, "Camille");
				browser().invoke_new_field_edited(4, "camille.lefevre@example.org");
				browser().invoke_new_rdn_changed();
			});
		}
		if (o.scene == "delete") {
			steps.emplace_back([browser] { browser().invoke_open_dialog("delete", ""); });
			steps.emplace_back([browser] { browser().set_delete_confirmed_subtree(true); });
		}
		if (o.scene == "schema" || o.scene == "server" || o.scene == "deleted") {
			// The page; "schema": filtered by --search, its first item open.
			steps.emplace_back([&a, browser, &o] {
				browser().set_view(o.scene == "schema" ? 1 : o.scene == "server" ? 2 : 5);
				browser().invoke_view_changed();
				if (o.scene == "deleted") {
					a.window()->global<RecycleBin>().invoke_opened();
				}
			});
			if (o.scene == "schema") {
				steps.emplace_back([browser, &o] {
					browser().set_schema_filter(slint::SharedString(o.search));
					browser().invoke_schema_filter_changed();
					browser().invoke_schema_open(0, slint::SharedString(o.search));
				});
			}
		}
		if (o.scene == "export" || o.scene == "import" || o.scene == "import-done") {
			// --select's subtree to the LDIF file --search, or that file's preview; "-done": then imported.
			steps.emplace_back([browser, &o] {
				browser().invoke_open_dialog(o.scene == "export" ? "export" : "import", "");
				if (o.scene == "export") {
					browser().set_export_scope(1);
					browser().set_export_path(slint::SharedString(o.search));
					browser().invoke_run_export();
				} else {
					browser().set_import_path(slint::SharedString(o.search));
					browser().invoke_import_path_changed();
					browser().invoke_import_read();
				}
			});
			if (o.scene == "import-done") {
				steps.emplace_back([browser] { browser().invoke_import_run(false); });
			}
		}
		if (o.scene == "live" || o.scene == "live-deleted") {
			// The feed started, --select edited then --search deleted: the timeline, or the deleted entry.
			steps.emplace_back([browser] {
				browser().set_left_tab(2);
				browser().invoke_live_start();
			});
			steps.emplace_back([] { scene_sleep(std::chrono::seconds(2)); });
			steps.emplace_back([browser] { browser().invoke_edit_toggled(); });
			steps.emplace_back([browser] {
				browser().invoke_value_edited("title", 0, "Lead Directory Engineer");
				browser().invoke_apply();
			});
			steps.emplace_back([browser, &o] { browser().invoke_open_dialog("delete", slint::SharedString(o.search)); });
			steps.emplace_back([browser] {
				browser().set_delete_confirmed_subtree(true);
				browser().invoke_delete_entry();
			});
			steps.emplace_back([] { scene_sleep(std::chrono::seconds(2)); });
			steps.emplace_back([browser, &o] {
				const auto rows = browser().get_live_events();
				std::cerr << "live rows: " << rows->row_count() << '\n';
				if (o.scene == "live-deleted" && rows->row_count() > 0) {
					browser().invoke_live_open(rows->row_data(0)->serial);
				}
			});
		}
		if (o.scene == "bulk-review" || o.scene == "bulk-done") {
			// The results of a search for --search all given one description; "-done": then sent.
			const auto bulk = [&a]() -> const BulkEdit & { return a.window()->global<BulkEdit>(); };
			steps.emplace_back([&a, &o] {
				a.set_search_text(o.search);
				a.search();
			});
			steps.emplace_back([bulk] { bulk().invoke_opened(); });
			steps.emplace_back([bulk] {
				bulk().set_op(0);
				bulk().set_attribute("description");
				bulk().set_value("Moved to the Lyon office");
				bulk().invoke_review();
			});
			if (o.scene == "bulk-done") {
				steps.emplace_back([bulk] { bulk().invoke_apply(); });
			}
		}
		if (o.scene == "photo" || o.scene == "rename" || o.scene == "move" || o.scene == "password") {
			// --select's dialog; "photo": with the file --search used.
			steps.emplace_back([browser, &o] {
				if (o.scene == "photo") {
					browser().invoke_edit_toggled();
					browser().invoke_photo_pick();
					browser().set_file_path(slint::SharedString(o.search));
					browser().invoke_photo_chosen();
				} else {
					browser().invoke_open_dialog(slint::SharedString(o.scene), "");
				}
			});
		}
		const bool add_to_group = o.scene == "add-to-group" || o.scene == "add-to-group-done";
		if (add_to_group || o.scene == "remove-member" || o.scene == "remove-member-done") {
			// --select in edit mode, its Members / Member of view; add-to-group: the
			// picker searching for --search, the first result it can add chosen;
			// remove-member: the confirmation of the first direct row's × (the row
			// of DN --search when given); -done: then sent, the result shown.
			const auto membership = [&a]() -> const Membership & { return a.window()->global<Membership>(); };
			steps.emplace_back([browser] {
				browser().invoke_edit_toggled();
				browser().set_entry_view(1);
				browser().invoke_entry_view_changed();
			});
			if (add_to_group) {
				steps.emplace_back([membership, &o] {
					membership().invoke_add_clicked();
					membership().set_query(slint::SharedString(o.search));
					membership().invoke_query_changed(false);
				});
				steps.emplace_back([membership] {
					const auto results = membership().get_results();
					for (std::size_t i = 0; i < results->row_count(); ++i) {
						if (const auto r = results->row_data(i); r && !r->disabled) {
							membership().invoke_toggled(r->dn);
							break;
						}
					}
				});
			} else {
				steps.emplace_back([browser, membership, &o] {
					const auto rows = browser().get_group_rows();
					for (std::size_t i = 0; i < rows->row_count(); ++i) {
						const auto r = rows->row_data(i);
						if (r && r->depth == 0 && (o.search.empty() || std::string_view(r->dn) == o.search)) {
							membership().invoke_remove_clicked(r->dn, r->title);
							break;
						}
					}
				});
			}
			if (o.scene.ends_with("-done")) {
				if (add_to_group) {
					steps.emplace_back([membership] { membership().invoke_review(); });
				}
				steps.emplace_back([membership] { membership().invoke_apply(); });
			}
		}
		return steps;
	}

}// namespace

// The scene's steps, each once the app is idle, then the screenshot.
auto run_scene(browser::app &a, const scene_options &o) -> int
{
	int status = 1;
	auto steps = screenshot_steps(a, o);
	std::size_t next = 0;
	// "lost": every status line shown, sampled while the steps wait on the server.
	std::vector<std::string> seen_status;
	slint::Timer sampler;
	if (o.scene == "lost") {
		sampler.start(slint::TimerMode::Repeated, std::chrono::milliseconds(200), [&] {
			std::string now(std::string_view(a.window()->global<Browser>().get_status()));
			if (const std::string error(std::string_view(a.window()->global<Browser>().get_error())); !error.empty()) {
				now += " | error: " + error;
			}
			if (seen_status.empty() || seen_status.back() != now) {
				seen_status.push_back(std::move(now));
			}
		});
	}
	slint::Timer timer;
	timer.start(slint::TimerMode::Repeated, std::chrono::milliseconds(50), [&] {
		if (!a.idle() || std::chrono::steady_clock::now() < scene_resume_at) {
			return;
		}
		if (o.scene == "attribute-added" || o.scene.ends_with("-keys")) {
			// Drawn as it goes, as on a screen: a list scrolls only once laid out.
			(void)the_window->render();
		}
		if (next < steps.size()) {
			steps[next++]();
			return;
		}
		const std::size_t tabs = o.scene == "browse" ? static_cast<std::size_t>(o.tabs)
		  : o.scene == "disconnect"                 ? static_cast<std::size_t>(o.tabs - 1)
		  : o.scene == "reconnect" || o.scene == "home" ? 1
		                                                : 0;
		const bool checked = o.scene != "browse" && o.scene != "disconnect" && o.scene != "home"
		  && o.scene != "disconnected" && o.scene != "reconnect" && o.scene != "settings" && o.scene != "delete-saved";
		// disconnect: the form, named after the connection; home: the saved ones.
		const auto &b = a.window()->global<Browser>();
		const bool page_ok = o.scene == "disconnect" ? b.get_page() == 1 && std::string_view(b.get_form_name()) == o.name
		  : o.scene == "home"                       ? b.get_page() == 0
		                                            : true;
		if (o.scene == "disconnect") {
			std::cerr << "page: " << b.get_page() << ", form: " << std::string_view(b.get_form_name())
					  << ", profile: " << b.get_profile_index() << ", password: " << b.get_form_password().size()
					  << " chars, save: " << b.get_form_save() << '\n';
		}
		status = browser::headless::save_ppm(o.screenshot) && page_ok && (checked || a.tab_count() == tabs) ? 0 : 1;
		std::cout << std::string_view(a.window()->global<Browser>().get_status()) << '\n';
		for (const auto &line : seen_status) {
			std::cerr << "status: " << line << '\n';
		}
		// The LDAP I/O thread is one, however many tabs: the count stays put.
		std::cerr << "tabs: " << a.tab_count() << ", threads: " << browser::headless::thread_count() << '\n';
		slint::quit_event_loop();
	});
	a.window()->show();
	slint::run_event_loop();
	return status;
}

}// namespace browser::headless
