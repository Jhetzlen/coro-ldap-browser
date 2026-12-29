#include "app.hpp"
#include "app_connect.hpp"
#include "screenshot.hpp"

#include <slint-platform.h>

#ifdef _WIN32
#include <windows.h>
// After windows.h.
#include <tlhelp32.h>
#endif

#include <array>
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
#include <utility>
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
					if (std::exchange(quit_, false)) {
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

	using scene_steps = std::vector<std::function<void()>>;

	template<typename Global> auto global_of(browser::app &a)
	{
		return [&a]() -> const Global & { return a.window()->global<Global>(); };
	}

	void press(browser::app &a, std::string_view text)
	{
		a.window()->window().dispatch_key_press_event(slint::SharedString(text));
		a.window()->window().dispatch_key_release_event(slint::SharedString(text));
	}

	// ---- steps several scenes share

	auto fill_new_form_step(browser::app &a, const scene_options &o) -> std::function<void()>
	{
		return [&a, &o] {
			a.connections().new_connection();
			a.connections().fill_form(o.params, o.name);
		};
	}

	auto connect_step(browser::app &a, const scene_options &o) -> std::function<void()>
	{
		return [&a, &o] {
			a.connections().fill_form(o.params, o.name);
			a.connections().submit();
		};
	}

	auto select_step(browser::app &a, const scene_options &o) -> std::function<void()>
	{
		return [&a, &o] {
			if (!o.select.empty()) {
				a.reveal(o.select);
			}
		};
	}

	auto search_step(browser::app &a, const scene_options &o) -> std::function<void()>
	{
		return [&a, &o] {
			a.set_search_text(o.search);
			a.search();
		};
	}

	auto show_members_step(browser::app &a) -> std::function<void()>
	{
		return [browser = global_of<Browser>(a)] {
			browser().set_entry_view(1);
			browser().invoke_entry_view_changed();
		};
	}

	// The given connection opened, --select shown in it.
	auto connected_steps(browser::app &a, const scene_options &o) -> scene_steps
	{
		return { connect_step(a, o), select_step(a, o) };
	}

	// ---- without a connection

	auto welcome_steps(browser::app &a, const scene_options & /*o*/) -> scene_steps
	{
		return { [&a] { a.connections().show_welcome(); } };
	}

	auto connect_form_steps(browser::app &a, const scene_options & /*o*/) -> scene_steps
	{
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

	auto account_demo_steps(browser::app &a, const scene_options &o) -> scene_steps
	{
		// An Active Directory user, made up (no server): its account state,
		// in edit mode its actions; "ad-password" opens Set password with a
		// generated one; "ad-rights" gives the identity a helpdesk's rights
		// on it (attributes locked, the rights popover open).
		scene_steps steps{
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

	auto form_steps(browser::app &a, const scene_options &o) -> scene_steps
	{
		// The form filled in from the command line, not submitted.
		return { fill_new_form_step(a, o) };
	}

	auto form_test_steps(browser::app &a, const scene_options &o) -> scene_steps
	{
		// The form filled in, then "Test connection".
		return { fill_new_form_step(a, o), [&a] { a.window()->global<Browser>().invoke_form_test(); } };
	}

	auto form_detect_steps(browser::app &a, const scene_options &o) -> scene_steps
	{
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
		return { fill_new_form_step(a, o), [&a] { a.window()->global<Browser>().invoke_form_auth_detect(); } };
	}

	auto form_keys_steps(browser::app &a, const scene_options &o) -> scene_steps
	{
		// The new-connection form by the keyboard: Tab to the first button after
		// the sidebar's, the ring shown; what each Tab reaches is drawn in turn.
		scene_steps steps{ [&a] { a.connections().new_connection(); } };
		for (int i = 0; i < o.tabs; ++i) {
			steps.emplace_back([&a] { press(a, "\t"); });
		}
		return steps;
	}

	// ---- connections

	auto browse_steps(browser::app &a, const scene_options &o) -> scene_steps
	{
		scene_steps steps{ connect_step(a, o) };
		for (int i = 1; i < o.tabs; ++i) {
			steps.emplace_back([&a, &o, i] {
				a.connections().new_connection();
				auto anonymous = o.params;
				anonymous.auth = auth_method::anonymous;
				anonymous.bind_dn.clear();
				anonymous.password.clear();
				a.connections().fill_form(
				  anonymous, i == 1 ? std::string("Public directory") : std::format("Public directory {}", i));
				a.connections().submit();
			});
		}
		steps.emplace_back([&a] { a.activate(0); });
		steps.emplace_back(select_step(a, o));
		return steps;
	}

	auto disconnect_steps(browser::app &a, const scene_options &o) -> scene_steps
	{
		// The given connection, not saved by this run (saved only if --profiles
		// has it), and a second one; the header's Disconnect on the first: the
		// form, with its settings.
		const auto browser = global_of<Browser>(a);
		auto steps = browse_steps(a, o);
		steps.front() = [&a, &o, browser] {
			a.connections().fill_form(o.params, o.name);
			browser().set_form_save(false);
			a.connections().submit();
		};
		steps.emplace_back([browser] { browser().invoke_disconnect_requested(0); });
		return steps;
	}

	auto disconnected_steps(browser::app &a, const scene_options &o) -> scene_steps
	{
		// Saved with the password remembered, then disconnected: the sidebar
		// keeps its row, offline; "reconnect" double-clicks it.
		const auto browser = global_of<Browser>(a);
		auto steps = connected_steps(a, o);
		steps.front() = [&a, &o, browser] {
			a.connections().fill_form(o.params, o.name);
			browser().set_form_remember_password(true);
			a.connections().submit();
		};
		steps.emplace_back([browser] { browser().invoke_sidebar_closed(0); });
		if (o.scene == "reconnect") {
			steps.emplace_back([browser] { browser().invoke_sidebar_activated(0); });
		}
		return steps;
	}

	auto home_steps(browser::app &a, const scene_options &o) -> scene_steps
	{
		// Connected, then a click on the sidebar's title: the saved connections.
		const auto browser = global_of<Browser>(a);
		auto steps = connected_steps(a, o);
		steps.emplace_back([browser] { browser().invoke_welcome_requested(); });
		return steps;
	}

	auto upgrade_steps(browser::app &a, const scene_options &o) -> scene_steps
	{
		// Connected over plain LDAP, then a click on "Not encrypted".
		const auto browser = global_of<Browser>(a);
		auto steps = connected_steps(a, o);
		steps.emplace_back([browser] { browser().invoke_upgrade_tls(); });
		return steps;
	}

	auto saved_connection_steps(browser::app &a, const scene_options &o) -> scene_steps
	{
		// Saved, disconnected, then a click on its row: its settings. "settings"
		// renames it and saves without connecting; "delete-saved" deletes it.
		const auto browser = global_of<Browser>(a);
		auto steps = connected_steps(a, o);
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
		return steps;
	}

	auto lost_steps(browser::app &a, const scene_options &o) -> scene_steps
	{
		// Connected; the server stops (outside, within 8 s), an entry is opened:
		// the connection is found lost; the server comes back (within 25 s).
		const auto browser = global_of<Browser>(a);
		auto steps = connected_steps(a, o);
		steps.emplace_back([] { scene_sleep(std::chrono::seconds(8)); });
		steps.emplace_back([browser] { browser().invoke_open_dn("dc=example,dc=org"); });
		steps.emplace_back([] { scene_sleep(std::chrono::seconds(25)); });
		return steps;
	}

	// ---- search and results

	auto search_steps(browser::app &a, const scene_options &o) -> scene_steps
	{
		auto steps = connected_steps(a, o);
		steps.emplace_back(search_step(a, o));
		if (o.scene == "search-tree") {
			steps.emplace_back([browser = global_of<Browser>(a)] { browser().set_left_tab(0); });
		}
		return steps;
	}

	auto results_table_steps(browser::app &a, const scene_options &o) -> scene_steps
	{
		// The search for --search as a table: telephoneNumber out, sn and uid in,
		// sorted by sn; then saved as "Martins" (a saved connection only).
		const auto table = global_of<ResultsTable>(a);
		auto steps = connected_steps(a, o);
		steps.emplace_back(search_step(a, o));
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
		return steps;
	}

	auto results_keys_steps(browser::app &a, const scene_options &o) -> scene_steps
	{
		// The table sorted by its first column, the search box focused, Down
		// twice and Enter: the second row as sorted is opened.
		auto steps = connected_steps(a, o);
		steps.emplace_back(search_step(a, o));
		constexpr std::string_view enter_key = "\n";
		constexpr std::string_view down_key = "\uF701";
		steps.emplace_back([&a] {
			const auto &table = a.window()->global<ResultsTable>();
			table.set_view(1);
			table.invoke_view_toggled();
			table.invoke_sort_clicked(-1);
			table.invoke_sort_clicked(-1);// descending
			const auto &nav = a.window()->global<Nav>();
			nav.set_search_serial(nav.get_search_serial() + 1);
		});
		steps.emplace_back([&a, down_key] {
			press(a, down_key);
			press(a, down_key);
		});
		steps.emplace_back([&a, enter_key] {
			press(a, enter_key);
			const auto rows = a.window()->global<ResultsTable>().get_rows();
			std::cerr << "second row: " << std::string_view(rows->row_data(1)->dn) << '\n';
		});
		steps.emplace_back([&a] {
			std::cerr << "opened: " << std::string_view(a.window()->global<Browser>().get_selected_dn()) << '\n';
		});
		return steps;
	}

	// ---- bulk edit

	auto bulk_target_steps(browser::app &a, const scene_options &o) -> scene_steps
	{
		// The bulk edit of a search's results: a group looked up by name, or
		// an attribute's name begun (--select).
		scene_steps steps{
			connect_step(a, o),
			[&a] {
				a.set_search_text("martin");
				a.search();
			},
		};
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
		return steps;
	}

	auto bulk_review_steps(browser::app &a, const scene_options &o) -> scene_steps
	{
		// The results of a search for --search all given one description; "-done": then sent.
		const auto bulk = global_of<BulkEdit>(a);
		auto steps = connected_steps(a, o);
		steps.emplace_back(search_step(a, o));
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
		return steps;
	}

	// ---- pages

	auto compare_steps(browser::app &a, const scene_options &o) -> scene_steps
	{
		// A second connection open: the compare page picks it, then compares.
		const auto browser = global_of<Browser>(a);
		auto steps = connected_steps(a, o);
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
		return steps;
	}

	auto reports_steps(browser::app &a, const scene_options &o) -> scene_steps
	{
		// The Reports page; "report": then the one whose title has --search, with its default days.
		const auto browser = global_of<Browser>(a);
		const auto reports = global_of<Reports>(a);
		auto steps = connected_steps(a, o);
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
		return steps;
	}

	auto page_steps(browser::app &a, const scene_options &o) -> scene_steps
	{
		// The page; "schema": filtered by --search, its first item open.
		const auto browser = global_of<Browser>(a);
		auto steps = connected_steps(a, o);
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
		return steps;
	}

	auto history_steps(browser::app &a, const scene_options &o) -> scene_steps
	{
		// --select edited, then --search deleted and brought back; the edit's details.
		const auto browser = global_of<Browser>(a);
		const auto history = global_of<ChangeHistory>(a);
		auto steps = connected_steps(a, o);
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
		return steps;
	}

	auto live_steps(browser::app &a, const scene_options &o) -> scene_steps
	{
		// The feed started, --select edited then --search deleted: the timeline, or the deleted entry.
		const auto browser = global_of<Browser>(a);
		auto steps = connected_steps(a, o);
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
		return steps;
	}

	// ---- navigation

	auto palette_steps(browser::app &a, const scene_options &o) -> scene_steps
	{
		// --select and its parent bookmarked (the sidebar lists them), visited
		// in turn, then back at --select: Ctrl+K's palette with --search typed.
		const auto browser = global_of<Browser>(a);
		const auto nav = global_of<Nav>(a);
		auto steps = connected_steps(a, o);
		steps.emplace_back([nav] { nav().invoke_bookmark_toggled(); });
		steps.emplace_back(
		  [browser, &o] { browser().invoke_open_dn(slint::SharedString(browser::parent_text(o.select))); });
		steps.emplace_back([nav] { nav().invoke_bookmark_toggled(); });
		steps.emplace_back([nav] { nav().invoke_back(); });
		steps.emplace_back([nav, &o] {
			nav().invoke_palette_requested();
			nav().set_query(slint::SharedString(o.search));
			nav().invoke_query_changed();
		});
		return steps;
	}

	auto groups_steps(browser::app &a, const scene_options &o) -> scene_steps
	{
		// --select's Members / Member of view: nested groups, a level at a time.
		auto steps = connected_steps(a, o);
		steps.emplace_back(show_members_step(a));
		return steps;
	}

	auto follow_link_steps(browser::app &a, const scene_options &o) -> scene_steps
	{
		// --select's Members view, then a click on the member --search names:
		// the entry shown, its row found and scrolled to in the tree.
		const auto browser = global_of<Browser>(a);
		auto steps = connected_steps(a, o);
		steps.emplace_back(show_members_step(a));
		steps.emplace_back([browser, &o] { browser().invoke_open_dn(slint::SharedString(o.search)); });
		return steps;
	}

	// ---- the selected entry

	auto edit_steps(browser::app &a, const scene_options &o) -> scene_steps
	{
		const auto browser = global_of<Browser>(a);
		auto steps = connected_steps(a, o);
		steps.emplace_back([browser] { browser().invoke_edit_toggled(); });
		steps.emplace_back([browser] {
			browser().invoke_value_edited("title", 0, "Senior Directory Engineer");
			browser().invoke_value_added("mail");
			browser().invoke_value_edited("mail", 2, "j.doe@example.org");
			browser().invoke_value_removed("mobile", 0);
		});
		return steps;
	}

	auto conflict_steps(browser::app &a, const scene_options &o) -> scene_steps
	{
		// The entry edited here and, from a second connection, by someone else before Apply.
		const auto browser = global_of<Browser>(a);
		auto steps = connected_steps(a, o);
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
		return steps;
	}

	auto classes_steps(browser::app &a, const scene_options &o) -> scene_steps
	{
		// --select's auxiliary classes, --search's one added.
		const auto browser = global_of<Browser>(a);
		auto steps = connected_steps(a, o);
		steps.emplace_back([browser] { browser().invoke_edit_toggled(); });
		steps.emplace_back([browser, &o] {
			browser().invoke_open_dialog("classes", "");
			browser().invoke_class_toggled(slint::SharedString(o.search));
			if (o.scene == "classes-pending") {
				browser().invoke_dialog_closed();
			}
		});
		return steps;
	}

	auto add_attribute_steps(browser::app &a, const scene_options &o) -> scene_steps
	{
		// --select in edit mode, its "Add attribute" picker filtered by --search.
		const auto browser = global_of<Browser>(a);
		auto steps = connected_steps(a, o);
		steps.emplace_back([browser] { browser().invoke_edit_toggled(); });
		steps.emplace_back([browser, &o] {
			browser().invoke_open_dialog("add-attribute", "");
			if (!o.search.empty()) {
				browser().set_picker_filter(slint::SharedString(o.search));
				browser().invoke_picker_filter_changed();
			}
		});
		return steps;
	}

	auto attribute_added_steps(browser::app &a, const scene_options &o) -> scene_steps
	{
		// --select in edit mode, --search added: its empty field in view and focused.
		const auto browser = global_of<Browser>(a);
		auto steps = connected_steps(a, o);
		steps.emplace_back([browser] { browser().invoke_edit_toggled(); });
		steps.emplace_back([browser, &o] {
			browser().invoke_open_dialog("add-attribute", "");
			browser().invoke_attribute_added(slint::SharedString(o.search));
		});
		steps.insert(steps.end(), 4, [] {});// some frames more
		return steps;
	}

	auto new_entry_steps(browser::app &a, const scene_options &o) -> scene_steps
	{
		const auto browser = global_of<Browser>(a);
		auto steps = connected_steps(a, o);
		steps.emplace_back([browser] {
			browser().invoke_open_dialog("new-entry", "");
			browser().invoke_new_field_edited(0, "Camille Lefèvre");
			browser().invoke_new_field_edited(1, "Lefèvre");
			browser().invoke_new_field_edited(2, "Camille");
			browser().invoke_new_field_edited(4, "camille.lefevre@example.org");
			browser().invoke_new_rdn_changed();
		});
		return steps;
	}

	auto delete_steps(browser::app &a, const scene_options &o) -> scene_steps
	{
		const auto browser = global_of<Browser>(a);
		auto steps = connected_steps(a, o);
		steps.emplace_back([browser] { browser().invoke_open_dialog("delete", ""); });
		steps.emplace_back([browser] { browser().set_delete_confirmed_subtree(true); });
		return steps;
	}

	auto entry_dialog_steps(browser::app &a, const scene_options &o) -> scene_steps
	{
		// --select's dialog; "photo": with the file --search used.
		const auto browser = global_of<Browser>(a);
		auto steps = connected_steps(a, o);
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
		return steps;
	}

	auto ldif_steps(browser::app &a, const scene_options &o) -> scene_steps
	{
		// --select's subtree to the LDIF file --search, or that file's preview; "-done": then imported.
		const auto browser = global_of<Browser>(a);
		auto steps = connected_steps(a, o);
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
		return steps;
	}

	// ---- group membership

	// --select in edit mode, its Members / Member of view.
	auto edit_membership_steps(browser::app &a, const scene_options &o) -> scene_steps
	{
		const auto browser = global_of<Browser>(a);
		auto steps = connected_steps(a, o);
		steps.emplace_back([browser] {
			browser().invoke_edit_toggled();
			browser().set_entry_view(1);
			browser().invoke_entry_view_changed();
		});
		return steps;
	}

	auto add_to_group_steps(browser::app &a, const scene_options &o) -> scene_steps
	{
		// The picker searching for --search, the first result it can add chosen;
		// -done: then sent, the result shown.
		const auto membership = global_of<Membership>(a);
		auto steps = edit_membership_steps(a, o);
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
		if (o.scene == "add-to-group-done") {
			steps.emplace_back([membership] { membership().invoke_review(); });
			steps.emplace_back([membership] { membership().invoke_apply(); });
		}
		return steps;
	}

	auto remove_member_steps(browser::app &a, const scene_options &o) -> scene_steps
	{
		// The confirmation of the first direct row's × (the row of DN --search
		// when given); -done: then sent, the result shown.
		const auto browser = global_of<Browser>(a);
		const auto membership = global_of<Membership>(a);
		auto steps = edit_membership_steps(a, o);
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
		if (o.scene == "remove-member-done") {
			steps.emplace_back([membership] { membership().invoke_apply(); });
		}
		return steps;
	}

	struct scene
	{
		std::string_view name;
		scene_steps (*steps)(browser::app &a, const scene_options &o);
	};

	constexpr auto scenes = std::to_array<scene>({
	  { "welcome", welcome_steps },
	  { "connect", connect_form_steps },
	  { "ad-account", account_demo_steps },
	  { "ad-password", account_demo_steps },
	  { "ad-rights", account_demo_steps },
	  { "form", form_steps },
	  { "form-test", form_test_steps },
	  { "form-detect", form_detect_steps },
	  { "form-keys", form_keys_steps },
	  { "browse", browse_steps },
	  { "disconnect", disconnect_steps },
	  { "disconnected", disconnected_steps },
	  { "reconnect", disconnected_steps },
	  { "home", home_steps },
	  { "upgrade", upgrade_steps },
	  { "settings", saved_connection_steps },
	  { "delete-saved", saved_connection_steps },
	  { "lost", lost_steps },
	  { "search", search_steps },
	  { "search-tree", search_steps },
	  { "results-table", results_table_steps },
	  { "results-keys", results_keys_steps },
	  { "bulk-group", bulk_target_steps },
	  { "bulk-attribute", bulk_target_steps },
	  { "bulk-review", bulk_review_steps },
	  { "bulk-done", bulk_review_steps },
	  { "compare", compare_steps },
	  { "reports", reports_steps },
	  { "report", reports_steps },
	  { "schema", page_steps },
	  { "server", page_steps },
	  { "deleted", page_steps },
	  { "history", history_steps },
	  { "live", live_steps },
	  { "live-deleted", live_steps },
	  { "palette", palette_steps },
	  { "groups", groups_steps },
	  { "follow-link", follow_link_steps },
	  { "edit", edit_steps },
	  { "conflict", conflict_steps },
	  { "classes", classes_steps },
	  { "classes-pending", classes_steps },
	  { "add-attribute", add_attribute_steps },
	  { "attribute-added", attribute_added_steps },
	  { "new-entry", new_entry_steps },
	  { "delete", delete_steps },
	  { "photo", entry_dialog_steps },
	  { "rename", entry_dialog_steps },
	  { "move", entry_dialog_steps },
	  { "password", entry_dialog_steps },
	  { "export", ldif_steps },
	  { "import", ldif_steps },
	  { "import-done", ldif_steps },
	  { "add-to-group", add_to_group_steps },
	  { "add-to-group-done", add_to_group_steps },
	  { "remove-member", remove_member_steps },
	  { "remove-member-done", remove_member_steps },
	});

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
	// Any other name: connected, with --select shown.
	auto screenshot_steps(browser::app &a, const scene_options &o) -> scene_steps
	{
		for (const auto &known : scenes) {
			if (known.name == o.scene) {
				return known.steps(a, o);
			}
		}
		return connected_steps(a, o);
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
