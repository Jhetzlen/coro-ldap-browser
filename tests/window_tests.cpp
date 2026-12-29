// The window and its dialogs, without a display, against the server of
// tests/run_test_server.sh. A dialog's answer comes back through the event loop, which only
// runs in settle(): closed and another opened before it, a dialog always gets its answer late.
#include "app.hpp"
#include "app_connect.hpp"
#include "app_detail.hpp"
#include "app_edit.hpp"
#include "app_reconnect.hpp"
#include "entries.hpp"
#include "screenshot.hpp"
#include "secret_store.hpp"
#include "server_support.hpp"

#include <catch2/catch_test_macros.hpp>
#include <catch2/matchers/catch_matchers_string.hpp>

#include <chrono>
#include <cstddef>
#include <expected>
#include <filesystem>
#include <format>
#include <fstream>
#include <functional>
#include <iterator>
#include <map>
#include <memory>
#include <optional>
#include <random>
#include <set>
#include <string>
#include <string_view>
#include <system_error>
#include <utility>
#include <vector>

namespace {

using namespace browser;
using Catch::Matchers::ContainsSubstring;

class no_secrets : public secret_store
{
  public:
	auto store(const secret_id & /*id*/, std::string_view /*secret*/) -> std::expected<void, std::string> override
	{
		return std::unexpected(std::string("no secrets in the tests"));
	}
	auto load(const secret_id & /*id*/) -> std::expected<std::optional<std::string>, std::string> override
	{
		return std::nullopt;
	}
	auto erase(const secret_id & /*id*/) -> std::expected<void, std::string> override { return {}; }
};

// Keeps what it is given but cannot remove it; stores nothing either unless `stores`.
class stuck_secrets : public secret_store
{
  public:
	using passwords = std::map<secret_id, std::string>;

	explicit stuck_secrets(std::shared_ptr<passwords> kept, std::shared_ptr<bool> stores)
	  : kept_(std::move(kept)), stores_(std::move(stores))
	{}
	auto store(const secret_id &id, std::string_view secret) -> std::expected<void, std::string> override
	{
		if (!*stores_) {
			return std::unexpected(std::string("store refused"));
		}
		(*kept_)[id] = std::string(secret);
		return {};
	}
	auto load(const secret_id &id) -> std::expected<std::optional<std::string>, std::string> override
	{
		const auto it = kept_->find(id);
		return it == kept_->end() ? std::nullopt : std::optional<std::string>(it->second);
	}
	auto erase(const secret_id & /*id*/) -> std::expected<void, std::string> override
	{
		return std::unexpected(std::string("erase refused"));
	}

  private:
	std::shared_ptr<passwords> kept_;
	std::shared_ptr<bool> stores_;
};

// Where the app keeps its files (connections, history), removed with it.
class folder
{
  public:
	folder() : path_(std::filesystem::temp_directory_path() / std::format("window-tests-{:08x}", std::random_device{}()))
	{
		std::filesystem::create_directories(path_);
	}
	folder(const folder &) = delete;
	auto operator=(const folder &) -> folder & = delete;
	~folder()
	{
		std::error_code ec;
		std::filesystem::remove_all(path_, ec);
	}
	[[nodiscard]] auto file(std::string_view name) const -> std::filesystem::path { return path_ / name; }

  private:
	std::filesystem::path path_;
};

void install_platform()
{
	static const bool installed = headless::install(1280, 800);
	if (!installed) {
		SKIP("Slint has no software renderer here");
	}
}

auto plain(const slint::SharedString &s) -> std::string { return std::string(std::string_view(s)); }

// The generated container of tests/run_test_server.sh.
auto large_container() -> std::string
{
	const auto entries = env("BROWSER_TEST_LARGE");
	if (entries.empty() || entries == "0") {
		SKIP("no large container");
	}
	return env("BROWSER_TEST_LARGE_DN");
}

// The app with one connection, signed in as the directory's administrator.
class test_window
{
  public:
	explicit test_window(const connect_params &params,
	  std::unique_ptr<secret_store> secrets = std::make_unique<no_secrets>())
	{
		install_platform();
		app_.emplace(AppWindow::create(), files_.file("connections.conf"), std::move(secrets));
		app_->window()->show();
		connect(params, "First");
		settle();
		REQUIRE(app_->tab_count() == 1);
	}

	auto app() -> browser::app & { return *app_; }
	auto ui() -> const Browser & { return app_->window()->global<Browser>(); }
	auto account() -> const Account & { return app_->window()->global<Account>(); }
	[[nodiscard]] auto file(std::string_view name) const -> std::filesystem::path { return files_.file(name); }

	// Runs the event loop until nothing is in flight, calling `watch` as it goes.
	void settle(const std::function<void()> &watch = {})
	{
		const auto limit = std::chrono::steady_clock::now() + std::chrono::seconds(60);
		bool idle = false;
		slint::Timer timer;
		timer.start(slint::TimerMode::Repeated, std::chrono::milliseconds(1), [&] {
			if (watch) {
				watch();
			}
			idle = app_->idle();
			if (idle || std::chrono::steady_clock::now() > limit) {
				slint::quit_event_loop();
			}
		});
		slint::run_event_loop();
		timer.stop();
		REQUIRE(idle);
	}

	// Submitted, not waited for.
	void connect(const connect_params &params, const std::string &name)
	{
		app_->connections().new_connection();
		app_->connections().fill_form(params, name);
		ui().set_form_save(false);
		app_->connections().submit();
	}

	void show(const std::string &dn)
	{
		app_->reveal(dn);
		settle();
		REQUIRE(same_dn(selected(), dn));
	}

	void open(std::string_view kind, const std::string &dn = {})
	{
		ui().invoke_open_dialog(slint::SharedString(kind), slint::SharedString(dn));
	}
	void close() { ui().invoke_dialog_closed(); }

	void rename(std::string_view rdn)
	{
		ui().set_rename_rdn(slint::SharedString(rdn));
		ui().invoke_rename_entry();
	}

	// The new-entry dialog under `parent`, a person's fields filled in, submitted.
	void create(const std::string &parent, std::string_view name)
	{
		open("new-entry", parent);
		const auto fields = ui().get_new_fields();
		for (std::size_t i = 0; i < fields->row_count(); ++i) {
			if (fields->row_data(i)->required) {
				ui().invoke_new_field_edited(static_cast<int>(i), slint::SharedString(name));
			}
		}
		ui().invoke_create_entry();
	}

	void generate_password()
	{
		ui().set_generate_password(true);
		ui().invoke_set_password();
	}

	auto dialog() -> std::string { return plain(ui().get_dialog()); }
	auto dialog_error() -> std::string { return plain(ui().get_dialog_error()); }
	auto target() -> std::string { return plain(ui().get_target_dn()); }
	auto selected() -> std::string { return plain(ui().get_selected_dn()); }
	auto status() -> std::string { return plain(ui().get_status()); }
	auto error() -> std::string { return plain(ui().get_error()); }
	auto error_details() -> std::string { return plain(ui().get_error_details()); }

	// The pointer pressed and released there.
	void click(float x, float y)
	{
		auto &window = app_->window()->window();
		const slint::LogicalPosition at({ x, y });
		window.dispatch_pointer_move_event(at);
		window.dispatch_pointer_press_event(at, slint::PointerEventButton::Left);
		window.dispatch_pointer_release_event(at, slint::PointerEventButton::Left);
	}

	// The dialog of `kind` on `dn`, as it was opened.
	void check_untouched(std::string_view kind, const std::string &dn)
	{
		CHECK(dialog() == kind);
		CHECK(same_dn(target(), dn));
		CHECK(dialog_error().empty());
		CHECK_FALSE(ui().get_dialog_busy());
		CHECK(plain(ui().get_generated_password()).empty());
	}

  private:
	folder files_;
	std::optional<browser::app> app_;
};

// Two people in a unit of their own, and the window showing the second.
struct two_people
{
	explicit two_people(std::string_view name)
	  : server(blocking_session::open(admin())), unit(session(), name), first(unit.person("First")),
		second(unit.person("Second")), window(admin())
	{
		window.show(second);
	}

	auto session() -> blocking_session &
	{
		REQUIRE(server);
		return *server;
	}
	auto exists(const std::string &dn) -> bool { return session().read(dn).has_value(); }

	ldap::result<blocking_session> server;
	sandbox unit;
	std::string first;
	std::string second;
	test_window window;
};

// The window with saved connections whose passwords the secret store does not give up.
struct stuck_window
{
	stuck_window() : window(admin(), std::make_unique<stuck_secrets>(kept, stores)) {}

	void save(const std::string &name)
	{
		REQUIRE(window.app().connections().store_profile({}, admin(), name, true, {}));
		window.settle();
		REQUIRE(kept->contains(secret_for(admin())));
	}
	// The form of saved connection `index`, its password read.
	void open(int index)
	{
		window.app().connections().open_profile(index);
		window.settle();
	}
	void remove(int index)
	{
		open(index);
		window.ui().invoke_profile_delete_confirmed();
		window.settle();
	}
	void save_form()
	{
		window.ui().invoke_profile_saved();
		window.settle();
	}
	auto form_message() -> std::string { return plain(window.ui().get_form_message()); }
	auto form_details() -> std::string { return plain(window.ui().get_form_details()); }
	auto welcome_message() -> std::string { return plain(window.ui().get_welcome_message()); }
	auto welcome_details() -> std::string { return plain(window.ui().get_welcome_details()); }

	std::shared_ptr<stuck_secrets::passwords> kept = std::make_shared<stuck_secrets::passwords>();
	std::shared_ptr<bool> stores = std::make_shared<bool>(true);
	test_window window;
};

}// namespace

TEST_CASE("window: a password generated after Cancel is not shown in the next dialog", "[window]")
{
	two_people p("window-password");
	auto &w = p.window;
	w.open("password", p.first);
	w.generate_password();
	w.close();
	w.open("password", p.second);
	w.settle();
	w.check_untouched("password", p.second);
	CHECK_THAT(w.error(), ContainsSubstring("cn=First has a new generated password"));
}

TEST_CASE("window: a generated password is shown in the dialog that asked, until it closes", "[window]")
{
	two_people p("window-generated");
	auto &w = p.window;
	w.open("password", p.second);
	w.generate_password();
	w.settle();
	CHECK(w.dialog() == "password");
	CHECK_FALSE(plain(w.ui().get_generated_password()).empty());
	w.close();
	CHECK(plain(w.ui().get_generated_password()).empty());
}

TEST_CASE("window: a rename refused after Cancel is reported in the status line", "[window]")
{
	two_people p("window-refused");
	auto &w = p.window;
	w.open("rename", p.first);
	w.rename("nosuchattribute=x");
	w.close();
	w.open("move", p.second);
	w.settle();
	w.check_untouched("move", p.second);
	CHECK_THAT(w.error(), ContainsSubstring("cn=First was not renamed"));
}

TEST_CASE("window: a rename refused is reported in its dialog", "[window]")
{
	two_people p("window-refused-open");
	auto &w = p.window;
	w.open("rename", p.first);
	w.rename("nosuchattribute=x");
	w.settle();
	CHECK(w.dialog() == "rename");
	CHECK_FALSE(w.dialog_error().empty());
	CHECK_FALSE(w.ui().get_dialog_busy());
}

TEST_CASE("window: an entry created after Cancel leaves the next dialog and its entry alone", "[window]")
{
	two_people p("window-create");
	auto &w = p.window;
	w.create(p.unit.dn(), "Late");
	w.close();
	w.open("rename", p.second);
	w.settle();
	w.check_untouched("rename", p.second);
	CHECK(same_dn(w.selected(), p.second));
	CHECK(p.exists(child_dn("cn", "Late", p.unit.dn())));
}

TEST_CASE("window: an entry created closes its dialog and is shown", "[window]")
{
	two_people p("window-created");
	auto &w = p.window;
	w.create(p.unit.dn(), "New");
	w.settle();
	CHECK(w.dialog().empty());
	CHECK(same_dn(w.selected(), child_dn("cn", "New", p.unit.dn())));
}

TEST_CASE("window: a connection opened during a dialog does not take its change", "[window]")
{
	two_people p("window-connection");
	auto &w = p.window;
	w.connect(server(), "Anonymous");
	w.app().activate(0);
	w.open("rename", p.second);
	w.settle();
	CHECK(w.app().tab_count() == 2);
	CHECK(w.app().active_index() == 0);
	w.check_untouched("rename", p.second);
	w.rename("cn=Renamed");
	w.settle();
	CHECK(w.dialog().empty());
	CHECK(p.exists(child_dn("cn", "Renamed", p.unit.dn())));
}

TEST_CASE("window: a connection opened without a dialog is shown", "[window]")
{
	two_people p("window-connected");
	auto &w = p.window;
	w.connect(server(), "Anonymous");
	w.app().activate(0);
	w.settle();
	CHECK(w.app().active_index() == 1);
}

TEST_CASE("window: a rename submitted twice is sent once", "[window]")
{
	two_people p("window-twice");
	auto &w = p.window;
	w.open("rename", p.second);
	w.rename("cn=Once");
	w.rename("cn=Once");
	w.settle();
	CHECK(w.dialog().empty());
	CHECK(w.error().empty());
	CHECK(same_dn(w.selected(), child_dn("cn", "Once", p.unit.dn())));
}

TEST_CASE("window: the entry shown stays while a dialog is open on it", "[window]")
{
	two_people p("window-reveal");
	auto &w = p.window;
	w.app().editor().refresh_and_reveal(w.app().active(), p.unit.dn(), p.first);
	w.open("password");
	w.settle();
	w.check_untouched("password", p.second);
	CHECK(same_dn(w.selected(), p.second));
}

TEST_CASE("window: the entry shown, renamed under another dialog, is shown again once that closes", "[window]")
{
	two_people p("window-renamed");
	auto &w = p.window;
	const auto renamed = child_dn("cn", "Renamed", p.unit.dn());
	w.open("rename", p.second);
	w.rename("cn=Renamed");
	w.close();
	w.open("move", p.first);
	w.settle();
	w.check_untouched("move", p.first);
	w.close();
	w.settle();
	CHECK(w.dialog().empty());
	CHECK(same_dn(w.selected(), renamed));
}

TEST_CASE("window: an entry created after such a rename is the one shown", "[window]")
{
	two_people p("window-renamed-create");
	auto &w = p.window;
	const auto below = fresh_unit(p.session(), "below", p.unit.dn());
	(void)add_person(p.session(), "Inside", below);// New entry goes under a container, beside a leaf
	w.open("rename", p.second);
	w.rename("cn=Renamed");
	w.close();
	w.open("new-entry", below);
	w.settle();
	w.create(below, "New");
	w.settle();
	CHECK(w.dialog().empty());
	CHECK(w.error().empty());
	CHECK(same_dn(w.selected(), child_dn("cn", "New", below)));
}

TEST_CASE("window: an entry renamed while it was being edited is shown again after Discard", "[window]")
{
	two_people p("window-renamed-edit");
	auto &w = p.window;
	w.open("rename", p.second);
	w.rename("cn=Renamed");
	w.close();
	w.ui().invoke_edit_toggled();
	w.ui().invoke_value_edited("sn", 0, "Edited");
	w.settle();
	w.ui().invoke_edit_toggled();
	REQUIRE(w.dialog() == "unsaved");
	w.ui().invoke_guard_discard();
	w.settle();
	CHECK(w.error().empty());
	CHECK(same_dn(w.selected(), child_dn("cn", "Renamed", p.unit.dn())));
}

TEST_CASE("window: Delete closed while counting, then opened on another entry, never has the first's count", "[window]")
{
	two_people p("window-count");
	auto &w = p.window;
	w.open("delete", p.unit.dn());
	w.close();
	w.open("delete", large_container());// long to count: the first answer comes well before
	std::set<int> counts;
	w.settle([&] { counts.insert(w.ui().get_delete_count()); });
	CHECK(counts.contains(-1));// still counting
	CHECK_FALSE(counts.contains(3));
	CHECK(w.ui().get_delete_count() > 3);
	w.close();
}

TEST_CASE("window: Delete removes the entry of its dialog", "[window]")
{
	two_people p("window-delete");
	auto &w = p.window;
	w.open("delete", p.first);
	w.settle();
	REQUIRE(w.ui().get_delete_count() == 1);
	w.ui().invoke_delete_entry();
	w.settle();
	CHECK(w.dialog().empty());
	CHECK_FALSE(p.exists(p.first));
	CHECK(p.exists(p.second));
}

TEST_CASE("window: the question about unsaved edits outlives a late answer", "[window]")
{
	two_people p("window-unsaved");
	auto &w = p.window;
	w.ui().invoke_edit_toggled();
	w.ui().invoke_value_edited("sn", 0, "Edited");
	w.open("password");
	w.generate_password();
	CHECK(w.app().close_requested() == slint::CloseRequestResponse::KeepWindowShown);
	w.settle();
	w.check_untouched("unsaved", p.second);
}

TEST_CASE("window: a save refused after another entry was picked stays out of its dialog", "[window]")
{
	two_people p("window-save");
	auto &w = p.window;
	w.ui().invoke_edit_toggled();
	w.ui().invoke_value_added("mail");
	w.ui().invoke_value_edited("mail", 0, "é");
	w.ui().invoke_apply();
	w.app().select(w.app().active(), p.first);
	w.open("rename", p.first);
	w.settle();
	w.check_untouched("rename", p.first);
	CHECK_THAT(w.error(), ContainsSubstring("cn=Second was not saved"));
}

TEST_CASE("window: reconnecting keeps unsaved edits without a question", "[window]")
{
	two_people p("window-reconnect");
	auto &w = p.window;
	w.ui().invoke_edit_toggled();
	w.ui().invoke_value_edited("sn", 0, "Edited");
	w.app().reconnection().reconnect_tab(w.app().active());
	w.settle();
	CHECK(w.dialog().empty());
	CHECK(unsaved(*w.app().active()));
	CHECK_THAT(w.status(), ContainsSubstring("Reconnected"));
}

TEST_CASE("window: an Active Directory reset is refused once another account is shown", "[window]")
{
	two_people p("window-ad");
	auto &w = p.window;
	const auto t = w.app().active();
	t->server_type = server_kind::active_directory;
	t->current.user = make_entry(p.second, { { "objectClass", { "top", "person", "user" } } });
	t->account = tab::account_view{ .dn = p.second, .encrypted = true };
	w.open("password");
	REQUIRE(w.dialog() == "ad-password");
	t->account->dn = p.first;
	w.account().set_new_password("Secret-123456");
	w.account().set_confirm_password("Secret-123456");
	w.account().invoke_submit_password();
	CHECK_FALSE(w.ui().get_dialog_busy());
	CHECK_THAT(w.dialog_error(), ContainsSubstring("Another entry is shown now"));
	w.settle();
	CHECK(w.dialog() == "ad-password");
}

TEST_CASE("window: an export of every page goes on when another connection fails", "[window]")
{
	test_window w(admin());
	(void)large_container();
	w.app().set_search_text("Person");
	w.app().search();
	w.settle();
	REQUIRE(w.app().active()->results.next);
	const auto out = w.file("people.ldif");
	w.open("export");
	w.ui().set_export_scope(2);
	w.ui().set_export_all(true);
	w.ui().set_export_path(slint::SharedString(out.string()));
	w.ui().invoke_run_export();
	auto nowhere = server();
	nowhere.port = "1";
	w.connect(nowhere, "Nowhere");
	w.settle();
	CHECK_FALSE(w.ui().get_dialog_busy());
	CHECK(w.dialog().empty());
	std::ifstream in(out);
	const std::string written{ std::istreambuf_iterator<char>(in), {} };
	CHECK_THAT(written, ContainsSubstring("cn: Person 00001") && ContainsSubstring(std::format("cn: Person {:05}", std::stoi(env("BROWSER_TEST_LARGE")))));
}

TEST_CASE("window: a password left behind by a deleted connection is reported on the page shown", "[window]")
{
	stuck_window s;
	auto &w = s.window;
	s.save("One");
	s.save("Two");
	s.save("Three");

	s.remove(0);
	CHECK(w.ui().get_page() == detail::page_browse);
	CHECK(w.error() == "\"One\" was deleted, but its password could not be removed from the system's secret store");
	CHECK(w.error_details() == "erase refused");

	w.app().close_tab(0);
	w.settle();
	REQUIRE(w.app().tab_count() == 0);
	s.remove(0);
	CHECK(w.ui().get_page() == detail::page_welcome);
	CHECK(s.welcome_message() == "\"Two\" was deleted, but its password could not be removed from the system's secret store");
	CHECK(s.welcome_details() == "erase refused");
	w.app().connections().show_welcome();
	CHECK(s.welcome_message().empty());

	s.remove(0);
	CHECK(w.app().profiles().empty());
	CHECK(w.ui().get_page() == detail::page_form);
	CHECK(s.form_message() == "\"Three\" was deleted, but its password could not be removed from the system's secret store");
	CHECK(s.form_details() == "erase refused");
}

TEST_CASE("window: a connection deleted with its password is no error", "[window]")
{
	test_window w(admin(), std::make_unique<memory_secret_store>());
	auto unsaved = admin();
	unsaved.password.clear();
	REQUIRE(w.app().connections().store_profile({}, admin(), "Stored", true, {}));
	REQUIRE(w.app().connections().store_profile({}, unsaved, "Never stored", true, {}));
	w.settle();
	for (int i = 0; i < 2; ++i) {
		w.app().connections().open_profile(0);
		w.settle();
		w.ui().invoke_profile_delete_confirmed();
		w.settle();
	}
	CHECK(w.app().profiles().empty());
	CHECK(w.error().empty());
	CHECK(plain(w.ui().get_welcome_message()).empty());
	CHECK(plain(w.ui().get_form_message()).empty());
}

TEST_CASE("window: saving a connection tells the password not saved from the old one not removed", "[window]")
{
	stuck_window s;
	auto &w = s.window;
	s.save("One");
	s.open(0);
	auto moved = admin();
	moved.port = "1";

	SECTION("another server: the new password is stored all the same")
	{
		w.ui().set_form_port("1");
		s.save_form();
		CHECK(s.form_message() == "\"One\" was saved, but the old password could not be removed from the system's secret store");
		CHECK(s.form_details() == "erase refused");
		REQUIRE(s.kept->contains(secret_for(moved)));
		CHECK(s.kept->at(secret_for(moved)) == admin().password);
	}
	SECTION("no longer remembered")
	{
		w.ui().set_form_remember_password(false);
		s.save_form();
		CHECK(s.form_message() == "\"One\" was saved, but the old password could not be removed from the system's secret store");
		CHECK(s.form_details() == "erase refused");
	}
	SECTION("the same server, the password refused")
	{
		*s.stores = false;
		s.save_form();
		CHECK(s.form_message() == "\"One\" was saved, but the password was not");
		CHECK(s.form_details() == "store refused");
	}
	SECTION("both refused")
	{
		*s.stores = false;
		w.ui().set_form_port("1");
		s.save_form();
		CHECK(s.form_message() == "\"One\" was saved, but the password was not, and the old one could not be removed from the system's secret store");
		CHECK_THAT(s.form_details(), ContainsSubstring("store refused") && ContainsSubstring("erase refused"));
	}
}

TEST_CASE("window: connecting reports an old password not removed", "[window]")
{
	stuck_window s;
	auto &w = s.window;
	s.save("One");
	s.open(0);
	w.ui().set_form_remember_password(false);
	w.ui().invoke_form_submit();
	w.settle();
	REQUIRE(w.app().tab_count() == 2);
	CHECK(w.error() == "Connected; the old password could not be removed from the system's secret store");
	CHECK(w.error_details() == "erase refused");
}

TEST_CASE("window: an old password not removed is reported without a callback", "[window]")
{
	stuck_window s;
	auto &w = s.window;
	s.save("One");
	auto moved = admin();
	moved.port = "1";
	REQUIRE(w.app().connections().store_profile("One", moved, "One", true, {}));
	w.settle();
	CHECK(w.error() == "\"One\": the old password could not be removed from the system's secret store");
	CHECK(w.error_details() == "erase refused");
}

TEST_CASE("window: Browse… stays inside the dialog whatever the path's length", "[window]")
{
	test_window w(admin());
	int browsed = 0;
	w.app().window()->global<Files>().on_browse([&](const slint::SharedString & /*kind*/) { ++browsed; });
	for (const std::size_t length : { 10U, 400U }) {
		w.ui().set_file_path(slint::SharedString("/" + std::string(length, 'x')));
		w.ui().set_dialog("file");
		w.settle();
		browsed = 0;
		// The dialog is 520 wide in a window of 1280, its padding 22: the button ends at 878.
		for (float y = 200; y < 600 && browsed == 0; y += 6) {
			w.click(820, y);
		}
		CHECK(browsed == 1);
		w.close();
		w.settle();
	}
}
