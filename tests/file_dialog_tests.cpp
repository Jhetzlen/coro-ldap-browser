#include "file_dialog.hpp"

#include <catch2/catch_test_macros.hpp>

#include <filesystem>
#include <fstream>

#ifndef _WIN32
#include <gio/gio.h>

#include <chrono>
#include <cstdlib>
#include <future>
#include <thread>
#endif

using namespace browser;

TEST_CASE("the file window opens where the path typed so far leads")
{
	const auto dir = std::filesystem::temp_directory_path() / "file_dialog_tests";
	std::filesystem::create_directories(dir);
	CHECK(start_of("").folder.empty());
	CHECK(start_of(dir.string()).folder == dir.string());
	CHECK(start_of(dir.string()).name.empty());
	const auto file = start_of((dir / "Müller.ldif").string());
	CHECK(file.folder == dir.string());
	CHECK(file.name == "Müller.ldif");
	const auto missing = start_of((dir / "none" / "a.ldif").string());
	CHECK(missing.folder.empty());
	CHECK(missing.name == "a.ldif");
	CHECK(start_of("a.ldif").folder.empty());
	std::filesystem::remove_all(dir);
}

#ifndef _WIN32

namespace {

// Plays the portal on a private bus: answers each request with `code` and `uri`,
// or never when `silent`.
class fake_portal
{
  public:
	guint32 code = 0;
	std::string uri{};
	bool silent = false;
	std::string method{};
	std::string folder{};
	std::string name{};

	explicit fake_portal(const char *address)
	{
		std::promise<bool> ready;
		auto up = ready.get_future();
		thread_ = std::thread([this, address = std::string(address), &ready] {
			context_ = g_main_context_new();
			g_main_context_push_thread_default(context_);
			loop_ = g_main_loop_new(context_, FALSE);
			auto *bus = g_dbus_connection_new_for_address_sync(address.c_str(),
			  static_cast<GDBusConnectionFlags>(
				G_DBUS_CONNECTION_FLAGS_AUTHENTICATION_CLIENT | G_DBUS_CONNECTION_FLAGS_MESSAGE_BUS_CONNECTION),
			  nullptr,
			  nullptr,
			  nullptr);
			auto *node = g_dbus_node_info_new_for_xml(
			  "<node><interface name='org.freedesktop.portal.FileChooser'>"
			  "<method name='OpenFile'><arg type='s' direction='in'/><arg type='s' direction='in'/>"
			  "<arg type='a{sv}' direction='in'/><arg type='o' direction='out'/></method>"
			  "<method name='SaveFile'><arg type='s' direction='in'/><arg type='s' direction='in'/>"
			  "<arg type='a{sv}' direction='in'/><arg type='o' direction='out'/></method>"
			  "</interface></node>",
			  nullptr);
			static const GDBusInterfaceVTable table{ &fake_portal::called, nullptr, nullptr, {} };
			g_dbus_connection_register_object(
			  bus, "/org/freedesktop/portal/desktop", node->interfaces[0], &table, this, nullptr, nullptr);
			auto *owned = g_dbus_connection_call_sync(bus,
			  "org.freedesktop.DBus",
			  "/org/freedesktop/DBus",
			  "org.freedesktop.DBus",
			  "RequestName",
			  g_variant_new("(su)", "org.freedesktop.portal.Desktop", 4U),
			  nullptr,
			  G_DBUS_CALL_FLAGS_NONE,
			  -1,
			  nullptr,
			  nullptr);
			ready.set_value(owned != nullptr);
			g_main_loop_run(loop_);
			g_variant_unref(owned);
			g_dbus_connection_close_sync(bus, nullptr, nullptr);
			g_object_unref(bus);
			g_dbus_node_info_unref(node);
			g_main_context_pop_thread_default(context_);
		});
		REQUIRE(up.get());
	}
	fake_portal(const fake_portal &) = delete;
	auto operator=(const fake_portal &) -> fake_portal & = delete;
	~fake_portal() { stop(); }

	void stop()
	{
		if (thread_.joinable()) {
			g_main_loop_quit(loop_);
			thread_.join();
			g_main_loop_unref(loop_);
			g_main_context_unref(context_);
		}
	}

  private:
	static void called(GDBusConnection *bus,
	  const gchar *sender,
	  const gchar * /*path*/,
	  const gchar * /*interface*/,
	  const gchar *method,
	  GVariant *parameters,
	  GDBusMethodInvocation *call,
	  gpointer data)
	{
		auto &self = *static_cast<fake_portal *>(data);
		self.method = method;
		GVariant *options = g_variant_get_child_value(parameters, 2);
		const gchar *token = "";
		const gchar *folder = "";
		const gchar *name = "";
		g_variant_lookup(options, "handle_token", "&s", &token);
		g_variant_lookup(options, "current_folder", "^&ay", &folder);
		g_variant_lookup(options, "current_name", "&s", &name);
		self.folder = folder;
		self.name = name;
		std::string who = sender + 1;
		for (char &c : who) {
			c = c == '.' ? '_' : c;
		}
		const std::string handle = "/org/freedesktop/portal/desktop/request/" + who + "/" + token;
		if (!self.silent) {
			// Before the reply: an answer that quick must not be lost.
			GVariantBuilder results;
			g_variant_builder_init(&results, G_VARIANT_TYPE_VARDICT);
			if (!self.uri.empty()) {
				const char *uris[] = { self.uri.c_str(), nullptr };
				g_variant_builder_add(&results, "{sv}", "uris", g_variant_new_strv(uris, -1));
			}
			g_dbus_connection_emit_signal(bus,
			  sender,
			  handle.c_str(),
			  "org.freedesktop.portal.Request",
			  "Response",
			  g_variant_new("(ua{sv})", self.code, &results),
			  nullptr);
		}
		g_dbus_method_invocation_return_value(call, g_variant_new("(o)", handle.c_str()));
		g_variant_unref(options);
	}

	GMainContext *context_ = nullptr;
	GMainLoop *loop_ = nullptr;
	std::thread thread_{};
};

}// namespace

TEST_CASE("the desktop's file window is asked over D-Bus")
{
	gchar *daemon = g_find_program_in_path("dbus-daemon");
	if (daemon == nullptr) {
		SKIP("no dbus-daemon");
	}
	g_free(daemon);
	auto *bus = g_test_dbus_new(G_TEST_DBUS_NONE);
	g_test_dbus_up(bus);

	SECTION("no portal: said, with what to do")
	{
		const auto none = choose_file({ .title = "Open" }, {});
		REQUIRE_FALSE(none);
		CHECK(none.error().contains("type the path instead"));
	}
	SECTION("a portal")
	{
		fake_portal portal(g_test_dbus_get_bus_address(bus));
		portal.uri = "file:///tmp/M%C3%BCller%20%25.pem";
		const file_request open{ .title = "Open", .filters = { { .name = "PEM", .extensions = { "pem" } } } };
		auto chosen = choose_file(open, {});
		REQUIRE(chosen);
		CHECK(*chosen == "/tmp/Müller %.pem");
		CHECK(portal.method == "OpenFile");

		chosen = choose_file({ .save = true, .title = "Save", .start = "/tmp/people.ldif" }, {});
		REQUIRE(chosen);
		CHECK(portal.method == "SaveFile");
		CHECK(portal.folder == "/tmp");
		CHECK(portal.name == "people.ldif");

		portal.code = 1;
		portal.uri.clear();
		chosen = choose_file(open, {});
		REQUIRE(chosen);
		CHECK_FALSE(chosen->has_value());

		portal.code = 2;// at once: no backend to show a window
		CHECK_FALSE(choose_file(open, {}));

		portal.code = 0;
		portal.uri = "mtp://phone/a.pem";
		CHECK_FALSE(choose_file(open, {}));

		// Closed by the app, and the portal gone, while the window is open.
		portal.silent = true;
		std::stop_source stop;
		auto waiting = std::async(std::launch::async, [&] { return choose_file(open, stop.get_token()); });
		CHECK(waiting.wait_for(std::chrono::milliseconds(300)) == std::future_status::timeout);
		stop.request_stop();
		REQUIRE(waiting.wait_for(std::chrono::seconds(10)) == std::future_status::ready);
		const auto stopped = waiting.get();
		REQUIRE(stopped);
		CHECK_FALSE(stopped->has_value());
		waiting = std::async(std::launch::async, [&] { return choose_file(open, {}); });
		CHECK(waiting.wait_for(std::chrono::milliseconds(300)) == std::future_status::timeout);
		portal.stop();
		REQUIRE(waiting.wait_for(std::chrono::seconds(10)) == std::future_status::ready);
		CHECK_FALSE(waiting.get());
	}
	g_test_dbus_down(bus);
	g_object_unref(bus);
}

#endif
