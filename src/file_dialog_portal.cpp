// org.freedesktop.portal.FileChooser over D-Bus. GIO comes with libsecret.
#include "file_dialog.hpp"

#include <gio/gio.h>

#include <chrono>
#include <format>
#include <memory>

namespace browser {

namespace {

	constexpr const char *portal_name = "org.freedesktop.portal.Desktop";

	template<auto Free> struct freed_by
	{
		template<class T> void operator()(T *p) const noexcept { Free(p); }
	};
	using object_ptr = std::unique_ptr<GDBusConnection, freed_by<g_object_unref>>;
	using variant_ptr = std::unique_ptr<GVariant, freed_by<g_variant_unref>>;
	using text_ptr = std::unique_ptr<gchar, freed_by<g_free>>;

	auto unavailable(GError *error) -> std::unexpected<std::string>
	{
		g_clear_error(&error);// D-Bus's words: no help to the user
		return std::unexpected(std::string("No file window on this desktop: type the path instead"));
	}

	// "*.[pP][eE][mM]": the portal's patterns tell upper from lower case.
	auto any_case(const std::string &extension) -> std::string
	{
		std::string out = "*.";
		for (const char c : extension) {
			if (g_ascii_isalpha(c) != 0) {
				out += std::format("[{}{}]", g_ascii_tolower(c), g_ascii_toupper(c));
			} else {
				out += c;
			}
		}
		return out;
	}

	auto options_of(const file_request &r, const char *token) -> GVariant *
	{
		GVariantBuilder options;
		g_variant_builder_init(&options, G_VARIANT_TYPE_VARDICT);
		g_variant_builder_add(&options, "{sv}", "handle_token", g_variant_new_string(token));
		const auto at = start_of(r.start);
		if (!at.folder.empty()) {
			g_variant_builder_add(&options, "{sv}", "current_folder", g_variant_new_bytestring(at.folder.c_str()));
		}
		if (r.save) {
			if (!at.name.empty()) {
				g_variant_builder_add(&options, "{sv}", "current_name", g_variant_new_string(at.name.c_str()));
			}
			return g_variant_builder_end(&options);
		}
		GVariantBuilder filters;
		g_variant_builder_init(&filters, G_VARIANT_TYPE("a(sa(us))"));
		for (const auto &f : r.filters) {
			g_variant_builder_open(&filters, G_VARIANT_TYPE("(sa(us))"));
			g_variant_builder_add(&filters, "s", f.name.c_str());
			g_variant_builder_open(&filters, G_VARIANT_TYPE("a(us)"));
			for (const auto &e : f.extensions) {
				g_variant_builder_add(&filters, "(us)", 0U, any_case(e).c_str());
			}
			g_variant_builder_close(&filters);
			g_variant_builder_close(&filters);
		}
		g_variant_builder_open(&filters, G_VARIANT_TYPE("(sa(us))"));
		g_variant_builder_add(&filters, "s", "All files");
		g_variant_builder_open(&filters, G_VARIANT_TYPE("a(us)"));
		g_variant_builder_add(&filters, "(us)", 0U, "*");
		g_variant_builder_close(&filters);
		g_variant_builder_close(&filters);
		g_variant_builder_add(&options, "{sv}", "filters", g_variant_builder_end(&filters));
		return g_variant_builder_end(&options);
	}

	struct answer
	{
		GMainLoop *loop = nullptr;
		std::optional<guint32> code{};// 0 chosen, 1 cancelled, 2 ended otherwise
		std::string uri{};
		bool gone = false;// the portal went away
	};

	void on_response(GDBusConnection * /*bus*/,
	  const gchar * /*sender*/,
	  const gchar * /*path*/,
	  const gchar * /*interface*/,
	  const gchar * /*signal*/,
	  GVariant *parameters,
	  gpointer data)
	{
		auto &a = *static_cast<answer *>(data);
		if (g_variant_is_of_type(parameters, G_VARIANT_TYPE("(ua{sv})")) == FALSE) {
			return;
		}
		guint32 code = 2;
		GVariant *raw = nullptr;
		g_variant_get(parameters, "(u@a{sv})", &code, &raw);
		const variant_ptr results(raw);
		if (const variant_ptr uris(g_variant_lookup_value(results.get(), "uris", G_VARIANT_TYPE_STRING_ARRAY));
			uris && g_variant_n_children(uris.get()) > 0) {
			const variant_ptr first(g_variant_get_child_value(uris.get(), 0));
			a.uri = g_variant_get_string(first.get(), nullptr);
		}
		a.code = code;
		g_main_loop_quit(a.loop);
	}

	void on_vanished(GDBusConnection * /*bus*/, const gchar * /*name*/, gpointer data)
	{
		auto &a = *static_cast<answer *>(data);
		a.gone = true;
		g_main_loop_quit(a.loop);
	}

	auto ask(const file_request &r, GMainContext *context, const std::stop_token &stop)
	  -> std::expected<std::optional<std::string>, std::string>
	{
		GError *error = nullptr;
		const text_ptr address(g_dbus_address_get_for_bus_sync(G_BUS_TYPE_SESSION, nullptr, &error));
		if (!address) {
			return unavailable(error);
		}
		// A connection of its own: the portal closes the window when it ends.
		const object_ptr bus(g_dbus_connection_new_for_address_sync(address.get(),
		  static_cast<GDBusConnectionFlags>(
			G_DBUS_CONNECTION_FLAGS_AUTHENTICATION_CLIENT | G_DBUS_CONNECTION_FLAGS_MESSAGE_BUS_CONNECTION),
		  nullptr,
		  nullptr,
		  &error));
		if (!bus) {
			return unavailable(error);
		}
		const std::unique_ptr<GMainLoop, freed_by<g_main_loop_unref>> loop(g_main_loop_new(context, FALSE));
		answer a{ .loop = loop.get() };
		// The answer's path is known beforehand: subscribed before asking, none is missed.
		constexpr const char *token = "ldap_browser";
		std::string sender = g_dbus_connection_get_unique_name(bus.get()) + 1;// without the ":"
		for (char &c : sender) {
			c = c == '.' ? '_' : c;
		}
		const auto listen = [&bus, &a](const char *path) {
			g_dbus_connection_signal_subscribe(bus.get(),
			  portal_name,
			  "org.freedesktop.portal.Request",
			  "Response",
			  path,
			  nullptr,
			  G_DBUS_SIGNAL_FLAGS_NONE,
			  on_response,
			  &a,
			  nullptr);
		};
		const auto expected = std::format("/org/freedesktop/portal/desktop/request/{}/{}", sender, token);
		listen(expected.c_str());
		const auto asked = std::chrono::steady_clock::now();
		const variant_ptr reply(g_dbus_connection_call_sync(bus.get(),
		  portal_name,
		  "/org/freedesktop/portal/desktop",
		  "org.freedesktop.portal.FileChooser",
		  r.save ? "SaveFile" : "OpenFile",
		  g_variant_new("(ss@a{sv})", "", r.title.c_str(), options_of(r, token)),
		  G_VARIANT_TYPE("(o)"),
		  G_DBUS_CALL_FLAGS_NONE,
		  -1,
		  nullptr,
		  &error));
		if (!reply) {
			return unavailable(error);
		}
		const gchar *handle = nullptr;
		g_variant_get(reply.get(), "(&o)", &handle);
		if (expected != handle) {
			listen(handle);// portals before 0.9
		}
		const guint watch = g_bus_watch_name_on_connection(
		  bus.get(), portal_name, G_BUS_NAME_WATCHER_FLAGS_NONE, nullptr, on_vanished, &a, nullptr);
		{
			// Queued, not g_main_loop_quit(): that one is lost before the loop runs.
			const std::stop_callback stopped(stop, [context, &loop] {
				GSource *quit = g_idle_source_new();
				g_source_set_callback(
				  quit,
				  [](gpointer l) -> gboolean {
					  g_main_loop_quit(static_cast<GMainLoop *>(l));
					  return G_SOURCE_REMOVE;
				  },
				  g_main_loop_ref(loop.get()),
				  [](gpointer l) { g_main_loop_unref(static_cast<GMainLoop *>(l)); });
				g_source_attach(quit, context);
				g_source_unref(quit);
			});
			g_main_loop_run(loop.get());
		}
		g_bus_unwatch_name(watch);
		g_dbus_connection_close_sync(bus.get(), nullptr, nullptr);
		if (stop.stop_requested()) {
			return std::nullopt;
		}
		if (a.gone && !a.code) {
			return std::unexpected("The desktop's file window stopped: type the path instead");
		}
		if (a.code != 0U) {
			// Too soon to be the user's doing: the portal has no window to show.
			if (a.code == 2U && std::chrono::steady_clock::now() - asked < std::chrono::milliseconds(300)) {
				return std::unexpected("This desktop could not open its file window: type the path instead");
			}
			return std::nullopt;
		}
		const text_ptr path(g_filename_from_uri(a.uri.c_str(), nullptr, nullptr));
		if (!path) {
			return std::unexpected("That file is not on this computer: copy it here first");
		}
		if (g_utf8_validate(path.get(), -1, nullptr) == FALSE) {
			return std::unexpected("That file's name is not valid text (UTF-8): rename it first");
		}
		return std::string(path.get());
	}

}// namespace

auto choose_file(const file_request &request, const std::stop_token &stop)
  -> std::expected<std::optional<std::string>, std::string>
{
	const std::unique_ptr<GMainContext, freed_by<g_main_context_unref>> context(g_main_context_new());
	g_main_context_push_thread_default(context.get());
	auto chosen = ask(request, context.get(), stop);
	// What the connection's end queued, freed with its sources.
	while (g_main_context_iteration(context.get(), FALSE) != FALSE) {
	}
	g_main_context_pop_thread_default(context.get());
	return chosen;
}

}// namespace browser
