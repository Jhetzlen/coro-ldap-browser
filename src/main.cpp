#include "app.hpp"
#include "app_connect.hpp"
#include "cert_store.hpp"
#include "dump.hpp"
#include "screenshot.hpp"
#include "win_shell.hpp"
#include "window_settings.hpp"

#include "jhetz/ldap/url.hpp"

#include <cmath>
#include <cstdlib>
#include <cstdio>
#include <exception>
#include <format>
#include <iostream>
#include <string>
#include <string_view>
#include <vector>

namespace {

namespace ldap = jhetz::ldap;
using browser::auth_method;
using browser::transport;

struct options : browser::headless::scene_options
{
	bool dump = false;
	bool list_certificates = false;
	bool connect = false;
	std::filesystem::path profiles = browser::default_profiles_path();
	int width = 1280;
	int height = 800;
	bool dark = false;
};

[[noreturn]] void usage(std::string_view problem)
{
	if (!problem.empty()) {
		std::cerr << "coro-ldap-browser: " << problem << '\n';
	}
	std::cerr << "usage: coro-ldap-browser [URL] [-D binddn] [-w password] [-Y EXTERNAL|SCRAM-SHA-256|NTLM|GSSAPI] [-U user]\n"
				 "         [-b base] [-Z] [--allow-cleartext] [--insecure] [--ca file | --ca-store name]\n"
				 "         [--cert file --key file | --cert file.pfx --cert-password pw | --cert-store thumbprint]\n"
				 "         [--list-certificates]\n"
				 "         [--name tab] [--profiles file] [--connect] [--dump] [--dark]\n"
				 "         [--screenshot file.ppm [--scene welcome|connect|form|browse|disconnect|home|disconnected|reconnect|settings|delete-saved|upgrade|lost|search|search-tree|edit|classes|classes-pending|conflict|history|add-attribute|attribute-added|new-entry|delete|add-to-group[-done]|remove-member[-done]|groups|follow-link|ad-account|ad-password|palette|ad-rights|results-table|reports|report"
				 "|schema|server|deleted|export|import[-done]|live[-deleted]|bulk-review|bulk-done|photo|rename|move|password] "
				 "[--select dn] [--search text] [--tabs N] [--size WxH]]\n";
	std::exit(2);// NOLINT(concurrency-mt-unsafe): argument parsing, before any thread starts
}

void set_url(browser::connect_params &p, std::string_view text)
{
	auto u = ldap::url::parse(text);
	if (!u) {
		usage(std::format("{}: {}", text, u.error().message()));
	}
	p.host = u->host();
	p.port = u->port() ? std::to_string(*u->port()) : std::string();
	if (u->scheme() == ldap::url_scheme::ldaps) {
		p.security = transport::ldaps;
	} else if (u->scheme() == ldap::url_scheme::ldapi) {
		p.security = transport::ldapi;
	} else if (p.security != transport::start_tls) {
		p.security = transport::plain;
	}
}

auto parse_args(int argc, char **argv) -> options
{
	options o;
	o.params.host = "localhost";
	for (int i = 1; i < argc; ++i) {
		const std::string_view a = argv[i];
		const auto value = [&] -> std::string {
			if (i + 1 >= argc) {
				usage(std::format("{} needs a value", a));
			}
			return argv[++i];
		};
		if (a == "-D") {
			o.params.bind_dn = value();
			if (o.params.auth == auth_method::anonymous) {
				o.params.auth = auth_method::simple;
			}
		} else if (a == "-w") {
			o.params.password = value();
		} else if (a == "-Y") {
			const auto mech = value();
			if (mech == "EXTERNAL") {
				o.params.auth = auth_method::external;
			} else if (mech == "SCRAM-SHA-256") {
				o.params.auth = auth_method::scram;
			} else if (mech == "NTLM" || mech == "GSS-SPNEGO") {
				o.params.auth = auth_method::ntlm;
			} else if (mech == "GSSAPI") {
				o.params.auth = auth_method::gssapi;
			} else {
				usage(std::format("unknown SASL mechanism {}", mech));
			}
		} else if (a == "-U") {
			o.params.username = value();
		} else if (a == "-b") {
			o.params.base_dn = value();
		} else if (a == "-Z") {
			o.params.security = transport::start_tls;
		} else if (a == "--allow-cleartext") {
			o.params.allow_cleartext_passwords = true;
		} else if (a == "--insecure") {
			o.params.verify_certificate = false;
		} else if (a == "--ca") {
			o.params.ca_file = value();
		} else if (a == "--cert") {
			o.params.cert_file = value();
		} else if (a == "--key") {
			o.params.key_file = value();
		} else if (a == "--cert-password") {
			o.params.cert_password = value();
		} else if (a == "--ca-store") {
			o.params.ca_store = value();
		} else if (a == "--cert-store") {
			o.params.cert_store = value();
		} else if (a == "--list-certificates") {
			o.list_certificates = true;
		} else if (a == "--name") {
			o.name = value();
		} else if (a == "--profiles") {
			o.profiles = value();
		} else if (a == "--connect") {
			o.connect = true;
		} else if (a == "--dump") {
			o.dump = true;
		} else if (a == "--screenshot") {
			o.screenshot = value();
		} else if (a == "--scene") {
			o.scene = value();
		} else if (a == "--search") {
			o.search = value();
		} else if (a == "--dark") {
			o.dark = true;
		} else if (a == "--size") {
			const auto size = value();
			const auto x = size.find('x');
			try {
				o.width = x == std::string::npos ? 0 : std::stoi(size.substr(0, x));
				o.height = x == std::string::npos ? 0 : std::stoi(size.substr(x + 1));
			} catch (const std::exception &) {
				o.width = 0;
			}
			if (o.width < 320 || o.height < 240) {
				usage(std::format("--size {}: WxH, at least 320x240", size));
			}
		} else if (a == "--select") {
			o.select = value();
		} else if (a == "--tabs") {
			const auto n = value();
			try {
				o.tabs = std::stoi(n);
			} catch (const std::exception &) {
				o.tabs = 0;
			}
			if (o.tabs < 1 || o.tabs > 50) {
				usage(std::format("--tabs {}: 1 to 50", n));
			}
		} else if (a == "-h" || a == "--help") {
			usage({});
		} else if (a.starts_with('-')) {
			usage(std::format("unknown option {}", a));
		} else {
			set_url(o.params, a);
		}
	}
	return o;
}

// The size, split and theme the window had when it was last closed.
void restore_window(browser::app &a, const browser::window_settings &s, bool dark)
{
	const auto &ui = *a.window();
	const auto &b = ui.global<Browser>();
	if (s.width && s.height) {
		ui.window().set_size(slint::LogicalSize({ static_cast<float>(*s.width), static_cast<float>(*s.height) }));
	}
	if (s.tree_width) {
		b.set_tree_width(static_cast<float>(*s.tree_width));
	}
	if (s.dark && !dark) {
		ui.invoke_set_dark(*s.dark);
		ui.global<Theme>().set_chosen(true);
	}
}

auto window_state(browser::app &a, const browser::window_settings &before) -> browser::window_settings
{
	const auto &ui = *a.window();
	auto s = before;
	s.maximized = ui.window().is_maximized();
	if (!s.maximized) {
		const auto size = ui.window().size();
		const float scale = ui.window().scale_factor();
		s.width = static_cast<int>(std::lround(static_cast<float>(size.width) / scale));
		s.height = static_cast<int>(std::lround(static_cast<float>(size.height) / scale));
	}
	s.tree_width = static_cast<int>(std::lround(ui.global<Browser>().get_tree_width()));
	if (ui.global<Theme>().get_chosen()) {
		s.dark = ui.global<Theme>().get_dark();
	}
	return s;
}

// The window until it closes (or the screenshot is saved); the exit status.
auto run_gui(const options &o) -> int
{
	// Started now, so that the thread count does not depend on the scene.
	(void)browser::runtime();
	browser::app a(AppWindow::create(), o.profiles, browser::make_system_secret_store());
	if (o.dark) {
		a.window()->invoke_set_dark(true);
	}
	if (o.screenshot.empty()) {
		const auto file = browser::window_settings_path(o.profiles);
		const auto before = browser::load_window_settings(file);
		restore_window(a, before, o.dark);
		a.on_closing([&a, file, before] { (void)browser::save_window_settings(file, window_state(a, before)); });
		if (before.maximized) {
			// Once it is shown: asked for earlier, the size given wins.
			slint::Timer::single_shot(
			  std::chrono::milliseconds(50), [&a] { a.window()->window().set_maximized(true); });
		}
		if (o.connect) {
			a.connections().fill_form(o.params, o.name);
			a.connections().submit();
		}
		// The window exists once the event loop runs: then its taskbar icon.
		int tries = 0;
		slint::Timer icons;
		icons.start(slint::TimerMode::Repeated, std::chrono::milliseconds(50), [&icons, &tries] {
			if (browser::win_shell::set_window_icons(L"LDAP Browser") || ++tries == 100) {
				icons.stop();
			}
		});
		a.window()->run();
		return 0;
	}

	return browser::headless::run_scene(a, o);
}

auto run(int argc, char **argv) -> int
{
	const options o = parse_args(argc, argv);
	if (o.list_certificates) {
		std::cout << "Trust stores:\n";
		for (const auto &s : browser::trust_stores()) {
			std::cout << std::format("  {:<20} {} ({} certificates)\n", s.name, s.label, s.count);
		}
		std::cout << "Personal certificates with a private key:\n";
		for (const auto &c : browser::client_certificates()) {
			std::cout << std::format("  {} {}  issuer: {}  expires: {}{}  key: {}\n",
			  c.thumbprint,
			  c.subject,
			  c.issuer,
			  c.expires,
			  c.expired ? " (expired)" : "",
			  c.exportable ? "exportable" : "protected");
		}
		return 0;
	}
	if (o.dump) {
		const int dumped = browser::dump(o.params, std::cout, std::cerr);
		browser::runtime().shutdown();
		return dumped;
	}
	if (!o.screenshot.empty() && !browser::headless::install(o.width, o.height)) {
		std::cerr << "coro-ldap-browser: --screenshot needs Slint's software renderer\n";
		return 1;
	}

	const int status = run_gui(o);
	// The app is gone: its sessions' last work on the I/O thread, before
	// the libraries' exit handlers run.
	browser::runtime().shutdown();
	return status;
}

}// namespace

auto main(int argc, char **argv) -> int
{
	browser::win_shell::attach_parent_console();
	try {
		return run(argc, argv);
	} catch (const std::exception &e) {
		std::fprintf(stderr, "coro-ldap-browser: %s\n", e.what());
		return 1;
	}
}
