#include "app.hpp"
#include "cert_store.hpp"
#include "dump.hpp"
#include "screenshot.hpp"
#include "win_shell.hpp"

#include "jhetz/ldap/url.hpp"

#include <cstdlib>
#include <format>
#include <functional>
#include <iostream>
#include <string>
#include <string_view>
#include <vector>

namespace {

// Screenshot scenes: no step before this time (a step may wait for the world).
std::chrono::steady_clock::time_point scene_resume_at{};

void scene_sleep(std::chrono::seconds d) { scene_resume_at = std::chrono::steady_clock::now() + d; }

namespace ldap = jhetz::ldap;
using browser::auth_method;
using browser::transport;

struct options
{
	browser::connect_params params{};
	std::string name{};
	bool dump = false;
	bool list_certificates = false;
	bool connect = false;
	std::filesystem::path profiles = browser::default_profiles_path();
	std::string screenshot{};
	std::string select{};
	std::string scene{ "browse" };
	int tabs = 2;// the browse scene's tabs, the given connection first
	std::string search{};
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
				 "         [--screenshot file.ppm [--scene welcome|connect|form|browse|disconnect|home|disconnected|reconnect|settings|delete-saved|upgrade|lost|search|search-tree|edit|add-attribute|new-entry|delete|add-to-group[-done]|remove-member[-done]|ad-account|ad-password|palette|ad-rights|results-table|reports|report] "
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
auto screenshot_steps(browser::app &a, const options &o) -> std::vector<std::function<void()>>
{
	using step = std::function<void()>;
	if (o.scene == "welcome") {
		return { [&a] { a.show_welcome(); } };
	}
	if (o.scene == "connect") {
		return { [&a] {
			a.new_connection();
			a.fill_form(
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
			a.new_connection();
			a.fill_form(o.params, o.name);
		} };
	}
	std::vector<step> steps{
		[&a, &o] {
			a.fill_form(o.params, o.name);
			a.submit();
		},
	};
	if (o.scene == "browse" || o.scene == "disconnect") {
		for (int i = 1; i < o.tabs; ++i) {
			steps.emplace_back([&a, &o, i] {
				a.new_connection();
				auto anonymous = o.params;
				anonymous.auth = auth_method::anonymous;
				anonymous.bind_dn.clear();
				anonymous.password.clear();
				a.fill_form(anonymous, i == 1 ? std::string("Public directory") : std::format("Public directory {}", i));
				a.submit();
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
			a.fill_form(o.params, o.name);
			browser().set_form_save(false);
			a.submit();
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
			a.fill_form(o.params, o.name);
			browser().set_form_remember_password(true);
			a.submit();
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
		if (o.connect) {
			a.fill_form(o.params, o.name);
			a.submit();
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

}// namespace

auto main(int argc, char **argv) -> int
{
	browser::win_shell::attach_parent_console();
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
