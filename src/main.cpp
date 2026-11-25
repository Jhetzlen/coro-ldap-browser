#include "app.h"
#include "dump.hpp"
#include "screenshot.hpp"
#include "session.hpp"
#include "worker.hpp"

#include <algorithm>
#include <cstdlib>
#include <format>
#include <functional>
#include <iostream>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace {

using browser::ldap::result;

auto to_string(const slint::SharedString &s) -> std::string { return std::string(std::string_view(s)); }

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

// The UI thread's side: owns the models and the tree, and hands LDAP work to
// the worker thread, whose results come back through invoke_from_event_loop.
class controller
{
  public:
	explicit controller(slint::ComponentHandle<AppWindow> ui) : ui_(std::move(ui))
	{
		ui_->set_tree(tree_model_);
		ui_->set_attributes(attribute_model_);
		ui_->set_search_results(result_model_);
		ui_->on_connect([this] { connect(); });
		ui_->on_disconnect([this] { disconnect(); });
		ui_->on_toggle_node([this](const slint::SharedString &dn) { toggle(to_string(dn)); });
		ui_->on_select_entry([this](const slint::SharedString &dn) { select(to_string(dn)); });
		ui_->on_operational_changed([this] {
			if (!selected_.empty()) {
				select(selected_);
			}
		});
		ui_->on_run_search([this] { search(); });
	}

	[[nodiscard]] auto idle() const noexcept -> bool { return pending_ == 0; }
	[[nodiscard]] auto ui() -> slint::ComponentHandle<AppWindow> & { return ui_; }

	void connect()
	{
		const browser::connect_params p{
			.url = to_string(ui_->get_url()),
			.start_tls = ui_->get_start_tls(),
			.allow_cleartext_passwords = ui_->get_allow_cleartext(),
			.verify_certificate = ui_->get_verify_certificate(),
			.bind_dn = to_string(ui_->get_bind_dn()),
			.password = to_string(ui_->get_password()),
			.base_dn = to_string(ui_->get_base_dn()),
		};
		reset_view();
		set_status(std::format("Connecting to {}…", p.url), false);
		run(
		  [p](std::unique_ptr<browser::session> &s) -> result<std::vector<std::string>> {
			  if (s) {
				  s->close();
				  s.reset();
			  }
			  auto opened = browser::session::open(p);
			  if (!opened) {
				  return std::unexpected(std::move(opened.error()));
			  }
			  s = std::make_unique<browser::session>(std::move(*opened));
			  return s->roots();
		  },
		  [this, p](result<std::vector<std::string>> roots) {
			  if (!roots) {
				  set_status(browser::describe(roots.error()), true);
				  return;
			  }
			  tree_.reset(*roots);
			  refresh_tree();
			  ui_->set_connected(true);
			  if (!roots->empty() && ui_->get_search_base() == "") {
				  ui_->set_search_base(slint::SharedString(roots->front()));
			  }
			  set_status(
				std::format("Connected to {} as {}", p.url, p.bind_dn.empty() ? "anonymous" : p.bind_dn), false);
		  });
	}

	void disconnect()
	{
		reset_view();
		ui_->set_connected(false);
		run(
		  [](std::unique_ptr<browser::session> &s) {
			  if (s) {
				  s->close();
				  s.reset();
			  }
			  return true;
		  },
		  [this](bool) { set_status("Disconnected", false); });
	}

	void toggle(std::string dn)
	{
		if (tree_.toggle(dn) != browser::toggle_result::needs_load) {
			refresh_tree();
			return;
		}
		refresh_tree();
		run([dn](std::unique_ptr<browser::session> &s) { return s->children(dn); },
		  [this, dn](result<std::vector<browser::tree_child>> children) {
			  if (!children) {
				  tree_.set_failed(dn);
				  set_status(browser::describe(children.error()), true);
			  } else {
				  set_status(std::format("{} children under {}", children->size(), dn), false);
				  tree_.set_children(dn, std::move(*children));
			  }
			  refresh_tree();
		  });
	}

	void select(std::string dn)
	{
		selected_ = dn;
		ui_->set_selected_dn(slint::SharedString(dn));
		const bool operational = ui_->get_show_operational();
		run([dn, operational](std::unique_ptr<browser::session> &s) { return s->read(dn, operational); },
		  [this, dn](result<browser::ldap::entry> e) {
			  if (dn != selected_) {
				  return;
			  }
			  if (!e) {
				  assign(*attribute_model_, {});
				  set_status(browser::describe(e.error()), true);
				  return;
			  }
			  std::vector<AttrRow> rows;
			  for (auto &r : browser::attribute_rows(*e)) {
				  rows.push_back({
					.binary = r.binary,
					.first = r.first,
					.name = slint::SharedString(r.name),
					.value = slint::SharedString(r.value),
				  });
			  }
			  set_status(std::format("{}: {} values", dn, rows.size()), false);
			  assign(*attribute_model_, std::move(rows));
		  });
	}

	void search()
	{
		if (!ui_->get_connected()) {
			return;
		}
		static constexpr std::string_view scopes[] = { "base", "one", "sub", "children" };
		const auto index = static_cast<std::size_t>(std::clamp(ui_->get_search_scope(), 0, 3));
		const auto base = to_string(ui_->get_search_base());
		const auto scope = browser::parse_scope(scopes[index]);
		const auto filter = to_string(ui_->get_search_filter());
		run([=](std::unique_ptr<browser::session> &s) { return s->search(base, scope, filter); },
		  [this](result<browser::search_hits> hits) {
			  ui_->set_left_tab(1);
			  if (!hits) {
				  assign(*result_model_, {});
				  ui_->set_search_note("");
				  set_status(browser::describe(hits.error()), true);
				  return;
			  }
			  set_status(std::format("{} entries found", hits->dns.size()), false);
			  ui_->set_search_note(slint::SharedString(hits->note));
			  std::vector<slint::SharedString> rows;
			  for (const auto &dn : hits->dns) {
				  rows.emplace_back(dn);
			  }
			  assign(*result_model_, std::move(rows));
		  });
	}

  private:
	// Runs work(session) on the worker thread, then done(result) on the UI
	// thread unless a connect or disconnect came in between.
	template<class Work, class Done> void run(Work work, Done done)
	{
		++pending_;
		ui_->set_busy(true);
		worker_.post([this, work = std::move(work), done = std::move(done), generation = generation_]() mutable {
			auto r = work(session_);
			slint::invoke_from_event_loop([this, r = std::move(r), done = std::move(done), generation]() mutable {
				--pending_;
				ui_->set_busy(pending_ > 0);
				if (generation == generation_) {
					done(std::move(r));
				}
			});
		});
	}

	void reset_view()
	{
		++generation_;
		tree_.clear();
		selected_.clear();
		refresh_tree();
		assign(*attribute_model_, {});
		assign(*result_model_, {});
		ui_->set_selected_dn("");
		ui_->set_search_note("");
		ui_->set_left_tab(0);
	}

	void refresh_tree()
	{
		std::vector<TreeRow> rows;
		for (auto &r : tree_.rows()) {
			rows.push_back({
			  .depth = r.depth,
			  .dn = slint::SharedString(r.dn),
			  .expandable = r.expandable,
			  .expanded = r.expanded,
			  .label = slint::SharedString(r.label),
			  .loading = r.loading,
			});
		}
		assign(*tree_model_, std::move(rows));
	}

	void set_status(const std::string &text, bool error)
	{
		ui_->set_status(slint::SharedString(text));
		ui_->set_status_error(error);
	}

	slint::ComponentHandle<AppWindow> ui_;
	std::shared_ptr<slint::VectorModel<TreeRow>> tree_model_ = std::make_shared<slint::VectorModel<TreeRow>>();
	std::shared_ptr<slint::VectorModel<AttrRow>> attribute_model_ = std::make_shared<slint::VectorModel<AttrRow>>();
	std::shared_ptr<slint::VectorModel<slint::SharedString>> result_model_ =
	  std::make_shared<slint::VectorModel<slint::SharedString>>();
	browser::dit_tree tree_{};
	std::string selected_{};
	int generation_ = 0;
	int pending_ = 0;
	// Touched only on the worker thread.
	std::unique_ptr<browser::session> session_{};
	// Last: joined before the members its jobs use are destroyed.
	browser::worker worker_{};
};

struct options
{
	browser::connect_params params{ .url = "ldap://localhost" };
	bool dump = false;
	bool connect = false;
	std::string screenshot{};
	std::string select{};
};

[[noreturn]] void usage(std::string_view problem)
{
	if (!problem.empty()) {
		std::cerr << "coro-ldap-browser: " << problem << '\n';
	}
	std::cerr << "usage: coro-ldap-browser [URL] [-D binddn] [-w password] [-b base] [-Z] [--allow-cleartext]\n"
				 "                         [--insecure] [--connect] [--dump] [--screenshot file.ppm [--select dn]]\n";
	std::exit(2);// NOLINT(concurrency-mt-unsafe): argument parsing, before any thread starts
}

auto parse_args(int argc, char **argv) -> options
{
	options o;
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
		} else if (a == "-w") {
			o.params.password = value();
		} else if (a == "-b") {
			o.params.base_dn = value();
		} else if (a == "-Z") {
			o.params.start_tls = true;
		} else if (a == "--allow-cleartext") {
			o.params.allow_cleartext_passwords = true;
		} else if (a == "--insecure") {
			o.params.verify_certificate = false;
		} else if (a == "--connect") {
			o.connect = true;
		} else if (a == "--dump") {
			o.dump = true;
		} else if (a == "--screenshot") {
			o.screenshot = value();
		} else if (a == "--select") {
			o.select = value();
		} else if (a == "-h" || a == "--help") {
			usage({});
		} else if (a.starts_with('-')) {
			usage(std::format("unknown option {}", a));
		} else {
			o.params.url = a;
		}
	}
	return o;
}

// The --screenshot steps, each run once the previous one's LDAP work is done:
// connect, search, expand the first root and the --select entry's parent (or
// the first expandable child), select an entry, then save the window.
auto screenshot_steps(controller &c, const options &o) -> std::vector<std::function<void()>>
{
	return {
		[&c] { c.connect(); },
		[&c] { c.search(); },
		[&c] {
			c.ui()->set_left_tab(0);
			if (c.ui()->get_tree()->row_count() > 0) {
				c.toggle(to_string(c.ui()->get_tree()->row_data(0)->dn));
			}
		},
		[&c, &o] {
			const auto &rows = *c.ui()->get_tree();
			const auto wanted = [&o](const TreeRow &r) {
				return o.select.empty() ? r.expandable : o.select.ends_with("," + to_string(r.dn));
			};
			for (std::size_t i = 1; i < rows.row_count(); ++i) {
				if (const auto r = rows.row_data(i); r && wanted(*r)) {
					c.toggle(to_string(r->dn));
					return;
				}
			}
		},
		[&c, &o] {
			const auto &rows = *c.ui()->get_tree();
			if (!o.select.empty()) {
				c.select(o.select);
			} else if (rows.row_count() > 0) {
				c.select(to_string(rows.row_data(rows.row_count() - 1)->dn));
			}
		},
	};
}

void fill_form(AppWindow &ui, const browser::connect_params &p)
{
	ui.set_url(slint::SharedString(p.url));
	ui.set_bind_dn(slint::SharedString(p.bind_dn));
	ui.set_password(slint::SharedString(p.password));
	ui.set_base_dn(slint::SharedString(p.base_dn));
	ui.set_start_tls(p.start_tls);
	ui.set_allow_cleartext(p.allow_cleartext_passwords);
	ui.set_verify_certificate(p.verify_certificate);
}

}// namespace

auto main(int argc, char **argv) -> int
{
	const options o = parse_args(argc, argv);
	if (o.dump) {
		return browser::dump(o.params, std::cout, std::cerr);
	}
	if (!o.screenshot.empty() && !browser::headless::install(1200, 760)) {
		std::cerr << "coro-ldap-browser: --screenshot needs Slint's software renderer\n";
		return 1;
	}

	controller c(AppWindow::create());
	fill_form(*c.ui(), o.params);

	if (o.screenshot.empty()) {
		if (o.connect) {
			c.connect();
		}
		c.ui()->run();
		return 0;
	}

	int status = 1;
	auto steps = screenshot_steps(c, o);
	std::size_t next = 0;
	slint::Timer timer;
	timer.start(slint::TimerMode::Repeated, std::chrono::milliseconds(50), [&] {
		if (!c.idle()) {
			return;
		}
		if (next < steps.size()) {
			steps[next++]();
			return;
		}
		status = browser::headless::save_ppm(o.screenshot) ? 0 : 1;
		std::cout << to_string(c.ui()->get_status()) << '\n';
		slint::quit_event_loop();
	});
	c.ui()->show();
	slint::run_event_loop();
	return status;
}
