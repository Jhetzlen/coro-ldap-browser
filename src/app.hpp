// The UI thread's side of the browser: one tab per connection, each with its
// own session and worker thread, plus the connect form and saved profiles.
// LDAP and secret-store calls run on worker threads; their results come back
// through slint::invoke_from_event_loop.
#pragma once

#include "app.h"
#include "connect_params.hpp"
#include "profiles.hpp"
#include "secret_store.hpp"
#include "session.hpp"
#include "worker.hpp"

#include <cstddef>
#include <filesystem>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

namespace browser {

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
	void submit();
	void activate(std::size_t index);
	// typed: from the search box's debounce, ignored under two letters.
	void search(bool typed = false);
	void reveal(std::string dn);
	void set_search_text(std::string_view text);
	// The welcome page, as with no connection open.
	void show_welcome();

  private:
	struct backend;
	struct tab;

	template<class Work, class Done> void run(const std::shared_ptr<tab> &t, Work work, Done done);

	[[nodiscard]] auto active() const -> std::shared_ptr<tab>;
	[[nodiscard]] auto shown(const tab &t) const -> bool;
	void set_page(int page);
	void show(const tab &t);
	void stash(tab &t);
	void push_status(const tab &t);
	void push_tree(tab &t);
	void push_attributes(tab &t);
	void push_entry(const tab &t);
	void push_scope(const tab &t);
	void narrow_search(tab &t, const std::string &dn);
	void refresh_tabs();
	void set_status(tab &t, std::string text, bool error = false, std::string details = {});
	void fail(tab &t, const ldap::error &e);

	void toggle(const std::shared_ptr<tab> &t, const std::string &dn);
	void load_children(const std::shared_ptr<tab> &t, const std::string &dn);
	void select(const std::shared_ptr<tab> &t, const std::string &dn);
	void continue_reveal(const std::shared_ptr<tab> &t);
	void tree_key(const std::shared_ptr<tab> &t, std::string_view key);
	void refresh(const std::shared_ptr<tab> &t);
	void close_tab(std::size_t index);
	void retire(const std::shared_ptr<tab> &t);

	[[nodiscard]] auto read_form() const -> connect_params;
	void reset_form();
	void cancel_form();
	void connected(const std::shared_ptr<tab> &t, const std::vector<std::string> &roots);
	void select_profile(int index);
	void open_profile(int index);
	void delete_profile(int index);
	void save_profile(const std::shared_ptr<tab> &t, const connect_params &p, std::string name, bool remember);
	void push_profiles();

	slint::ComponentHandle<AppWindow> ui_;
	std::filesystem::path profiles_file_;
	std::vector<profile> profiles_;
	std::vector<std::shared_ptr<tab>> tabs_;
	std::shared_ptr<tab> connecting_;
	int active_ = -1;
	int form_generation_ = 0;
	std::shared_ptr<slint::VectorModel<ConnectionInfo>> tab_model_;
	std::shared_ptr<slint::VectorModel<ProfileCard>> profile_model_;
	// Closed tabs' backends, released off the UI thread.
	std::vector<std::jthread> closers_;
	// Touched only on secrets_worker_.
	std::unique_ptr<secret_store> secrets_;
	int secret_jobs_ = 0;
	// Last: joined first.
	worker secrets_worker_;
};

}// namespace browser
