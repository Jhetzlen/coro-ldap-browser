// connection_manager
#pragma once

#include "app_page.hpp"

namespace browser {

class connection_manager : public app_page
{
  public:
	explicit connection_manager(app &a) : app_page(a) {}
	void fill_form(const connect_params &p, std::string_view name);
	void new_connection();
	void submit();
	// The welcome page, as with no connection open.
	void show_welcome();
	// Saves `p` as `name` in place of the saved connection named `previous`
	// (a rename), else of the one named `name`, else as a new one; the
	// password goes to the secret store when remembered and given.
	// `secret_failed`: that password was not stored, and why; any other
	// failure of the store, or this one without it, is reported here.
	[[nodiscard]] auto store_profile(const std::string &previous,
	  const connect_params &p,
	  const std::string &name,
	  bool remember,
	  std::function<void(std::string)> secret_failed) -> std::expected<void, std::string>;
	// The form's and the sidebar's callbacks, from the constructor.
	void connect_callbacks();
	void reset_form();
	void open_profile(int index);
	// The certificate dropdowns: the stores and personal certificates, read
	// on a worker whenever the form opens, and the choices built from them.
	void load_certificates();
	[[nodiscard]] auto connecting() noexcept -> std::shared_ptr<tab> & { return connecting_; }
	// connecting_ started from the sidebar, not the form: on failure, show the form.
	[[nodiscard]] auto reconnecting() noexcept -> bool & { return reconnecting_; }
	[[nodiscard]] auto sidebar_model() noexcept -> std::shared_ptr<slint::VectorModel<ConnectionInfo>> & { return sidebar_model_; }
	[[nodiscard]] auto profile_model() noexcept -> std::shared_ptr<slint::VectorModel<ProfileCard>> & { return profile_model_; }

  private:
	// What the secret store refused, in its own words.
	struct secret_errors
	{
		std::optional<std::string> store{};// the new password
		std::optional<std::string> erase{};// the one no longer used
	};

	[[nodiscard]] static auto describe(const secret_errors &e, std::string_view not_stored) -> std::string;
	[[nodiscard]] static auto details(const secret_errors &e) -> std::string;
	// Shown on the page the user is on: with or without a connection open.
	void report(const std::string &text, const std::string &details);
	// store_profile(), telling `failed` of every failure of the secret store.
	[[nodiscard]] auto write_profile(const std::string &previous,
	  const connect_params &p,
	  const std::string &name,
	  bool remember,
	  std::function<void(const secret_errors &)> failed) -> std::expected<void, std::string>;
	auto check_form(const connect_params &p) -> bool;// the fields' messages; whether all are fine
	[[nodiscard]] auto read_form() const -> connect_params;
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
	void delete_profile(int index);
	void save_profile(
	  const std::shared_ptr<tab> &t, const std::string &previous, const connect_params &p, const std::string &name, bool remember);
	// The form's Save and Delete for a saved connection.
	void save_form_profile();
	void delete_form_profile();
	void push_profiles();
	// A sidebar row: show its open connection, or reconnect its saved one.
	void sidebar_selected(int row);
	void sidebar_activated(int row);
	void sidebar_closed(int row);
	// Connects the saved connection straight away, with its remembered
	// password; the form, filled in, when one is missing or connecting fails.
	void reconnect(int index);
	void connect_saved(int index, std::string password);
	void push_certificate_choices();

	std::shared_ptr<tab> connecting_;
	// connecting_ started from the sidebar, not the form: on failure, show the form.
	bool reconnecting_ = false;
	int form_generation_ = 0;
	std::shared_ptr<slint::VectorModel<ConnectionInfo>> sidebar_model_ =
	  std::make_shared<slint::VectorModel<ConnectionInfo>>();
	std::shared_ptr<slint::VectorModel<ProfileCard>> profile_model_ =
	  std::make_shared<slint::VectorModel<ProfileCard>>();
	std::vector<trust_store> trust_stores_;
	std::vector<client_certificate> client_certificates_;
	bool certificates_loaded_ = false;
	std::shared_ptr<slint::VectorModel<DropChoice>> ca_choices_ = std::make_shared<slint::VectorModel<DropChoice>>();
	std::shared_ptr<slint::VectorModel<DropChoice>> cert_choices_ = std::make_shared<slint::VectorModel<DropChoice>>();
	std::vector<std::string> form_mechanisms_{};// the form's connect_params::mechanisms
	std::vector<int> form_auths_{};// the auth method of each choice shown
};

}// namespace browser
