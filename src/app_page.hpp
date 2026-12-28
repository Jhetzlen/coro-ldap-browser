// A page, panel or dialog of the window: its callbacks, its state and what it shows. The
// app makes one of each and ends them with itself, after the work that may call them back.
#pragma once

#include "app.hpp"
#include "app_detail.hpp"

#include <memory>
#include <string>
#include <utility>

namespace browser {

class app_page
{
  public:
	app_page(const app_page &) = delete;
	auto operator=(const app_page &) -> app_page & = delete;

  protected:
	explicit app_page(app &a) : app_(a), ui_(a.window()) {}
	~app_page() = default;

	// The app's own, under their short names: every page uses these.
	[[nodiscard]] auto active() const -> std::shared_ptr<tab> { return app_.active(); }
	[[nodiscard]] auto shown(const tab &t) const -> bool { return app_.shown(t); }
	void select(const std::shared_ptr<tab> &t, const std::string &dn) { app_.select(t, dn); }
	void set_status(tab &t, std::string text, bool error = false, std::string details = {})
	{
		app_.set_status(t, std::move(text), error, std::move(details));
	}
	template<class Work, class Done>
	void run(const std::shared_ptr<tab> &t, Work work, Done done, job_options options = {})
	{
		app_.run(t, std::move(work), std::move(done), std::move(options));
	}
	template<class F, class When = app::always> auto with_active(F f, When when = {})
	{
		return app_.with_active(std::move(f), std::move(when));
	}

	// NOLINTBEGIN(cppcoreguidelines-non-private-member-variables-in-classes): the pages' whole context
	app &app_;
	slint::ComponentHandle<AppWindow> &ui_;
	// NOLINTEND(cppcoreguidelines-non-private-member-variables-in-classes)
};

}// namespace browser
