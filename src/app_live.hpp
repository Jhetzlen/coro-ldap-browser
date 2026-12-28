// The Live tab.
#pragma once

#include "app_page.hpp"

namespace browser {

class live_page : public app_page
{
  public:
	explicit live_page(app &a) : app_page(a) {}
	void connect_callbacks();
	void push(const tab &t, bool fields = false);
	void stash(tab &t);
	void stop(tab &t);
	void push_deleted(const tab &t);
	// The restore dialog: the memberships to re-add, and whether each is chosen.
	[[nodiscard]] auto restore_groups() noexcept -> std::vector<std::pair<lost_membership, bool>> & { return restore_groups_; }

  private:
	void start(const std::shared_ptr<tab> &t);
	void feed_status_changed(const std::shared_ptr<tab> &t, feed_status s);
	void events_arrived(const std::shared_ptr<tab> &t, std::vector<live_event> events);
	void rebuild(tab &t);
	void export_events(tab &t);
	void flash(const std::shared_ptr<tab> &t, const std::string &dn);
	// A live event's entry: where it is now, or its last copy once deleted.
	void open_event(const std::shared_ptr<tab> &t, std::uint64_t serial, bool reveal);
	void show_deleted(const std::shared_ptr<tab> &t, const live_event &deletion, std::vector<lost_membership> lost);
	void restore_entry(const std::shared_ptr<tab> &t);

	// The restore dialog: the memberships to re-add, and whether each is chosen.
	std::vector<std::pair<lost_membership, bool>> restore_groups_{};
};

}// namespace browser
