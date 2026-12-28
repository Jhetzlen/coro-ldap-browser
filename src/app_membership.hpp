// Group membership changes, in edit mode.
#pragma once

#include "app_page.hpp"

namespace browser {

class membership_editor : public app_page
{
  public:
	explicit membership_editor(app &a) : app_page(a) {}
	void connect_callbacks();

  private:
	// "Add to group…" (an entry) or "Add members…" (a group): the picker.
	void open_picker(const std::shared_ptr<tab> &t);
	// A direct row's × in the groups view: that membership, confirmed first.
	void open_removal(const std::shared_ptr<tab> &t, std::string dn, std::string title);
	void search(const std::shared_ptr<tab> &t, bool typed);
	void push_choices();
	// Reads the groups and members, then shows the plan to confirm.
	void review(const std::shared_ptr<tab> &t);
	void apply(const std::shared_ptr<tab> &t);

	// The membership dialog: what is added or removed, and the plan confirmed.
	struct membership_dialog
	{
		membership_op op = membership_op::add;
		membership_side side = membership_side::entry;
		std::string entry{};// the selected entry: the member, or the group
		std::string entry_title{};
		std::vector<search_hit> results{};
		std::vector<std::pair<std::string, std::string>> chosen{};// DN (empty: a memberUid alone), title
		std::vector<std::string> present{};// dn_key of the groups it is in, or of the members
		std::optional<membership_plan> plan{};
		int generation = 0;// one per dialog opened: older answers are dropped
		int query = 0;
		std::stop_source stop{};
	} membership_;
};

}// namespace browser
