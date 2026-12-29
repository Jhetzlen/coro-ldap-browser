// Editing and its dialogs.
#pragma once

#include "app_page.hpp"

#include <optional>

namespace browser {

class entry_editor : public app_page
{
  public:
	explicit entry_editor(app &a) : app_page(a) {}
	void push_attributes(tab &t);
	void push(const tab &t);
	// Runs `proceed` now, or once the user applies or discards t's pending
	// edits ("unsaved" dialog); never if they cancel.
	void leave_entry(const std::shared_ptr<tab> &t, std::function<void(const std::shared_ptr<tab> &)> proceed);
	// select() behind leave_entry(); nothing for the entry already shown.
	void open_entry(const std::shared_ptr<tab> &t, const std::string &dn);
	void close_dialog();
	void dialog_failed(const ldap::error &e);
	// Names the dialog open now, for an operation's answer: Cancel leaves the operation
	// running, and another dialog may be open once it ends.
	[[nodiscard]] auto dialog_ticket() const noexcept -> int { return dialog_ticket_; }
	[[nodiscard]] auto still_open(int ticket) const noexcept -> bool { return ticket == dialog_ticket_; }
	// The error in the dialog that asked, else in the status line, after `what`.
	void operation_failed(int ticket, tab &t, std::string_view what, const ldap::error &e);
	// Reloads `parent`'s children in the tree, then shows `dn` there.
	void refresh_and_reveal(const std::shared_ptr<tab> &t, const std::string &parent, const std::string &dn);
	// Whether t's entry must stay the one selected: an open dialog or pending edits are on it.
	[[nodiscard]] auto holds_entry(const tab &t) const -> bool;
	void connect_callbacks();
	void push_addable(const tab &t);
	[[nodiscard]] auto dialog_dn() noexcept -> std::string & { return dialog_dn_; }

  private:
	void connect_edits();
	void connect_guard();
	void connect_dialogs();
	void connect_pickers();
	void connect_new_entry();
	void set_editing(const std::shared_ptr<tab> &t, bool on);
	void focus_value(const tab &t, const std::string &attribute);
	// `then` runs once the changes are applied.
	void apply(const std::shared_ptr<tab> &t, std::function<void()> then = {});
	// The entry read again and the pending edits put on top (entry_edit::rebase).
	void reload_entry(const std::shared_ptr<tab> &t);
	void push_classes(const tab &t);
	void open_dialog(const std::shared_ptr<tab> &t, std::string kind, std::string dn);
	[[nodiscard]] auto password_dialog(tab &t) -> std::string;
	void open_new_entry(const tab &t, const std::string &dn);
	void open_rename(const std::string &dn);
	void open_move(const tab &t, const std::string &dn);
	void open_delete(const std::shared_ptr<tab> &t, const std::string &dn);
	void show_renamed();
	void open_password();
	void open_file();
	void open_restore(const tab &t);
	void open_import();
	void toggle_new_class(const tab &t, const std::string &n);
	void build_new_entry(const tab &t, bool reset);
	void create_entry(const std::shared_ptr<tab> &t);
	void rename_entry(const std::shared_ptr<tab> &t, bool move);
	void delete_entry();
	void set_password(const std::shared_ptr<tab> &t);
	void preview_file();
	void use_file(const std::shared_ptr<tab> &t);

	// The open dialog's state.
	struct new_field
	{
		std::string name;
		std::string value;
		bool required = false;
	};
	std::string dialog_dn_{};
	int dialog_ticket_ = 0;
	// The entry shown was renamed while a dialog was open: shown under its new name once
	// none is.
	struct renamed_entry
	{
		std::weak_ptr<tab> on{};
		std::string from{};
		std::string to{};
	};
	std::optional<renamed_entry> renamed_{};
	std::vector<std::string> new_classes_{};// custom template: chosen classes
	std::vector<new_field> new_fields_{};
	std::vector<std::string> new_rdn_choices_{};
	std::string file_attribute_{};
	int file_index_ = -1;
	// The "delete" dialog: the entries counted, and the tab they are on.
	std::vector<std::string> delete_list_{};
	std::weak_ptr<tab> delete_tab_{};
	// The "unsaved" dialog: whose edits, and what to do once they are settled.
	std::weak_ptr<tab> guarded_{};
	std::function<void(const std::shared_ptr<tab> &)> after_guard_{};
};

}// namespace browser
