// The editing half of app: edit mode, pending changes and the dialogs.
#include "app_edit.hpp"
#include "app_account.hpp"
#include "app_files.hpp"
#include "app_io.hpp"
#include "app_live.hpp"
#include "app_photo.hpp"
#include "app_rights.hpp"
#include "file_io.hpp"
#include "text.hpp"

#include <filesystem>
#include <format>
#include <unordered_set>
#include <utility>

namespace browser {

namespace {

	using detail::assign;
	using detail::to_string;

	using text::ascii_lower;
	using text::contains_ci;
	using text::iequals;

	// Replaces the whole model, so repeated text fields start from the new data.
	template<class T> void replace(slint::VectorModel<T> &model, std::vector<T> rows)
	{
		assign(model, {});
		assign(model, std::move(rows));
	}

	// The row keeps what was typed: the list builds its fields anew when
	// scrolled or shown again.
	void keep_typed(slint::VectorModel<AttrRow> &model,
	  const slint::SharedString &name,
	  int index,
	  const slint::SharedString &text)
	{
		for (std::size_t i = 0; i < model.row_count(); ++i) {
			auto row = *model.row_data(i);
			if (!row.header && row.index == index && row.name == name) {
				row.full = text;
				row.changed = true;
				model.set_row_data(i, row);
				break;
			}
		}
	}

	constexpr std::uintmax_t max_file_size = 16U << 20U;
	constexpr std::size_t max_optional_chips = 3;

}// namespace

void entry_editor::push_attributes(tab &t)
{
	std::vector<AttrRow> rows;
	if (t.editing && t.edit) {
		const auto &e = *t.edit;
		std::vector<const edit_attribute *> shown;
		for (const auto &a : e.attributes()) {
			if (t.attribute_filter.empty() || contains_ci(a.name, t.attribute_filter)) {
				shown.push_back(&a);
			}
		}
		std::ranges::stable_sort(shown, {}, [](const edit_attribute *a) { return section_of(a->name); });
		const auto *original_entry = t.has_current ? &t.current.user : nullptr;
		for (std::size_t k = 0; k < shown.size(); ++k) {
			const auto &a = *shown[k];
			const auto group = section_of(a.name);
			if (k == 0 || section_of(shown[k - 1]->name) != group) {
				AttrRow h{};
				h.header = true;
				h.name = slint::SharedString(section_title(group));
				rows.push_back(std::move(h));
			}
			const auto *before = original_entry != nullptr ? original_entry->find(a.name) : nullptr;
			const bool binary = e.binary(a.name);
			for (std::size_t i = 0; i < a.values.size(); ++i) {
				const auto &v = a.values[i];
				AttrRow r{};
				r.name = slint::SharedString(a.name);
				r.binary = binary || (!v.empty() && !is_text(v));
				r.value = slint::SharedString(v.empty() ? std::string() : show_value(a.name, v));
				r.full = slint::SharedString(r.binary ? std::string() : v);
				r.first = i == 0;
				r.index = static_cast<int>(i);
				r.naming = e.names_entry(a.name, v);
				r.editable = e.editable(a.name) && !r.naming;
				r.locked = e.locked(a.name);
				r.required = e.required(a.name);
				r.single = e.single_value(a.name);
				r.hint = slint::SharedString(e.syntax_hint(a.name));
				r.add_row = i + 1 == a.values.size() && e.editable(a.name) && !e.single_value(a.name) && !binary;
				r.changed = before == nullptr
							|| std::ranges::none_of(*before, [&v](const auto &x) { return std::string_view(x) == v; });
				rows.push_back(std::move(r));
			}
		}
		if (t.attribute_filter.empty()) {
			AttrRow add{};
			add.adder = true;// the list's last row: "Add attribute"
			rows.push_back(std::move(add));
		}
		replace(*t.attribute_model, std::move(rows));
		return;
	}
	const auto shown_rows = filter_rows(t.rows, t.attribute_filter);
	for (std::size_t i = 0; i < shown_rows.size(); ++i) {
		const auto &r = shown_rows[i];
		const bool closed = r.group == section::operational && !t.operational_open;
		if (i == 0 || shown_rows[i - 1].group != r.group) {
			AttrRow h{};
			h.header = true;
			h.collapsed = closed;
			h.count = static_cast<int>(
			  std::ranges::count_if(shown_rows, [&r](const auto &o) { return o.group == r.group && o.first; }));
			h.name = slint::SharedString(section_title(r.group));
			rows.push_back(std::move(h));
		}
		if (closed) {
			continue;
		}
		AttrRow v{};
		v.binary = r.binary;
		v.first = r.first;
		v.index = static_cast<int>(r.index);
		v.count = static_cast<int>(r.count);
		v.full = slint::SharedString(r.full);
		v.name = slint::SharedString(r.name);
		v.value = slint::SharedString(r.value);
		v.summary = slint::SharedString(r.summary);
		v.details = slint::SharedString(r.details);
		v.link = slint::SharedString(r.link);
		rows.push_back(std::move(v));
	}
	assign(*t.attribute_model, std::move(rows));
}

void entry_editor::push(const tab &t)
{
	if (active().get() != &t) {
		return;
	}
	const auto &b = ui_->global<Browser>();
	b.set_editing(t.editing);
	b.set_can_act(t.has_current && !t.deleted && !t.selected.empty());
	b.set_can_edit(t.editing && t.edit.has_value() && !t.selected.empty());
	b.set_applying(t.applying);
	b.set_conflict(t.conflict);
	b.set_edit_error(slint::SharedString(t.edit_error));
	std::vector<ConflictRow> conflicts;
	if (t.edit) {
		const auto text = [](const std::string &attribute, const std::vector<std::string> &values) {
			std::string out;
			for (const auto &v : values) {
				out += (out.empty() ? "" : ", ") + show_value(attribute, v);
			}
			return slint::SharedString(out.empty() ? std::string("(removed)") : out);
		};
		for (const auto &c : t.edit->conflicts()) {
			conflicts.push_back({ .attribute = slint::SharedString(c.attribute),
			  .both = c.both,
			  .mine = text(c.attribute, c.mine),
			  .theirs = text(c.attribute, c.theirs) });
		}
	}
	b.set_conflicts(std::make_shared<slint::VectorModel<ConflictRow>>(std::move(conflicts)));
	b.set_has_classes(t.edit && t.schema && !t.edit->locked("objectClass"));
	std::vector<DiffRow> lines;
	if (t.edit) {
		for (const auto &d : t.edit->diff()) {
			lines.push_back({ .attribute = slint::SharedString(d.attribute),
			  .kind = slint::SharedString(std::string(1, d.kind)),
			  .text = slint::SharedString(d.text) });
		}
	}
	b.set_pending(std::make_shared<slint::VectorModel<DiffRow>>(std::move(lines)));
	app_.photo().push(t);
	const auto *classes = t.has_current ? t.current.user.find("objectClass") : nullptr;
	const std::vector<std::string> names =
	  classes ? std::vector<std::string>(classes->begin(), classes->end()) : std::vector<std::string>{};
	const auto route = choose_password_route(t.server_type, t.password_modify, names, t.account && t.account->encrypted);
	// Offered where a password belongs: an AD account, else an entry that has
	// or needs one, or a person or service account whose classes allow it.
	bool password = t.has_current && t.current.has_password;
	if (!password && t.has_current && t.schema) {
		const auto allowed = t.schema->allowed(names);
		const auto listed = [](const auto &attributes) {
			return std::ranges::any_of(attributes, [](const auto &n) { return iequals(n, "userpassword"); });
		};
		password = listed(allowed.must) || (password_fits(kind_of(classes)) && listed(allowed.may));
	}
	if (ad_family(t.server_type)) {
		password = t.has_current && (password || route.route == password_route::unicode_pwd);
	}
	b.set_has_password(password);
	// Not on Active Directory: its "Password" line says when it was last set.
	b.set_password_state(slint::SharedString(!password || ad_family(t.server_type) ? ""
											 : t.current.has_password				  ? "A password is set"
																					  : "No visible password"));
	b.set_password_refused(slint::SharedString(password ? route.reason : std::string()));
}

void entry_editor::connect_callbacks()
{
	connect_edits();
	connect_guard();
	connect_dialogs();
	connect_pickers();
	connect_new_entry();
}

void entry_editor::connect_edits()
{
	const auto &b = ui_->global<Browser>();
	b.on_edit_toggled(with_active([this](const auto &t) {
		if (t->editing) {
			leave_entry(t, [this](const std::shared_ptr<tab> &t) { set_editing(t, false); });
			return;
		}
		if (!t->deleted) {
			set_editing(t, true);
		}
	}));
	b.on_value_edited(
	  with_active([this](const auto &t, const slint::SharedString &name, int index, const slint::SharedString &text) {
		  if (t->edit) {
			  t->edit_error = t->edit->set_value(to_string(name), static_cast<std::size_t>(index), to_string(text));
			  keep_typed(*t->attribute_model, name, index, text);
			  push(*t);
		  }
	  }));
	b.on_value_removed(with_active([this](const auto &t, const slint::SharedString &name, int index) {
		if (t->edit) {
			t->edit_error = t->edit->remove_value(to_string(name), static_cast<std::size_t>(index));
			push_attributes(*t);
			push(*t);
		}
	}));
	b.on_value_added(with_active([this](const auto &t, const slint::SharedString &name) {
		if (t->edit) {
			t->edit_error = t->edit->add_value(to_string(name));
			push_attributes(*t);
			push(*t);
			focus_value(*t, to_string(name));
		}
	}));
	b.on_apply(with_active([this](const auto &t) {
		if (t->editing) {
			apply(t);
		}
	}));
	b.on_conflict_resolved(with_active([this](const auto &t, const slint::SharedString &attribute, int choice) {
		if (t->edit) {
			t->edit->resolve(to_string(attribute), static_cast<conflict_choice>(std::clamp(choice, 0, 2)));
			push_attributes(*t);
			push(*t);
		}
	}));
}

void entry_editor::connect_guard()
{
	const auto &b = ui_->global<Browser>();
	b.on_guard_apply([this] {
		const auto t = guarded_.lock();
		if (!t || !after_guard_) {
			close_dialog();
			return;
		}
		ui_->global<Browser>().set_dialog_busy(true);
		ui_->global<Browser>().set_dialog_error("");
		apply(t, [this, weak = guarded_, then = after_guard_] {
			close_dialog();
			if (const auto t = weak.lock()) {
				then(t);
			}
		});
	});
	b.on_guard_discard([this] {
		const auto t = guarded_.lock();
		auto then = std::exchange(after_guard_, {});
		close_dialog();
		if (!t || !then) {
			return;
		}
		if (t->edit) {
			t->edit->discard();
		}
		t->edit_error.clear();
		t->conflict = false;
		push_attributes(*t);
		push(*t);
		then(t);
	});
}

void entry_editor::connect_dialogs()
{
	const auto &b = ui_->global<Browser>();
	b.on_open_dialog(with_active([this](const auto &t, const slint::SharedString &kind, const slint::SharedString &dn) {
		open_dialog(t, to_string(kind), to_string(dn));
	}));
	b.on_dialog_closed([this] {
		close_dialog();
		show_renamed();
	});
	b.on_cancel_operation([this] {
		app_.stop_operation();// the running operation's: the dialog can't be closed meanwhile
		ui_->global<Browser>().set_dialog_stopping(true);
	});
	b.on_rename_entry(with_active([this](const auto &t) { rename_entry(t, false); }));
	b.on_move_entry(with_active([this](const auto &t) { rename_entry(t, true); }));
	b.on_delete_entry([this] { delete_entry(); });
	b.on_set_password(with_active([this](const auto &t) { set_password(t); }));
}

void entry_editor::connect_pickers()
{
	const auto &b = ui_->global<Browser>();
	b.on_picker_filter_changed(with_active([this](const auto &t) {
		if (ui_->global<Browser>().get_dialog() == "new-entry") {
			build_new_entry(*t, false);
		} else if (ui_->global<Browser>().get_dialog() == "classes") {
			push_classes(*t);
		} else {
			push_addable(*t);
		}
	}));
	b.on_class_toggled(with_active([this](const auto &t, const slint::SharedString &name) {
		if (!t->edit) {
			return;
		}
		const auto cls = to_string(name);
		const auto all = t->edit->auxiliary_classes();
		const auto it = std::ranges::find(all, cls, &class_choice::name);
		if (it == all.end()) {
			return;
		}
		ui_->global<Browser>().set_dialog_error(
		  slint::SharedString(it->present ? t->edit->remove_class(cls) : t->edit->add_class(cls)));
		push_classes(*t);
		push_attributes(*t);
		push(*t);
	}));
	b.on_attribute_added(with_active([this](const auto &t, const slint::SharedString &name) {
		if (t->edit) {
			t->edit_error = t->edit->add_value(to_string(name));
			close_dialog();
			// A filter would hide the new field.
			t->attribute_filter.clear();
			ui_->global<Browser>().set_attribute_filter("");
			push_attributes(*t);
			push(*t);
			focus_value(*t, to_string(name));
		}
	}));
	b.on_file_path_changed([this] { preview_file(); });
	b.on_file_chosen(with_active([this](const auto &t) { use_file(t); }));
}

void entry_editor::connect_new_entry()
{
	const auto &b = ui_->global<Browser>();
	b.on_new_template_changed(with_active([this](const auto &t) {
		new_classes_.clear();
		build_new_entry(*t, true);
	}));
	b.on_new_rdn_changed(with_active([this](const auto &t) { build_new_entry(*t, true); }));
	b.on_new_field_edited(with_active([this](const auto &t, int index, const slint::SharedString &text) {
		if (index >= 0 && static_cast<std::size_t>(index) < new_fields_.size()) {
			new_fields_[static_cast<std::size_t>(index)].value = to_string(text);
		}
		build_new_entry(*t, false);
	}));
	b.on_new_class_toggled(with_active([this](const auto &t, const slint::SharedString &name) {
		toggle_new_class(*t, to_string(name));
		build_new_entry(*t, true);
	}));
	b.on_optional_filter_changed(with_active([this](const auto &t) { build_new_entry(*t, true); }));
	b.on_new_optional_added(with_active([this](const auto &t, const slint::SharedString &name) {
		new_fields_.push_back({ .name = to_string(name), .value = {}, .required = false });
		build_new_entry(*t, true);
	}));
	b.on_create_entry(with_active([this](const auto &t) { create_entry(t); }));
}

void entry_editor::toggle_new_class(const tab &t, const std::string &n)
{
	const auto *c = t.schema ? t.schema->object_class(n) : nullptr;
	if (std::erase(new_classes_, n) == 0) {
		if (c != nullptr && c->kind == ldap::object_class_kind::structural) {
			std::erase_if(new_classes_, [&t](const std::string &x) {
				const auto *o = t.schema->object_class(x);
				return o != nullptr && o->kind == ldap::object_class_kind::structural;
			});
		}
		new_classes_.push_back(n);
	}
}

// The attribute's last value scrolled to and focused, ready to type in.
void entry_editor::focus_value(const tab &t, const std::string &attribute)
{
	if (active().get() != &t) {
		return;
	}
	// AttributeEditor's row heights (editing.slint).
	constexpr float header_height = 40;
	constexpr float value_height = 38;
	float y = 0;
	float found = -1;
	int index = 0;
	slint::SharedString name;
	for (std::size_t i = 0; i < t.attribute_model->row_count(); ++i) {
		const auto row = *t.attribute_model->row_data(i);
		if (!row.header && !row.adder && iequals(std::string_view(row.name), attribute)) {
			found = y;
			index = row.index;
			name = row.name;
		}
		y += row.header ? header_height : value_height;
	}
	if (found < 0) {
		return;
	}
	const auto &b = ui_->global<Browser>();
	b.set_focus_index(index);
	b.set_focus_attribute(name);
	b.set_attribute_scroll_y(found);
	b.set_attribute_scroll_serial(b.get_attribute_scroll_serial() + 1);
}

void entry_editor::set_editing(const std::shared_ptr<tab> &t, bool on)
{
	t->editing = on;
	t->edit.reset();
	if (t->editing && t->has_current) {
		t->edit.emplace(t->current.user, t->schema);
		app_.rights().attach(*t);
	}
	t->edit_error.clear();
	t->conflict = false;
	push_attributes(*t);
	push(*t);
	app_.live().push_deleted(*t);
	show_renamed();
}

void entry_editor::leave_entry(const std::shared_ptr<tab> &t, std::function<void(const std::shared_ptr<tab> &)> proceed)
{
	if (!unsaved(*t)) {
		proceed(t);
		return;
	}
	const auto &b = ui_->global<Browser>();
	++dialog_ticket_;
	guarded_ = t;
	after_guard_ = std::move(proceed);
	b.set_dialog_error("");
	b.set_dialog_busy(false);
	b.set_dialog_stopping(false);
	b.set_target_dn(slint::SharedString(t->edit->dn()));
	b.set_target_label(slint::SharedString(rdn_label(t->edit->dn())));
	b.set_dialog("unsaved");
}

void entry_editor::open_entry(const std::shared_ptr<tab> &t, const std::string &dn)
{
	if (same_dn(dn, t->selected) && unsaved(*t)) {
		return;
	}
	leave_entry(t, [this, dn](const std::shared_ptr<tab> &t) { select(t, dn); });
}

void entry_editor::apply(const std::shared_ptr<tab> &t, std::function<void()> then)
{
	if (!t->edit || t->applying) {
		return;
	}
	const auto refuse = [this, &t, &then](std::string why) {
		t->edit_error = std::move(why);
		push(*t);
		if (then) {
			const auto &b = ui_->global<Browser>();
			b.set_dialog_busy(false);
			b.set_dialog_error(slint::SharedString(t->edit_error));
		}
	};
	if (!t->edit->conflicts().empty()) {
		refuse("Choose which values to keep first");
		return;
	}
	if (auto missing = t->edit->missing(); !missing.empty()) {
		refuse(std::move(missing));
		return;
	}
	auto changes = t->edit->changes();
	if (changes.empty()) {
		if (then) {
			then();
		} else {
			set_editing(t, false);
		}
		return;
	}
	t->applying = true;
	t->edit_error.clear();
	push(*t);
	run(
	  t,
	  [dn = t->edit->dn(), changes = std::move(changes), guard = change_guard(t->current)](
		std::unique_ptr<session> &s) { return s->modify(dn, changes, guard); },
	  [this, dn = t->edit->dn(), then = std::move(then), ticket = dialog_ticket_](
		const std::shared_ptr<tab> &t, ldap::result<void> done) {
		  const bool asked = then && still_open(ticket);
		  t->applying = false;
		  if (!done && !(t->edit && same_dn(t->edit->dn(), dn))) {
			  auto why = explain(done.error(), ad_family(t->server_type));
			  if (asked) {
				  dialog_failed(done.error());
			  }
			  set_status(*t, std::format("{} was not saved: {}", rdn_label(dn), why.summary), true, std::move(why.details));
			  push(*t);
			  return;
		  }
		  if (!done) {
			  t->conflict = done.error().code == ldap::errc::assertion_failed;
			  t->edit_error = t->conflict ? std::string() : explain(done.error(), ad_family(t->server_type)).summary;
			  push(*t);
			  if (asked) {
				  const auto &b = ui_->global<Browser>();
				  b.set_dialog_busy(false);
				  b.set_dialog_error(slint::SharedString(
					t->conflict ? std::string("Someone else changed this entry: keep editing, check it with your changes on top, then save")
								: t->edit_error));
			  }
			  if (t->conflict) {
				  reload_entry(t);
			  }
			  return;
		  }
		  t->conflict = false;
		  if (same_dn(t->selected, dn)) {
			  t->editing = false;// saved: back to reading
			  t->edit.reset();
		  } else if (t->edit && same_dn(t->edit->dn(), dn)) {
			  t->edit->committed();
		  }
		  set_status(*t, "Changes saved");
		  if (shown(*t)) {
			  ui_->global<Browser>().set_toast("Changes saved");
		  }
		  push(*t);
		  if (same_dn(t->selected, dn)) {
			  select(t, t->selected);
		  }
		  if (asked) {
			  then();
		  }
	  });
}

void entry_editor::reload_entry(const std::shared_ptr<tab> &t)
{
	if (t->selected.empty()) {
		return;
	}
	run(
	  t,
	  [dn = t->selected](std::unique_ptr<session> &s) { return s->read(dn); },
	  [this, dn = t->selected](const std::shared_ptr<tab> &t, ldap::result<entry_data> e) {
		  if (!e) {
			  t->edit_error = explain(e.error(), ad_family(t->server_type)).summary;
			  push(*t);
			  return;
		  }
		  if (!same_dn(dn, t->selected) || !t->edit) {
			  return;// another entry since
		  }
		  t->current = std::move(*e);
		  t->edit->rebase(t->current.user);
		  // Shown until the next save: the entry is not what the user first saw.
		  t->conflict = true;
		  t->edit_error.clear();
		  push_attributes(*t);
		  push(*t);
	  },
	  { .read = true });
}

void entry_editor::open_dialog(const std::shared_ptr<tab> &t, std::string kind, std::string dn)
{
	if ((kind == "new-entry" || kind == "rename" || kind == "move" || kind == "delete" || kind == "import")
		&& unsaved(*t)) {
		leave_entry(t, [this, kind = std::move(kind), dn = std::move(dn)](const std::shared_ptr<tab> &t) {
			open_dialog(t, kind, dn);
		});
		return;
	}
	const auto &b = ui_->global<Browser>();
	if (kind == "password") {
		kind = password_dialog(*t);
		if (kind.empty()) {
			return;
		}
	}
	if (kind == "file") {
		const auto nl = dn.find('\n');
		file_attribute_ = dn.substr(0, nl);
		file_index_ = nl == std::string::npos ? -1 : std::stoi(dn.substr(nl + 1));
		dn.clear();
	}
	const bool from_tree = !dn.empty();
	if (dn.empty()) {
		dn = t->selected;
	}
	dialog_dn_ = dn;
	b.set_dialog_error("");
	b.set_dialog_busy(false);
	b.set_target_dn(slint::SharedString(dn));
	b.set_target_label(slint::SharedString(rdn_label(dn)));
	b.set_picker_filter("");
	if (kind == "delete" || kind == "rename" || kind == "move") {
		b.set_dialog_error(slint::SharedString(app_.rights().why_refused(*t, dn, kind)));
	}
	if (kind == "new-entry") {
		open_new_entry(*t, dn);
	} else if (kind == "rename") {
		open_rename(dn);
	} else if (kind == "move") {
		open_move(*t, dn);
	} else if (kind == "delete") {
		open_delete(t, dn);
	} else if (kind == "password") {
		open_password();
	} else if (kind == "ad-password") {
		app_.account().open_password(*t);
	} else if (kind == "file") {
		open_file();
	} else if (kind == "restore") {
		open_restore(*t);
	} else if (kind == "add-attribute") {
		push_addable(*t);
	} else if (kind == "classes") {
		push_classes(*t);
	} else if (kind == "export") {
		app_.ldif().prepare_export(*t, dn, from_tree);
	} else if (kind == "import") {
		open_import();
	}
	b.set_dialog(slint::SharedString(kind));
}

// The dialog that sets the password; empty when there is none, the status line says why.
auto entry_editor::password_dialog(tab &t) -> std::string
{
	const auto *classes = t.has_current ? t.current.user.find("objectClass") : nullptr;
	const std::vector<std::string> names =
	  classes ? std::vector<std::string>(classes->begin(), classes->end()) : std::vector<std::string>{};
	const auto route =
	  choose_password_route(t.server_type, t.password_modify, names, t.account && t.account->encrypted);
	if (route.route == password_route::refused) {
		set_status(t, route.reason, true);
		return {};
	}
	if (route.route == password_route::unicode_pwd) {
		if (!t.account) {
			set_status(t, "The account is still being read: try again in a moment", true);
			return {};
		}
		return "ad-password";// Active Directory has no Password Modify: unicodePwd
	}
	return "password";
}

void entry_editor::open_new_entry(const tab &t, const std::string &dn)
{
	const auto &b = ui_->global<Browser>();
	const auto rows = t.tree.rows();
	const auto row = std::ranges::find(rows, dn, &tree_row::dn);
	std::string parent = dn;
	if (row != rows.end() && !row->expandable) {
		parent = parent_text(dn);
	}
	if (parent.empty() && !t.roots.empty()) {
		parent = t.roots.front();
	}
	dialog_dn_ = parent;
	b.set_new_parent(slint::SharedString(parent));
	b.set_new_template(0);
	b.set_new_rdn(0);
	new_classes_.clear();
	new_fields_.clear();
	b.set_optional_filter("");
	build_new_entry(t, true);
}

void entry_editor::open_rename(const std::string &dn)
{
	const auto &b = ui_->global<Browser>();
	auto parsed = ldap::dn::parse(dn);
	b.set_rename_rdn(slint::SharedString(
	  parsed && !parsed->empty() ? std::string(parsed->rdns().front().to_string()) : std::string()));
	b.set_rename_delete_old(true);
}

void entry_editor::open_move(const tab &t, const std::string &dn)
{
	const auto &b = ui_->global<Browser>();
	std::vector<Choice> targets;
	const std::string here = parent_text(dn);
	for (const auto &r : t.tree.rows()) {
		const bool inside = same_dn(r.dn, dn) || r.dn.ends_with("," + dn);
		if ((r.expandable || r.depth == 0) && !inside && !same_dn(r.dn, here)) {
			targets.push_back(
			  { .checked = false, .detail = slint::SharedString(r.dn), .name = slint::SharedString(r.dn) });
		}
	}
	b.set_move_targets(std::make_shared<slint::VectorModel<Choice>>(std::move(targets)));
	b.set_move_superior("");
}

void entry_editor::open_delete(const std::shared_ptr<tab> &t, const std::string &dn)
{
	const auto &b = ui_->global<Browser>();
	b.set_delete_count(-1);
	b.set_delete_undo(domain_controller(t->server_type)
						? "You can restore it from the Deleted tab as long as the server keeps it."
						: "You can undo it from the History tab.");
	b.set_delete_done(0);
	b.set_delete_confirmed_subtree(false);
	b.set_delete_result("");
	delete_list_.clear();
	delete_tab_ = t;
	run(
	  t,
	  [dn](std::unique_ptr<session> &s) { return s->subtree(dn); },
	  [this, ticket = dialog_ticket_](const std::shared_ptr<tab> &, ldap::result<std::vector<std::string>> all) {
		  if (!still_open(ticket)) {
			  return;
		  }
		  if (!all) {
			  dialog_failed(all.error());
			  return;
		  }
		  delete_list_ = std::move(*all);
		  ui_->global<Browser>().set_delete_count(static_cast<int>(delete_list_.size()));
	  },
	  { .read = true });
}

void entry_editor::open_password()
{
	const auto &b = ui_->global<Browser>();
	b.set_new_password("");
	b.set_confirm_password("");
	b.set_generate_password(false);
	b.set_generated_password("");
}

void entry_editor::open_file()
{
	const auto &b = ui_->global<Browser>();
	b.set_file_attribute(slint::SharedString(file_attribute_));
	b.set_file_path("");
	b.set_file_has_preview(false);
	b.set_file_info("");
}

void entry_editor::open_restore(const tab &t)
{
	const auto &b = ui_->global<Browser>();
	app_.live().restore_groups().clear();
	std::vector<Choice> rows;
	if (t.deleted) {
		for (const auto &m : t.deleted->memberships) {
			app_.live().restore_groups().emplace_back(m, true);
			rows.push_back({ .checked = true,
			  .detail = slint::SharedString(std::format("{}: {}", m.attribute, m.value)),
			  .name = slint::SharedString(m.group) });
		}
	}
	b.set_restore_groups(std::make_shared<slint::VectorModel<Choice>>(std::move(rows)));
}

void entry_editor::open_import()
{
	const auto &b = ui_->global<Browser>();
	app_.ldif().forget_import();
	b.set_import_path("");
	b.set_import_state(0);
	b.set_import_problems("");
	b.set_import_result("");
	b.set_import_done(0);
}

void entry_editor::close_dialog()
{
	const auto &b = ui_->global<Browser>();
	++dialog_ticket_;
	guarded_.reset();
	after_guard_ = {};
	app_.files().forget_replace();
	b.set_dialog("");
	b.set_new_password("");
	b.set_confirm_password("");
	b.set_generated_password("");
	b.set_dialog_busy(false);
	b.set_dialog_stopping(false);
	app_.account().clear_dialog();
}

void entry_editor::show_renamed()
{
	if (!renamed_) {
		return;
	}
	const auto t = renamed_->on.lock();
	if (t && t->editing) {
		return;
	}
	const auto entry = *std::exchange(renamed_, std::nullopt);
	if (t && dn_within(t->selected, entry.from)) {
		refresh_and_reveal(t, parent_text(entry.to), entry.to);
	}
}

void entry_editor::dialog_failed(const ldap::error &e)
{
	const auto &b = ui_->global<Browser>();
	b.set_dialog_busy(false);
	const auto t = active();
	const auto why = explain(e, t && ad_family(t->server_type));
	b.set_dialog_error(slint::SharedString(why.summary));
}

void entry_editor::operation_failed(int ticket, tab &t, std::string_view what, const ldap::error &e)
{
	if (still_open(ticket) && !std::string_view(ui_->global<Browser>().get_dialog()).empty()) {
		dialog_failed(e);
		return;
	}
	auto why = explain(e, ad_family(t.server_type));
	set_status(t, std::format("{}: {}", what, why.summary), true, std::move(why.details));
}

void entry_editor::push_classes(const tab &t)
{
	const auto &b = ui_->global<Browser>();
	const auto filter = text::ascii_lower(to_string(b.get_picker_filter()));
	std::vector<Choice> present;
	std::vector<Choice> rest;
	if (t.edit) {
		for (const auto &c : t.edit->auxiliary_classes()) {
			if (text::ascii_lower(c.name).find(filter) == std::string::npos) {
				continue;
			}
			std::string must;
			for (const auto &m : c.must) {
				must += (must.empty() ? "Requires " : ", ") + m;
			}
			(c.present ? present : rest)
			  .push_back({ .checked = c.present, .detail = slint::SharedString(must), .name = slint::SharedString(c.name) });
		}
	}
	present.insert(present.end(), rest.begin(), rest.end());
	b.set_class_choices(std::make_shared<slint::VectorModel<Choice>>(std::move(present)));
}

void entry_editor::push_addable(const tab &t)
{
	std::vector<Choice> items;
	if (t.edit) {
		const std::string filter = to_string(ui_->global<Browser>().get_picker_filter());
		auto names = t.edit->addable();
		std::erase_if(names, [&filter](const std::string &n) { return !filter.empty() && !contains_ci(n, filter); });
		// Those starting with the filter first ("mail" before "altSecurityIdentities"...).
		std::ranges::stable_partition(
		  names, [&filter](const std::string &n) { return ascii_lower(n).starts_with(ascii_lower(filter)); });
		for (const auto &name : names) {
			std::string detail = t.edit->syntax_hint(name);
			if (t.edit->required(name)) {
				detail = detail.empty() ? std::string("required") : std::format("{} · required", detail);
			}
			items.push_back(
			  { .checked = false, .detail = slint::SharedString(detail), .name = slint::SharedString(name) });
		}
	}
	ui_->global<Browser>().set_addable(std::make_shared<slint::VectorModel<Choice>>(std::move(items)));
}

void entry_editor::build_new_entry(const tab &t, bool reset)
{
	const auto &b = ui_->global<Browser>();
	const auto kind = static_cast<entry_template>(std::clamp(b.get_new_template(), 0, 3));
	const auto classes = kind == entry_template::custom ? new_classes_ : template_classes(kind);
	allowed_attributes allowed;
	if (t.schema && !t.schema->empty()) {
		allowed = t.schema->allowed(classes);
	} else if (kind == entry_template::person) {
		allowed.must = { "cn", "sn" };
	} else if (kind == entry_template::group) {
		allowed.must = { "cn", "member" };
	} else if (kind == entry_template::unit) {
		allowed.must = { "ou" };
	}
	const auto canonical = [&t](std::string_view n) { return t.schema ? t.schema->canonical(n) : std::string(n); };

	new_rdn_choices_ = kind == entry_template::custom ? allowed.must : template_rdn_choices(kind);
	if (new_rdn_choices_.empty()) {
		new_rdn_choices_ = { "cn" };
	}
	const int rdn_index = std::clamp(b.get_new_rdn(), 0, static_cast<int>(new_rdn_choices_.size()) - 1);
	const std::string rdn = new_rdn_choices_[static_cast<std::size_t>(rdn_index)];

	if (reset) {
		std::vector<new_field> fields;
		const auto keep = [this](std::string_view name) {
			const auto old =
			  std::ranges::find_if(new_fields_, [&](const new_field &f) { return iequals(f.name, name); });
			return old == new_fields_.end() ? std::string() : old->value;
		};
		const auto add = [&](const std::string &name, bool required) {
			if (std::ranges::none_of(fields, [&](const new_field &f) { return iequals(f.name, name); })) {
				fields.push_back({ .name = canonical(name), .value = keep(name), .required = required });
			}
		};
		add(rdn, true);
		for (const auto &m : allowed.must) {
			add(m, true);
		}
		for (const auto &s : template_suggested(kind)) {
			if (!iequals(s, rdn)) {
				add(s, false);
			}
		}
		for (const auto &f : new_fields_) {
			add(f.name, false);
		}
		new_fields_ = std::move(fields);
		std::vector<NewField> rows;
		for (const auto &f : new_fields_) {
			rows.push_back({ .hint = slint::SharedString(t.schema ? t.schema->syntax_hint(f.name) : std::string()),
			  .name = slint::SharedString(f.name),
			  .required = f.required,
			  .value = slint::SharedString(f.value) });
		}
		b.set_new_fields(std::make_shared<slint::VectorModel<NewField>>(std::move(rows)));

		std::vector<Choice> choices;
		for (const auto &c : new_rdn_choices_) {
			choices.push_back({ .checked = false, .detail = {}, .name = slint::SharedString(c) });
		}
		b.set_new_rdn_choices(std::make_shared<slint::VectorModel<Choice>>(std::move(choices)));
		b.set_new_rdn(rdn_index);

		std::vector<Choice> optional;
		const std::string wanted = to_string(b.get_optional_filter());
		for (const auto &m : allowed.may) {
			if (optional.size() >= max_optional_chips) {
				break;
			}
			if ((wanted.empty() || contains_ci(m, wanted))
				&& std::ranges::none_of(new_fields_, [&m](const new_field &f) { return iequals(f.name, m); })
				&& !iequals(m, "userpassword")) {
				optional.push_back({ .checked = false, .detail = {}, .name = slint::SharedString(m) });
			}
		}
		b.set_new_optional(std::make_shared<slint::VectorModel<Choice>>(std::move(optional)));

		const std::string filter = to_string(b.get_picker_filter());
		const auto class_list = [&](ldap::object_class_kind k) {
			std::vector<Choice> out;
			for (const auto &c : app_.rights().new_entry_classes(t, dialog_dn_, k)) {
				const bool chosen = std::ranges::find(new_classes_, c) != new_classes_.end();
				if (chosen || filter.empty() || k != ldap::object_class_kind::structural || contains_ci(c, filter)) {
					out.push_back({ .checked = chosen, .detail = {}, .name = slint::SharedString(c) });
				}
			}
			return std::make_shared<slint::VectorModel<Choice>>(std::move(out));
		};
		b.set_new_structural(class_list(ldap::object_class_kind::structural));
		b.set_new_auxiliary(class_list(ldap::object_class_kind::auxiliary));
	}
	const auto value =
	  std::ranges::find_if(new_fields_, [&rdn](const new_field &f) { return iequals(f.name, rdn); });
	b.set_new_dn(
	  slint::SharedString(child_dn(rdn, value == new_fields_.end() ? std::string() : value->value, dialog_dn_)));
	app_.rights().check_new_entry(t, classes);
}

void entry_editor::create_entry(const std::shared_ptr<tab> &t)
{
	const auto &b = ui_->global<Browser>();
	if (b.get_dialog_busy()) {
		return;
	}
	const std::string dn = to_string(b.get_new_dn());
	std::string missing;
	for (const auto &f : new_fields_) {
		if (f.required && f.value.empty()) {
			missing += missing.empty() ? f.name : ", " + f.name;
		}
	}
	if (dn.empty() || !missing.empty()) {
		b.set_dialog_error(
		  slint::SharedString(missing.empty() ? std::string("Fill in the naming attribute")
											  : std::format("Fill in the required attributes: {}", missing)));
		return;
	}
	const auto kind = static_cast<entry_template>(std::clamp(b.get_new_template(), 0, 3));
	auto classes = kind == entry_template::custom ? new_classes_ : template_classes(kind);
	if (classes.empty()) {
		b.set_dialog_error("Choose a structural object class");
		return;
	}
	std::vector<edit_attribute> fields;
	for (const auto &f : new_fields_) {
		fields.push_back({ .name = f.name, .values = { f.value } });
	}
	b.set_dialog_busy(true);
	b.set_dialog_error("");
	run(
	  t,
	  [dn, attributes = add_attributes(classes, fields)](
		std::unique_ptr<session> &s) { return s->add(dn, attributes); },
	  [this, dn, parent = dialog_dn_, ticket = dialog_ticket_](const std::shared_ptr<tab> &t, ldap::result<void> done) {
		  if (!done) {
			  operation_failed(ticket, *t, std::format("{} was not created", rdn_label(dn)), done.error());
			  return;
		  }
		  if (still_open(ticket)) {
			  close_dialog();
		  }
		  set_status(*t, std::format("Created {}", rdn_label(dn)));
		  refresh_and_reveal(t, parent, dn);
	  });
}

void entry_editor::rename_entry(const std::shared_ptr<tab> &t, bool move)
{
	const auto &b = ui_->global<Browser>();
	if (b.get_dialog_busy()) {
		return;
	}
	const std::string dn = dialog_dn_;
	auto parsed = ldap::dn::parse(dn);
	if (!parsed || parsed->empty()) {
		b.set_dialog_error("The entry has no name to change");
		return;
	}
	const std::string rdn = move ? std::string(parsed->rdns().front().to_string()) : to_string(b.get_rename_rdn());
	const std::string superior = move ? to_string(b.get_move_superior()) : std::string();
	const bool delete_old = move || b.get_rename_delete_old();
	b.set_dialog_busy(true);
	b.set_dialog_error("");
	run(
	  t,
	  [dn, rdn, superior, delete_old](std::unique_ptr<session> &s) { return s->rename(dn, rdn, delete_old, superior); },
	  [this, dn, superior, move, ticket = dialog_ticket_](
		const std::shared_ptr<tab> &t, ldap::result<std::string> moved) {
		  if (!moved) {
			  operation_failed(
				ticket, *t, std::format("{} was not {}", rdn_label(dn), move ? "moved" : "renamed"), moved.error());
			  return;
		  }
		  if (still_open(ticket)) {
			  close_dialog();
		  }
		  set_status(*t, std::format("Now {}", *moved));
		  const std::string old_parent = parent_text(dn);
		  if (!superior.empty() && t->tree.reload(old_parent)) {
			  app_.load_children(t, old_parent);
		  }
		  refresh_and_reveal(t, superior.empty() ? old_parent : superior, *moved);
		  if (holds_entry(*t) && dn_within(t->selected, dn)) {
			  renamed_ = { .on = t, .from = dn, .to = *moved };
		  }
	  });
}

void entry_editor::delete_entry()
{
	const auto &b = ui_->global<Browser>();
	const auto t = delete_tab_.lock();
	if (!t) {
		close_dialog();
		return;
	}
	if (delete_list_.empty()) {
		return;
	}
	b.set_dialog_busy(true);
	b.set_dialog_stopping(false);
	b.set_delete_done(0);
	const auto operation = app_.start_operation();
	const int op = operation.second;
	const std::stop_token stop = operation.first;
	run(
	  t,
	  [this, list = delete_list_, stop](std::unique_ptr<session> &s) -> task<delete_report> {
		  const std::function<void(std::size_t)> progress = [this](std::size_t n) {
			  slint::invoke_from_event_loop([this, n] { ui_->global<Browser>().set_delete_done(static_cast<int>(n)); });
		  };
		  co_return co_await s->remove(list, progress, stop);
	  },
	  [this, dn = dialog_dn_, op, ticket = dialog_ticket_](const std::shared_ptr<tab> &t, delete_report report) {
		  const auto &b = ui_->global<Browser>();
		  const std::string parent = parent_text(dn);
		  if (report.deleted > 0 && t->tree.reload(parent)) {
			  app_.load_children(t, parent);
		  }
		  std::string stopped;
		  if (report.stopped) {
			  stopped = std::format("Cancelled after deleting {} of {}", report.deleted, report.total);
		  } else if (report.failure) {
			  stopped = std::format("Stopped after deleting {} of {}: {} (at {})",
				report.deleted,
				report.total,
				explain(*report.failure).summary,
				report.failed_dn);
		  }
		  if (op != app_.operation() || !still_open(ticket)) {
			  // Another dialog's operation since: the status line alone.
			  set_status(*t,
				stopped.empty() ? std::format("Deleted {} entries", report.deleted) : stopped,
				!stopped.empty() && !report.stopped);
			  return;
		  }
		  b.set_dialog_busy(false);
		  b.set_dialog_stopping(false);
		  if (!stopped.empty()) {
			  b.set_delete_result(slint::SharedString(stopped));
			  if (report.stopped) {
				  set_status(*t, stopped);
			  }
			  return;
		  }
		  close_dialog();
		  set_status(*t,
			report.total == 1 ? std::format("Deleted {}", rdn_label(dn))
							  : std::format("Deleted {} entries", report.total));
		  if (same_dn(t->selected, dn) || t->selected.ends_with("," + dn)) {
			  select(t, parent);
		  }
	  });
}

void entry_editor::set_password(const std::shared_ptr<tab> &t)
{
	const auto &b = ui_->global<Browser>();
	if (b.get_dialog_busy()) {
		return;
	}
	const bool generate = b.get_generate_password();
	std::string password = generate ? std::string() : to_string(b.get_new_password());
	if (!generate && (password.empty() || password != to_string(b.get_confirm_password()))) {
		b.set_dialog_error("Type the same password twice");
		return;
	}
	b.set_dialog_busy(true);
	b.set_dialog_error("");
	b.set_new_password("");
	b.set_confirm_password("");
	run(
	  t,
	  [dn = dialog_dn_, password = std::move(password)](
		std::unique_ptr<session> &s) mutable { return s->set_password(dn, std::move(password)); },
	  [this, dn = dialog_dn_, ticket = dialog_ticket_](
		const std::shared_ptr<tab> &t, ldap::result<std::optional<std::string>> done) {
		  if (!done) {
			  operation_failed(
				ticket, *t, std::format("The password of {} was not changed", rdn_label(dn)), done.error());
			  return;
		  }
		  if (!still_open(ticket)) {
			  if (*done) {
				  set_status(*t,
					std::format("{} has a new generated password, which was not shown: set it again", rdn_label(dn)),
					true);
			  } else {
				  set_status(*t, std::format("Password of {} changed", rdn_label(dn)));
			  }
			  return;
		  }
		  ui_->global<Browser>().set_dialog_busy(false);
		  set_status(*t, "Password changed");
		  if (*done) {
			  ui_->global<Browser>().set_generated_password(slint::SharedString(**done));
			  return;
		  }
		  close_dialog();
		  show_renamed();
	  });
}

void entry_editor::preview_file()
{
	const auto &b = ui_->global<Browser>();
	const std::filesystem::path path(detail::expand_home(to_string(b.get_file_path())));
	std::error_code ec;
	const auto size = std::filesystem::file_size(path, ec);
	if (ec) {
		b.set_file_info("No such file");
		b.set_file_has_preview(false);
		return;
	}
	const auto media = sniff_media_type(read_head(path, 16));
	b.set_file_info(slint::SharedString(
	  size > max_file_size ? std::string("Too large (16 MB at most)")
						   : std::format("{} · {} bytes", media.empty() ? std::string_view("file") : media, size)));
	const auto image =
	  media.starts_with("image/") ? slint::Image::load_from_path(slint::SharedString(path.string())) : slint::Image{};
	b.set_file_preview(image);
	b.set_file_has_preview(image.size().width > 0);
}

void entry_editor::use_file(const std::shared_ptr<tab> &t)
{
	const auto &b = ui_->global<Browser>();
	const auto bytes = read_file(detail::expand_home(to_string(b.get_file_path())), max_file_size);
	if (!bytes) {
		b.set_dialog_error("Cannot read that file (16 MB at most)");
		return;
	}
	if (!t->edit) {
		return;
	}
	const bool present = std::ranges::any_of(
	  t->edit->attributes(), [this](const edit_attribute &x) { return iequals(x.name, file_attribute_); });
	const std::string error = present && file_index_ >= 0
								? t->edit->set_value(file_attribute_, static_cast<std::size_t>(file_index_), *bytes)
								: t->edit->add_value(file_attribute_, *bytes);
	if (!error.empty()) {
		b.set_dialog_error(slint::SharedString(error));
		return;
	}
	close_dialog();
	push_attributes(*t);
	push(*t);
}

auto entry_editor::holds_entry(const tab &t) const -> bool
{
	return unsaved(t)
		   || (active().get() == &t && !std::string_view(ui_->global<Browser>().get_dialog()).empty());
}

void entry_editor::refresh_and_reveal(const std::shared_ptr<tab> &t, const std::string &parent, const std::string &dn)
{
	if (!holds_entry(*t)) {
		renamed_.reset();
	}
	t->reveal_target = dn;
	if (t->tree.reload(parent)) {
		app_.load_children(t, parent);
		return;
	}
	app_.continue_reveal(t);
}

}// namespace browser
