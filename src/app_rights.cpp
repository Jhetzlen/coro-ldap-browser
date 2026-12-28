// The bound identity's effective rights on the entry shown: the header's
// "Your rights" indicator, the attributes edit mode locks, the classes the
// new-entry dialog offers and the refusals of Delete / Rename / Move.
#include "app_rights.hpp"
#include "app_edit.hpp"
#include "rights.hpp"
#include "text.hpp"

#include <algorithm>
#include <utility>

namespace browser {

namespace {

	using detail::to_string;

	using text::iequals;
	using text::joined;

	constexpr std::string_view rights_note = "Your rights don't allow";

}// namespace

void rights_panel::load(const std::shared_ptr<tab> &t)
{
	t->rights.reset();
	attach(*t);
	push(*t);
	if (!t->has_current || t->selected.empty()) {
		return;
	}
	run(
	  t,
	  [dn = t->selected, attributes = rights_request_attributes(t->current.user, t->schema.get())](
		std::unique_ptr<session> &s) { return s->read_rights(dn, attributes); },
	  [this, dn = t->selected](
		const std::shared_ptr<tab> &t, ldap::result<entry_rights> read) { show(t, dn, std::move(read)); },
	  { .read = true, .stop = t->entry_stop.get_token() });
}

void rights_panel::show(const std::shared_ptr<tab> &t, const std::string &dn, ldap::result<entry_rights> read)
{
	if (dn != t->selected) {
		return;
	}
	// Not allowed to read them, say: unknown, as on a server that does not tell.
	auto rights = read ? std::move(*read) : entry_rights{};
	rights.dn = dn;
	t->rights = std::make_shared<const entry_rights>(std::move(rights));
	attach(*t);
	push(*t);
	if (t->editing && t->edit && shown(*t)) {
		app_.editor().push_attributes(*t);
		app_.editor().push_addable(*t);
	}
}

void rights_panel::attach(tab &t)
{
	if (t.edit) {
		t.edit->set_rights(t.rights);
	}
}

void rights_panel::push(const tab &t)
{
	if (active().get() != &t) {
		return;
	}
	const auto &g = ui_->global<Rights>();
	g.set_shown(t.has_current && !t.selected.empty() && t.rights != nullptr);
	const entry_rights unknown{};
	const auto &r = t.rights ? *t.rights : unknown;
	allowed_attributes allowed;
	if (t.schema && !t.schema->empty() && t.has_current) {
		std::vector<std::string> classes;
		if (const auto *oc = t.current.user.find("objectClass")) {
			classes.assign(oc->begin(), oc->end());
		}
		allowed = t.schema->allowed(classes);
	}
	const auto s = summarize(r, allowed, t.schema.get());
	g.set_tone(s.tone);
	g.set_label(slint::SharedString(s.label));
	g.set_source(slint::SharedString(s.source));
	g.set_writable_count(static_cast<int>(s.writable.size()));
	g.set_writable(slint::SharedString(joined(s.writable)));
	g.set_child_classes_known(r.child_classes_known);
	g.set_child_classes(slint::SharedString(joined(s.child_classes)));
	std::vector<RightsAction> actions;
	for (const auto &[text, state] : s.actions) {
		actions.push_back({ .text = slint::SharedString(text), .state = static_cast<int>(state) });
	}
	g.set_actions(std::make_shared<slint::VectorModel<RightsAction>>(std::move(actions)));
	g.set_delete_refused(slint::SharedString(refusal(r, "delete")));
	g.set_rename_refused(slint::SharedString(refusal(r, "rename")));
}

auto rights_panel::why_refused(const tab &t, const std::string &dn, std::string_view action) -> std::string
{
	if (!t.rights || !same_dn(t.rights->dn, dn)) {
		return {};
	}
	return refusal(*t.rights, action);
}

auto rights_panel::new_entry_classes(const tab &t, const std::string &parent, ldap::object_class_kind kind)
  -> std::vector<std::string>
{
	auto names = t.schema ? t.schema->classes_of(kind) : std::vector<std::string>{};
	if (kind != ldap::object_class_kind::structural || !t.rights || !t.rights->child_classes_known
		|| !same_dn(t.rights->dn, parent)) {
		return names;
	}
	auto creatable = creatable_classes(*t.rights, t.schema.get());
	if (names.empty()) {
		return creatable;// no schema read: the server's list
	}
	std::erase_if(names, [&creatable](const std::string &n) {
		return std::ranges::none_of(creatable, [&n](const std::string &c) { return iequals(c, n); });
	});
	return names;
}

void rights_panel::check_new_entry(const tab &t, const std::vector<std::string> &classes)
{
	const auto &b = ui_->global<Browser>();
	std::string why;
	if (t.rights && same_dn(t.rights->dn, app_.editor().dialog_dn())) {
		why = refusal(*t.rights, "create");
		if (why.empty() && !classes.empty() && may_create(*t.rights, classes) == allowance::refused) {
			why = std::string(rights_note) + " creating entries of this class here";
		}
	}
	if (!why.empty()) {
		b.set_dialog_error(slint::SharedString(why));
	} else if (to_string(b.get_dialog_error()).starts_with(rights_note)) {
		b.set_dialog_error("");
	}
}

}// namespace browser
