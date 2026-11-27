// The bound identity's effective rights on the entry shown: the header's
// "Your rights" indicator, the attributes edit mode locks, the classes the
// new-entry dialog offers and the refusals of Delete / Rename / Move.
#include "app_detail.hpp"
#include "rights.hpp"

#include <algorithm>
#include <utility>

namespace browser {

namespace {

	using detail::to_string;

	auto lower(std::string_view s) -> std::string
	{
		std::string out(s);
		std::ranges::transform(out, out.begin(), [](char c) { return c >= 'A' && c <= 'Z' ? static_cast<char>(c + ('a' - 'A')) : c; });
		return out;
	}

	auto joined(const std::vector<std::string> &names) -> std::string
	{
		std::string out;
		for (const auto &n : names) {
			out += out.empty() ? n : ", " + n;
		}
		return out;
	}

	constexpr std::string_view rights_note = "Your rights don't allow";

}// namespace

void app::load_rights(const std::shared_ptr<tab> &t)
{
	t->rights.reset();
	attach_rights(*t);
	push_rights(*t);
	if (!t->has_current || t->selected.empty()) {
		return;
	}
	run(
	  t,
	  [dn = t->selected, attributes = rights_request_attributes(t->current.user, t->schema.get())](
		std::unique_ptr<session> &s) { return s->read_rights(dn, attributes); },
	  [this, dn = t->selected](const std::shared_ptr<tab> &t, ldap::result<entry_rights> read) {
		  if (dn != t->selected) {
			  return;
		  }
		  // Not allowed to read them, say: unknown, as on a server that does not tell.
		  auto rights = read ? std::move(*read) : entry_rights{};
		  rights.dn = dn;
		  t->rights = std::make_shared<const entry_rights>(std::move(rights));
		  attach_rights(*t);
		  push_rights(*t);
		  if (t->editing && t->edit && shown(*t)) {
			  push_attributes(*t);
			  push_addable(*t);
		  }
	  });
}

void app::attach_rights(tab &t)
{
	if (t.edit) {
		t.edit->set_rights(t.rights);
	}
}

void app::push_rights(const tab &t)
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

auto app::rights_refusal(const tab &t, const std::string &dn, std::string_view action) -> std::string
{
	if (!t.rights || !same_dn(t.rights->dn, dn)) {
		return {};
	}
	return refusal(*t.rights, action);
}

auto app::new_entry_classes(const tab &t, const std::string &parent, ldap::object_class_kind kind)
  -> std::vector<std::string>
{
	auto names = t.schema ? t.schema->classes_of(kind) : std::vector<std::string>{};
	if (kind != ldap::object_class_kind::structural || !t.rights || !t.rights->child_classes_known
		|| !same_dn(t.rights->dn, parent)) {
		return names;
	}
	const auto creatable = creatable_classes(*t.rights, t.schema.get());
	if (names.empty()) {
		return creatable;// no schema (Active Directory's is not read): the server's list
	}
	std::erase_if(names, [&creatable](const std::string &n) {
		return std::ranges::none_of(creatable, [&n](const std::string &c) { return lower(c) == lower(n); });
	});
	return names;
}

void app::check_new_entry_rights(const tab &t, const std::vector<std::string> &classes)
{
	const auto &b = ui_->global<Browser>();
	std::string why;
	if (t.rights && same_dn(t.rights->dn, dialog_dn_)) {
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

// ---- the --screenshot scene: a delegated helpdesk identity on the AD user

void app::show_rights_demo(std::string_view tip)
{
	const auto t = active();
	if (!t || !t->has_current) {
		return;
	}
	ldap::entry e;
	e.dn = t->selected;
	e.attributes.emplace_back(ldap::attribute_description::unchecked("allowedAttributesEffective"),
	  std::initializer_list<std::string_view>{ "displayName",
		"title",
		"mail",
		"description",
		"telephoneNumber",
		"mobile",
		"department",
		"physicalDeliveryOfficeName",
		"info",
		"givenName",
		"lockoutTime" });
	e.attributes.emplace_back(
	  ldap::attribute_description::unchecked("sDRightsEffective"), std::initializer_list<std::string_view>{ "0" });
	auto rights = ad_rights(e);
	rights.dn = t->selected;
	t->rights = std::make_shared<const entry_rights>(std::move(rights));
	attach_rights(*t);
	push_rights(*t);
	push_attributes(*t);
	ui_->global<Rights>().set_tip_attribute(slint::SharedString(tip));
}

}// namespace browser
