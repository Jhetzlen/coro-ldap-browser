// The Deleted page: Active Directory's deleted objects, listed from
// CN=Deleted Objects, and their restore (an undelete to the last known
// parent or another one, then the memberships the live feed saw lost).
#include "app_recycle.hpp"
#include "app_edit.hpp"
#include "app_io.hpp"
#include "app_live.hpp"
#include "text.hpp"
#include "time_format.hpp"
#include "values.hpp"

#include <algorithm>
#include <chrono>
#include <format>
#include <utility>

namespace browser {

namespace {

	using detail::to_string;

	auto deleted_row(const deleted_object &o, std::chrono::sys_seconds now) -> DeletedRow
	{
		DeletedRow r;
		r.dn = slint::SharedString(o.dn);
		r.name = slint::SharedString(o.name);
		r.object_class = slint::SharedString(o.object_class);
		r.kind = static_cast<int>(o.kind);
		r.parent = slint::SharedString(o.last_known_parent);
		r.parent_gone = is_deleted_dn(o.last_known_parent);
		if (o.deleted_at) {
			r.deleted = slint::SharedString(system_dates().date_time(*o.deleted_at));
			r.age = slint::SharedString(relative_time(*o.deleted_at, now));
		}
		return r;
	}

	auto feature_text(const std::optional<bool> &on) -> slint::SharedString
	{
		return !on ? slint::SharedString() : *on ? slint::SharedString("on") : slint::SharedString("off");
	}

	auto find_object(const recycle_view &v, const std::string &dn) -> const deleted_object *
	{
		const auto it = std::ranges::find(v.items, dn, &deleted_object::dn);
		return it == v.items.end() ? nullptr : &*it;
	}

}// namespace

void recycle_page::connect_callbacks()
{
	const auto &r = ui_->global<RecycleBin>();
	r.on_opened(with_active([this](const auto &t) {
		if (!t->recycle.loaded && !t->recycle.loading && domain_controller(t->server_type)) {
			load(t);
		}
		push(*t);
	}));
	r.on_refresh(with_active([this](const auto &t) { load(t); }));
	r.on_filter_changed(with_active([this](const auto &t) {
		t->recycle.filter = to_string(ui_->global<RecycleBin>().get_filter());
		push(*t);
	}));
	r.on_select(with_active([this](const auto &t, const slint::SharedString &dn) {
		t->recycle.selected = to_string(dn);
		push(*t);
	}));
	r.on_restore_requested(
	  with_active([this](const auto &t, const slint::SharedString &dn) { open_restore(t, to_string(dn)); }));
	r.on_restore_parent_edited(with_active([this](const auto &t, const slint::SharedString &parent) {
		t->recycle.restore_parent = to_string(parent);
		push_restore(*t);
	}));
	r.on_restore(with_active([this](const auto &t) { restore(t); }));
}

void recycle_page::push(const tab &t)
{
	if (active().get() != &t) {
		return;
	}
	const auto &v = t.recycle;
	const auto now = std::chrono::floor<std::chrono::seconds>(std::chrono::system_clock::now());
	std::vector<DeletedRow> rows;
	for (const auto *o : filter_deleted(v.items, v.filter)) {
		rows.push_back(deleted_row(*o, now));
	}
	std::string containers;
	for (const auto &c : v.containers) {
		containers += (containers.empty() ? "" : ", ") + c;
	}
	const auto &r = ui_->global<RecycleBin>();
	r.set_available(domain_controller(t.server_type));
	r.set_loading(v.loading);
	r.set_loaded(v.loaded);
	r.set_error(slint::SharedString(v.error));
	r.set_note(slint::SharedString(v.note));
	r.set_feature(feature_text(v.recycle_bin));
	r.set_containers(slint::SharedString(containers));
	r.set_rows(std::make_shared<slint::VectorModel<DeletedRow>>(std::move(rows)));
	r.set_total(static_cast<int>(v.items.size()));
	r.set_filter(slint::SharedString(v.filter));
	r.set_selected(slint::SharedString(v.selected));
}

void recycle_page::load(const std::shared_ptr<tab> &t)
{
	auto &v = t->recycle;
	if (!domain_controller(t->server_type)) {
		push(*t);
		return;
	}
	const int generation = ++v.generation;
	v.loading = true;
	v.error.clear();
	v.error_details.clear();
	push(*t);
	run(
	  t,
	  [](std::unique_ptr<session> &s) { return s->deleted_objects(); },
	  [this, generation](const std::shared_ptr<tab> &t, ldap::result<deleted_listing> listing) {
		  auto &v = t->recycle;
		  if (generation != v.generation) {
			  return;// listed again since
		  }
		  v.loading = false;
		  if (!listing) {
			  const auto why = explain(listing.error(), true);
			  v.error = std::format("The deleted objects could not be listed: {}", why.summary);
			  v.error_details = why.details;
			  push(*t);
			  return;
		  }
		  v.loaded = true;
		  v.items = std::move(listing->items);
		  v.recycle_bin = listing->recycle_bin;
		  v.containers = std::move(listing->containers);
		  v.note = std::move(listing->note);
		  if (!find_object(v, v.selected)) {
			  v.selected.clear();
		  }
		  push(*t);
	  },
	  { .read = true });
}

void recycle_page::open_restore(const std::shared_ptr<tab> &t, const std::string &dn)
{
	auto &v = t->recycle;
	const auto *o = find_object(v, dn);
	if (!o) {
		return;
	}
	v.selected = dn;
	v.restoring = *o;
	v.restore_parent = o->last_known_parent;
	// The memberships it lost, when the live feed saw the delete.
	app_.live().restore_groups().clear();
	std::vector<Choice> groups;
	if (const auto original = restore_dn(*o, o->last_known_parent)) {
		if (const auto *deletion = find_deletion(t->live.events, *original)) {
			for (auto &m : lost_memberships(t->live.events, *deletion)) {
				groups.push_back({ .checked = true,
				  .detail = slint::SharedString(std::format("{}: {}", m.attribute, m.value)),
				  .name = slint::SharedString(m.group) });
				app_.live().restore_groups().emplace_back(std::move(m), true);
			}
		}
	}
	const auto &b = ui_->global<Browser>();
	b.set_restore_groups(std::make_shared<slint::VectorModel<Choice>>(std::move(groups)));
	b.set_target_dn(slint::SharedString(dn));
	b.set_target_label(slint::SharedString(o->name));
	b.set_dialog_error("");
	b.set_dialog_busy(false);
	push(*t);
	push_restore(*t);
	b.set_dialog("recycle-restore");
}

void recycle_page::push_restore(const tab &t)
{
	if (active().get() != &t || !t.recycle.restoring) {
		return;
	}
	const auto &v = t.recycle;
	const auto &o = *v.restoring;
	const auto &r = ui_->global<RecycleBin>();
	r.set_restore_name(slint::SharedString(o.name));
	r.set_restore_original(slint::SharedString(o.last_known_parent));
	r.set_restore_original_gone(is_deleted_dn(o.last_known_parent));
	r.set_restore_parent(slint::SharedString(v.restore_parent));
	const auto target = restore_dn(o, v.restore_parent);
	r.set_restore_dn(slint::SharedString(target && !is_deleted_dn(*target) ? *target : std::string()));
}

void recycle_page::restore(const std::shared_ptr<tab> &t)
{
	auto &v = t->recycle;
	if (!v.restoring || ui_->global<Browser>().get_dialog_busy()) {
		return;
	}
	const deleted_object o = *v.restoring;
	const std::string parent = v.restore_parent;
	const auto &b = ui_->global<Browser>();
	const auto target = restore_dn(o, parent);
	if (!target || is_deleted_dn(*target)) {
		b.set_dialog_error(slint::SharedString(
		  target ? std::string("Choose a parent that is not deleted") : explain(target.error(), true).summary));
		return;
	}
	// Restored elsewhere: the memberships name it by its new DN.
	const auto original = restore_dn(o, o.last_known_parent);
	std::vector<lost_membership> groups;
	for (const auto &[m, chosen] : app_.live().restore_groups()) {
		if (chosen) {
			groups.push_back(m);
			if (original && !same_dn(*original, *target) && !text::iequals(m.attribute, "memberUid")
				&& same_dn(m.value, *original)) {
				groups.back().value = *target;
			}
		}
	}
	b.set_dialog_busy(true);
	b.set_dialog_error("");
	struct restored
	{
		ldap::result<void> undeleted{};
		regroup_report regroup{};
	};
	run(
	  t,
	  [deleted = o.dn, dn = *target, groups = std::move(groups)](std::unique_ptr<session> &s) -> task<restored> {
		  restored out;
		  out.undeleted = co_await s->undelete(deleted, dn);
		  if (out.undeleted && !groups.empty()) {
			  out.regroup = co_await s->readd_memberships(groups);
		  }
		  co_return out;
	  },
	  [this, deleted = o.dn, name = o.name, dn = *target, parent, ticket = app_.editor().dialog_ticket()](
		const std::shared_ptr<tab> &t, restored r) {
		  if (!r.undeleted) {
			  app_.editor().operation_failed(ticket, *t, std::format("{} was not restored", name), r.undeleted.error());
			  return;
		  }
		  const bool open = app_.editor().still_open(ticket);
		  auto &v = t->recycle;
		  std::erase_if(v.items, [&deleted](const deleted_object &x) { return x.dn == deleted; });
		  if (v.selected == deleted) {
			  v.selected.clear();
		  }
		  if (v.restoring && v.restoring->dn == deleted) {
			  v.restoring.reset();
		  }
		  push(*t);
		  const auto &b = ui_->global<Browser>();
		  const std::string done =
			r.regroup.added > 0
			  ? std::format("Restored {} to {} and re-added it to {} groups", name, parent, r.regroup.added)
			  : std::format("Restored {} to {}", name, parent);
		  if (!r.regroup.failures.empty()) {
			  std::string text = std::format("Restored, but not re-added to {} group(s):", r.regroup.failures.size());
			  for (const auto &f : r.regroup.failures) {
				  text += "\n" + f;
			  }
			  if (open) {
				  b.set_dialog_busy(false);
				  b.set_dialog_error(slint::SharedString(text));
			  } else {
				  set_status(*t, std::format("{}: {}", name, text), true);
			  }
		  } else if (open) {
			  app_.editor().close_dialog();
		  }
		  b.set_toast(slint::SharedString(std::format("Restored {}", name)));
		  set_status(*t, done);
		  if (unsaved(*t)) {
			  app_.ldif().refresh_after(t, { dn });// the entry being edited stays shown
		  } else {
			  app_.editor().refresh_and_reveal(t, parent, dn);
		  }
	  });
}

}// namespace browser
