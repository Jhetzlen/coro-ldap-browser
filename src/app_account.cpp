// The accounts half of app (Active Directory, AD LDS, OpenLDAP's ppolicy): the entry's account state in
// the header, edit mode's account actions and the password dialog.
#include "app_account.hpp"
#include "app_connect.hpp"
#include "app_edit.hpp"
#include "app_nav.hpp"
#include "values.hpp"

#include <format>
#include <utility>

namespace browser {

namespace {

	using detail::to_string;

	auto chip_icon(std::string_view text) -> int
	{
		if (text.starts_with("Locked")) {
			return 2;
		}
		return text.find("assword") != std::string_view::npos ? 3 : 1;
	}

	// What the password dialog's request did.
	struct password_outcome
	{
		ldap::result<void> password{};
		std::optional<ldap::result<void>> must_change{};// the follow-up modify, when asked
	};

	auto classes_of(const ldap::entry &e) -> std::vector<std::string>
	{
		const auto *v = e.find("objectClass");
		return v == nullptr ? std::vector<std::string>{} : std::vector<std::string>(v->begin(), v->end());
	}

	// The entry looks like an AD account: worth asking the server (AD LDS users have no userAccountControl).
	auto may_be_account(const entry_data &entry) -> bool
	{
		const auto &user = entry.user;
		return entry.has_password || has_ppolicy_account(user, entry.operational) || user.find("userAccountControl") != nullptr || user.find("sAMAccountName") != nullptr
			   || is_account_class(classes_of(user));
	}

	auto state_of(const account_read &read, account_kind kind, const ldap::entry &operational) -> account_state
	{
		const auto now = std::chrono::system_clock::now();
		switch (kind) {
		case account_kind::ad_lds:
			return lds_account_state_of(read.attributes, operational, now);
		case account_kind::ppolicy:
			// Only what was just read: the entry's own copy may be older than an unlock.
			return ppolicy_account_state(read.attributes, {}, read.password ? &*read.password : nullptr, now);
		case account_kind::active_directory:
			break;
		}
		return account_state_of(read.attributes, operational, read.policy, now);
	}

	auto kind_of_accounts(server_kind server) -> account_kind
	{
		return server == server_kind::ad_lds ? account_kind::ad_lds
			   : ad_family(server)			 ? account_kind::active_directory
											 : account_kind::ppolicy;
	}

}// namespace

void account_panel::connect_callbacks()
{
	const auto &a = ui_->global<Account>();
	const auto with_account = [this](auto f) {
		return with_active(
		  std::move(f), [](const tab &t) { return t.account && t.account->state.applies && !t.account_busy; });
	};
	a.on_unlock(with_account([this](const auto &t) { run_change(t, account_action::unlock, unlock_change(t->account->state.kind)); }));
	a.on_set_disabled(with_account([this](const auto &t, bool disabled) {
		run_change(t,
		  disabled ? account_action::disable : account_action::enable,
		  set_disabled_change(t->account->state, disabled));
	}));
	a.on_set_must_change(with_account([this](const auto &t, bool must) {
		run_change(t, account_action::must_change, must_change_change(must, t->account->state.kind));
	}));
	a.on_regenerate([this] { ui_->global<Account>().set_generated(slint::SharedString(generate_password())); });
	a.on_submit_password([this] {
		if (auto t = active()) {
			submit_password(t);
		}
	});
	a.on_update_saved([this] {
		if (auto t = active()) {
			update_saved_password(t);
		}
	});
}

void account_panel::load(const std::shared_ptr<tab> &t)
{
	if (!t->has_current || t->selected.empty() || !may_be_account(t->current)) {
		t->account.reset();
		push(*t);
		return;
	}
	run(
	  t,
	  [dn = t->selected](std::unique_ptr<session> &s) -> task<ldap::result<std::optional<account_read>>> {
		  if (!s->accounts()) {
			  co_return std::optional<account_read>{};
		  }
		  auto read = co_await s->read_account(dn);
		  if (!read) {
			  co_return std::unexpected(std::move(read.error()));
		  }
		  co_return std::optional<account_read>(std::move(*read));
	  },
	  [this, dn = t->selected](const std::shared_ptr<tab> &t, ldap::result<std::optional<account_read>> read) {
		  show(t, dn, std::move(read));
	  },
	  { .read = true, .stop = t->entry_stop.get_token() });
}

void account_panel::show(const std::shared_ptr<tab> &t,
  const std::string &dn,
  ldap::result<std::optional<account_read>> read)
{
	if (dn != t->selected) {
		return;
	}
	t->account.reset();
	if (read && *read && t->has_current && may_be_account(t->current)) {
		if ((*read)->policy_pending) {
			load(t);// the default policy looked for, without holding up the entry
			return;
		}
		auto state = state_of(**read, kind_of_accounts(t->server_type), t->current.operational);
		// The state may be unreadable for some identities: the password dialog alone.
		if (state.applies || is_account_class(classes_of(t->current.user))) {
			t->account = tab::account_view{
				.dn = dn,
				.state = std::move(state),
				.encrypted = (*read)->encrypted,
				.self = bound_to(t->params, dn, (*read)->attributes),
			};
		}
	}
	push(*t);
	app_.editor().push(*t);
}

void account_panel::push(const tab &t)
{
	if (active().get() != &t) {
		return;
	}
	const auto &a = ui_->global<Account>();
	std::vector<AccountChip> chips;
	if (t.account) {
		for (auto &c : account_chips(t.account->state, std::chrono::system_clock::now())) {
			chips.push_back({ .text = slint::SharedString(c.text), .tone = static_cast<int>(c.tone), .icon = chip_icon(c.text) });
		}
	}
	const auto &s = t.account ? t.account->state : account_state{};
	a.set_applies(t.account && t.account->state.applies);
	a.set_chips(std::make_shared<slint::VectorModel<AccountChip>>(std::move(chips)));
	a.set_computer(s.computer);
	a.set_disabled(s.disabled);
	a.set_can_unlock(s.can_unlock && (s.locked || s.kind == account_kind::ppolicy));
	// Without a policy there is nothing to do here, nor to explain.
	a.set_has_actions(!s.policy_missing || s.can_unlock);
	a.set_locks(s.kind == account_kind::ppolicy);
	a.set_locked(s.locked);
	a.set_lock_refused(slint::SharedString(s.lock_refused));
	a.set_can_must_change(s.can_must_change);
	a.set_must_change(s.must_change);
	a.set_busy(t.account_busy);
	a.set_encrypted(t.account && t.account->encrypted);
	a.set_is_self(t.account && t.account->self);
}

void account_panel::refresh(const std::shared_ptr<tab> &t)
{
	// Pending edits stay: only the account state is read again (their
	// apply then meets the changed entry and offers Reload).
	if (unsaved(*t)) {
		load(t);
		return;
	}
	select(t, t->selected);
}

void account_panel::run_change(const std::shared_ptr<tab> &t, account_action action, account_change change)
{
	const auto kind = t->account->state.kind;
	t->account_busy = true;
	push(*t);
	run(
	  t,
	  [dn = t->account->dn, change = std::move(change)](
		std::unique_ptr<session> &s) mutable { return s->account_modify(dn, std::move(change)); },
	  [this, action, kind](const std::shared_ptr<tab> &t, ldap::result<void> done) {
		  t->account_busy = false;
		  if (!done) {
			  push(*t);// the checkbox back as it was
			  const auto why = explain(done.error(), kind != account_kind::ppolicy);
			  set_status(*t, explain_account_error(done.error(), action, kind), true, why.details);
			  if (done.error().code == ldap::errc::assertion_failed || done.error().code == ldap::errc::no_such_attribute) {
				  refresh(t);
			  }
			  return;
		  }
		  static constexpr std::string_view said[] = {
			  "Account unlocked",
			  "Account enabled",
			  "Account disabled",
			  "Password change at next logon updated",
		  };
		  const auto index = static_cast<std::size_t>(action);
		  const std::string text(kind == account_kind::ppolicy && action == account_action::disable ? "Account locked"
								 : index < std::size(said)											 ? said[index]
																									 : "Account updated");
		  set_status(*t, text);
		  ui_->global<Browser>().set_toast(slint::SharedString(text));
		  refresh(t);
	  });
}

void account_panel::open_password(const tab &t)
{
	const auto &a = ui_->global<Account>();
	clear_dialog();
	a.set_mode(t.account && t.account->self ? 1 : 0);
	a.set_is_self(t.account && t.account->self);
	a.set_computer(t.account && t.account->state.computer);
	a.set_encrypted(t.account && t.account->encrypted);
}

void account_panel::clear_dialog()
{
	const auto &a = ui_->global<Account>();
	a.set_current_password("");
	a.set_new_password("");
	a.set_confirm_password("");
	a.set_generate(false);
	a.set_generated("");
	a.set_must_change_next(false);
	a.set_offer_save(false);
	saved_password_.clear();
}

void account_panel::submit_password(const std::shared_ptr<tab> &t)
{
	const auto &a = ui_->global<Account>();
	const auto &b = ui_->global<Browser>();
	if (!t->account || b.get_dialog_busy()) {
		return;
	}
	if (!same_dn(t->account->dn, app_.editor().dialog_dn())) {
		b.set_dialog_error("Another entry is shown now: close this dialog and open it again");
		return;
	}
	if (!t->account->encrypted) {
		b.set_dialog_error(slint::SharedString(unencrypted_password_refusal));
		return;
	}
	const bool change = a.get_mode() == 1;
	const bool generated = !change && a.get_generate();
	std::string password = generated ? to_string(a.get_generated()) : to_string(a.get_new_password());
	if (!generated && password != to_string(a.get_confirm_password())) {
		b.set_dialog_error("Type the same password twice");
		return;
	}
	std::string current = change ? to_string(a.get_current_password()) : std::string();
	if (const auto missing = password_input_error(change ? std::optional<std::string_view>(current) : std::nullopt, password);
		!missing.empty()) {
		b.set_dialog_error(slint::SharedString(missing));
		return;
	}
	const bool must_change = !change && a.get_must_change_next() && !t->account->state.computer;
	// The connection's own password: binds use the new one from now on.
	const bool own = change && t->account->self && needs_password(t->params.auth);
	b.set_dialog_busy(true);
	b.set_dialog_error("");
	run(
	  t,
	  [dn = t->account->dn, change, current = std::move(current), must_change, own, password](
		std::unique_ptr<session> &s) -> task<password_outcome> {
		  password_outcome out;
		  if (change) {
			  out.password = co_await s->change_password(dn, current, password);
		  } else {
			  out.password = co_await s->reset_password(dn, password);
		  }
		  if (out.password && own) {
			  s->use_password(password);
		  }
		  if (out.password && must_change) {
			  out.must_change = co_await s->account_modify(dn, must_change_change(true));
		  }
		  co_return out;
	  },
	  [this, dn = t->account->dn, change, own, password, ticket = app_.editor().dialog_ticket()](
		const std::shared_ptr<tab> &t, password_outcome out) {
		  const auto &b = ui_->global<Browser>();
		  const bool open = app_.editor().still_open(ticket);
		  if (open) {
			  b.set_dialog_busy(false);
		  }
		  if (!out.password) {
			  const auto why = explain_account_error(
				out.password.error(), change ? account_action::change_password : account_action::reset_password);
			  if (open) {
				  b.set_dialog_error(slint::SharedString(why));
			  } else {
				  set_status(*t, std::format("The password of {} was not changed: {}", rdn_label(dn), why), true);
			  }
			  return;
		  }
		  const auto &a = ui_->global<Account>();
		  if (open) {
			  a.set_current_password("");
			  a.set_new_password("");
			  a.set_confirm_password("");
		  }
		  std::string said = change ? "Password changed" : "Password reset";
		  if (!open) {
			  said += std::format(" for {}", rdn_label(dn));
		  }
		  if (out.must_change && !*out.must_change) {
			  set_status(*t,
				std::format("{}, but \"must change at next logon\" was not set: {}",
				  said,
				  explain_account_error(out.must_change->error(), account_action::must_change)),
				true);
		  } else {
			  set_status(*t, said);
		  }
		  b.set_toast(slint::SharedString(said));
		  if (open || std::string_view(b.get_dialog()).empty()) {
			  refresh(t);
		  }
		  if (own) {
			  t->password = password;// the tab's reconnects and live feed
		  }
		  if (!open) {
			  return;
		  }
		  if (own) {
			  if (const profile *saved = app_.nav().saved_profile(*t); saved != nullptr && saved->remember_password) {
				  saved_password_ = password;
				  a.set_offer_save(true);// asked first
				  return;
			  }
		  }
		  app_.editor().close_dialog();
	  });
}

void account_panel::update_saved_password(const std::shared_ptr<tab> &t)
{
	if (saved_password_.empty()) {
		app_.editor().close_dialog();
		return;
	}
	auto p = t->params;
	p.password = std::exchange(saved_password_, {});
	auto stored = app_.connections().store_profile(t->title, p, t->title, true, [this, weak = std::weak_ptr<tab>(t)](std::string error) {
		if (const auto t = weak.lock()) {
			set_status(*t, "The saved password could not be updated", true, std::move(error));
		}
	});
	app_.editor().close_dialog();
	if (!stored) {
		set_status(*t, std::format("The saved password could not be updated: {}", stored.error()), true);
		return;
	}
	ui_->global<Browser>().set_toast("Saved password updated");
}

}// namespace browser
