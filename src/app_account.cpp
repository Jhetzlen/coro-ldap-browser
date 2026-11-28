// The Active Directory account half of app: the entry's account state in
// the header, edit mode's account actions and the password dialog.
#include "app_detail.hpp"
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
	auto may_be_account(const ldap::entry &user) -> bool
	{
		return user.find("userAccountControl") != nullptr || user.find("sAMAccountName") != nullptr
			   || is_account_class(classes_of(user));
	}

}// namespace

void app::connect_account_callbacks()
{
	const auto &a = ui_->global<Account>();
	const auto with_account = [this](auto f) {
		return [this, f](auto... args) {
			if (auto t = active(); t && t->account && t->account->state.applies && !t->account_busy) {
				f(t, args...);
			}
		};
	};
	a.on_unlock(with_account([this](const auto &t) { run_account_change(t, account_action::unlock, unlock_change()); }));
	a.on_set_disabled(with_account([this](const auto &t, bool disabled) {
		run_account_change(t,
		  disabled ? account_action::disable : account_action::enable,
		  set_disabled_change(t->account->state, disabled));
	}));
	a.on_set_must_change(with_account([this](const auto &t, bool must) {
		run_account_change(t, account_action::must_change, must_change_change(must));
	}));
	a.on_regenerate([this] { ui_->global<Account>().set_generated(slint::SharedString(generate_password())); });
	a.on_submit_password([this] {
		if (auto t = active()) {
			submit_account_password(t);
		}
	});
	a.on_update_saved([this] {
		if (auto t = active()) {
			update_saved_password(t);
		}
	});
}

void app::load_account(const std::shared_ptr<tab> &t)
{
	if (!t->has_current || t->selected.empty() || !may_be_account(t->current.user)) {
		t->account.reset();
		push_account(*t);
		return;
	}
	run(
	  t,
	  [dn = t->selected](std::unique_ptr<session> &s) -> task<ldap::result<std::optional<account_read>>> {
		  if (!ad_family(s->kind())) {
			  co_return std::optional<account_read>{};
		  }
		  auto read = co_await s->read_account(dn);
		  if (!read) {
			  co_return std::unexpected(std::move(read.error()));
		  }
		  co_return std::optional<account_read>(std::move(*read));
	  },
	  [this, dn = t->selected](const std::shared_ptr<tab> &t, ldap::result<std::optional<account_read>> read) {
		  if (dn != t->selected) {
			  return;
		  }
		  t->account.reset();
		  if (read && *read) {
			  auto state = account_state_of((*read)->attributes, t->current.operational, (*read)->policy,
				std::chrono::system_clock::now());
			  // AD LDS's users have no account state: the password dialog alone.
			  if (state.applies || is_account_class(classes_of(t->current.user))) {
				  t->account = tab::account_view{
					  .dn = dn,
					  .state = std::move(state),
					  .encrypted = (*read)->encrypted,
					  .self = bound_to(t->params, dn, (*read)->attributes),
				  };
			  }
		  }
		  push_account(*t);
		  push_edit(*t);
	  });
}

void app::push_account(const tab &t)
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
	a.set_locked(s.locked);
	a.set_must_change(s.must_change);
	a.set_busy(t.account_busy);
	a.set_encrypted(t.account && t.account->encrypted);
	a.set_is_self(t.account && t.account->self);
}

void app::refresh_account_entry(const std::shared_ptr<tab> &t)
{
	// Pending edits stay: only the account state is read again (their
	// apply then meets the changed entry and offers Reload).
	if (unsaved(*t)) {
		load_account(t);
		return;
	}
	select(t, t->selected);
}

void app::run_account_change(const std::shared_ptr<tab> &t, account_action action, account_change change)
{
	t->account_busy = true;
	push_account(*t);
	run(
	  t,
	  [dn = t->account->dn, change = std::move(change)](
		std::unique_ptr<session> &s) mutable { return s->account_modify(dn, std::move(change)); },
	  [this, action](const std::shared_ptr<tab> &t, ldap::result<void> done) {
		  t->account_busy = false;
		  if (!done) {
			  push_account(*t);// the checkbox back as it was
			  const auto why = explain(done.error(), true);
			  set_status(*t, explain_account_error(done.error(), action), true, why.details);
			  if (done.error().code == ldap::errc::assertion_failed) {
				  refresh_account_entry(t);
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
		  set_status(*t, std::string(index < std::size(said) ? said[index] : "Account updated"));
		  ui_->global<Browser>().set_toast(slint::SharedString(std::string(said[std::min(index, std::size(said) - 1)])));
		  refresh_account_entry(t);
	  });
}

void app::open_account_password(const tab &t)
{
	const auto &a = ui_->global<Account>();
	clear_account_dialog();
	a.set_mode(t.account && t.account->self ? 1 : 0);
	a.set_is_self(t.account && t.account->self);
	a.set_computer(t.account && t.account->state.computer);
	a.set_encrypted(t.account && t.account->encrypted);
}

void app::clear_account_dialog()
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

void app::submit_account_password(const std::shared_ptr<tab> &t)
{
	const auto &a = ui_->global<Account>();
	const auto &b = ui_->global<Browser>();
	if (!t->account || b.get_dialog_busy()) {
		return;
	}
	if (!t->account->encrypted) {
		b.set_dialog_error(slint::SharedString(std::string(unencrypted_password_refusal)));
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
	  [this, change, own, password](const std::shared_ptr<tab> &t, password_outcome out) {
		  const auto &b = ui_->global<Browser>();
		  if (b.get_dialog() != "ad-password") {
			  return;
		  }
		  b.set_dialog_busy(false);
		  if (!out.password) {
			  b.set_dialog_error(slint::SharedString(explain_account_error(
				out.password.error(), change ? account_action::change_password : account_action::reset_password)));
			  return;
		  }
		  const auto &a = ui_->global<Account>();
		  a.set_current_password("");
		  a.set_new_password("");
		  a.set_confirm_password("");
		  std::string said = change ? "Password changed" : "Password reset";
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
		  refresh_account_entry(t);
		  if (own) {
			  t->password = password;// the tab's reconnects and live feed
			  const auto saved = std::ranges::find(profiles_, t->title, &profile::name);
			  if (saved != profiles_.end() && saved->remember_password) {
				  saved_password_ = password;
				  a.set_offer_save(true);// asked first
				  return;
			  }
		  }
		  close_dialog();
	  });
}

void app::update_saved_password(const std::shared_ptr<tab> &t)
{
	if (saved_password_.empty()) {
		close_dialog();
		return;
	}
	auto p = t->params;
	p.password = std::exchange(saved_password_, {});
	auto stored = store_profile(t->title, p, t->title, true, [this, weak = std::weak_ptr<tab>(t)](std::string error) {
		if (const auto t = weak.lock()) {
			set_status(*t, "The saved password could not be updated", true, std::move(error));
		}
	});
	close_dialog();
	if (!stored) {
		set_status(*t, std::format("The saved password could not be updated: {}", stored.error()), true);
		return;
	}
	ui_->global<Browser>().set_toast("Saved password updated");
}

// ---- the --screenshot scene: an AD user, without a server

namespace {

	auto filetime_of(std::chrono::sys_seconds t) -> std::string
	{
		constexpr std::int64_t ticks_per_second = 10'000'000;
		constexpr std::int64_t unix_epoch = 11'644'473'600;
		return std::to_string((t.time_since_epoch().count() + unix_epoch) * ticks_per_second);
	}

	void put(ldap::entry &e, std::string_view type, std::initializer_list<std::string_view> values)
	{
		e.attributes.emplace_back(ldap::attribute_description::unchecked(type), values);
	}

}// namespace

void app::show_account_demo()
{
	using namespace std::chrono;
	const std::string root = "DC=corp,DC=example,DC=com";
	const std::string staff = "OU=Staff," + root;
	const std::string dn = "CN=Jürgen Müller," + staff;
	auto t = std::make_shared<tab>();
	t->title = "corp.example.com";
	t->params = { .security = transport::ldaps,
		.host = "dc1.corp.example.com",
		.auth = auth_method::simple,
		.bind_dn = "CN=Administrator,CN=Users," + root };
	t->roots = { root };
	t->server_type = server_kind::active_directory;
	t->tree.reset(t->roots);
	(void)t->tree.toggle(root);
	t->tree.set_children(root,
	  { { .dn = "CN=Builtin," + root, .has_children = true, .kind = entry_kind::unit },
		{ .dn = "CN=Computers," + root, .has_children = true, .kind = entry_kind::unit },
		{ .dn = staff, .has_children = true, .kind = entry_kind::unit },
		{ .dn = "CN=Users," + root, .has_children = true, .kind = entry_kind::unit } });
	(void)t->tree.toggle(staff);
	t->tree.set_children(staff,
	  { { .dn = "CN=Camille Lefèvre," + staff, .has_children = false, .kind = entry_kind::person },
		{ .dn = dn, .has_children = false, .kind = entry_kind::person },
		{ .dn = "CN=Priya Natarajan," + staff, .has_children = false, .kind = entry_kind::person } });
	push_tree(*t);

	const auto now = floor<seconds>(system_clock::now());
	ldap::entry user;
	user.dn = dn;
	put(user, "objectClass", { "top", "person", "organizationalPerson", "user" });
	put(user, "cn", { "Jürgen Müller" });
	put(user, "givenName", { "Jürgen" });
	put(user, "sn", { "Müller" });
	put(user, "displayName", { "Jürgen Müller" });
	put(user, "title", { "Directory Engineer" });
	put(user, "mail", { "juergen.mueller@corp.example.com" });
	put(user, "sAMAccountName", { "jmueller" });
	put(user, "userPrincipalName", { "jmueller@corp.example.com" });
	put(user, "userAccountControl", { "512" });
	const std::string last_set = filetime_of(now - days(80));
	const std::string locked = filetime_of(now - minutes(5));
	put(user, "pwdLastSet", { last_set });
	put(user, "lockoutTime", { locked });
	put(user, "accountExpires", { "9223372036854775807" });
	put(user, "memberOf", { "CN=Directory Admins,OU=Groups," + root });
	t->selected = dn;
	t->current.user = user;
	t->has_current = true;
	t->rows = attribute_rows(user, &t->current.operational, value_describer(nullptr));
	t->entry_title = display_name(user);
	t->entry_initials = initials(t->entry_title);
	t->entry_slot = avatar_slot(t->entry_title);
	t->entry_kind_ = entry_kind::person;
	for (const auto *c : { "person", "organizationalPerson", "user" }) {
		t->class_model->push_back(slint::SharedString(c));
	}
	const ad_policy policy{ .max_password_age = -90LL * 86'400 * 10'000'000, .lockout_duration = -30LL * 60 * 10'000'000 };
	t->account = tab::account_view{
		.dn = dn,
		.state = account_state_of(user, {}, policy, system_clock::now()),
		.encrypted = true,
		.self = false,
	};
	t->status = "Connected as Administrator (demo: no server)";
	tabs_.push_back(t);
	activate(tabs_.size() - 1);
	push_attributes(*t);
	push_entry(*t);
	push_edit(*t);
	push_status(*t);
}

}// namespace browser
