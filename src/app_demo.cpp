// The --screenshot scenes' made-up data: an Active Directory user without a
// server, and made-up effective rights on it.
#include "app_detail.hpp"
#include "app_edit.hpp"
#include "app_rights.hpp"
#include "rights.hpp"
#include "values.hpp"

#include <chrono>
#include <cstdint>
#include <initializer_list>
#include <string>
#include <utility>

namespace browser {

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
	editor().push_attributes(*t);
	push_entry(*t);
	editor().push(*t);
	push_status(*t);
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
	auto demo = ad_rights(e);
	demo.dn = t->selected;
	t->rights = std::make_shared<const entry_rights>(std::move(demo));
	rights().attach(*t);
	rights().push(*t);
	editor().push_attributes(*t);
	ui_->global<Rights>().set_tip_attribute(slint::SharedString(tip));
}

}// namespace browser
