// session's LDIF import: the dry run of each record against the directory
// (and the records before it), and applying one.
#include "session.hpp"

#include "jhetz/ldap/controls.hpp"

#include <algorithm>
#include <format>
#include <set>
#include <utility>

namespace browser {

namespace {

	// Whether an entry above `dn` is in `keys` (by dn_key()).
	auto below_any(const std::set<std::string> &keys, std::string_view dn) -> bool
	{
		if (keys.empty()) {
			return false;
		}
		for (auto above = parent_text(dn); !above.empty(); above = parent_text(above)) {
			if (keys.contains(dn_key(above))) {
				return true;
			}
		}
		return false;
	}

	// The record's controls that decide which entries a read returns; with
	// `asserted`, its assertion too.
	auto read_controls(const ldif_record &r, bool asserted) -> ldap::search_controls
	{
		ldap::search_controls out;
		for (const auto &c : r.controls) {
			if (c.oid == show_deleted_control || c.oid == show_recycled_control || c.oid == ldap::manage_dsa_it_oid
				|| c.oid == ldap::proxied_authorization_oid || (asserted && c.oid == ldap::assertion_oid)) {
				out.push_back(ldap::control(c.oid, c.critical, c.value));
			}
		}
		return out;
	}

}// namespace

auto session::prefetch(const std::vector<ldif_record> &records, dry_run &state) -> task<void>
{
	std::vector<std::string> dns;
	std::set<std::string> asked;
	const auto ask = [&](std::string dn) {
		if (!dn.empty() && asked.insert(dn_key(dn)).second) {
			dns.push_back(std::move(dn));
		}
	};
	for (const auto &r : records) {
		auto dn = ldap::dn::parse(r.dn);
		if (!dn) {
			continue;
		}
		ask(r.dn);
		std::string parent(dn->parent().to_string());
		if (r.change == ldif_change::modrdn) {
			const std::string superior = r.new_superior.empty() ? parent : r.new_superior;
			auto rdn = ldap::rdn::parse(r.new_rdn);
			auto under = ldap::dn::parse(superior);
			if (rdn && under) {
				if (auto moved = under->child(std::move(*rdn))) {
					ask(std::string(moved->to_string()));
				}
			}
			ask(superior);
		}
		ask(std::move(parent));
	}
	if (dns.empty()) {
		co_return;
	}
	std::unordered_map<std::string, ldap::error> failed;
	auto read = co_await read_entries(dns, { "1.1" }, &failed);
	if (!read) {
		co_return;// check() reads each one
	}
	for (const auto &dn : dns) {
		auto key = dn_key(dn);
		if (failed.contains(key)) {
			continue;// refused or cut short: check() reads it alone, and says why
		}
		const bool there = read->contains(key);
		state.known.insert_or_assign(std::move(key), there);
	}
}

auto session::check(const ldif_record &r, dry_run &state) -> task<std::string>
{
	std::string problem;
	const auto seeing = read_controls(r, false);
	const bool nothing = changes_nothing(r.controls);
	const auto goes = [&](std::string_view dn) {
		if (!nothing) {
			state.added.erase(dn_key(dn));
			state.removed.insert(dn_key(dn));
		}
	};
	const auto comes = [&](std::string_view dn) {
		if (!nothing) {
			state.removed.erase(dn_key(dn));
			state.added.insert(dn_key(dn));
		}
	};
	// Whether `dn` is there after the earlier records; a failed read sets `problem`.
	const auto present = [&](std::string dn) -> task<bool> {
		const auto k = dn_key(dn);
		if (state.added.contains(k)) {
			co_return true;
		}
		if (state.removed.contains(k) || below_any(state.cut, dn)) {
			co_return false;
		}
		if (const auto known = state.known.find(k); known != state.known.end() && (known->second || seeing.empty())) {
			co_return known->second;
		}
		auto there = co_await exists(dn, seeing);
		if (!there) {
			problem = explain(there.error()).summary;
			co_return false;
		}
		co_return *there;
	};
	auto dn = ldap::dn::parse(r.dn);
	if (!dn) {
		co_return std::format("Not a valid DN: {}", r.dn);
	}
	for (const auto &c : r.controls) {
		if (c.critical && supports(c.oid) == false) {
			co_return std::format("The server does not support the critical control {}", control_name(c.oid));
		}
	}
	const std::string parent(dn->parent().to_string());
	switch (r.change) {
	case ldif_change::add: {
		if (co_await present(r.dn)) {
			co_return "An entry with this name already exists";
		}
		if (!problem.empty()) {
			co_return problem;
		}
		if (!parent.empty()) {
			const bool parent_there = co_await present(parent);
			if (!parent_there) {
				co_return problem.empty() ? std::format("Its parent {} does not exist", parent) : problem;
			}
		}
		comes(r.dn);
		co_return std::string();
	}
	case ldif_change::modify:
	case ldif_change::remove:
	case ldif_change::modrdn:
		break;
	}
	const bool there = co_await present(r.dn);
	if (!there) {
		co_return problem.empty() ? std::string("No such entry") : problem;
	}
	const auto key = dn_key(r.dn);
	if (has_control(r.controls, ldap::assertion_oid) && !state.added.contains(key) && !state.changed.contains(key)) {
		const auto read = co_await exists(r.dn, read_controls(r, true));
		if (!read && read.error().code == ldap::errc::assertion_failed) {
			co_return std::string(assertion_does_not_hold);
		}
	}
	if (r.change == ldif_change::remove) {
		goes(r.dn);
		if (!nothing && may_delete_tree(r.controls)) {
			const std::set<std::string> top{ dn_key(r.dn) };
			std::erase_if(state.added, [&top](const std::string &k) { return below_any(top, k); });
			state.cut.insert(dn_key(r.dn));
		}
		co_return std::string();
	}
	if (r.change == ldif_change::modify) {
		if (const auto back = undeleted_dn(r); !back.empty()) {
			goes(r.dn);
			comes(back);
		}
		if (!nothing) {
			state.changed.insert(key);
		}
		co_return std::string();
	}
	auto rdn = ldap::rdn::parse(r.new_rdn);
	if (!rdn) {
		co_return std::format("Not a valid RDN: {}", r.new_rdn);
	}
	const std::string superior = r.new_superior.empty() ? parent : r.new_superior;
	auto under = ldap::dn::parse(superior);
	if (!under) {
		co_return std::format("Not a valid DN: {}", superior);
	}
	if (!r.new_superior.empty()) {
		const bool superior_there = co_await present(superior);
		if (!superior_there) {
			co_return problem.empty() ? std::format("The new parent {} does not exist", superior) : problem;
		}
	}
	auto moved = under->child(std::move(*rdn));
	if (!moved) {
		co_return explain(moved.error()).summary;
	}
	const std::string target(moved->to_string());
	if (dn_key(target) != dn_key(r.dn)) {
		const bool taken = co_await present(target);
		if (taken) {
			co_return "An entry with the new name already exists";
		}
	}
	goes(r.dn);
	comes(target);
	co_return problem;
}

auto session::apply(const ldif_record &r) -> task<ldap::result<void>>
{
	const auto outcome = [&r](ldap::error e) -> ldap::result<void> {
		const bool asked = has_control(r.controls, no_op_control) || has_control(r.controls, openldap_no_op_control);
		if (asked && no_operation(e)) {
			return {};
		}
		return std::unexpected(std::move(e));
	};
	switch (r.change) {
	case ldif_change::add: {
		auto added = co_await add(r.dn, r.attributes, r.controls);
		co_return added ? std::move(added) : outcome(std::move(added.error()));
	}
	case ldif_change::remove: {
		const std::vector<std::string> one{ r.dn };
		auto report = co_await remove(one, {}, {}, r.controls);
		if (report.failure) {
			co_return outcome(std::move(*report.failure));
		}
		co_return ldap::result<void>{};
	}
	case ldif_change::modrdn: {
		auto moved = co_await rename(r.dn, r.new_rdn, r.delete_old_rdn, r.new_superior, r.controls);
		if (!moved) {
			co_return outcome(std::move(moved.error()));
		}
		co_return ldap::result<void>{};
	}
	case ldif_change::modify:
		break;
	}
	std::vector<ldap::modify_change> changes;
	for (const auto &m : r.modifications) {
		switch (m.operation) {
		case ldif_operation::add:
			changes.push_back(ldap::mod::add(m.attribute, m.values));
			break;
		case ldif_operation::remove:
			changes.push_back(ldap::mod::remove(m.attribute, m.values));
			break;
		case ldif_operation::replace:
			changes.push_back(ldap::mod::replace(m.attribute, m.values));
			break;
		case ldif_operation::increment:
			changes.emplace_back(ldap::modify_operation::increment, ldap::partial_attribute(m.attribute, m.values));
			break;
		}
	}
	auto modified = co_await modify(r.dn, std::move(changes), std::nullopt, r.controls);
	co_return modified ? std::move(modified) : outcome(std::move(modified.error()));
}

}// namespace browser
