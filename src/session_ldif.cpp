// session's LDIF import: the dry run of each record against the directory
// (and the records before it), and applying one.
#include "session.hpp"

#include <format>
#include <set>
#include <utility>

namespace browser {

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
	// Whether `dn` is there after the earlier records; a failed read sets `problem`.
	const auto present = [&](std::string dn) -> task<bool> {
		const auto k = dn_key(dn);
		if (state.added.contains(k)) {
			co_return true;
		}
		if (state.removed.contains(k)) {
			co_return false;
		}
		if (const auto known = state.known.find(k); known != state.known.end()) {
			co_return known->second;
		}
		auto there = co_await exists(dn);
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
		state.removed.erase(dn_key(r.dn));
		state.added.insert(dn_key(r.dn));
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
	if (r.change == ldif_change::remove) {
		state.added.erase(dn_key(r.dn));
		state.removed.insert(dn_key(r.dn));
		co_return std::string();
	}
	if (r.change == ldif_change::modify) {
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
	state.added.erase(dn_key(r.dn));
	state.removed.insert(dn_key(r.dn));
	state.removed.erase(dn_key(target));
	state.added.insert(dn_key(target));
	co_return problem;
}

auto session::apply(const ldif_record &r) -> task<ldap::result<void>>
{
	switch (r.change) {
	case ldif_change::add:
		co_return co_await add(r.dn, r.attributes);
	case ldif_change::remove: {
		const std::vector<std::string> one{ r.dn };
		auto report = co_await remove(one);
		if (report.failure) {
			co_return std::unexpected(std::move(*report.failure));
		}
		co_return ldap::result<void>{};
	}
	case ldif_change::modrdn: {
		auto moved = co_await rename(r.dn, r.new_rdn, r.delete_old_rdn, r.new_superior);
		if (!moved) {
			co_return std::unexpected(std::move(moved.error()));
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
	co_return co_await modify(r.dn, std::move(changes), std::nullopt);
}

}// namespace browser
