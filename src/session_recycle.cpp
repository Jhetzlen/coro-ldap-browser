// Active Directory's deleted objects: the listing below CN=Deleted Objects
// with the Show Deleted control, the Recycle Bin feature check, the undelete
// (recycle_bin.hpp), and the group memberships added back after a restore.
#include "session.hpp"

#include "jhetz/ldap/ad/controls.hpp"

#include <format>
#include <utility>

namespace browser {

namespace {

	// The naming contexts whose deleted objects are listed: the domain's
	// (defaultNamingContext), else the roots.
	auto listed_contexts(const std::optional<ldap::entry> &root_dse, const std::vector<std::string> &roots)
	  -> std::vector<std::string>
	{
		if (root_dse) {
			if (auto nc = first_of(*root_dse, "defaultNamingContext"); nc && !nc->empty()) {
				return { std::move(*nc) };
			}
		}
		return roots;
	}

}// namespace

auto session::recycle_bin_state() -> task<std::optional<bool>>
{
	if (!root_dse_) {
		co_return std::nullopt;
	}
	const auto config = first_of(*root_dse_, "configurationNamingContext");
	if (!config || config->empty()) {
		co_return std::nullopt;
	}
	auto partitions = co_await read_one(std::format("CN=Partitions,{}", *config), { "msDS-EnabledFeature" });
	if (!partitions || !*partitions) {
		co_return std::nullopt;
	}
	co_return recycle_bin_enabled(values_of(**partitions, "msDS-EnabledFeature"));
}

auto session::deleted_objects() -> task<ldap::result<deleted_listing>>
{
	deleted_listing out;
	if (!active_directory()) {
		co_return out;
	}
	out.recycle_bin = co_await recycle_bin_state();
	const bool recycle_bin = out.recycle_bin.value_or(false);
	std::size_t recycled = 0;
	for (const auto &nc : listed_contexts(root_dse_, roots_)) {
		std::vector<std::string> well_known;
		if (auto head = co_await read_one(nc, { "wellKnownObjects" }); head && *head) {
			well_known = values_of(**head, "wellKnownObjects");
		}
		const auto container = deleted_objects_container(well_known, nc);
		auto base = ldap::dn::parse(container);
		if (!base) {
			co_return std::unexpected(std::move(base.error()));
		}
		ldap::search_params request{
			.base = std::move(*base),
			.scope = ldap::search_scope::single_level,
			.filter = ldap::filters::attr("isDeleted") == "TRUE",
			.controls = { ldap::control(ldap::ad::show_deleted{}) },
		};
		for (const auto &a : deleted_object_attributes()) {
			request.attributes.emplace_back(a);
		}
		auto found = co_await find_paged(request, tree_page_size);
		if (!found) {
			co_return std::unexpected(std::move(found.error()));
		}
		if (!found->is_success()) {
			auto e = ldap::make_error(found->code(), "search of " + container);
			e.diagnostic_message = std::string(found->diagnostic_message);
			co_return std::unexpected(std::move(e));
		}
		out.containers.push_back(container);
		for (const auto &e : found->entries) {
			auto o = read_deleted_object(e);
			if (!o) {
				continue;
			}
			// Without the Recycle Bin every deleted object is a tombstone
			// (isRecycled too), and a tombstone can be reanimated; with it,
			// a recycled object no longer can.
			if (recycle_bin && o->recycled) {
				++recycled;
				continue;
			}
			o->recycled = false;
			out.items.push_back(std::move(*o));
		}
	}
	if (recycled > 0) {
		out.note =
		  std::format("{} recycled {} (past the deleted object lifetime) can no longer be restored: not listed",
			recycled,
			recycled == 1 ? "object" : "objects");
	}
	co_return out;
}

auto session::undelete(std::string_view deleted_dn, std::string_view new_dn) -> task<ldap::result<void>>
{
	auto request = undelete_request(deleted_dn, new_dn);
	if (!request) {
		co_return std::unexpected(std::move(request.error()));
	}
	auto done = co_await on_lease(
	  false, [&request](ldap::connection &conn) { return conn.modify(ldap::modify_params(*request)); });
	if (!done) {
		co_return std::unexpected(std::move(done.error()));
	}
	if (log_) {
		record({ .kind = write_kind::add,
		  .dn = std::string(new_dn),
		  .label = "Restored from the deleted objects",
		  .blocked = "it was restored from the deleted objects: delete it again instead" });
	}
	co_return ldap::result<void>{};
}

auto session::readd_memberships(std::vector<lost_membership> groups) -> task<regroup_report>
{
	regroup_report out;
	for (const auto &g : groups) {
		std::vector<ldap::modify_change> change{ ldap::mod::add(g.attribute, std::vector<std::string>{ g.value }) };
		auto done = co_await modify(g.group, std::move(change), std::nullopt);
		if (done || done.error().code == ldap::errc::attribute_or_value_exists) {
			++out.added;
		} else {
			out.failures.push_back(
			  std::format("{}: {}", rdn_label(g.group), explain(done.error(), active_directory()).summary));
		}
	}
	co_return out;
}

}// namespace browser
