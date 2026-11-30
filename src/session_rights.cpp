// session's effective rights read: Active Directory's constructed attributes,
// or a base read with the Get Effective Rights control.
#include "session.hpp"

#include "jhetz/ldap/extended_operations.hpp"

#include <utility>

namespace browser {

auto session::read_rights(std::string_view dn, std::vector<std::string> attributes) -> task<ldap::result<entry_rights>>
{
	if (!active_directory() && !support_.effective_rights) {
		co_return entry_rights{};
	}
	auto base = ldap::dn::parse(dn);
	if (!base) {
		co_return std::unexpected(std::move(base.error()));
	}
	const bool ad = active_directory();
	co_return co_await on_lease(true, [&](ldap::connection &conn) -> task<ldap::result<entry_rights>> {
		std::vector<std::string> wanted;
		ldap::search_controls controls;
		if (ad) {
			// Constructed: returned only when asked for by name.
			wanted = {
				"allowedAttributesEffective", "allowedChildClassesEffective", "sDRightsEffective", "allowedAttributes"
			};
		} else {
			if (!authz_id_) {
				std::string who;
				if (credentials_->auth != auth_method::simple || credentials_->bind_dn.empty()) {
					auto answer = co_await ldap::who_am_i(conn);
					if (answer) {
						who = std::move(*answer);
					}
				}
				authz_id_ = rights_authz_id(
				  credentials_->auth == auth_method::simple ? credentials_->bind_dn : std::string(), who);
			}
			// Not critical: a server that ignores it returns the entry without the rights.
			controls.emplace_back(ldap::control(effective_rights_oid, false, std::string_view(*authz_id_)));
			wanted = { "entryLevelRights", "attributeLevelRights" };
			wanted.insert(wanted.end(), attributes.begin(), attributes.end());
		}
		auto found = co_await read_one(conn, *base, std::move(wanted), std::move(controls));
		if (!found) {
			co_return std::unexpected(std::move(found.error()));
		}
		if (!*found) {
			co_return entry_rights{};
		}
		co_return ad ? ad_rights(**found) : effective_rights(**found);
	});
}

}// namespace browser
