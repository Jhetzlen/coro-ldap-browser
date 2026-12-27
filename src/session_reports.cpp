// The reads the reports need beyond their search: OpenLDAP's password policies.
#include "session.hpp"

#include <utility>

namespace browser {

auto session::password_policies() -> task<ldap::result<std::vector<password_policy>>>
{
	auto f = ldap::filter::parse("(objectClass=pwdPolicy)");
	if (!f) {
		co_return std::unexpected(std::move(f.error()));
	}
	std::vector<password_policy> out;
	for (const auto &root : roots_) {
		auto base = ldap::dn::parse(root);
		if (!base || base->empty()) {
			continue;
		}
		ldap::search_params request{
			.base = std::move(*base),
			.filter = *f,
		};
		for (const auto &name : password_policy_attributes()) {
			request.attributes.emplace_back(name);
		}
		auto found = co_await find_paged(request, tree_page_size);
		if (!found) {
			const auto &code = found.error().code;
			if (code == ldap::errc::no_such_object || code == ldap::errc::insufficient_access_rights
				|| code == ldap::errc::undefined_attribute_type) {
				continue;// none here, or not readable: the report says so
			}
			co_return std::unexpected(std::move(found.error()));
		}
		for (const auto &e : found->entries) {
			if (auto p = parse_password_policy(e)) {
				out.push_back(std::move(*p));
			}
		}
	}
	co_return out;
}

}// namespace browser
