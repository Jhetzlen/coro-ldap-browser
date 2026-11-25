#include "session.hpp"

#include "jhetz/ldap/sasl_gssapi.hpp"

namespace browser {

auto gssapi_available() noexcept -> bool { return true; }

auto gssapi_mechanism(const connect_params &p) -> std::unique_ptr<ldap::sasl_mechanism>
{
	ldap::sasl_gssapi_options options{ .principal = p.username, .authz_id = p.authz_id };
	if (!uses_tls(p.security) && p.security != transport::ldapi) {
		options.require_tls = false;
		options.security_layer = ldap::gssapi_security_layer::best_offered;
	}
	return std::make_unique<ldap::sasl_gssapi>(std::move(options));
}

}// namespace browser
