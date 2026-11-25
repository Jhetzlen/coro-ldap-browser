#include "session.hpp"

namespace browser {

auto gssapi_available() noexcept -> bool { return false; }

auto gssapi_mechanism(const connect_params &) -> std::unique_ptr<ldap::sasl_mechanism> { return nullptr; }

}// namespace browser
