#include "secret_store.hpp"

namespace browser {

auto secret_for(const connect_params &p) -> secret_id
{
	return { .url = server_url(p), .user = p.auth == auth_method::simple ? p.bind_dn : p.username };
}

}// namespace browser
