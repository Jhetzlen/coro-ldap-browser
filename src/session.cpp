#include "session.hpp"

#include "jhetz/ldap/sasl_scram.hpp"

#include <cctype>
#include <format>
#include <system_error>
#include <utility>

namespace browser {

namespace {

	auto parse_dn(std::string_view text) -> ldap::result<ldap::dn>
	{
		auto d = ldap::dn::parse(text);
		if (!d) {
			return std::unexpected(ldap::detail::with_context(std::move(d.error()), std::format("DN \"{}\"", text)));
		}
		return d;
	}

	auto iequals(std::string_view a, std::string_view b) noexcept -> bool
	{
		return std::ranges::equal(a, b, [](char x, char y) { return (x | 0x20) == (y | 0x20); });
	}

}// namespace

auto session::open(const connect_params &p) -> ldap::result<session>
{
	const auto url = server_url(p);
	if (url.empty()) {
		return ldap::fail(ldap::client_errc::invalid_url, "no usable host, port or socket path");
	}
	auto conn = ldap::sync::connect(url, connection_options(p));
	if (!conn) {
		return std::unexpected(std::move(conn.error()));
	}
	ldap::result<void> bound;
	switch (p.auth) {
	case auth_method::anonymous:
		break;
	case auth_method::simple: {
		auto name = parse_dn(p.bind_dn);
		if (!name) {
			return std::unexpected(std::move(name.error()));
		}
		bound = conn->simple_bind(std::move(*name), p.password);
		break;
	}
	case auth_method::external: {
		ldap::sasl_external mechanism(p.authz_id);
		bound = conn->sasl_bind(mechanism);
		break;
	}
	case auth_method::scram: {
		ldap::sasl_scram_sha256 mechanism(p.username, p.password, p.authz_id);
		bound = conn->sasl_bind(mechanism);
		break;
	}
	case auth_method::gssapi: {
		auto mechanism = gssapi_mechanism(p);
		if (!mechanism) {
			return ldap::fail(ldap::client_errc::unsupported_operation, "built without SASL GSSAPI");
		}
		bound = conn->sasl_bind(*mechanism);
		break;
	}
	}
	if (!bound) {
		return std::unexpected(std::move(bound.error()));
	}
	session s;
	s.conn_ = std::move(*conn);
	if (!p.base_dn.empty()) {
		auto base = parse_dn(p.base_dn);
		if (!base) {
			return std::unexpected(std::move(base.error()));
		}
		s.roots_.emplace_back(base->to_string());
		return s;
	}
	auto dse = s.conn_.search(ldap::root_dse({ "namingContexts" }));
	if (!dse) {
		return std::unexpected(std::move(dse.error()));
	}
	if (!dse->entries.empty()) {
		if (const auto *contexts = dse->entries.front().find("namingContexts")) {
			for (const auto &c : *contexts) {
				s.roots_.emplace_back(c);
			}
		}
	}
	if (s.roots_.empty()) {
		s.roots_.emplace_back();
	}
	return s;
}

auto session::children(std::string_view dn) -> ldap::result<std::vector<tree_child>>
{
	auto base = parse_dn(dn);
	if (!base) {
		return std::unexpected(std::move(base.error()));
	}
	auto found = conn_.search({
	  .base = std::move(*base),
	  .scope = ldap::search_scope::single_level,
	  .attributes = { "hasSubordinates", "objectClass" },
	});
	if (!found) {
		return std::unexpected(std::move(found.error()));
	}
	std::vector<tree_child> out;
	out.reserve(found->entries.size());
	for (const auto &e : found->entries) {
		tree_child c{ .dn = std::string(e.dn), .kind = kind_of(e.find("objectClass")) };
		if (const auto *v = e.find("hasSubordinates"); v != nullptr && !v->empty()) {
			c.has_children = iequals(v->front(), "TRUE");
		}
		out.push_back(std::move(c));
	}
	return out;
}

auto session::read(std::string_view dn) -> ldap::result<entry_data>
{
	auto base = parse_dn(dn);
	if (!base) {
		return std::unexpected(std::move(base.error()));
	}
	entry_data out;
	for (const auto *attributes : { "*", "+" }) {
		auto found = conn_.search({
		  .base = *base,
		  .scope = ldap::search_scope::base_object,
		  .attributes = { attributes },
		});
		if (!found) {
			return std::unexpected(std::move(found.error()));
		}
		if (found->entries.empty()) {
			return ldap::fail(ldap::errc::no_such_object, std::format("\"{}\" was not returned", dn));
		}
		(std::string_view(attributes) == "*" ? out.user : out.operational) = std::move(found->entries.front());
	}
	return out;
}

auto session::search(std::string_view base, ldap::search_scope scope, std::string_view filter)
  -> ldap::result<search_hits>
{
	auto b = parse_dn(base);
	if (!b) {
		return std::unexpected(std::move(b.error()));
	}
	auto f = ldap::filter::raw(filter.empty() ? std::string_view("(objectClass=*)") : filter);
	if (!f) {
		return std::unexpected(std::move(f.error()));
	}
	auto found = conn_.search({
	  .base = std::move(*b),
	  .scope = scope,
	  .filter = std::move(*f),
	  .attributes = { "objectClass" },
	  .size_limit = search_size_limit,
	});
	if (!found) {
		return std::unexpected(std::move(found.error()));
	}
	search_hits hits;
	for (const auto &e : found->entries) {
		hits.entries.push_back({ .dn = std::string(e.dn), .kind = kind_of(e.find("objectClass")) });
	}
	if (!found->is_success()) {
		hits.note = std::format("Partial result: {}", found->code().message());
		if (!found->diagnostic_message.empty()) {
			hits.note += std::format(": {}", found->diagnostic_message);
		}
	} else if (!found->references.empty()) {
		hits.note = std::format("{} search references not followed", found->references.size());
	}
	return hits;
}

void session::close()
{
	if (conn_.is_open()) {
		(void)conn_.unbind();
	}
	conn_ = {};
}

auto explain(const ldap::error &e) -> friendly_error
{
	friendly_error out{ .details = std::string(e.message()) };
	const auto with_diagnostic = [&e](std::string text) {
		if (!e.diagnostic_message.empty()) {
			text += std::format(" (server: {})", e.diagnostic_message);
		}
		return text;
	};
	if (e.code.category() == ldap::result_category()) {
		switch (static_cast<ldap::errc>(e.code.value())) {
		case ldap::errc::invalid_credentials:
			out.summary = "Invalid credentials: check the bind DN and password";
			break;
		case ldap::errc::no_such_object:
			out.summary = e.matched_dn.empty()
							? std::string("No such entry")
							: std::format("No such entry (the closest existing one is {})", e.matched_dn);
			break;
		case ldap::errc::insufficient_access_rights:
			out.summary = with_diagnostic("Access denied for this bind DN");
			break;
		case ldap::errc::confidentiality_required:
			out.summary = "The server requires an encrypted connection: use StartTLS or ldaps://";
			break;
		case ldap::errc::inappropriate_authentication:
		case ldap::errc::stronger_auth_required:
			out.summary = with_diagnostic("The server refuses this kind of bind");
			break;
		case ldap::errc::invalid_dn_syntax:
			out.summary = with_diagnostic("The server rejected the DN syntax");
			break;
		case ldap::errc::size_limit_exceeded:
		case ldap::errc::time_limit_exceeded:
		case ldap::errc::admin_limit_exceeded:
			out.summary = with_diagnostic("The server stopped at a limit");
			break;
		case ldap::errc::busy:
		case ldap::errc::unavailable:
		case ldap::errc::unwilling_to_perform:
			out.summary = with_diagnostic("The server is busy or unwilling to answer");
			break;
		default:
			out.summary = with_diagnostic(std::format("The server answered: {}", e.code.message()));
			break;
		}
		return out;
	}
	if (e.code == ldap::client_errc::tls_required) {
		out.summary = "The password would cross the network unencrypted: use ldaps:// or StartTLS, or allow it";
	} else if (e.code == ldap::client_errc::invalid_url) {
		out.summary = "Not a valid LDAP URL";
	} else if (e.code == ldap::client_errc::invalid_dn) {
		out.summary = "Not a valid DN";
	} else if (e.code == ldap::client_errc::invalid_filter) {
		out.summary = "Not a valid search filter";
	} else if (e.code == std::errc::connection_refused) {
		out.summary = "Connection refused: no LDAP server listens at that address";
	} else if (e.code == ldap::cond::tls_failure) {
		out.summary = "TLS failure: the certificate was not trusted or the handshake failed";
	} else if (e.code == ldap::cond::timeout) {
		out.summary = "The server did not answer in time";
	} else if (e.code == ldap::cond::connection_lost) {
		out.summary = "The connection to the server was lost";
	} else {
		out.summary = e.code.message();
		if (!out.summary.empty()) {
			out.summary.front() = static_cast<char>(std::toupper(static_cast<unsigned char>(out.summary.front())));
		}
	}
	return out;
}

auto parse_scope(std::string_view text) noexcept -> ldap::search_scope
{
	if (text == "base") {
		return ldap::search_scope::base_object;
	}
	if (text == "one") {
		return ldap::search_scope::single_level;
	}
	if (text == "children") {
		return ldap::search_scope::subordinate_subtree;
	}
	return ldap::search_scope::whole_subtree;
}

}// namespace browser
