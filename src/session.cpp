#include "session.hpp"

#include <format>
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
	ldap::connection_options options{
		.allow_cleartext_passwords = p.allow_cleartext_passwords,
		.start_tls = p.start_tls,
	};
	if (!p.verify_certificate) {
		options.tls.verification = ldap::net::certificate_verification::insecure_accept_any;
	}
	auto conn = ldap::sync::connect(p.url, std::move(options));
	if (!conn) {
		return std::unexpected(std::move(conn.error()));
	}
	if (!p.bind_dn.empty() || !p.password.empty()) {
		auto name = parse_dn(p.bind_dn);
		if (!name) {
			return std::unexpected(std::move(name.error()));
		}
		if (auto bound = conn->simple_bind(std::move(*name), p.password); !bound) {
			return std::unexpected(std::move(bound.error()));
		}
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
	  .attributes = { "hasSubordinates" },
	});
	if (!found) {
		return std::unexpected(std::move(found.error()));
	}
	std::vector<tree_child> out;
	out.reserve(found->entries.size());
	for (const auto &e : found->entries) {
		tree_child c{ .dn = std::string(e.dn) };
		if (const auto *v = e.find("hasSubordinates"); v != nullptr && !v->empty()) {
			c.has_children = iequals(v->front(), "TRUE");
		}
		out.push_back(std::move(c));
	}
	return out;
}

auto session::read(std::string_view dn, bool operational) -> ldap::result<ldap::entry>
{
	auto base = parse_dn(dn);
	if (!base) {
		return std::unexpected(std::move(base.error()));
	}
	ldap::string_list attributes{ "*" };
	if (operational) {
		attributes.emplace_back("+");
	}
	auto found = conn_.search({
	  .base = std::move(*base),
	  .scope = ldap::search_scope::base_object,
	  .attributes = std::move(attributes),
	});
	if (!found) {
		return std::unexpected(std::move(found.error()));
	}
	if (found->entries.empty()) {
		return ldap::fail(ldap::errc::no_such_object, std::format("\"{}\" was not returned", dn));
	}
	return std::move(found->entries.front());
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
	  .attributes = { "1.1" },
	  .size_limit = search_size_limit,
	});
	if (!found) {
		return std::unexpected(std::move(found.error()));
	}
	search_hits hits;
	for (const auto &e : found->entries) {
		hits.dns.emplace_back(e.dn);
	}
	if (!found->is_success()) {
		hits.note = std::format("partial result: LDAP {} ({})", found->result_code, found->code().message());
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

auto describe(const ldap::error &e) -> std::string
{
	if (e.code.category() == ldap::result_category()) {
		return std::format("LDAP {}: {}", e.code.value(), e.message());
	}
	return std::string(e.message());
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
