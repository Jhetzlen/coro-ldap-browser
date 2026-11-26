// session's server description: root DSE, cn=Monitor and the schema.
#include "session.hpp"

#include "jhetz/ldap/sync.hpp"

#include <format>
#include <utility>

namespace browser {

namespace {

	// cn=Monitor entries read at most.
	constexpr int monitor_limit = 500;

	auto strings(const ldap::entry &e, std::string_view type) -> std::vector<std::string>
	{
		const auto *v = e.find(type);
		return v == nullptr ? std::vector<std::string>{} : std::vector<std::string>(v->begin(), v->end());
	}

}// namespace

auto session::read_server_info() -> ldap::result<server_info>
{
	auto dse = conn_.search(ldap::root_dse({ "*", "+" }));
	if (!dse) {
		return std::unexpected(std::move(dse.error()));
	}
	if (dse->entries.empty()) {
		return ldap::fail(ldap::errc::no_such_object, "the root DSE was not returned");
	}
	const auto &root = dse->entries.front();
	auto info = describe_root_dse(root);
	auto contexts = strings(root, "monitorContext");
	const std::string base = contexts.empty() ? std::string("cn=Monitor") : contexts.front();
	auto monitor_dn = ldap::dn::parse(base);
	if (!monitor_dn) {
		info.monitor_note = std::format("The monitor context \"{}\" is not a valid DN", base);
		return info;
	}
	auto found = conn_.search({
	  .base = std::move(*monitor_dn),
	  .attributes = { "monitorCounter",
		"monitoredInfo",
		"monitorOpInitiated",
		"monitorOpCompleted",
		"monitorTimestamp" },
	  .size_limit = monitor_limit,
	});
	if (!found) {
		info.monitor_note = std::format("{} cannot be read: {}", base, explain(found.error()).summary);
		return info;
	}
	if (found->entries.empty()) {
		info.monitor_note =
		  std::format("{} cannot be read with this identity, or the server has no monitor backend", base);
		return info;
	}
	info.monitor = monitor_values(base, std::span<const ldap::entry>(found->entries.data(), found->entries.size()));
	if (info.monitor.empty()) {
		info.monitor_note = std::format("{} holds no counters this identity can read", base);
	}
	return info;
}

auto session::read_schema() -> ldap::result<schema_catalog>
{
	auto dse = conn_.search(ldap::root_dse({ "subschemaSubentry" }));
	if (!dse) {
		return std::unexpected(std::move(dse.error()));
	}
	const auto subentry =
	  dse->entries.empty() ? std::vector<std::string>{} : strings(dse->entries.front(), "subschemaSubentry");
	if (subentry.empty()) {
		return ldap::fail(ldap::errc::no_such_object, "the root DSE names no subschema subentry");
	}
	auto base = ldap::dn::parse(subentry.front());
	if (!base) {
		return std::unexpected(std::move(base.error()));
	}
	auto schema = conn_.search({
	  .base = std::move(*base),
	  .scope = ldap::search_scope::base_object,
	  .filter = ldap::filters::attr("objectClass") == "subschema",
	  .attributes = { "attributeTypes", "objectClasses", "matchingRules", "ldapSyntaxes" },
	});
	if (!schema) {
		return std::unexpected(std::move(schema.error()));
	}
	if (schema->entries.empty()) {
		return ldap::fail(ldap::errc::no_such_object, std::format("\"{}\" was not returned", subentry.front()));
	}
	const auto &e = schema->entries.front();
	return schema_catalog::parse(strings(e, "attributeTypes"),
	  strings(e, "objectClasses"),
	  strings(e, "matchingRules"),
	  strings(e, "ldapSyntaxes"));
}

}// namespace browser
