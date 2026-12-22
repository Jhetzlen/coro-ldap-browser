// session's server description: root DSE, cn=Monitor and the schema.
#include "session.hpp"

#include <format>
#include <utility>

namespace browser {

namespace {

	// cn=Monitor entries read at most.
	constexpr int monitor_limit = 500;

}// namespace

auto session::opened_server_info() const -> std::optional<server_info>
{
	return root_dse_ ? std::optional(describe_root_dse(*root_dse_)) : std::nullopt;
}

auto session::read_server_info(bool opened_root_dse) -> task<ldap::result<server_info>>
{
	ldap::entry root;
	if (opened_root_dse && root_dse_) {
		root = *root_dse_;
	} else {
		const auto dse_request = ldap::root_dse({ "*", "+" });
		auto dse = co_await find(dse_request);
		if (!dse) {
			co_return std::unexpected(std::move(dse.error()));
		}
		if (dse->entries.empty()) {
			co_return ldap::fail(ldap::errc::no_such_object, "the root DSE was not returned");
		}
		root = std::move(dse->entries.front());
	}
	auto info = describe_root_dse(root);
	auto contexts = values_of(root, "monitorContext");
	const std::string base = contexts.empty() ? std::string("cn=Monitor") : contexts.front();
	auto monitor_dn = ldap::dn::parse(base);
	if (!monitor_dn) {
		info.monitor_note = std::format("The monitor context \"{}\" is not a valid DN", base);
		co_return std::move(info);
	}
	const ldap::search_params monitor{
		.base = std::move(*monitor_dn),
		.attributes = { "monitorCounter", "monitoredInfo", "monitorOpInitiated", "monitorOpCompleted", "monitorTimestamp" },
		.size_limit = monitor_limit,
	};
	auto found = co_await find(monitor);
	if (!found) {
		info.monitor_note = std::format("{} cannot be read: {}", base, explain(found.error()).summary);
		co_return std::move(info);
	}
	if (found->entries.empty()) {
		info.monitor_note =
		  std::format("{} cannot be read with this identity, or the server has no monitor backend", base);
		co_return std::move(info);
	}
	info.monitor = monitor_values(base, std::span<const ldap::entry>(found->entries.data(), found->entries.size()));
	if (info.monitor.empty()) {
		info.monitor_note = std::format("{} holds no counters this identity can read", base);
	}
	co_return std::move(info);
}

auto session::read_schema() -> task<ldap::result<schema_catalog>>
{
	const auto dse_request = ldap::root_dse({ "subschemaSubentry" });
	auto dse = co_await find(dse_request);
	if (!dse) {
		co_return std::unexpected(std::move(dse.error()));
	}
	const auto subentry =
	  dse->entries.empty() ? std::vector<std::string>{} : values_of(dse->entries.front(), "subschemaSubentry");
	if (subentry.empty()) {
		co_return ldap::fail(ldap::errc::no_such_object, "the root DSE names no subschema subentry");
	}
	auto base = ldap::dn::parse(subentry.front());
	if (!base) {
		co_return std::unexpected(std::move(base.error()));
	}
	const ldap::search_params request{
		.base = std::move(*base),
		.scope = ldap::search_scope::base_object,
		.filter = ldap::filters::attr("objectClass") == "subschema",
		.attributes = { "attributeTypes", "objectClasses", "matchingRules", "ldapSyntaxes" },
	};
	auto schema = co_await find(request);
	if (!schema) {
		co_return std::unexpected(std::move(schema.error()));
	}
	if (schema->entries.empty()) {
		co_return ldap::fail(ldap::errc::no_such_object, std::format("\"{}\" was not returned", subentry.front()));
	}
	const auto texts = [&e = schema->entries.front()](std::string_view type) -> std::span<const std::pmr::string> {
		const auto *v = e.find(type);
		return v == nullptr ? std::span<const std::pmr::string>{} : *v;
	};
	co_return schema_catalog::parse(
	  texts("attributeTypes"), texts("objectClasses"), texts("matchingRules"), texts("ldapSyntaxes"));
}

}// namespace browser
