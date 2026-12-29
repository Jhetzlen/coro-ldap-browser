#include "server_info.hpp"

#include "text.hpp"

#include "jhetz/ldap/content_sync.hpp"
#include "jhetz/ldap/controls.hpp"
#include "jhetz/ldap/dn.hpp"

#include <algorithm>
#include <array>
#include <format>

namespace browser {

namespace {

	struct oid_label
	{
		std::string_view oid;
		std::string_view name;
	};

	constexpr auto known = std::to_array<oid_label>({
	  // Controls
	  { .oid = "1.2.840.113556.1.4.319", .name = "Simple Paged Results (RFC 2696)" },
	  { .oid = "1.2.840.113556.1.4.473", .name = "Server-side sort (RFC 2891)" },
	  { .oid = "1.2.840.113556.1.4.474", .name = "Server-side sort response (RFC 2891)" },
	  { .oid = "2.16.840.1.113730.3.4.9", .name = "Virtual List View" },
	  { .oid = "2.16.840.1.113730.3.4.10", .name = "Virtual List View response" },
	  { .oid = "1.3.6.1.1.12", .name = "Assertion (RFC 4528)" },
	  { .oid = "1.3.6.1.1.13.1", .name = "Pre-read (RFC 4527)" },
	  { .oid = "1.3.6.1.1.13.2", .name = "Post-read (RFC 4527)" },
	  { .oid = "1.3.6.1.1.22", .name = "Don't use copy (RFC 6171)" },
	  { .oid = "1.3.6.1.4.1.4203.1.9.1.1", .name = "Content synchronization, syncrepl (RFC 4533)" },
	  { .oid = "1.3.6.1.4.1.4203.1.9.1.2", .name = "Sync state (RFC 4533)" },
	  { .oid = "1.3.6.1.4.1.4203.1.9.1.3", .name = "Sync done (RFC 4533)" },
	  { .oid = "1.3.6.1.4.1.4203.1.9.1.4", .name = "Sync info (RFC 4533)" },
	  { .oid = "2.16.840.1.113730.3.4.2", .name = "ManageDsaIT (RFC 3296)" },
	  { .oid = "1.3.6.1.4.1.4203.1.10.1", .name = "Subentries (RFC 3672)" },
	  { .oid = "1.3.6.1.4.1.4203.1.10.2", .name = "No-Op" },
	  { .oid = openldap_no_op_control, .name = "No-Op (OpenLDAP)" },
	  { .oid = "2.16.840.1.113730.3.4.18", .name = "Proxied authorization (RFC 4370)" },
	  { .oid = "2.16.840.1.113730.3.4.16", .name = "Authorization identity request (RFC 3829)" },
	  { .oid = "2.16.840.1.113730.3.4.15", .name = "Authorization identity response (RFC 3829)" },
	  { .oid = "1.3.6.1.4.1.42.2.27.8.5.1", .name = "Password policy" },
	  { .oid = "1.2.826.0.1.3344810.2.3", .name = "Matched values (RFC 3876)" },
	  { .oid = "1.3.6.1.4.1.4203.666.5.12", .name = "Relax rules (OpenLDAP)" },
	  { .oid = session_tracking_control, .name = "Session tracking" },
	  { .oid = "1.3.6.1.1.21.2", .name = "Transaction specification (RFC 5805)" },
	  { .oid = "1.2.840.113556.1.4.417", .name = "Show deleted (AD)" },
	  { .oid = "1.2.840.113556.1.4.528", .name = "Change notification (AD)" },
	  { .oid = "1.2.840.113556.1.4.841", .name = "DirSync (AD)" },
	  { .oid = "1.2.840.113556.1.4.801", .name = "Security descriptor flags (AD)" },
	  { .oid = "1.2.840.113556.1.4.805", .name = "Tree delete (AD)" },
	  { .oid = tree_delete_ex_control, .name = "Tree delete with a limit (AD)" },
	  { .oid = "1.2.840.113556.1.4.1339", .name = "Domain scope (AD)" },
	  { .oid = "1.2.840.113556.1.4.1340", .name = "Search options (AD)" },
	  { .oid = "1.2.840.113556.1.4.1413", .name = "Permissive modify (AD)" },
	  { .oid = "1.2.840.113556.1.4.1504", .name = "Attribute scoped query (AD)" },
	  { .oid = "1.2.840.113556.1.4.970", .name = "Get statistics (AD)" },
	  { .oid = "1.2.840.113556.1.4.1338", .name = "Verify name (AD)" },
	  { .oid = "1.2.840.113556.1.4.521", .name = "Cross-domain move target (AD)" },
	  { .oid = "1.2.840.113556.1.4.619", .name = "Lazy commit (AD)" },
	  { .oid = "1.2.840.113556.1.4.1852", .name = "Quota (AD)" },
	  { .oid = "1.2.840.113556.1.4.2064", .name = "Show recycled (AD)" },
	  { .oid = "1.2.840.113556.1.4.2065", .name = "Show deactivated links (AD)" },
	  // Extended operations
	  { .oid = "1.3.6.1.4.1.1466.20037", .name = "StartTLS (RFC 4511)" },
	  { .oid = "1.3.6.1.4.1.4203.1.11.1", .name = "Password Modify (RFC 3062)" },
	  { .oid = "1.3.6.1.4.1.4203.1.11.3", .name = "Who am I? (RFC 4532)" },
	  { .oid = "1.3.6.1.1.8", .name = "Cancel (RFC 3909)" },
	  { .oid = "1.3.6.1.1.21.1", .name = "Start transaction (RFC 5805)" },
	  { .oid = "1.3.6.1.1.21.3", .name = "End transaction (RFC 5805)" },
	  { .oid = "1.3.6.1.4.1.1466.101.119.1", .name = "Dynamic refresh (RFC 2589)" },
	  { .oid = "1.2.840.113556.1.4.1781", .name = "Fast concurrent bind (AD)" },
	  // Features
	  { .oid = "1.3.6.1.1.14", .name = "Modify-increment (RFC 4525)" },
	  { .oid = "1.3.6.1.4.1.4203.1.5.1", .name = "All operational attributes, \"+\" (RFC 3673)" },
	  { .oid = "1.3.6.1.4.1.4203.1.5.2", .name = "Attributes by object class, \"@class\" (RFC 4529)" },
	  { .oid = "1.3.6.1.4.1.4203.1.5.3", .name = "Absolute true and false filters (RFC 4526)" },
	  { .oid = "1.3.6.1.4.1.4203.1.5.4", .name = "Language tags (RFC 3866)" },
	  { .oid = "1.3.6.1.4.1.4203.1.5.5", .name = "Language ranges (RFC 3866)" },
	  // Active Directory capabilities
	  { .oid = "1.2.840.113556.1.4.800", .name = "Active Directory" },
	  { .oid = "1.2.840.113556.1.4.1670", .name = "Active Directory, Windows Server 2003 or later" },
	  { .oid = "1.2.840.113556.1.4.1791", .name = "LDAP signing and sealing (AD)" },
	  { .oid = "1.2.840.113556.1.4.1935", .name = "Active Directory, Windows Server 2008 or later" },
	  { .oid = "1.2.840.113556.1.4.2080", .name = "Active Directory, Windows Server 2008 R2 or later" },
	  { .oid = "1.2.840.113556.1.4.2237", .name = "Active Directory, Windows Server 2012 or later" },
	  { .oid = "1.2.840.113556.1.4.1851", .name = "AD LDS (ADAM)" },
	  { .oid = "1.2.840.113556.1.4.1920", .name = "Read-only domain controller (AD)" },
	});

	auto named(const ldap::entry &e, std::string_view type) -> std::vector<named_oid>
	{
		std::vector<named_oid> out;
		for (auto &oid : values_of(e, type)) {
			out.push_back({ .oid = oid, .name = std::string(oid_name(oid)) });
		}
		std::ranges::sort(out, [](const named_oid &a, const named_oid &b) {
			if (a.name.empty() != b.name.empty()) {
				return !a.name.empty();
			}
			return a.name != b.name ? a.name < b.name : a.oid < b.oid;
		});
		return out;
	}

	constexpr std::array<std::string_view, 13> shown{
		"vendorName",
		"vendorVersion",
		"namingContexts",
		"supportedLDAPVersion",
		"supportedSASLMechanisms",
		"subschemaSubentry",
		"supportedControl",
		"supportedExtension",
		"supportedFeatures",
		"supportedCapabilities",
		"objectClass",
		"entryDN",
		"structuralObjectClass",
	};

	constexpr std::array<std::string_view, 5> counters{
		"monitorCounter",
		"monitoredInfo",
		"monitorOpInitiated",
		"monitorOpCompleted",
		"monitorTimestamp",
	};

}// namespace

auto oid_name(std::string_view oid) -> std::string_view
{
	const auto it = std::ranges::find(known, oid, &oid_label::oid);
	return it == known.end() ? std::string_view{} : it->name;
}

auto control_name(std::string_view oid) -> std::string_view
{
	const auto name = oid_name(oid);
	return name.empty() ? oid : name;
}

auto control_supported(const ldap::entry &root, std::string_view oid) -> std::optional<bool>
{
	const auto *listed = root.find("supportedControl");
	if (listed == nullptr) {
		return std::nullopt;
	}
	// SLAP_CTRL_HIDE in slapd's controls.c.
	constexpr std::array<std::string_view, 5> hidden{ openldap_no_op_control,
		ldap::relax_rules_oid,
		permissive_modify_control,
		lazy_commit_control,
		session_tracking_control };
	if (std::ranges::find(*listed, oid) != listed->end()) {
		return true;
	}
	if (detect_server(root) != server_kind::openldap) {
		return false;
	}
	return oid == tree_delete_control ? std::nullopt : std::optional(std::ranges::contains(hidden, oid));
}

auto detect_server(const ldap::entry &root) -> server_kind
{
	const auto lists = [&root](std::string_view type, std::string_view value) {
		const auto *v = root.find(type);
		return v != nullptr && std::ranges::any_of(*v, [value](const auto &x) { return text::iequals(x, value); });
	};
	const auto mentions = [&root](std::string_view type, std::string_view word) {
		const auto *v = root.find(type);
		return v != nullptr && std::ranges::any_of(*v, [word](const auto &x) { return text::contains_ci(x, word); });
	};
	if (lists("supportedCapabilities", active_directory_capability)) {
		return mentions("vendorName", "Samba") || mentions("vendorVersion", "Samba") ? server_kind::samba_ad
																					: server_kind::active_directory;
	}
	if (lists("supportedCapabilities", ad_lds_capability)) {
		return server_kind::ad_lds;
	}
	if (lists("objectClass", "OpenLDAProotDSE") || mentions("vendorName", "OpenLDAP")) {
		return server_kind::openldap;
	}
	if (mentions("vendorName", "389 Project") || mentions("vendorName", "Red Hat")) {
		return server_kind::ds389;
	}
	return server_kind::unknown;
}

auto server_kind_name(server_kind kind) noexcept -> std::string_view
{
	switch (kind) {
	case server_kind::active_directory:
		return "Microsoft Active Directory";
	case server_kind::ad_lds:
		return "Microsoft AD LDS";
	case server_kind::samba_ad:
		return "Samba AD";
	case server_kind::openldap:
		return "OpenLDAP";
	case server_kind::ds389:
		return "389 Directory Server";
	case server_kind::unknown:
		break;
	}
	return {};
}

auto live_changes_available(const ldap::entry &root) -> bool
{
	const auto *controls = root.find("supportedControl");
	return domain_controller(detect_server(root))
		   || (controls != nullptr && std::ranges::find(*controls, ldap::sync_request_oid) != controls->end());
}

auto no_content_sync_message(server_kind kind) -> std::string
{
	if (kind == server_kind::openldap) {
		return "This server does not offer content synchronization (RFC 4533): add the syncprov overlay to the database";
	}
	const auto name = server_kind_name(kind);
	return std::format("Live changes are not available: {} does not offer content synchronization (RFC 4533)",
	  name.empty() ? std::string_view("this server") : name);
}

auto describe_root_dse(const ldap::entry &root) -> server_info
{
	server_info out{
		.naming_contexts = values_of(root, "namingContexts"),
		.ldap_versions = values_of(root, "supportedLDAPVersion"),
		.sasl_mechanisms = values_of(root, "supportedSASLMechanisms"),
		.controls = named(root, "supportedControl"),
		.extensions = named(root, "supportedExtension"),
		.features = named(root, "supportedFeatures"),
		.capabilities = named(root, "supportedCapabilities"),
	};
	const auto first = [&root](std::string_view type) {
		const auto v = values_of(root, type);
		return v.empty() ? std::string() : v.front();
	};
	out.vendor = first("vendorName");
	out.version = first("vendorVersion");
	out.subschema = first("subschemaSubentry");
	out.kind = detect_server(root);
	if (out.vendor.empty()) {
		out.vendor = std::string(server_kind_name(out.kind));
	}
	for (const auto &a : root.attributes) {
		const auto name = a.type.text();
		if (std::ranges::any_of(shown, [name](std::string_view s) { return text::iequals(s, name); })) {
			continue;
		}
		std::string text;
		for (const auto &v : a.values) {
			text += (text.empty() ? "" : ", ") + (is_text(v) ? std::string(v) : std::format("{} bytes", v.size()));
		}
		out.other.emplace_back(std::string(name), std::move(text));
	}
	return out;
}

auto monitor_values(std::string_view base, std::span<const ldap::entry> entries) -> std::vector<monitor_value>
{
	const auto base_depth = [&base] {
		auto d = ldap::dn::parse(base);
		return d ? d->rdns().size() : 0;
	}();
	std::vector<monitor_value> out;
	for (const auto &e : entries) {
		auto d = ldap::dn::parse(e.dn);
		if (!d || d->rdns().size() <= base_depth) {
			continue;
		}
		std::string name;
		const auto &rdns = d->rdns();
		for (std::size_t i = rdns.size() - base_depth; i-- > 0;) {
			const auto &avas = rdns[i].avas;
			name += (name.empty() ? "" : " › ") + (avas.empty() ? std::string() : std::string(avas.front().value));
		}
		for (const auto counter : counters) {
			const auto *v = e.find(counter);
			if (v == nullptr || v->empty()) {
				continue;
			}
			const bool op = counter == "monitorOpInitiated" || counter == "monitorOpCompleted";
			out.push_back(
			  { .name =
				  op ? std::format("{} ({})", name, counter == "monitorOpInitiated" ? "initiated" : "completed") : name,
				.value = std::string(v->front()) });
		}
	}
	return out;
}

}// namespace browser
