// What the server says about itself: the root DSE (vendor, naming contexts,
// supported controls, extensions, features, SASL mechanisms) with friendly
// names for the common OIDs, and OpenLDAP's cn=Monitor counters. No I/O.
#pragma once

#include "model.hpp"

#include <array>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace browser {

// "Simple Paged Results (RFC 2696)" for 1.2.840.113556.1.4.319; empty if unknown.
[[nodiscard]] auto oid_name(std::string_view oid) -> std::string_view;
// oid_name(), or the OID itself when unknown.
[[nodiscard]] auto control_name(std::string_view oid) -> std::string_view;

// Controls that change what a write does, or on which entries.
inline constexpr std::string_view tree_delete_control = "1.2.840.113556.1.4.805";// LDAP_SERVER_TREE_DELETE_OID
inline constexpr std::string_view tree_delete_ex_control = "1.2.840.113556.1.4.2204";// LDAP_SERVER_TREE_DELETE_EX_OID
inline constexpr std::string_view permissive_modify_control = "1.2.840.113556.1.4.1413";// LDAP_SERVER_PERMISSIVE_MODIFY_OID
inline constexpr std::string_view show_deleted_control = "1.2.840.113556.1.4.417";// LDAP_SERVER_SHOW_DELETED_OID
inline constexpr std::string_view show_recycled_control = "1.2.840.113556.1.4.2064";// LDAP_SERVER_SHOW_RECYCLED_OID
inline constexpr std::string_view no_op_control = "1.3.6.1.4.1.4203.1.10.2";// draft-zeilenga-ldap-noop
inline constexpr std::string_view openldap_no_op_control = "1.3.6.1.4.1.4203.666.5.2";
inline constexpr std::string_view lazy_commit_control = "1.2.840.113556.1.4.619";// LDAP_SERVER_LAZY_COMMIT_OID
inline constexpr std::string_view session_tracking_control = "1.3.6.1.4.1.21008.108.63.1";// draft-wahl-ldap-session

struct named_oid
{
	std::string oid{};
	std::string name{};// empty when unknown
};

// One cn=Monitor value: "Connections › Total" and "42".
struct monitor_value
{
	std::string name{};
	std::string value{};
};

// What kind of server answers, as far as its root DSE tells reliably.
enum class server_kind : std::uint8_t {
	unknown,
	active_directory,// AD DS: supportedCapabilities LDAP_CAP_ACTIVE_DIRECTORY_OID
	ad_lds,// AD LDS (ADAM): LDAP_CAP_ACTIVE_DIRECTORY_ADAM_OID without the AD DS one
	samba_ad,// Samba's AD DC: the AD DS capability, and a vendorName or version naming Samba
	openldap,// objectClass OpenLDAProotDSE, or a vendorName naming it
	ds389,// 389 Directory Server / Red Hat Directory Server: vendorName
};

struct server_info
{
	std::string vendor{};// vendorName, or server_kind_name(kind)
	server_kind kind{};
	std::string version{};
	std::vector<std::string> naming_contexts{};
	std::vector<std::string> ldap_versions{};
	std::vector<std::string> sasl_mechanisms{};
	std::string subschema{};
	std::vector<named_oid> controls{};
	std::vector<named_oid> extensions{};
	std::vector<named_oid> features{};
	std::vector<named_oid> capabilities{};// Active Directory
	// The root DSE's other attributes, one line of values each.
	std::vector<std::pair<std::string, std::string>> other{};
	std::vector<monitor_value> monitor{};
	std::string monitor_note{};// why there are no counters
};

// supportedCapabilities (MS-ADTS 3.1.1.3.4.3); coro-ldap has no constants for them.
inline constexpr std::string_view active_directory_capability = "1.2.840.113556.1.4.800";// LDAP_CAP_ACTIVE_DIRECTORY_OID
inline constexpr std::string_view ad_lds_capability = "1.2.840.113556.1.4.1851";// LDAP_CAP_ACTIVE_DIRECTORY_ADAM_OID

// The attributes detect_server() looks at, for a root DSE read that names them.
inline constexpr std::array<std::string_view, 5> server_kind_attributes{
	"supportedCapabilities", "vendorName", "vendorVersion", "objectClass", "dsServiceName"
};

// From the root DSE (any attributes; server_kind_attributes at least).
[[nodiscard]] auto detect_server(const ldap::entry &root) -> server_kind;
// "Microsoft Active Directory", "Microsoft AD LDS", "Samba AD", "OpenLDAP",
// "389 Directory Server"; empty for unknown.
[[nodiscard]] auto server_kind_name(server_kind kind) noexcept -> std::string_view;
// Active Directory's behaviour (anr, LDAP_MATCHING_RULE_IN_CHAIN, its
// account attributes): AD DS and Samba AD, not AD LDS.
[[nodiscard]] constexpr auto domain_controller(server_kind kind) noexcept -> bool
{
	return kind == server_kind::active_directory || kind == server_kind::samba_ad;
}
// Microsoft's directory family: passwords through unicodePwd (MS-ADTS
// 3.1.1.3.1.5), not Password Modify, and Win32 codes in diagnostics: AD DS,
// Samba AD and AD LDS.
[[nodiscard]] constexpr auto ad_family(server_kind kind) noexcept -> bool
{
	return domain_controller(kind) || kind == server_kind::ad_lds;
}

// Whether the server takes the control on a write: its supportedControl lists
// it, or it is one OpenLDAP (2.5 and later, on an mdb database) takes and
// leaves out of that list. nullopt, not known: `root` has no supportedControl,
// or the control is Tree delete on OpenLDAP, where it depends on the database.
[[nodiscard]] auto control_supported(const ldap::entry &root, std::string_view oid) -> std::optional<bool>;

// Whether the live feed can watch this server: DirSync on a domain
// controller, content synchronization (RFC 4533) in supportedControl elsewhere.
[[nodiscard]] auto live_changes_available(const ldap::entry &root) -> bool;
// Why the live feed cannot watch a server without content synchronization
// (RFC 4533), with what to do about it where that is known.
[[nodiscard]] auto no_content_sync_message(server_kind kind) -> std::string;

// From the root DSE read with "*" and "+".
[[nodiscard]] auto describe_root_dse(const ldap::entry &root) -> server_info;

// cn=Monitor's entries as name / value lines: monitorCounter,
// monitoredInfo, monitorOpInitiated / Completed, monitorTimestamp.
[[nodiscard]] auto monitor_values(std::string_view base, std::span<const ldap::entry> entries)
  -> std::vector<monitor_value>;

}// namespace browser
