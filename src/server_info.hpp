// What the server says about itself: the root DSE (vendor, naming contexts,
// supported controls, extensions, features, SASL mechanisms) with friendly
// names for the common OIDs, and OpenLDAP's cn=Monitor counters. No I/O.
#pragma once

#include "model.hpp"

#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace browser {

// "Simple Paged Results (RFC 2696)" for 1.2.840.113556.1.4.319; empty if unknown.
[[nodiscard]] auto oid_name(std::string_view oid) -> std::string_view;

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

struct server_info
{
	std::string vendor{};// vendorName, or what the root DSE suggests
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

// From the root DSE read with "*" and "+".
[[nodiscard]] auto describe_root_dse(const ldap::entry &root) -> server_info;

// cn=Monitor's entries as name / value lines: monitorCounter,
// monitoredInfo, monitorOpInitiated / Completed, monitorTimestamp.
[[nodiscard]] auto monitor_values(std::string_view base, std::span<const ldap::entry> entries)
  -> std::vector<monitor_value>;

}// namespace browser
