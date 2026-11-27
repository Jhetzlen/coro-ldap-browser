// Ready-made reports: parameterised searches for Active Directory (bit
// filters on userAccountControl, FILETIME dates) and OpenLDAP (ppolicy),
// with what the server cannot filter (constructed attributes, per-policy
// password ages) checked on the entries returned. No I/O, no UI.
#pragma once

#include "directory_schema.hpp"

#include "jhetz/ldap/entry.hpp"

#include <chrono>
#include <cstdint>
#include <expected>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace browser {

enum class report_kind : std::uint8_t {
	ad_disabled,
	ad_locked_out,
	ad_never_logged_on,
	ad_inactive,// not logged on for N days
	ad_password_expiring,// expired, or expiring within N days
	ad_password_never_expires,
	ad_empty_groups,
	ad_admin_count,
	ppolicy_locked,
	ppolicy_password_expiring,// expired, or expiring within N days
	empty_groups,
};

struct report_definition
{
	report_kind kind = report_kind::empty_groups;
	std::string_view title{};
	std::string_view description{};
	bool takes_days = false;// "N days", from 1 to max_report_days
	int default_days = 0;
};

inline constexpr int max_report_days = 3650;

// The reports that apply: Active Directory's on AD; otherwise empty groups,
// and the ppolicy ones when the schema has its attributes (or is unknown).
[[nodiscard]] auto available_reports(bool active_directory, const directory_schema *schema)
  -> std::vector<report_definition>;
[[nodiscard]] auto report_info(report_kind kind) -> report_definition;

// LDAP_MATCHING_RULE_BIT_AND (MS-ADTS 3.1.1.3.4.4.1).
inline constexpr std::string_view bit_and_rule = "1.2.840.113556.1.4.803";
// "(attribute:1.2.840.113556.1.4.803:=bits)": every bit of `bits` set.
[[nodiscard]] auto bit_filter(std::string_view attribute, std::uint32_t bits) -> std::string;

// FILETIME: 100 ns ticks since 1601-01-01 UTC.
[[nodiscard]] auto to_filetime(std::chrono::sys_seconds t) -> std::int64_t;
// nullopt for AD's "never" (0 and INT64_MAX) and for dates before 1970.
[[nodiscard]] auto from_filetime(std::int64_t ticks) -> std::optional<std::chrono::sys_seconds>;
// A decimal FILETIME as AD writes it; nullopt if it is not one.
[[nodiscard]] auto parse_filetime(std::string_view decimal) -> std::optional<std::int64_t>;
// GeneralizedTime in UTC, "20261127103000Z".
[[nodiscard]] auto generalized_time(std::chrono::sys_seconds t) -> std::string;

// An OpenLDAP password policy (pwdPolicy) entry: its pwdMaxAge in seconds,
// 0 when passwords do not expire.
struct password_policy
{
	std::string dn{};
	std::int64_t max_age = 0;
};
[[nodiscard]] auto parse_password_policy(const ldap::entry &e) -> std::optional<password_policy>;
// The policy for entries without pwdPolicySubentry: the only one, else the
// one named cn=default (any case), else none.
[[nodiscard]] auto default_policy(std::span<const password_policy> policies) -> const password_policy *;

struct report_context
{
	std::chrono::sys_seconds now{};
	std::vector<password_policy> policies{};// ppolicy_password_expiring only
};

// The column a report computes ("expired / expires", a GeneralizedTime).
inline constexpr std::string_view password_expires_column = "Password expires";

struct report_query
{
	std::string filter{};// RFC 4515
	std::vector<std::string> attributes{};// to request
	std::vector<std::string> columns{};// shown, in order: attributes and computed ones
	bool post_filter = false;// report_keeps() decides on each entry returned
};

// Whether the report needs the ppolicy entries read first.
[[nodiscard]] auto needs_policies(report_kind kind) -> bool;
// The search; an error when it cannot be run (no readable password policy).
[[nodiscard]] auto build_report(report_kind kind, int days, const report_context &context)
  -> std::expected<report_query, std::string>;
// Whether an entry the report's search returned belongs in it; adds the
// computed columns' values to `e`.
[[nodiscard]] auto report_keeps(report_kind kind, int days, const report_context &context, ldap::entry &e) -> bool;

}// namespace browser
