// What a value says beyond its text: a DN to open, a date, a certificate,
// Active Directory's SIDs, GUIDs, FILETIMEs and flags. No I/O, no UI.
#pragma once

#include "directory_schema.hpp"
#include "model.hpp"
#include "time_format.hpp"

#include <chrono>
#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace browser {

enum class value_kind : std::uint8_t {
	plain,
	dn,// DN, or Name and Optional UID ("dn#'0101'B")
	time,// GeneralizedTime
	certificate,// X.509, DER or PEM
	sid,// AD objectSid, sIDHistory...
	guid,// AD objectGUID...
	filetime,// AD Large Integer dates: lastLogon, pwdLastSet, accountExpires...
	interval,// AD Large Integer intervals: maxPwdAge, lockoutDuration...
	account_control,// AD userAccountControl
	group_type,// AD groupType
};

// From the attribute's syntax OID (empty: unknown) and its name.
[[nodiscard]] auto value_kind_of(std::string_view attribute, std::string_view syntax_oid) -> value_kind;

struct value_insight
{
	std::string summary{};// one line in place of the raw value; empty: shown as is
	std::string details{};// lines for the value panel ("Subject: ..."), may be empty
	std::string link{};// a DN to open
};

[[nodiscard]] auto describe_value(value_kind kind,
  std::string_view attribute,
  std::string_view value,
  std::chrono::system_clock::time_point now,
  const date_formatter &dates = system_dates()) -> value_insight;

// For attribute_rows(): fills each row's summary, details and link, with
// the schema's syntaxes when there is one.
[[nodiscard]] auto value_describer(std::shared_ptr<const directory_schema> schema,
  std::chrono::system_clock::time_point now = std::chrono::system_clock::now(),
  date_formatter dates = system_dates()) -> row_describer;

// GeneralizedTime (RFC 4517 section 3.3.13): fractions of a second, minute
// or hour, and Z or a ±hh[mm] offset; nullopt if malformed.
[[nodiscard]] auto parse_generalized_time(std::string_view text)
  -> std::optional<std::chrono::sys_time<std::chrono::milliseconds>>;
// "just now", "5 minutes ago", "in 3 days", "2 years ago".
[[nodiscard]] auto relative_time(std::chrono::sys_seconds t, std::chrono::sys_seconds now) -> std::string;
// "2026-11-24 10:00:00 UTC", for the value panel next to the local time.
[[nodiscard]] auto utc_text(std::chrono::sys_seconds t) -> std::string;

// "S-1-5-21-…"; empty if malformed.
[[nodiscard]] auto sid_text(std::string_view raw) -> std::string;
// "c1b4…-…" (MS-DTYP byte order); empty if malformed.
[[nodiscard]] auto guid_text(std::string_view raw) -> std::string;
// A FILETIME date with AD's sentinels: "Never", "Must change at next logon"...;
// empty if malformed.
[[nodiscard]] auto filetime_text(std::string_view attribute,
  std::string_view decimal,
  std::chrono::system_clock::time_point now,
  const date_formatter &dates = system_dates()) -> std::string;
// A negative tick interval: "42 days", "30 minutes", "Forever"; empty if malformed.
[[nodiscard]] auto interval_text(std::string_view decimal) -> std::string;
// The names of userAccountControl's bits set (MS-ADTS 2.2.16), unknown ones in hex.
[[nodiscard]] auto account_control_flags(std::uint32_t flags) -> std::vector<std::string>;
// groupType (MS-ADTS 2.2.12): "Security" or "Distribution", then the scope.
[[nodiscard]] auto group_type_flags(std::uint32_t flags) -> std::vector<std::string>;

struct certificate_info
{
	std::string subject{};// RFC 2253, UTF-8
	std::string issuer{};
	std::chrono::sys_seconds not_before{};
	std::chrono::sys_seconds not_after{};
	std::string serial{};// hex
	std::string sha256{};// "AB:CD:…"
	std::string key{};// "EC 256 bits", "RSA 2048 bits"
};

// An X.509 certificate, DER or PEM; nullopt if it does not parse.
[[nodiscard]] auto decode_certificate(std::string_view bytes) -> std::optional<certificate_info>;

}// namespace browser
