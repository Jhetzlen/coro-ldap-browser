// What the bound identity may do on an entry: Active Directory's constructed
// allowedAttributesEffective / allowedChildClassesEffective / sDRightsEffective,
// or the Get Effective Rights control's attributeLevelRights / entryLevelRights
// (389-DS, OpenLDAP and others listing it); read through session::read_rights().
// Parsing, and what edit mode makes of it against the schema's MUST/MAY. No I/O.
#pragma once

#include "directory_schema.hpp"

#include "jhetz/ldap/entry.hpp"

#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace browser {

// The Get Effective Rights request control (draft-ietf-ldapext-acl-model,
// Sun/389-DS): its value is the authzId ("dn:…") whose rights are returned.
inline constexpr std::string_view effective_rights_oid = "1.3.6.1.4.1.42.2.27.9.5.2";

// sDRightsEffective bits: the parts of the security descriptor that can be written.
inline constexpr std::uint32_t sd_owner = 0x1;
inline constexpr std::uint32_t sd_group = 0x2;
inline constexpr std::uint32_t sd_dacl = 0x4;
inline constexpr std::uint32_t sd_sacl = 0x8;

enum class rights_source : std::uint8_t { unknown, active_directory, effective_rights };

enum class allowance : std::uint8_t { unknown, allowed, refused };

struct entry_rights
{
	rights_source source = rights_source::unknown;
	std::string dn{};
	// Attributes the server rated, as it names them: writable ones, and
	// (Get Effective Rights) those listed without "w". On Active Directory
	// every attribute left out of allowedAttributesEffective is refused.
	std::vector<std::string> writable{};
	std::vector<std::string> read_only{};
	// Active Directory's allowedAttributes: what the entry's object classes
	// allow, rights aside; "Add attribute" falls back on it without a schema.
	bool class_allowed_known = false;
	std::vector<std::string> class_allowed{};
	// allowedChildClassesEffective (Active Directory only).
	bool child_classes_known = false;
	std::vector<std::string> child_classes{};
	allowance create_children = allowance::unknown;
	allowance remove = allowance::unknown;
	allowance rename = allowance::unknown;// ModifyDN: rename and move
	std::optional<std::uint32_t> security_descriptor{};// sDRightsEffective

	[[nodiscard]] auto known() const noexcept -> bool { return source != rights_source::unknown; }
	// Whether `attribute` may be written; unknown when the server did not say.
	// `schema` matches aliases (an attribute's other NAMEs, its OID).
	[[nodiscard]] auto write(std::string_view attribute, const directory_schema *schema = nullptr) const
	  -> allowance;
};

// "cn:rscwo, sn:rsc, telephoneNumber:none": attribute, rights letters ("none": "").
[[nodiscard]] auto parse_attribute_level_rights(std::string_view text)
  -> std::vector<std::pair<std::string, std::string>>;

// Active Directory: an entry read with the three constructed attributes.
[[nodiscard]] auto ad_rights(const ldap::entry &e) -> entry_rights;
// The Get Effective Rights control's entry; unknown when it carries neither
// entryLevelRights nor attributeLevelRights (a server that ignored the control).
[[nodiscard]] auto effective_rights(const ldap::entry &e) -> entry_rights;

// What the entry read asks for besides the rights: the entry's attributes
// and those its object classes allow, each once (Get Effective Rights rates
// only the attributes requested).
[[nodiscard]] auto rights_request_attributes(const ldap::entry &user, const directory_schema *schema)
  -> std::vector<std::string>;

// The authzId the control carries: "dn:" and the bind DN, else the Who am I?
// answer when it names a DN ("dn:…"); "dn:" (anonymous) otherwise.
[[nodiscard]] auto rights_authz_id(std::string_view bind_dn, std::string_view who_am_i = {}) -> std::string;

// The writable attributes, sorted: of the object classes' MUST/MAY when
// `allowed` lists any (canonical names), else as the server names them.
[[nodiscard]] auto writable_attributes(const entry_rights &r,
  const allowed_attributes &allowed,
  const directory_schema *schema = nullptr) -> std::vector<std::string>;

// "Add attribute": `addable` (schema-allowed and absent) without the refused
// ones; with no schema, the writable attributes not present in `present`.
[[nodiscard]] auto addable_with_rights(const entry_rights &r,
  std::span<const std::string> addable,
  std::span<const std::string> present,
  const directory_schema *schema = nullptr) -> std::vector<std::string>;

// The child classes the identity may create, sorted: allowedChildClassesEffective,
// structural ones only when the schema knows them; empty when unknown.
[[nodiscard]] auto creatable_classes(const entry_rights &r, const directory_schema *schema = nullptr)
  -> std::vector<std::string>;

// Whether a new entry of these classes may go below the entry: refused when
// the child classes are known and none of `classes` is among them, or
// creating children is known to be refused.
[[nodiscard]] auto may_create(const entry_rights &r, std::span<const std::string> classes) -> allowance;

// The entry header's indicator and its popover.
struct rights_summary
{
	int tone = 0;// 0 unknown, 1 read only, 2 can change something
	std::string label{};// "Rights unknown", "Read only", "Can edit 12 attributes · delete"
	std::string source{};// where the answer comes from
	std::vector<std::string> writable{};
	std::vector<std::string> child_classes{};
	std::vector<std::pair<std::string, allowance>> actions{};// "Create child entries", "Delete", "Rename or move"...
};

[[nodiscard]] auto summarize(const entry_rights &r,
  const allowed_attributes &allowed,
  const directory_schema *schema = nullptr) -> rights_summary;

// Why an action is refused, for a disabled button; empty when not known to be.
[[nodiscard]] auto refusal(const entry_rights &r, std::string_view action) -> std::string;

}// namespace browser
