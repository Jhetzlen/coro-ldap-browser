// Active Directory's deleted objects (MS-ADTS 3.1.1.5.5): what the Deleted
// view lists from CN=Deleted Objects, read with the Show Deleted control
// (ldap::ad::show_deleted), and the undelete that restores one (MS-ADTS
// 3.1.1.5.3.7.2). No LDAP I/O: session_recycle.cpp reads and writes.
#pragma once

#include "live.hpp"
#include "model.hpp"

#include "jhetz/ldap/entry.hpp"
#include "jhetz/ldap/error.hpp"
#include "jhetz/ldap/operations.hpp"

#include <chrono>
#include <cstddef>
#include <deque>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace browser {

// GUID_DELETED_OBJECTS_CONTAINER_W (MS-ADTS 6.1.1.4): the naming context
// head's wellKnownObjects value for its Deleted Objects container.
inline constexpr std::string_view deleted_objects_guid = "18E2EA80684F11D2B9AA00C04F79F805";

// A deleted object as the Deleted view lists it.
struct deleted_object
{
	std::string dn{};// now: "CN=Jane\0ADEL:<guid>,CN=Deleted Objects,..."
	std::string rdn_type{};// of its RDN: "CN", "OU"...
	std::string name{};// its RDN value before the delete
	std::string last_known_parent{};// where it was
	std::string object_class{};// the most specific one
	entry_kind kind = entry_kind::other;
	std::optional<std::chrono::sys_seconds> deleted_at{};// whenChanged
	// With the Recycle Bin on: past its deleted-object lifetime, a tombstone
	// that can no longer be restored.
	bool recycled = false;
};

// The attributes a listing asks for.
[[nodiscard]] auto deleted_object_attributes() -> std::vector<std::string>;

// An RDN value without AD's delete mangling: "Jane\nDEL:<guid>" is "Jane".
[[nodiscard]] auto deleted_name(std::string_view rdn_value) -> std::string;
// A DN one of whose RDNs is so mangled: a deleted object, or under one.
[[nodiscard]] auto is_deleted_dn(std::string_view dn) -> bool;

// The listing's row for an entry read below CN=Deleted Objects; nullopt for
// the container itself or a DN that does not parse. The name is
// msDS-LastKnownRDN when the server keeps it (Recycle Bin), else the RDN
// value unmangled.
[[nodiscard]] auto read_deleted_object(const ldap::entry &e) -> std::optional<deleted_object>;

// The Deleted Objects container of naming context `nc`, from its head's
// wellKnownObjects values (DN-Binary "B:32:<guid>:<dn>"), else
// "CN=Deleted Objects,<nc>".
[[nodiscard]] auto deleted_objects_container(const std::vector<std::string> &well_known_objects, std::string_view nc)
  -> std::string;

// Whether msDS-EnabledFeature (on CN=Partitions of the configuration
// naming context) names the Recycle Bin Feature.
[[nodiscard]] auto recycle_bin_enabled(const std::vector<std::string> &enabled_features) -> bool;

// The DN the object gets back below `parent`: its RDN type and name there.
[[nodiscard]] auto restore_dn(const deleted_object &o, std::string_view parent) -> ldap::result<std::string>;

// The undelete: a ModifyRequest on the deleted object that removes isDeleted
// and replaces distinguishedName with `new_dn`, with the Show Deleted
// control (MS-ADTS 3.1.1.5.3.7.2).
[[nodiscard]] auto undelete_request(std::string_view deleted_dn, std::string_view new_dn)
  -> ldap::result<ldap::modify_params>;

// The objects whose name, class or last known parent contain `text`
// (ignoring case), newest delete first.
[[nodiscard]] auto filter_deleted(const std::vector<deleted_object> &all, std::string_view text)
  -> std::vector<const deleted_object *>;

// The live feed's latest delete of `dn` in `newest_first`; null if none.
[[nodiscard]] auto find_deletion(const std::deque<live_event> &newest_first, std::string_view dn) -> const live_event *;

// The Deleted view of a tab (app_recycle.cpp).
struct recycle_view
{
	std::vector<deleted_object> items{};
	std::optional<bool> recycle_bin{};// the optional feature on; nullopt: not known
	std::vector<std::string> containers{};// where they were listed
	bool loading = false;
	bool loaded = false;
	std::string error{};
	std::string error_details{};
	std::string note{};// why the list may be incomplete
	std::string filter{};
	std::string selected{};// the DN of the row chosen
	int generation = 0;// one per listing: older answers are dropped
	// The restore dialog's object, and where it goes.
	std::optional<deleted_object> restoring{};
	std::string restore_parent{};
};

}// namespace browser
