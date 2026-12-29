// One LDAP session over ldap::client, coro-ldap's async pool, here of one
// connection that reconnects (backoff, idle checks, the bind redone by its
// session setup): what the browser reads from the directory. Its operations
// are coroutines on the app's one I/O thread (runtime.hpp); create, use and
// destroy it there.
#pragma once

#include "ad_account.hpp"
#include "bulk_edit.hpp"
#include "change_log.hpp"
#include "connect_params.hpp"
#include "directory_schema.hpp"
#include "edit.hpp"
#include "groups.hpp"
#include "ldif.hpp"
#include "membership.hpp"
#include "model.hpp"
#include "ranged.hpp"
#include "recycle_bin.hpp"
#include "reports.hpp"
#include "request_slots.hpp"
#include "rights.hpp"
#include "schema_catalog.hpp"
#include "search.hpp"
#include "server_info.hpp"

#include "runtime.hpp"

#include "jhetz/ldap/client.hpp"
#include "jhetz/ldap/connection.hpp"
#include "jhetz/ldap/sasl.hpp"

#include <chrono>
#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <set>
#include <span>
#include <stop_token>
#include <utility>

#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

namespace browser {

// An entry's user attributes ("*") and operational ones ("+"), read apart.
struct entry_data
{
	ldap::entry user{};
	ldap::entry operational{};
	// It has a password this identity may know of; the password itself is never read.
	bool has_password = false;
};

struct search_hits
{
	std::vector<search_hit> entries{};
	// Why the result is incomplete (a limit, references); empty if complete.
	std::string note{};
	// Cut short by a size, time or administrative limit, or a page.
	bool limited = false;
	// Where the next page starts, when the server pages the results.
	std::optional<page_token> next{};

	// `note` for a list that shows `shown` entries: a caller that drops some
	// (a report's post-filter) counts what it kept, every page so far.
	[[nodiscard]] auto note_for(std::size_t shown) const -> std::string;
};

// The limits a search asks the server for.
inline constexpr int search_size_limit = 200;
inline constexpr std::chrono::seconds search_time_limit{ 10 };

// Entries a membership picker's search shows.
inline constexpr int picker_size_limit = 50;

// Entries per page of a one-level listing.
inline constexpr std::int32_t tree_page_size = 1000;

// One page of a subtree read for a compare; `next` while more are left.
struct entry_page
{
	std::vector<ldap::entry> entries{};
	std::optional<page_token> next{};
	bool limited = false;// a server limit cut it short
};

struct undo_report
{
	std::size_t total = 0;
	std::size_t undone = 0;
	bool stopped = false;
	std::vector<std::string> failures{};// a sentence each
	std::vector<std::string> notes{};// undone, but not quite as it was
	std::vector<std::string> touched{};// the entries written, by their DN now
	std::vector<std::pair<std::string, std::string>> moved{};// from, to
	std::vector<std::string> removed{};
};

// Controls the root DSE lists in supportedControl.
struct server_support
{
	bool paged = false;// RFC 2696
	bool sort = false;// RFC 2891
	bool vlv = false;// draft-ietf-ldapext-ldapv3-vlv-09
	bool effective_rights = false;// Get Effective Rights (rights.hpp)
	bool assertion = false;// RFC 4528: not on Active Directory or Samba
};

// active_directory_capability, ad_lds_capability: server_info.hpp.

// How far a subtree delete got.
struct delete_report
{
	std::size_t deleted = 0;
	std::size_t total = 0;
	std::optional<ldap::error> failure{};
	std::string failed_dn{};
	bool stopped = false;// cancelled: the rest not sent
};

// What a dry run has done so far: the DNs earlier records would add or
// remove, in a normalized form.
struct dry_run
{
	std::set<std::string> added{};
	std::set<std::string> removed{};
	std::set<std::string> cut{};// removed with everything below (Tree delete)
	std::set<std::string> changed{};// modified
	// Whether each entry was there before the import (session::prefetch()).
	std::map<std::string, bool, std::less<>> known{};
};

// An account as session::read_account() reads it.
struct account_read
{
	ldap::entry attributes{};// userAccountControl, the constructed flags and expiry, lockoutTime...
	ad_policy policy{};// its domain's
	std::optional<password_policy> password{};// ppolicy: the policy in effect, when readable
	bool policy_pending = false;// ppolicy: the default policy was not looked for yet
	bool encrypted = false;// TLS or a SASL confidentiality layer: unicodePwd can be written
};

// Active Directory's deleted objects, as session::deleted_objects() lists them.
struct deleted_listing
{
	std::vector<deleted_object> items{};
	std::optional<bool> recycle_bin{};// the optional feature on; nullopt: not known
	std::vector<std::string> containers{};// the Deleted Objects containers read
	std::string note{};// what is left out
};

// Memberships added back after a restore (session::readd_memberships()).
struct regroup_report
{
	std::size_t added = 0;
	std::vector<std::string> failures{};// "group: why"
};

// Connected and bound as `p` says; `connect_timeout` caps the connect.
[[nodiscard]] auto open_connection(connect_params p,
  std::optional<std::chrono::milliseconds> connect_timeout = std::nullopt) -> task<ldap::result<ldap::connection>>;

// The SASL mechanisms the server lists (root DSE), asked before any sign-in:
// no name or password is sent. Empty when it lists none.
[[nodiscard]] auto published_mechanisms(connect_params p) -> task<ldap::result<std::vector<std::string>>>;

// The entryCSN (or else modifyTimestamp) an update asserts, as read.
[[nodiscard]] auto change_guard(const entry_data &e) -> std::optional<std::pair<std::string, std::string>>;

class session
{
  public:
	session(session &&) noexcept;
	auto operator=(session &&) noexcept -> session &;
	session(const session &) = delete;
	auto operator=(const session &) -> session & = delete;
	~session();

	// Checked with one connection first (a wrong address or password fails at
	// once), which also reads the root DSE and schema; later operations go
	// through the pool. `notice` gets the pool's reconnection news, on its
	// I/O thread.
	[[nodiscard]] static auto open(connect_params p, std::function<void(std::string)> notice = {})
	  -> task<ldap::result<session>>;
	// A root DSE read: connects again when the connection was lost.
	[[nodiscard]] auto ping() -> task<ldap::result<void>>;

	// The base DN given, or the naming contexts.
	[[nodiscard]] auto roots() const noexcept -> const std::vector<std::string> & { return roots_; }

	// One-level search, (objectClass=*), asking only for hasSubordinates;
	// every page.
	[[nodiscard]] auto children(std::string_view dn) -> task<ldap::result<std::vector<tree_child>>>;
	// One page: the first when `from` is null, else the one it points to.
	// Past one page, sorted by the server on the first child's naming
	// attribute when it can, by Virtual List View offsets when it has VLV,
	// else Simple Paged Results; a cookie the server forgot (another paged
	// search on this connection) restarts and skips what was loaded.
	[[nodiscard]] auto children_page(std::string_view dn,
	  const page_token *from = nullptr,
	  std::int32_t page_size = tree_page_size) -> task<ldap::result<children_page>>;
	// Base-object reads of the user, then the operational attributes.
	[[nodiscard]] auto read(std::string_view dn) -> task<ldap::result<entry_data>>;
	// A raw RFC 4515 filter.
	[[nodiscard]] auto search(std::string_view base, ldap::search_scope scope, std::string_view filter)
	  -> task<ldap::result<search_hits>>;
	// What the search box typed means (build_quick_filter over
	// search_attributes()), abandoned when `stop` is requested; each hit's
	// cells hold the values of `columns` (the results table).
	[[nodiscard]] auto quick_search(std::string_view base,
	  ldap::search_scope scope,
	  std::string_view text,
	  match_mode mode,
	  std::stop_token stop = {},
	  int size_limit = search_size_limit,
	  const page_token *from = nullptr,
	  std::vector<std::string> columns = {}) -> task<ldap::result<search_hits>>;
	// The OpenLDAP password policies (pwdPolicy entries)
	// below the roots that the identity can read (session_reports.cpp).
	[[nodiscard]] auto password_policies() -> task<ldap::result<std::vector<password_policy>>>;
	// The entry `dn` with `attributes` (a base-object search); nullopt when
	// the server returns none.
	[[nodiscard]] auto read_one(std::string_view dn,
	  std::vector<std::string> attributes,
	  ldap::search_controls controls = {}) -> task<ldap::result<std::optional<ldap::entry>>>;
	[[nodiscard]] auto read_one(const ldap::dn &dn,
	  std::vector<std::string> attributes,
	  ldap::search_controls controls = {}) -> task<ldap::result<std::optional<ldap::entry>>>;

	[[nodiscard]] auto support() const noexcept -> const server_support & { return support_; }

	// From the schema, or the defaults; on Active Directory what anr covers.
	[[nodiscard]] auto search_attributes() const noexcept -> const std::vector<std::string> &
	{
		return search_attributes_;
	}
	// AD DS or Samba AD (server_info.hpp's domain_controller()): anr, in-chain
	// membership, account state. Not AD LDS.
	[[nodiscard]] auto active_directory() const noexcept -> bool { return domain_controller(kind_); }
	// What the root DSE says the server is (detect_server()).
	[[nodiscard]] auto kind() const noexcept -> server_kind { return kind_; }
	// The root DSE lists Password Modify (RFC 3062) in supportedExtension.
	[[nodiscard]] auto password_modify() const noexcept -> bool { return password_modify_; }
	// live_changes_available(); true when the root DSE could not be read.
	[[nodiscard]] auto live_changes() const noexcept -> bool { return live_changes_; }

	// Null when the schema could not be read.
	[[nodiscard]] auto schema() const noexcept -> const std::shared_ptr<const directory_schema> & { return schema_; }

	// One ModifyRequest, guarded by `guard` (attribute, value as read) when
	// given: an assertion control, or where the server has none (Active
	// Directory, Samba) a delete of that value and an add of the new one when
	// the request replaces that attribute. `controls` go with the request, here
	// and in the writes below; an undo sends none.
	[[nodiscard]] auto modify(std::string_view dn,
	  std::vector<ldap::modify_change> changes,
	  const std::optional<std::pair<std::string, std::string>> &guard,
	  std::vector<ldif_control> controls = {}) -> task<ldap::result<void>>;
	[[nodiscard]] auto add(std::string_view dn,
	  const std::vector<edit_attribute> &attributes,
	  std::vector<ldif_control> controls = {}) -> task<ldap::result<void>>;
	// ModifyDN; empty `new_superior`: the same parent. Returns the new DN.
	[[nodiscard]] auto rename(std::string_view dn,
	  std::string_view new_rdn,
	  bool delete_old_rdn,
	  std::string_view new_superior = {},
	  std::vector<ldif_control> controls = {}) -> task<ldap::result<std::string>>;
	// Password Modify (RFC 3062) for `dn`; an empty password lets the server
	// generate one, which is returned.
	[[nodiscard]] auto set_password(std::string_view dn, std::string new_password)
	  -> task<ldap::result<std::optional<std::string>>>;
	// `dn` and everything below it, deepest first.
	[[nodiscard]] auto subtree(std::string_view dn) -> task<ldap::result<std::vector<std::string>>>;
	// Deletes a run of equally deep DNs (a level: subtree() lists the deepest
	// first) at a time, its deletes in flight together; stops after a level
	// with an error, reporting its first in order. `progress` gets the count.
	// Once `stop` is requested no further delete is sent (stopped); those in
	// flight are let finish, never abandoned. `controls` go with each delete;
	// when may_delete_tree(), what is below each DN is recorded too.
	[[nodiscard]] auto remove(const std::vector<std::string> &dns,
	  const std::function<void(std::size_t)> &progress = {},
	  std::stop_token stop = {},
	  std::vector<ldif_control> controls = {}) -> task<delete_report>;

	// User attributes ("*") of `base` and what `scope` takes below it, every
	// page, parents before children.
	[[nodiscard]] auto entries(std::string_view base, ldap::search_scope scope)
	  -> task<ldap::result<std::vector<ldap::entry>>>;
	// One page of `base` and what `scope` takes below it, user attributes
	// ("*"); the first page when `from` is null. Without paging support,
	// one search of at most `page_size` entries.
	[[nodiscard]] auto entries_page(std::string_view base,
	  ldap::search_scope scope,
	  const page_token *from,
	  std::int32_t page_size,
	  std::stop_token stop = {}) -> task<ldap::result<entry_page>>;
	// User attributes of each DN, in order, ranged values completed; read
	// together as read_entries() does. no_such_object when one is missing.
	[[nodiscard]] auto entries(std::span<const std::string> dns) -> task<ldap::result<std::vector<ldap::entry>>>;
	// The entries `dns` name, by dn_key(), with `attributes`, read at once: on
	// Active Directory one search per 50 under their naming context, else one
	// base read each, in flight together. One left out: no such entry, or not
	// readable. With `failed`, the DNs (by dn_key()) whose read the server
	// refused or could not answer, with why: absent from the map, yet not
	// known not to exist (no_such_object, or not returned, means absent).
	[[nodiscard]] auto read_entries(std::vector<std::string> dns,
	  std::vector<std::string> attributes,
	  std::unordered_map<std::string, ldap::error> *failed = nullptr)
	  -> task<ldap::result<std::unordered_map<std::string, ldap::entry>>>;
	// Whether each entry a dry run of `records` asks about exists (their DNs,
	// parents, new superiors and new names), read in one batched pass into
	// state.known; a failed read leaves it to check() (session_ldif.cpp).
	[[nodiscard]] auto prefetch(const std::vector<ldif_record> &records, dry_run &state) -> task<void>;
	// Why the record would fail (read only, after the earlier records of
	// `state`); empty if it would go through (session_ldif.cpp).
	[[nodiscard]] auto check(const ldif_record &r, dry_run &state) -> task<std::string>;
	// The record's add, modify, delete or modrdn, with its controls. A No-Op
	// the server answers with noOperation went through.
	[[nodiscard]] auto apply(const ldif_record &r) -> task<ldap::result<void>>;

	// The group's members, nested groups expanded, memberUid names found by uid.
	// (limits by value: a coroutine, started after the caller's temporaries end.)
	[[nodiscard]] auto group_members(std::string_view dn, group_limits limits = {})
	  -> task<ldap::result<group_listing>>;
	// The groups `dn` is in, directly or nested: by memberOf where the server
	// keeps it (with the primary group on Active Directory), else member /
	// uniqueMember / memberUid searches. A level of nesting at a time.
	[[nodiscard]] auto group_memberships(std::string_view dn, group_limits limits = {})
	  -> task<ldap::result<group_listing>>;
	// The same on Active Directory with the nesting resolved by the server
	// (session_token_groups.cpp): one base read of tokenGroups (security
	// groups only) and memberOf, then one objectSid search per 100 SIDs under
	// each root, in flight together; the direct groups no SID named
	// (distribution groups) read by DN. Flat: no via. group_memberships()
	// elsewhere, or when tokenGroups is not returned.
	[[nodiscard]] auto token_memberships(std::string_view dn, group_limits limits = {})
	  -> task<ldap::result<group_listing>>;
	// Whether `member` is in `group`, directly or nested, on Active Directory:
	// one base search of the group, (member:1.2.840.113556.1.4.1941:=member).
	[[nodiscard]] auto nested_member(std::string_view member, std::string_view group) -> task<ldap::result<bool>>;

	// Group membership changes (session_membership.cpp). The pickers' search:
	// `text` as the quick search takes it, below every root, only groups
	// when `groups_only`; abandoned when `stop` is requested.
	[[nodiscard]] auto pick_entries(std::string text,
	  bool groups_only,
	  std::stop_token stop = {},
	  int size_limit = picker_size_limit) -> task<ldap::result<search_hits>>;
	// The groups (classes, member values, primaryGroupToken) and the members
	// (uid, primaryGroupID) a change is planned from; a member without a DN
	// is kept as given.
	[[nodiscard]] auto membership_state(std::vector<std::string> groups, std::vector<member_subject> subjects)
	  -> task<ldap::result<membership_context>>;
	// The plan's modify requests, one per group, in order, each tried.
	[[nodiscard]] auto apply_membership(const membership_plan &plan) -> task<std::vector<membership_outcome>>;

	// Bulk edits of search results (session_bulk.cpp): what plan_bulk() needs
	// for `request` on `dns`, read together (read_entries(); the group through
	// membership_state()). The plan's modifies, in order, bulk_window() at a
	// time; once `stop` is requested no further one is sent (not_sent), those
	// sent are let finish. `progress` gets the count answered.
	[[nodiscard]] auto bulk_state(bulk_request request, std::vector<std::string> dns)
	  -> task<ldap::result<bulk_context>>;
	[[nodiscard]] auto apply_bulk(const bulk_plan &plan,
	  std::stop_token stop = {},
	  std::function<void(std::size_t)> progress = {}) -> task<std::vector<bulk_outcome>>;

	// The root DSE, and cn=Monitor's counters when they can be read; with
	// `opened_root_dse`, the root DSE open() read (no request for it).
	[[nodiscard]] auto read_server_info(bool opened_root_dse = false) -> task<ldap::result<server_info>>;
	// The root DSE as open() read it, described (vendor, version...); no
	// monitor counters. Nullopt when it could not be read.
	[[nodiscard]] auto opened_server_info() const -> std::optional<server_info>;
	// The subschema subentry's definitions, for browsing.
	[[nodiscard]] auto read_schema() -> task<ldap::result<schema_catalog>>;

	// Accounts (session_account.cpp). Which kind this server's entries can be;
	// nullopt when it keeps no account state the browser knows: neither
	// Active Directory, AD LDS nor an OpenLDAP with the ppolicy overlay.
	[[nodiscard]] auto accounts() const -> std::optional<account_kind>;
	// The entry's account attributes, the constructed ones included, the
	// policy in effect (Active Directory: its domain's, read once per domain)
	// and whether the connection is encrypted. OpenLDAP's default policy takes
	// a search of the directory, once: without find_policy it is left out and
	// policy_pending says so.
	[[nodiscard]] auto read_account(std::string_view dn, bool find_policy = true) -> task<ldap::result<account_read>>;
	[[nodiscard]] auto account_modify(std::string_view dn, account_change change) -> task<ldap::result<void>>;
	// ldap::ad::reset_password and change_password: one modify of unicodePwd,
	// refused before sending on a connection neither TLS nor a SASL
	// confidentiality layer protects (client_errc::tls_required).
	[[nodiscard]] auto reset_password(std::string dn, std::string password) -> task<ldap::result<void>>;
	[[nodiscard]] auto change_password(std::string dn, std::string old_password, std::string new_password)
	  -> task<ldap::result<void>>;
	// The bound identity's new password, for the binds of later connections.
	void use_password(std::string password);

	// What the bound identity may do on `dn` (session_rights.cpp): on Active
	// Directory its constructed attributes, else the Get Effective Rights
	// control on `attributes` when the root DSE lists it; unknown otherwise.
	[[nodiscard]] auto read_rights(std::string_view dn, std::vector<std::string> attributes)
	  -> task<ldap::result<entry_rights>>;

	// Active Directory's Recycle Bin (session_recycle.cpp): the deleted
	// objects below each Deleted Objects container (Show Deleted control),
	// with whether the Recycle Bin optional feature is on; none elsewhere.
	[[nodiscard]] auto deleted_objects() -> task<ldap::result<deleted_listing>>;
	// msDS-EnabledFeature on CN=Partitions names the Recycle Bin Feature;
	// nullopt when it cannot be read.
	[[nodiscard]] auto recycle_bin_state() -> task<std::optional<bool>>;
	// The undelete of `deleted_dn` to `new_dn` (recycle_bin.hpp's
	// undelete_request(): needs the Reanimate-Tombstones right).
	[[nodiscard]] auto undelete(std::string_view deleted_dn, std::string_view new_dn) -> task<ldap::result<void>>;
	// Each lost membership added back, one modify per group; a value already
	// there counts as added.
	[[nodiscard]] auto readd_memberships(std::vector<lost_membership> groups) -> task<regroup_report>;


	// session_history.cpp: every write from here on recorded in `log`, as `who`'s.
	void record_in(std::shared_ptr<change_log> log, std::string who);
	// While the returned object lives, the writes recorded are one change,
	// `label`. Writes run one job at a time, so none of another's gets in.
	class batch_scope;
	[[nodiscard]] auto together(std::string label) -> batch_scope;
	// Takes the changes `ids` back, in the order given (the newest first):
	// each only if what it did is still there. What was undone is recorded
	// too, and can be undone in turn.
	[[nodiscard]] auto undo(std::vector<std::uint64_t> ids,
	  std::stop_token stop = {},
	  std::function<void(std::size_t)> progress = {}) -> task<undo_report>;

	void close();

  private:
	// Groups matching `filter` under the roots, every page.
	// The requests themselves; the public functions record them.
	[[nodiscard]] auto send_modify(std::string_view dn,
	  std::vector<ldap::modify_change> changes,
	  const std::optional<std::pair<std::string, std::string>> &guard,
	  const std::vector<ldif_control> &controls) -> task<ldap::result<void>>;
	[[nodiscard]] auto send_add(std::string_view dn,
	  const std::vector<edit_attribute> &attributes,
	  const std::vector<ldif_control> &controls) -> task<ldap::result<void>>;
	[[nodiscard]] auto send_rename(std::string_view dn,
	  std::string_view new_rdn,
	  bool delete_old_rdn,
	  std::string_view new_superior,
	  const std::vector<ldif_control> &controls) -> task<ldap::result<std::string>>;
	[[nodiscard]] auto send_remove(const std::vector<std::string> &dns,
	  const std::function<void(std::size_t)> &progress,
	  std::stop_token stop,
	  const std::vector<ldif_control> &controls) -> task<delete_report>;
	// control_supported() by the root DSE open() read; nullopt without one.
	[[nodiscard]] auto supports(std::string_view oid) const -> std::optional<bool>;
	// Whether a No-Op among `controls` keeps the request from changing
	// anything: a critical one, or one the server is known to take.
	[[nodiscard]] auto changes_nothing(const std::vector<ldif_control> &controls) const -> bool;
	// Whether a delete with `controls` may take everything below the entry: a
	// Tree delete among them that the server is not known to lack.
	[[nodiscard]] auto may_delete_tree(const std::vector<ldif_control> &controls) const -> bool;
	// Its id; `log_` is set.
	auto record(change_record r) -> std::uint64_t;
	void record_password(std::string_view dn);
	// What a delete of `dns` takes: the entries, the groups that list them.
	[[nodiscard]] auto snapshot(const std::vector<std::string> &dns) -> task<change_record>;
	[[nodiscard]] auto undo_one(const change_record &r, undo_report &report) -> task<std::expected<void, std::string>>;
	struct snapshot_step;
	struct undo_step;

	[[nodiscard]] auto find_groups(std::string filter) -> task<ldap::result<std::vector<group_ref>>>;
	[[nodiscard]] auto find_groups(ldap::filter filter) -> task<ldap::result<std::vector<group_ref>>>;
	// The entries each memberUid value names, added to `info`.
	[[nodiscard]] auto resolve_uids(const std::vector<std::string> &uids, member_info &info) -> task<ldap::result<void>>;
	auto load_schema(ldap::connection &c, const ldap::entry *root_dse) -> task<void>;
	// Runs f(lease) on the pool's connection; once more on a new one when it
	// was lost (reads) or the request never left (any).
	template<class F>
	auto on_lease(bool read, F f) -> task<detail::made_value_t<F, ldap::connection &>>;
	// f() holding one of paged_slots_, for a sequence of paged, sorted or VLV
	// requests that must not overlap another's on the connection.
	template<class F> auto in_paged_slot(F f) -> task<detail::made_value_t<F>>;
	// The orderingRule a sort on `attribute` names: empty when the schema
	// gives the attribute an ORDERING (or on Active Directory), else the
	// standard one that goes with its EQUALITY (OpenLDAP refuses to sort cn,
	// which has none, unless told caseIgnoreOrderingMatch).
	[[nodiscard]] auto ordering_rule_for(const std::string &attribute) const -> std::string;
	// One search, every page of one: reads through on_lease.
	[[nodiscard]] auto find(const ldap::search_params &request) -> task<ldap::result<ldap::search_result>>;
	[[nodiscard]] auto find_paged(const ldap::search_params &request, std::int32_t page_size)
	  -> task<ldap::result<ldap::search_result>>;
	[[nodiscard]] auto exists(std::string_view dn, ldap::search_controls controls = {}) -> task<ldap::result<bool>>;
	// read_one() on a connection already leased.
	[[nodiscard]] static auto read_one(ldap::connection &conn,
	  const ldap::dn &dn,
	  std::vector<std::string> attributes,
	  ldap::search_controls controls = {}) -> task<ldap::result<std::optional<ldap::entry>>>;
	// Each attribute of `e` that came back as a window of its values
	// (`member;range=0-1499`) completed with all of them (ranged.hpp).
	// Every user (or operational) attribute but the passwords.
	[[nodiscard]] auto readable(bool operational = false) const -> std::vector<std::string>;
	// Asked by name alone (typesOnly): the server sends no value.
	[[nodiscard]] auto has_password(std::string dn) -> task<ldap::result<bool>>;
	[[nodiscard]] auto complete_ranges(ldap::entry &e) -> task<ldap::result<void>>;
	[[nodiscard]] auto run_search(std::string_view base,
	  ldap::search_scope scope,
	  std::string_view filter,
	  const std::vector<std::string> &words,
	  match_mode mode,
	  std::stop_token stop,
	  int size_limit,
	  const page_token *from,
	  const std::vector<std::string> &columns = {}) -> task<ldap::result<search_hits>>;

	session();
	class notices;
	std::unique_ptr<ldap::client> client_{};
	server_support support_{};
	std::shared_ptr<change_log> log_{};// null: nothing recorded
	std::string who_{};
	struct change_batch
	{
		std::uint64_t group = 0;
		std::string label{};
		std::uint64_t undoes = 0;
	};
	std::optional<change_batch> batch_{};
	std::vector<std::string> roots_{};
	std::vector<std::string> search_attributes_{};
	server_kind kind_ = server_kind::unknown;
	bool password_modify_ = false;
	bool live_changes_ = true;
	std::shared_ptr<const directory_schema> schema_{};
	// What the pool binds with, password included (use_password()).
	std::shared_ptr<connect_params> credentials_{};
	[[nodiscard]] auto read_ppolicy_account(std::string dn, bool find_policy) -> task<ldap::result<account_read>>;
	std::map<std::string, ad_policy, std::less<>> policies_{};// by domain DN
	// The default ppolicy's DN once looked for; empty: none found.
	std::optional<std::string> default_policy_{};
	std::optional<std::string> authz_id_{};// the identity Get Effective Rights asks about, once known
	std::optional<ldap::entry> root_dse_{};// as open() read it: every attribute
	// Paged (and sorted, VLV) searches at once on the one connection: one
	// elsewhere (slapd keeps one paged state per connection: a new paged
	// search ends the older one's cookie), a few on Active Directory (below
	// its MaxResultSetsPerConn of 10).
	std::unique_ptr<request_slots> paged_slots_ = std::make_unique<request_slots>(1);
};

class session::batch_scope
{
  public:
	batch_scope(session &s, std::optional<change_batch> batch) : s_(s), before_(std::exchange(s.batch_, std::move(batch)))
	{}
	batch_scope(const batch_scope &) = delete;
	auto operator=(const batch_scope &) -> batch_scope & = delete;
	~batch_scope() { s_.batch_ = std::move(before_); }

  private:
	session &s_;
	std::optional<change_batch> before_;
};

template<class F>
auto session::on_lease(bool read, F f) -> task<detail::made_value_t<F, ldap::connection &>>
{
	using R = detail::made_value_t<F, ldap::connection &>;
	for (int attempt = 0;; ++attempt) {
		auto lease = co_await client_->acquire();
		if (!lease) {
			co_return R(std::unexpected(std::move(lease.error())));
		}
		R r = co_await f(**lease);
		if (r || attempt > 0) {
			co_return r;
		}
		const auto &e = r.error();
		if (e.code != ldap::client_errc::not_sent && !(read && e.code == ldap::cond::connection_lost)) {
			co_return r;
		}
	}
}

template<class F> auto session::in_paged_slot(F f) -> task<detail::made_value_t<F>>
{
	using R = detail::made_value_t<F>;
	auto slot = co_await paged_slots_->take();
	if (!slot) {
		co_return R(std::unexpected(std::move(slot.error())));
	}
	co_return co_await f();
}

struct friendly_error
{
	std::string summary{};
	std::string details{};
};

// LDAP_X_NO_OPERATION (0x410e): OpenLDAP's answer to a request with No-Op that
// would have gone through.
[[nodiscard]] auto no_operation(const ldap::error &e) -> bool;

// For an imported record whose Assertion control (RFC 4528) is false.
inline constexpr std::string_view assertion_does_not_hold = "The record's assertion does not hold for this entry";

// On Active Directory (ctive_directory), the Win32 code a diagnosticMessage
// starts with in ldap::ad::explain()'s words where it has some.
[[nodiscard]] auto explain(const ldap::error &e, bool active_directory = false) -> friendly_error;

// SASL GSSAPI for `p`; null without GSSAPI support.
[[nodiscard]] auto gssapi_mechanism(const connect_params &p) -> std::unique_ptr<ldap::sasl_mechanism>;

}// namespace browser
