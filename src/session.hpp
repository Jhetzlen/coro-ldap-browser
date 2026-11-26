// One blocking LDAP session over ldap::sync::client, a pool of one
// connection that reconnects (backoff, idle checks, the bind redone by its
// session setup): what the browser reads from the directory. Call it from
// one worker thread at a time.
#pragma once

#include "connect_params.hpp"
#include "directory_schema.hpp"
#include "edit.hpp"
#include "groups.hpp"
#include "ldif.hpp"
#include "model.hpp"
#include "schema_catalog.hpp"
#include "search.hpp"
#include "server_info.hpp"

#include "jhetz/ldap/sasl.hpp"
#include "jhetz/ldap/sync.hpp"

#include <chrono>
#include <functional>
#include <memory>
#include <optional>
#include <set>
#include <span>
#include <stop_token>
#include <utility>

#include <string>
#include <string_view>
#include <vector>

namespace browser {

// An entry's user attributes ("*") and operational ones ("+"), read apart.
struct entry_data
{
	ldap::entry user{};
	ldap::entry operational{};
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
};

// The limits a search asks the server for.
inline constexpr int search_size_limit = 200;
inline constexpr std::chrono::seconds search_time_limit{ 10 };

// Entries per page of a one-level listing.
inline constexpr std::int32_t tree_page_size = 1000;

// One page of a subtree read for a compare; `next` while more are left.
struct entry_page
{
	std::vector<ldap::entry> entries{};
	std::optional<page_token> next{};
	bool limited = false;// a server limit cut it short
};

// Controls the root DSE lists in supportedControl.
struct server_support
{
	bool paged = false;// RFC 2696
	bool sort = false;// RFC 2891
	bool vlv = false;// draft-ietf-ldapext-ldapv3-vlv-09
};

// supportedCapabilities of Active Directory (LDAP_CAP_ACTIVE_DIRECTORY_OID).
inline constexpr std::string_view active_directory_capability = "1.2.840.113556.1.4.800";

// How far a subtree delete got.
struct delete_report
{
	std::size_t deleted = 0;
	std::size_t total = 0;
	std::optional<ldap::error> failure{};
	std::string failed_dn{};
};

// What a dry run has done so far: the DNs earlier records would add or
// remove, in a normalized form.
struct dry_run
{
	std::set<std::string> added{};
	std::set<std::string> removed{};
};

// Connected and bound as `p` says; `connect_timeout` caps the connect.
[[nodiscard]] auto open_connection(const connect_params &p,
  std::optional<std::chrono::milliseconds> connect_timeout = std::nullopt) -> ldap::result<ldap::sync::connection>;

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
	[[nodiscard]] static auto open(const connect_params &p, std::function<void(std::string)> notice = {})
	  -> ldap::result<session>;
	// A root DSE read: connects again when the connection was lost.
	[[nodiscard]] auto ping() -> ldap::result<void>;

	// The base DN given, or the naming contexts.
	[[nodiscard]] auto roots() const noexcept -> const std::vector<std::string> & { return roots_; }

	// One-level search, (objectClass=*), asking only for hasSubordinates;
	// every page.
	[[nodiscard]] auto children(std::string_view dn) -> ldap::result<std::vector<tree_child>>;
	// One page: the first when `from` is null, else the one it points to.
	// Past one page, sorted by the server on the first child's naming
	// attribute when it can, by Virtual List View offsets when it has VLV,
	// else Simple Paged Results; a cookie the server forgot (another paged
	// search on this connection) restarts and skips what was loaded.
	[[nodiscard]] auto children_page(std::string_view dn,
	  const page_token *from = nullptr,
	  std::int32_t page_size = tree_page_size) -> ldap::result<children_page>;
	// Base-object reads of the user, then the operational attributes.
	[[nodiscard]] auto read(std::string_view dn) -> ldap::result<entry_data>;
	// A raw RFC 4515 filter.
	[[nodiscard]] auto search(std::string_view base, ldap::search_scope scope, std::string_view filter)
	  -> ldap::result<search_hits>;
	// What the search box typed means (build_quick_filter over
	// search_attributes()), abandoned when `stop` is requested.
	[[nodiscard]] auto quick_search(std::string_view base,
	  ldap::search_scope scope,
	  std::string_view text,
	  match_mode mode,
	  std::stop_token stop = {},
	  int size_limit = search_size_limit,
	  const page_token *from = nullptr) -> ldap::result<search_hits>;

	[[nodiscard]] auto support() const noexcept -> const server_support & { return support_; }

	// From the schema, or the defaults; on Active Directory what anr covers.
	[[nodiscard]] auto search_attributes() const noexcept -> const std::vector<std::string> &
	{
		return search_attributes_;
	}
	[[nodiscard]] auto active_directory() const noexcept -> bool { return active_directory_; }

	// Null when the schema could not be read.
	[[nodiscard]] auto schema() const noexcept -> const std::shared_ptr<const directory_schema> & { return schema_; }

	// One ModifyRequest, with an assertion control on `guard` when given.
	[[nodiscard]] auto modify(std::string_view dn,
	  std::vector<ldap::modify_change> changes,
	  const std::optional<std::pair<std::string, std::string>> &guard) -> ldap::result<void>;
	[[nodiscard]] auto add(std::string_view dn, const std::vector<edit_attribute> &attributes) -> ldap::result<void>;
	// ModifyDN; empty `new_superior`: the same parent. Returns the new DN.
	[[nodiscard]] auto
	  rename(std::string_view dn, std::string_view new_rdn, bool delete_old_rdn, std::string_view new_superior = {})
		-> ldap::result<std::string>;
	// Password Modify (RFC 3062) for `dn`; an empty password lets the server
	// generate one, which is returned.
	[[nodiscard]] auto set_password(std::string_view dn, std::string new_password)
	  -> ldap::result<std::optional<std::string>>;
	// `dn` and everything below it, deepest first.
	[[nodiscard]] auto subtree(std::string_view dn) -> ldap::result<std::vector<std::string>>;
	// Deletes in order, stopping at the first error; `progress` gets the count.
	[[nodiscard]] auto remove(const std::vector<std::string> &dns,
	  const std::function<void(std::size_t)> &progress = {}) -> delete_report;

	// User attributes ("*") of `base` and what `scope` takes below it, every
	// page, parents before children.
	[[nodiscard]] auto entries(std::string_view base, ldap::search_scope scope)
	  -> ldap::result<std::vector<ldap::entry>>;
	// One page of `base` and what `scope` takes below it, user attributes
	// ("*"); the first page when `from` is null. Without paging support,
	// one search of at most `page_size` entries.
	[[nodiscard]] auto entries_page(std::string_view base,
	  ldap::search_scope scope,
	  const page_token *from,
	  std::int32_t page_size,
	  std::stop_token stop = {}) -> ldap::result<entry_page>;
	// User attributes of each DN, in order.
	[[nodiscard]] auto entries(std::span<const std::string> dns) -> ldap::result<std::vector<ldap::entry>>;
	// Why the record would fail (read only, after the earlier records of
	// `state`); empty if it would go through.
	[[nodiscard]] auto check(const ldif_record &r, dry_run &state) -> std::string;
	// The record's add, modify, delete or modrdn.
	[[nodiscard]] auto apply(const ldif_record &r) -> ldap::result<void>;

	// The group's members, nested groups expanded, memberUid names found by uid.
	[[nodiscard]] auto group_members(std::string_view dn, const group_limits &limits = {})
	  -> ldap::result<group_listing>;
	// The groups `dn` is in, directly or nested: by memberOf where the server
	// keeps it, else member / uniqueMember / memberUid searches; on Active
	// Directory LDAP_MATCHING_RULE_IN_CHAIN.
	[[nodiscard]] auto group_memberships(std::string_view dn, const group_limits &limits = {})
	  -> ldap::result<group_listing>;

	// The root DSE, and cn=Monitor's counters when they can be read.
	[[nodiscard]] auto read_server_info() -> ldap::result<server_info>;
	// The subschema subentry's definitions, for browsing.
	[[nodiscard]] auto read_schema() -> ldap::result<schema_catalog>;

	void close();

  private:
	// Groups matching `filter` under the roots, every page.
	[[nodiscard]] auto find_groups(const std::string &filter) -> ldap::result<std::vector<group_ref>>;
	void load_schema(ldap::sync::connection &c, const ldap::entry *root_dse);
	// Runs f(lease) on the pool's connection; once more on a new one when it
	// was lost (reads) or the request never left (any).
	template<class F> auto on_lease(bool read, F &&f);
	// One search, every page of one: reads through on_lease.
	[[nodiscard]] auto find(const ldap::search_params &request) -> ldap::result<ldap::search_result>;
	[[nodiscard]] auto find_paged(const ldap::search_params &request, std::int32_t page_size)
	  -> ldap::result<ldap::search_result>;
	[[nodiscard]] auto exists(std::string_view dn) -> ldap::result<bool>;
	[[nodiscard]] auto run_search(std::string_view base,
	  ldap::search_scope scope,
	  std::string_view filter,
	  const std::vector<std::string> &words,
	  match_mode mode,
	  std::stop_token stop,
	  int size_limit,
	  const page_token *from) -> ldap::result<search_hits>;

	session();
	class notices;
	std::unique_ptr<notices> observer_{};// before client_: outlives it
	std::unique_ptr<ldap::sync::client> client_{};
	server_support support_{};
	std::vector<std::string> roots_{};
	std::vector<std::string> search_attributes_{};
	bool active_directory_ = false;
	std::shared_ptr<const directory_schema> schema_{};
};

template<class F> auto session::on_lease(bool read, F &&f)
{
	using R = std::invoke_result_t<F &, ldap::sync::lease &>;
	for (int attempt = 0;; ++attempt) {
		auto lease = client_->acquire();
		if (!lease) {
			return R(std::unexpected(std::move(lease.error())));
		}
		R r = f(*lease);
		if (r || attempt > 0) {
			return r;
		}
		const auto &e = r.error();
		if (e.code != ldap::client_errc::not_sent && !(read && e.code == ldap::cond::connection_lost)) {
			return r;
		}
	}
}

// An error in a sentence for the status bar, and the library's full message.
struct friendly_error
{
	std::string summary{};
	std::string details{};
};

[[nodiscard]] auto explain(const ldap::error &e) -> friendly_error;

// SASL GSSAPI for `p`; null without GSSAPI support.
[[nodiscard]] auto gssapi_mechanism(const connect_params &p) -> std::unique_ptr<ldap::sasl_mechanism>;

// "base", "one", "sub" or "children"; whole_subtree for anything else.
[[nodiscard]] auto parse_scope(std::string_view text) noexcept -> ldap::search_scope;

}// namespace browser
