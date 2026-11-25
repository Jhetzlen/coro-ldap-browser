// One blocking LDAP session over ldap::sync::connection: what the browser
// reads from the directory. Call it from one worker thread at a time.
#pragma once

#include "connect_params.hpp"
#include "model.hpp"
#include "search.hpp"

#include "jhetz/ldap/sasl.hpp"
#include "jhetz/ldap/sync.hpp"

#include <chrono>
#include <memory>
#include <stop_token>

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
	// Cut short by a size, time or administrative limit.
	bool limited = false;
};

// The limits a search asks the server for.
inline constexpr int search_size_limit = 200;
inline constexpr std::chrono::seconds search_time_limit{ 10 };

// supportedCapabilities of Active Directory (LDAP_CAP_ACTIVE_DIRECTORY_OID).
inline constexpr std::string_view active_directory_capability = "1.2.840.113556.1.4.800";

class session
{
  public:
	[[nodiscard]] static auto open(const connect_params &p) -> ldap::result<session>;

	// The base DN given, or the naming contexts.
	[[nodiscard]] auto roots() const noexcept -> const std::vector<std::string> & { return roots_; }

	// One-level search, (objectClass=*), asking only for hasSubordinates.
	[[nodiscard]] auto children(std::string_view dn) -> ldap::result<std::vector<tree_child>>;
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
	  int size_limit = search_size_limit) -> ldap::result<search_hits>;

	// From the schema, or the defaults; on Active Directory what anr covers.
	[[nodiscard]] auto search_attributes() const noexcept -> const std::vector<std::string> &
	{
		return search_attributes_;
	}
	[[nodiscard]] auto active_directory() const noexcept -> bool { return active_directory_; }

	void close();

  private:
	void load_search_attributes(const ldap::entry *root_dse);
	[[nodiscard]] auto run_search(std::string_view base,
	  ldap::search_scope scope,
	  std::string_view filter,
	  const std::vector<std::string> &words,
	  match_mode mode,
	  std::stop_token stop,
	  int size_limit) -> ldap::result<search_hits>;

	ldap::sync::connection conn_{};
	std::vector<std::string> roots_{};
	std::vector<std::string> search_attributes_{};
	bool active_directory_ = false;
};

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
