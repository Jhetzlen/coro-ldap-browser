// One blocking LDAP session over ldap::sync::connection: what the browser
// reads from the directory. Call it from one worker thread at a time.
#pragma once

#include "connect_params.hpp"
#include "model.hpp"

#include "jhetz/ldap/sasl.hpp"
#include "jhetz/ldap/sync.hpp"

#include <memory>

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
	std::vector<tree_child> entries{};
	// Why the result is incomplete (a limit, references); empty if complete.
	std::string note{};
};

// Largest search the search bar asks for.
inline constexpr int search_size_limit = 1000;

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
	[[nodiscard]] auto search(std::string_view base, ldap::search_scope scope, std::string_view filter)
	  -> ldap::result<search_hits>;

	void close();

  private:
	ldap::sync::connection conn_{};
	std::vector<std::string> roots_{};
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
