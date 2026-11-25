// One blocking LDAP session over ldap::sync::connection: what the browser
// reads from the directory. Call it from one worker thread at a time.
#pragma once

#include "model.hpp"

#include "jhetz/ldap/sync.hpp"

#include <string>
#include <string_view>
#include <vector>

namespace browser {

struct connect_params
{
	std::string url{};
	bool start_tls = false;
	bool allow_cleartext_passwords = false;
	bool verify_certificate = true;
	std::string bind_dn{};// empty: anonymous
	std::string password{};
	std::string base_dn{};// empty: the root DSE's namingContexts
};

struct search_hits
{
	std::vector<std::string> dns{};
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
	// Base-object read: user attributes, plus operational ones if asked.
	[[nodiscard]] auto read(std::string_view dn, bool operational) -> ldap::result<ldap::entry>;
	[[nodiscard]] auto search(std::string_view base, ldap::search_scope scope, std::string_view filter)
	  -> ldap::result<search_hits>;

	void close();

  private:
	ldap::sync::connection conn_{};
	std::vector<std::string> roots_{};
};

// "LDAP 32 (noSuchObject): ..." for a server result, the client's message
// otherwise.
[[nodiscard]] auto describe(const ldap::error &e) -> std::string;

// "base", "one", "sub" or "children"; whole_subtree for anything else.
[[nodiscard]] auto parse_scope(std::string_view text) noexcept -> ldap::search_scope;

}// namespace browser
