// Saved connections: a key=value text file, one [profile] section each.
// Passwords are never written there (see secret_store.hpp).
#pragma once

#include "connect_params.hpp"
#include "saved_search.hpp"

#include <expected>
#include <filesystem>
#include <string>
#include <vector>

namespace browser {

struct profile
{
	std::string name{};
	connect_params params{};// password ignored
	bool remember_password = false;
	std::vector<std::string> bookmarks{};// pinned DNs, a bookmark= line each
	search_settings search{};// saved searches, the results table's columns
};

// $XDG_CONFIG_HOME/coro-ldap-browser/profiles.conf, or under ~/.config.
[[nodiscard]] auto default_profiles_path() -> std::filesystem::path;

// The name to save a new connection under: `wanted`, numbered when a saved
// connection to another server or as someone else has it.
[[nodiscard]] auto free_name(const std::vector<profile> &saved, const std::string &wanted, const connect_params &p)
  -> std::string;

// Empty for a missing file; unknown keys are ignored.
[[nodiscard]] auto load_profiles(const std::filesystem::path &file) -> std::vector<profile>;
// Writes the file (mode 0600) and its directory.
[[nodiscard]] auto save_profiles(const std::filesystem::path &file, const std::vector<profile> &profiles)
  -> std::expected<void, std::string>;

}// namespace browser
