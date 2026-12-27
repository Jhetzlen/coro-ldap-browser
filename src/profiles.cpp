#include "profiles.hpp"

#include <algorithm>
#include <array>
#include <cstdlib>
#include <format>
#include <fstream>
#include <system_error>
#include <utility>

namespace browser {

namespace {

	constexpr std::array<std::pair<transport, std::string_view>, 4> transports{ {
	  { transport::plain, "plain" },
	  { transport::start_tls, "starttls" },
	  { transport::ldaps, "ldaps" },
	  { transport::ldapi, "ldapi" },
	} };

	constexpr std::array<std::pair<auth_method, std::string_view>, 6> methods{ {
	  { auth_method::anonymous, "anonymous" },
	  { auth_method::simple, "simple" },
	  { auth_method::external, "external" },
	  { auth_method::scram, "scram-sha-256" },
	  { auth_method::ntlm, "ntlm" },
	  { auth_method::gssapi, "gssapi" },
	} };

	template<class E, std::size_t N>
	auto name_of(const std::array<std::pair<E, std::string_view>, N> &names, E value) -> std::string_view
	{
		for (const auto &[v, n] : names) {
			if (v == value) {
				return n;
			}
		}
		return names.front().second;
	}

	template<class E, std::size_t N>
	auto value_of(const std::array<std::pair<E, std::string_view>, N> &names, std::string_view name) -> E
	{
		for (const auto &[v, n] : names) {
			if (n == name) {
				return v;
			}
		}
		return names.front().first;
	}

	auto escape(std::string_view text) -> std::string
	{
		std::string out;
		for (const char c : text) {
			if (c == '\\') {
				out += "\\\\";
			} else if (c == '\n') {
				out += "\\n";
			} else if (c == '\r') {
				out += "\\r";
			} else {
				out += c;
			}
		}
		return out;
	}

	auto unescape(std::string_view text) -> std::string
	{
		std::string out;
		for (std::size_t i = 0; i < text.size(); ++i) {
			if (text[i] != '\\' || i + 1 == text.size()) {
				out += text[i];
				continue;
			}
			const char c = text[++i];
			out += c == 'n' ? '\n' : c == 'r' ? '\r' : c;
		}
		return out;
	}

	void set(profile &p, std::string_view key, std::string value)
	{
		connect_params &c = p.params;
		const bool flag = value == "1";
		if (key == "name") {
			p.name = std::move(value);
		} else if (key == "security") {
			c.security = value_of(transports, value);
		} else if (key == "host") {
			c.host = std::move(value);
		} else if (key == "port") {
			c.port = std::move(value);
		} else if (key == "auth") {
			c.auth = value_of(methods, value);
		} else if (key == "bind_dn") {
			c.bind_dn = std::move(value);
		} else if (key == "username") {
			c.username = std::move(value);
		} else if (key == "authz_id") {
			c.authz_id = std::move(value);
		} else if (key == "ntlm_channel_binding") {
			c.channel_binding = value == "none" ? ntlm_binding::none : ntlm_binding::automatic;
		} else if (key == "allow_cleartext") {
			c.allow_cleartext_passwords = flag;
		} else if (key == "verify_certificate") {
			c.verify_certificate = flag;
		} else if (key == "ca_file") {
			c.ca_file = std::move(value);
		} else if (key == "ca_store") {
			c.ca_store = std::move(value);
		} else if (key == "cert_store") {
			c.cert_store = std::move(value);
		} else if (key == "cert_file") {
			c.cert_file = std::move(value);
		} else if (key == "key_file") {
			c.key_file = std::move(value);
		} else if (key == "base_dn") {
			c.base_dn = std::move(value);
		} else if (key == "mechanism") {
			if (!value.empty()) {
				c.mechanisms.push_back(std::move(value));
			}
		} else if (key == "remember_password") {
			p.remember_password = flag;
		} else if (key == "bookmark") {
			if (!value.empty()) {
				p.bookmarks.push_back(std::move(value));
			}
		} else {
			(void)read_search_setting(p.search, key, std::move(value));
		}
	}

}// namespace

auto default_profiles_path() -> std::filesystem::path
{
	// NOLINTBEGIN(concurrency-mt-unsafe): nothing calls setenv
	const char *config = std::getenv("XDG_CONFIG_HOME");
	const char *home = std::getenv("HOME");
#ifdef _WIN32
	// Windows sets neither variable: %APPDATA% (the roaming profile) instead of the current directory.
	const char *appdata = std::getenv("APPDATA");
#endif
	// NOLINTEND(concurrency-mt-unsafe)
	std::filesystem::path base;
#ifdef _WIN32
	if ((config == nullptr || *config == '\0') && appdata != nullptr && *appdata != '\0') {
		return std::filesystem::path(appdata) / "coro-ldap-browser" / "profiles.conf";
	}
#endif
	if (config != nullptr && *config != '\0') {
		base = config;
	} else if (home != nullptr) {
		base = std::filesystem::path(home) / ".config";
	} else {
		base = std::filesystem::current_path();
	}
	return base / "coro-ldap-browser" / "profiles.conf";
}

auto load_profiles(const std::filesystem::path &file) -> std::vector<profile>
{
	std::vector<profile> out;
	std::ifstream in(file);
	std::string line;
	while (std::getline(in, line)) {
		if (line == "[profile]") {
			out.emplace_back();
			continue;
		}
		const auto eq = line.find('=');
		if (out.empty() || line.starts_with('#') || eq == std::string::npos) {
			continue;
		}
		set(out.back(), std::string_view(line).substr(0, eq), unescape(std::string_view(line).substr(eq + 1)));
	}
	return out;
}

auto save_profiles(const std::filesystem::path &file, const std::vector<profile> &profiles)
  -> std::expected<void, std::string>
{
	std::error_code ec;
	std::filesystem::create_directories(file.parent_path(), ec);
	if (ec) {
		return std::unexpected(std::format("Cannot create {}: {}", file.parent_path().string(), ec.message()));
	}
	auto temporary = file;
	temporary += ".new";
	{
		std::ofstream out(temporary, std::ios::trunc);
		std::filesystem::permissions(temporary,
		  std::filesystem::perms::owner_read | std::filesystem::perms::owner_write,
		  std::filesystem::perm_options::replace,
		  ec);
		out << "# coro-ldap-browser connections. Passwords are in the system secret store, not here.\n";
		for (const auto &p : profiles) {
			const connect_params &c = p.params;
			out << "\n[profile]\n";
			const auto line = [&out](std::string_view key, std::string_view value) {
				out << key << '=' << escape(value) << '\n';
			};
			line("name", p.name);
			line("security", name_of(transports, c.security));
			line("host", c.host);
			line("port", c.port);
			line("auth", name_of(methods, c.auth));
			line("bind_dn", c.bind_dn);
			line("username", c.username);
			line("authz_id", c.authz_id);
			line("ntlm_channel_binding", c.channel_binding == ntlm_binding::none ? "none" : "automatic");
			line("allow_cleartext", c.allow_cleartext_passwords ? "1" : "0");
			line("verify_certificate", c.verify_certificate ? "1" : "0");
			line("ca_file", c.ca_file);
			line("ca_store", c.ca_store);
			line("cert_store", c.cert_store);
			line("cert_file", c.cert_file);
			line("key_file", c.key_file);
			line("base_dn", c.base_dn);
			for (const auto &m : c.mechanisms) {
				line("mechanism", m);
			}
			line("remember_password", p.remember_password ? "1" : "0");
			for (const auto &dn : p.bookmarks) {
				line("bookmark", dn);
			}
			write_search_settings(p.search, line);
		}
		if (!out.flush()) {
			return std::unexpected(std::format("Cannot write {}", temporary.string()));
		}
	}
	std::filesystem::rename(temporary, file, ec);
	if (ec) {
		return std::unexpected(std::format("Cannot replace {}: {}", file.string(), ec.message()));
	}
	return {};
}

auto free_name(const std::vector<profile> &saved, const std::string &wanted, const connect_params &p) -> std::string
{
	std::string name = wanted;
	for (int n = 2;; ++n) {
		const auto taken = std::ranges::find(saved, name, &profile::name);
		if (taken == saved.end()
			|| (server_url(taken->params) == server_url(p) && identity(taken->params) == identity(p))) {
			return name;
		}
		name = std::format("{} ({})", wanted, n);
	}
}

}// namespace browser
