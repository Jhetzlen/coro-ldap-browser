// Saved passwords, kept by the OS secret store (Secret Service on Linux,
// Credential Manager on Windows), never in the profiles file. Calls may block
// (D-Bus, an unlock prompt): keep them off the UI thread.
#pragma once

#include "connect_params.hpp"

#include <expected>
#include <map>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <utility>

namespace browser {

struct secret_id
{
	std::string url{};
	std::string user{};// bind DN or SASL user name

	friend auto operator<=>(const secret_id &, const secret_id &) = default;
};

// The URL and the identity the password belongs to.
[[nodiscard]] auto secret_for(const connect_params &p) -> secret_id;

// Errors are a sentence for the UI.
class secret_store
{
  public:
	secret_store() = default;
	secret_store(const secret_store &) = delete;
	auto operator=(const secret_store &) -> secret_store & = delete;
	virtual ~secret_store() = default;

	[[nodiscard]] virtual auto store(const secret_id &id, std::string_view secret)
	  -> std::expected<void, std::string> = 0;
	// nullopt when nothing is stored.
	[[nodiscard]] virtual auto load(const secret_id &id) -> std::expected<std::optional<std::string>, std::string> = 0;
	[[nodiscard]] virtual auto erase(const secret_id &id) -> std::expected<void, std::string> = 0;
};

class memory_secret_store final : public secret_store
{
  public:
	[[nodiscard]] auto store(const secret_id &id, std::string_view secret) -> std::expected<void, std::string> override
	{
		secrets_[id] = std::string(secret);
		return {};
	}
	[[nodiscard]] auto load(const secret_id &id) -> std::expected<std::optional<std::string>, std::string> override
	{
		const auto it = secrets_.find(id);
		return it == secrets_.end() ? std::nullopt : std::optional<std::string>(it->second);
	}
	[[nodiscard]] auto erase(const secret_id &id) -> std::expected<void, std::string> override
	{
		secrets_.erase(id);
		return {};
	}

  private:
	std::map<secret_id, std::string> secrets_;
};

// The platform's store.
[[nodiscard]] auto make_system_secret_store() -> std::unique_ptr<secret_store>;

}// namespace browser
