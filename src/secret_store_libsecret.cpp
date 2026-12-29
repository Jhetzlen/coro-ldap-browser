#include "secret_store.hpp"

#include <libsecret/secret.h>

#include <format>

namespace browser {

namespace {

	auto schema() -> const SecretSchema *
	{
		static const SecretSchema s = [] {
			SecretSchema schema{};
			schema.name = "org.coro-ldap-browser.Password";
			schema.flags = SECRET_SCHEMA_NONE;
			schema.attributes[0] = { .name = "url", .type = SECRET_SCHEMA_ATTRIBUTE_STRING };
			schema.attributes[1] = { .name = "user", .type = SECRET_SCHEMA_ATTRIBUTE_STRING };
			return schema;
		}();
		return &s;
	}

	auto failure(GError *error) -> std::unexpected<std::string>
	{
		std::string text =
		  std::format("No usable secret service: {}", error != nullptr ? error->message : "unknown error");
		if (error != nullptr) {
			g_error_free(error);
		}
		return std::unexpected(std::move(text));
	}

	class libsecret_store final : public secret_store
	{
	  public:
		[[nodiscard]] auto store(const secret_id &id, std::string_view secret)
		  -> std::expected<void, std::string> override
		{
			const std::string label = std::format("coro-ldap-browser: {} at {}", id.user, id.url);
			const std::string password(secret);
			GError *error = nullptr;
			if (secret_password_store_sync(schema(),
				  SECRET_COLLECTION_DEFAULT,
				  label.c_str(),
				  password.c_str(),
				  nullptr,
				  &error,
				  "url",
				  id.url.c_str(),
				  "user",
				  id.user.c_str(),
				  nullptr)
				== FALSE) {
				return failure(error);
			}
			return {};
		}

		[[nodiscard]] auto load(const secret_id &id) -> std::expected<std::optional<std::string>, std::string> override
		{
			GError *error = nullptr;
			gchar *password = secret_password_lookup_sync(
			  schema(), nullptr, &error, "url", id.url.c_str(), "user", id.user.c_str(), nullptr);
			if (error != nullptr) {
				return failure(error);
			}
			if (password == nullptr) {
				return std::nullopt;
			}
			std::string out(password);
			secret_password_free(password);
			return out;
		}

		[[nodiscard]] auto erase(const secret_id &id) -> std::expected<void, std::string> override
		{
			GError *error = nullptr;
			(void)secret_password_clear_sync(
			  schema(), nullptr, &error, "url", id.url.c_str(), "user", id.user.c_str(), nullptr);
			if (error != nullptr) {
				return failure(error);
			}
			// Only unlocked items are cleared.
			GList *left = secret_password_search_sync(schema(),
			  SECRET_SEARCH_ALL,
			  nullptr,
			  &error,
			  "url",
			  id.url.c_str(),
			  "user",
			  id.user.c_str(),
			  nullptr);
			const bool locked = left != nullptr;
			g_list_free_full(left, g_object_unref);
			if (error != nullptr) {
				return failure(error);
			}
			if (locked) {
				return std::unexpected(std::string("The keyring is locked"));
			}
			return {};
		}
	};

}// namespace

auto make_system_secret_store() -> std::unique_ptr<secret_store> { return std::make_unique<libsecret_store>(); }

}// namespace browser
