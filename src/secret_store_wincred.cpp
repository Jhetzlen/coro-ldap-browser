#include "secret_store.hpp"

#include "win_text.hpp"

// windows.h first: wincred.h needs its types.
#include <windows.h>

#include <wincred.h>

#include <format>
#include <vector>

namespace browser {

namespace {

	auto target(const secret_id &id) -> std::wstring
	{
		return to_wide(std::format("coro-ldap-browser:{}|{}", id.url, id.user));
	}

	auto failure(const char *what) -> std::unexpected<std::string>
	{
		return std::unexpected(std::format("Credential Manager: {} failed (error {})", what, GetLastError()));
	}

	class wincred_store final : public secret_store
	{
	  public:
		[[nodiscard]] auto store(const secret_id &id, std::string_view secret)
		  -> std::expected<void, std::string> override
		{
			std::wstring name = target(id);
			std::wstring user = to_wide(id.user);
			std::vector<BYTE> blob(secret.begin(), secret.end());
			CREDENTIALW c{};
			c.Type = CRED_TYPE_GENERIC;
			c.TargetName = name.data();
			c.CredentialBlobSize = static_cast<DWORD>(blob.size());
			c.CredentialBlob = blob.data();
			c.Persist = CRED_PERSIST_LOCAL_MACHINE;
			c.UserName = user.data();
			if (CredWriteW(&c, 0) == FALSE) {
				return failure("CredWriteW");
			}
			return {};
		}

		[[nodiscard]] auto load(const secret_id &id) -> std::expected<std::optional<std::string>, std::string> override
		{
			PCREDENTIALW c = nullptr;
			if (CredReadW(target(id).c_str(), CRED_TYPE_GENERIC, 0, &c) == FALSE) {
				if (GetLastError() == ERROR_NOT_FOUND) {
					return std::nullopt;
				}
				return failure("CredReadW");
			}
			std::string out(reinterpret_cast<const char *>(c->CredentialBlob), c->CredentialBlobSize);
			CredFree(c);
			return out;
		}

		[[nodiscard]] auto erase(const secret_id &id) -> std::expected<void, std::string> override
		{
			if (CredDeleteW(target(id).c_str(), CRED_TYPE_GENERIC, 0) == FALSE && GetLastError() != ERROR_NOT_FOUND) {
				return failure("CredDeleteW");
			}
			return {};
		}
	};

}// namespace

auto make_system_secret_store() -> std::unique_ptr<secret_store> { return std::make_unique<wincred_store>(); }

}// namespace browser
