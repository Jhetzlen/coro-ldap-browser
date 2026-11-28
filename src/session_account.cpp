// session's Active Directory account reads: the constructed attributes,
// the domain's policy, whether the connection is encrypted; password resets
// and changes through coro-ldap's ldap::ad.
#include "session.hpp"

#include "jhetz/ldap/ad/password.hpp"

#include <charconv>
#include <utility>

namespace browser {

namespace {

	auto ticks(const ldap::entry &e, std::string_view name) -> std::optional<std::int64_t>
	{
		const auto *v = e.find(name);
		if (v == nullptr || v->empty()) {
			return std::nullopt;
		}
		std::int64_t n = 0;
		const auto &text = v->front();
		const auto [end, ec] = std::from_chars(text.data(), text.data() + text.size(), n);
		if (ec != std::errc{} || end != text.data() + text.size()) {
			return std::nullopt;
		}
		return n;
	}

	auto base_read(ldap::connection &conn, const ldap::dn &base, std::vector<std::string> attributes)
	  -> task<ldap::result<std::optional<ldap::entry>>>
	{
		ldap::search_params request{
			.base = base,
			.scope = ldap::search_scope::base_object,
		};
		for (const auto &a : attributes) {
			request.attributes.emplace_back(a);
		}
		auto found = co_await conn.search(std::move(request));
		if (!found) {
			co_return std::unexpected(std::move(found.error()));
		}
		if (found->entries.empty()) {
			co_return std::optional<ldap::entry>{};
		}
		co_return std::optional<ldap::entry>(std::move(found->entries.front()));
	}

}// namespace

auto session::read_account(std::string_view dn) -> task<ldap::result<account_read>>
{
	auto base = ldap::dn::parse(dn);
	if (!base) {
		co_return std::unexpected(std::move(base.error()));
	}
	const std::string domain = domain_of(dn);
	const auto cached = policies_.find(domain);
	const bool need_policy = cached == policies_.end() && !domain.empty();
	auto read = co_await on_lease(true, [&](ldap::connection &conn) -> task<ldap::result<account_read>> {
		account_read out;
		out.encrypted = conn.is_tls() || conn.security_layer() == ldap::sasl_protection::confidentiality;
		auto entry = co_await base_read(conn,
		  *base,
		  { "objectClass",
			"userAccountControl",
			std::string(computed_account_control),
			std::string(computed_password_expiry),
			"lockoutTime",
			"pwdLastSet",
			"accountExpires",
			"userPrincipalName",
			"sAMAccountName" });
		if (!entry) {
			co_return std::unexpected(std::move(entry.error()));
		}
		if (*entry) {
			out.attributes = std::move(**entry);
		}
		if (need_policy) {
			auto root = ldap::dn::parse(domain);
			if (root) {
				// Unreadable for some identities: then no expiry from maxPwdAge.
				auto policy = co_await base_read(conn, *root, { "maxPwdAge", "lockoutDuration" });
				if (policy && *policy) {
					out.policy.max_password_age = ticks(**policy, "maxPwdAge");
					out.policy.lockout_duration = ticks(**policy, "lockoutDuration");
				}
			}
		}
		co_return out;
	});
	if (!read) {
		co_return std::move(read);
	}
	if (need_policy) {
		policies_[domain] = read->policy;
	} else if (cached != policies_.end()) {
		read->policy = cached->second;
	}
	co_return std::move(read);
}

auto session::account_modify(std::string_view dn, account_change change) -> task<ldap::result<void>>
{
	co_return co_await modify(dn, std::move(change.changes), change.guard);
}

auto session::reset_password(std::string dn, std::string password) -> task<ldap::result<void>>
{
	auto user = ldap::dn::parse(dn);
	if (!user) {
		co_return std::unexpected(std::move(user.error()));
	}
	co_return co_await ldap::ad::reset_password(*client_, std::move(*user), password);
}

auto session::change_password(std::string dn, std::string old_password, std::string new_password)
  -> task<ldap::result<void>>
{
	auto user = ldap::dn::parse(dn);
	if (!user) {
		co_return std::unexpected(std::move(user.error()));
	}
	co_return co_await ldap::ad::change_password(*client_, std::move(*user), old_password, new_password);
}

void session::use_password(std::string password)
{
	if (credentials_) {
		credentials_->password = std::move(password);
	}
}

}// namespace browser
