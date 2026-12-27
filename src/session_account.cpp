// session's account reads: the constructed attributes and the domain's
// policy (Active Directory), the ppolicy overlay's (OpenLDAP), whether the connection is encrypted; password resets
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

}// namespace

auto session::accounts() const -> std::optional<account_kind>
{
	if (domain_controller(kind_)) {
		return account_kind::active_directory;
	}
	if (kind_ == server_kind::ad_lds) {
		return account_kind::ad_lds;
	}
	// The overlay brings its schema with it; a schema that cannot be read decides nothing.
	if (kind_ == server_kind::openldap
		&& (!schema_ || schema_->empty() || schema_->attribute("pwdAccountLockedTime") != nullptr)) {
		return account_kind::ppolicy;
	}
	return std::nullopt;
}

auto session::read_ppolicy_account(std::string dn, bool find_policy) -> task<ldap::result<account_read>>
{
	auto entry = co_await read_one(dn, account_attributes(account_kind::ppolicy));
	if (!entry) {
		co_return std::unexpected(std::move(entry.error()));
	}
	account_read out;
	if (!*entry) {
		co_return out;
	}
	out.attributes = std::move(**entry);
	if (const auto set = co_await has_password(dn); set && *set) {
		// That there is one, for ppolicy_account_state(): never its value.
		out.attributes.attributes.emplace_back(
		  ldap::attribute_description::unchecked("userPassword"), std::initializer_list<std::string_view>{ "" });
	}
	if (!has_ppolicy_account(out.attributes, {})) {
		co_return out;
	}
	std::string policy;
	if (const auto *named = out.attributes.find("pwdPolicySubentry"); named != nullptr && !named->empty()) {
		policy = std::string(named->front());
	} else if (default_policy_) {
		policy = *default_policy_;
	} else if (!find_policy) {
		out.policy_pending = true;
		co_return out;
	} else {
		const auto all = co_await password_policies();
		if (!all) {
			co_return out;// looked for again next time
		}
		const auto *found = default_policy(*all);
		default_policy_ = found != nullptr ? found->dn : std::string();
		if (found != nullptr) {
			out.password = *found;
		}
		co_return out;
	}
	if (!policy.empty()) {
		// Read each time: it is one entry, and an administrator may be changing it.
		if (auto read = co_await read_one(policy, password_policy_attributes()); read && *read) {
			out.password = parse_password_policy(**read);
		}
	}
	co_return out;
}

auto session::read_account(std::string_view dn, bool find_policy) -> task<ldap::result<account_read>>
{
	const auto kind = accounts();
	if (kind == account_kind::ppolicy) {
		co_return co_await read_ppolicy_account(std::string(dn), find_policy);
	}
	auto base = ldap::dn::parse(dn);
	if (!base) {
		co_return std::unexpected(std::move(base.error()));
	}
	// AD LDS follows its host's policy, which it does not publish.
	const std::string domain = kind == account_kind::ad_lds ? std::string() : domain_of(dn);
	const auto cached = policies_.find(domain);
	const bool need_policy = cached == policies_.end() && !domain.empty();
	auto read = co_await on_lease(true, [&](ldap::connection &conn) -> task<ldap::result<account_read>> {
		account_read out;
		out.encrypted = conn.is_tls() || conn.security_layer() == ldap::sasl_protection::confidentiality;
		auto entry = co_await read_one(
		  conn, *base, account_attributes(kind.value_or(account_kind::active_directory)));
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
				auto policy = co_await read_one(conn, *root, { "maxPwdAge", "lockoutDuration" });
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
	auto done = co_await ldap::ad::reset_password(*client_, std::move(*user), password);
	if (done) {
		record_password(dn);
	}
	co_return done;
}

auto session::change_password(std::string dn, std::string old_password, std::string new_password)
  -> task<ldap::result<void>>
{
	auto user = ldap::dn::parse(dn);
	if (!user) {
		co_return std::unexpected(std::move(user.error()));
	}
	auto done = co_await ldap::ad::change_password(*client_, std::move(*user), old_password, new_password);
	if (done) {
		record_password(dn);
	}
	co_return done;
}

void session::use_password(std::string password)
{
	if (credentials_) {
		credentials_->password = std::move(password);
	}
}

}// namespace browser
