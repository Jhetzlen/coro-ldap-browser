// A session the tests call as if it blocked: each call runs the coroutine
// on the app's I/O thread (runtime.hpp) and waits for its value.
#pragma once

#include "runtime.hpp"
#include "session.hpp"

#include "jhetz/ldap/cancel.hpp"

#include <memory>
#include <utility>

namespace browser {

class blocking_session
{
	// Before its uses: some GCC 16 builds do not deduce its type otherwise.
	template<class F> static auto wait(F make) { return runtime().block_on(std::move(make)); }

  public:
	[[nodiscard]] static auto open(connect_params p, std::function<void(std::string)> notice = {})
	  -> ldap::result<blocking_session>
	{
		auto s = runtime().block_on([&] { return session::open(std::move(p), std::move(notice)); });
		if (!s) {
			return std::unexpected(std::move(s.error()));
		}
		return blocking_session(std::make_unique<session>(std::move(*s)));
	}

	blocking_session(blocking_session &&) noexcept = default;
	auto operator=(blocking_session &&) noexcept -> blocking_session & = default;
	// The session ends on the I/O thread.
	~blocking_session()
	{
		if (s_) {
			runtime().block_on([s = std::move(s_)]() mutable -> task<void> {
				s->close();
				s.reset();
				co_return;
			});
		}
	}

	[[nodiscard]] auto ping() { return wait([&] { return s_->ping(); }); }
	[[nodiscard]] auto roots() const -> const std::vector<std::string> & { return s_->roots(); }
	[[nodiscard]] auto children(std::string_view dn) { return wait([&] { return s_->children(dn); }); }
	[[nodiscard]] auto children_page(std::string_view dn,
	  const page_token *from = nullptr,
	  std::int32_t page_size = tree_page_size)
	{
		return wait([&] { return s_->children_page(dn, from, page_size); });
	}
	[[nodiscard]] auto read(std::string_view dn) { return wait([&] { return s_->read(dn); }); }
	[[nodiscard]] auto search(std::string_view base, ldap::search_scope scope, std::string_view filter)
	{
		return wait([&] { return s_->search(base, scope, filter); });
	}
	[[nodiscard]] auto quick_search(std::string_view base,
	  ldap::search_scope scope,
	  std::string_view text,
	  match_mode mode,
	  std::stop_token stop = {},
	  int size_limit = search_size_limit,
	  const page_token *from = nullptr)
	{
		return wait([&] { return s_->quick_search(base, scope, text, mode, stop, size_limit, from); });
	}
	[[nodiscard]] auto support() const -> const server_support & { return s_->support(); }
	[[nodiscard]] auto search_attributes() const -> const std::vector<std::string> & { return s_->search_attributes(); }
	[[nodiscard]] auto active_directory() const -> bool { return s_->active_directory(); }
	[[nodiscard]] auto schema() const -> const std::shared_ptr<const directory_schema> & { return s_->schema(); }
	[[nodiscard]] auto modify(std::string_view dn,
	  std::vector<ldap::modify_change> changes,
	  const std::optional<std::pair<std::string, std::string>> &guard)
	{
		return wait([&] { return s_->modify(dn, std::move(changes), guard); });
	}
	[[nodiscard]] auto add(std::string_view dn, const std::vector<edit_attribute> &attributes)
	{
		return wait([&] { return s_->add(dn, attributes); });
	}
	[[nodiscard]] auto
	  rename(std::string_view dn, std::string_view new_rdn, bool delete_old_rdn, std::string_view new_superior = {})
	{
		return wait([&] { return s_->rename(dn, new_rdn, delete_old_rdn, new_superior); });
	}
	[[nodiscard]] auto set_password(std::string_view dn, std::string new_password)
	{
		return wait([&] { return s_->set_password(dn, std::move(new_password)); });
	}
	[[nodiscard]] auto subtree(std::string_view dn) { return wait([&] { return s_->subtree(dn); }); }
	[[nodiscard]] auto remove(const std::vector<std::string> &dns,
	  const std::function<void(std::size_t)> &progress = {},
	  std::stop_token stop = {})
	{
		return wait([&] { return s_->remove(dns, progress, stop); });
	}
	void record_in(std::shared_ptr<change_log> log) { s_->record_in(std::move(log), "tester"); }
	[[nodiscard]] auto undo(std::vector<std::uint64_t> ids)
	{
		return wait([&] { return s_->undo(ids); });
	}
	// `changes` as one batch.
	[[nodiscard]] auto apply_together(const std::vector<ldif_record> &changes) -> bool
	{
		return wait([&]() -> task<bool> {
			const auto batch = s_->together("LDIF import");
			for (const auto &c : changes) {
				if (!co_await s_->apply(c)) {
					co_return false;
				}
			}
			co_return true;
		});
	}
	[[nodiscard]] auto entries(std::string_view base, ldap::search_scope scope)
	{
		return wait([&] { return s_->entries(base, scope); });
	}
	[[nodiscard]] auto entries_page(std::string_view base,
	  ldap::search_scope scope,
	  const page_token *from,
	  std::int32_t page_size,
	  std::stop_token stop = {})
	{
		return wait([&] { return s_->entries_page(base, scope, from, page_size, stop); });
	}
	[[nodiscard]] auto entries(std::span<const std::string> dns) { return wait([&] { return s_->entries(dns); }); }
	[[nodiscard]] auto read_entries(std::vector<std::string> dns,
	  std::vector<std::string> attributes,
	  std::unordered_map<std::string, ldap::error> *failed = nullptr)
	{
		return wait([&] { return s_->read_entries(std::move(dns), std::move(attributes), failed); });
	}
	void prefetch(const std::vector<ldif_record> &records, dry_run &state)
	{
		wait([&] { return s_->prefetch(records, state); });
	}
	[[nodiscard]] auto apply_membership(const membership_plan &plan)
	{
		return wait([&] { return s_->apply_membership(plan); });
	}
	// f(session)'s task, run to its end.
	template<class F> [[nodiscard]] auto run(F f)
	{
		return wait([&] { return f(*s_); });
	}
	// f(session), its requests stopped by `stop` as a tab's job is (ldap::with_stop).
	template<class F> [[nodiscard]] auto with_stop(std::stop_token stop, F f)
	{
		return wait([&] { return ldap::with_stop(std::move(stop), f(*s_)); });
	}
	[[nodiscard]] auto check(const ldif_record &r, dry_run &state) { return wait([&] { return s_->check(r, state); }); }
	[[nodiscard]] auto apply(const ldif_record &r) { return wait([&] { return s_->apply(r); }); }
	[[nodiscard]] auto group_members(std::string_view dn, const group_limits &limits = {})
	{
		return wait([&] { return s_->group_members(dn, limits); });
	}
	[[nodiscard]] auto group_memberships(std::string_view dn, const group_limits &limits = {})
	{
		return wait([&] { return s_->group_memberships(dn, limits); });
	}
	[[nodiscard]] auto membership_state(std::vector<std::string> groups, std::vector<member_subject> subjects = {})
	{
		return wait([&] { return s_->membership_state(std::move(groups), std::move(subjects)); });
	}
	[[nodiscard]] auto reset_password(std::string dn, std::string password)
	{
		return wait([&] { return s_->reset_password(std::move(dn), std::move(password)); });
	}
	[[nodiscard]] auto read_server_info() { return wait([&] { return s_->read_server_info(); }); }
	[[nodiscard]] auto read_schema() { return wait([&] { return s_->read_schema(); }); }
	void close()
	{
		runtime().block_on([&]() -> task<void> {
			s_->close();
			co_return;
		});
	}

  private:
	explicit blocking_session(std::unique_ptr<session> s) noexcept : s_(std::move(s)) {}

	std::unique_ptr<session> s_;
};

// The coroutine `make()` returns, run to its end from the test's thread.
template<class F> auto block_on(F make) { return runtime().block_on(std::move(make)); }

}// namespace browser
