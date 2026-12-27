// session's side of the change history (change_log.hpp): every write
// recorded with what it takes to undo it, and the undo.
#include "session.hpp"

#include "fan_out.hpp"
#include "text.hpp"

#include "jhetz/ldap/dn.hpp"

#include <algorithm>
#include <format>
#include <unordered_set>
#include <utility>

namespace browser {

namespace {

	// Sent, its answer lost with the connection: it may have gone through.
	auto unsure(const ldap::error &e) -> bool
	{
		return e.code == ldap::cond::connection_lost && e.code != ldap::client_errc::not_sent;
	}

	// The user attributes compared to tell whether an entry changed since it
	// was created: neither what the server sets nor passwords.
	auto comparable(const ldap::entry &e, const directory_schema *schema) -> std::vector<edit_attribute>
	{
		auto out = restore_attributes(e, schema);
		std::erase_if(out, [](const edit_attribute &a) { return secret_attribute(a.name); });
		return out;
	}

	// What differs, by name; empty: the same values, in any order.
	auto differing(const std::vector<edit_attribute> &a, const std::vector<edit_attribute> &b) -> std::string
	{
		std::string out;
		const auto compare = [&out](const auto &from, const auto &to, bool missing_only) {
			for (const auto &x : from) {
				const auto it = std::ranges::find_if(
				  to, [&x](const edit_attribute &y) { return text::iequals(x.name, y.name); });
				const bool same = it != to.end() && (missing_only || std::ranges::is_permutation(x.values, it->values));
				if (!same) {
					out += (out.empty() ? "" : ", ") + x.name;
				}
			}
		};
		compare(a, b, false);
		compare(b, a, true);
		return out;
	}

	auto rdn_text(const std::string &dn) -> std::string
	{
		const auto parent = parent_text(dn);
		auto rdn = dn.substr(0, dn.size() - parent.size());
		if (!parent.empty() && !rdn.empty()) {
			rdn.pop_back();// the comma
		}
		return rdn;
	}

}// namespace

void session::record_in(std::shared_ptr<change_log> log, std::string who)
{
	log_ = std::move(log);
	who_ = std::move(who);
}

auto session::together(std::string label) -> batch_scope
{
	std::optional<change_batch> batch;
	if (log_) {
		batch = change_batch{ .group = log_->next_id(), .label = std::move(label) };
	}
	return { *this, std::move(batch) };
}

auto session::record(change_record r) -> std::uint64_t
{
	r.who = who_;
	if (batch_) {
		r.group = batch_->group;
		r.undoes = batch_->undoes;
		if (r.label.empty()) {
			r.label = batch_->label;
		}
	}
	return log_->add(std::move(r));
}

void session::record_password(std::string_view dn)
{
	if (log_) {
		record({ .kind = write_kind::password, .dn = std::string(dn), .blocked = "passwords are never recorded" });
	}
}

auto session::modify(std::string_view dn,
  std::vector<ldap::modify_change> changes,
  const std::optional<std::pair<std::string, std::string>> &guard) -> task<ldap::result<void>>
{
	if (!log_) {
		co_return co_await send_modify(dn, std::move(changes), guard);
	}
	change_record r{ .dn = std::string(dn) };
	std::vector<std::string> names;
	for (const auto &c : changes) {
		std::string name(std::string_view(c.modification.type));
		if (std::ranges::none_of(names, [&name](const std::string &n) { return text::iequals(n, name); })) {
			names.push_back(std::move(name));
		}
	}
	std::optional<ldap::entry> before;
	if (needs_before(changes)) {
		if (auto read = co_await read_one(dn, names); read && *read) {
			if (auto done = co_await complete_ranges(**read); done) {
				before = std::move(*read);
			}
		}
	}
	if (auto deltas = deltas_of(changes, before ? &*before : nullptr)) {
		r.values = std::move(*deltas);
	} else {
		r.blocked = std::move(deltas.error());
		for (const auto &name : names) {
			r.values.push_back({ .attribute = name });
		}
		if (std::ranges::all_of(names, secret_attribute)) {
			r.kind = write_kind::password;
		}
	}
	auto done = co_await send_modify(dn, std::move(changes), guard);
	if (!done && unsure(done.error())) {
		r.state = change_state::started;
	}
	if ((done || unsure(done.error())) && !r.values.empty()) {
		record(std::move(r));
	}
	co_return done;
}

auto session::add(std::string_view dn, const std::vector<edit_attribute> &attributes) -> task<ldap::result<void>>
{
	auto done = co_await send_add(dn, attributes);
	if (!log_ || (!done && !unsure(done.error()))) {
		co_return done;
	}
	change_record r{ .kind = write_kind::add,
		.state = done ? change_state::done : change_state::started,
		.dn = std::string(dn) };
	auto read = co_await read_one(dn, readable());
	bool whole = false;
	if (read && *read) {
		const auto completed = co_await complete_ranges(**read);
		whole = completed.has_value();
	}
	if (whole) {
		r.entries.push_back({ .dn = std::string(dn), .attributes = comparable(**read, schema_.get()) });
	} else {
		r.blocked = "it could not be read after it was created";
	}
	record(std::move(r));
	co_return done;
}

auto session::rename(std::string_view dn, std::string_view new_rdn, bool delete_old_rdn, std::string_view new_superior)
  -> task<ldap::result<std::string>>
{
	change_record r{ .kind = write_kind::rename, .dn = std::string(dn) };
	if (const auto rdn = ldap::rdn::parse(new_rdn); log_ && rdn) {
		// A naming value the entry had before must survive the undo.
		std::vector<std::string> types;
		for (const auto &a : rdn->avas) {
			types.emplace_back(a.type.text());
		}
		if (const auto read = co_await read_one(dn, types); read && *read) {
			r.keep_new_rdn = std::ranges::any_of(rdn->avas, [&read](const auto &a) {
				const auto *values = (*read)->find(a.type.text());
				return values != nullptr && std::ranges::any_of(*values, [&a](const auto &v) {
					return text::iequals(std::string_view(v), std::string_view(a.value));
				});
			});
		} else {
			r.blocked = "its values could not be read before it was renamed";
		}
	}
	auto done = co_await send_rename(dn, new_rdn, delete_old_rdn, new_superior);
	if (log_ && done) {
		r.new_dn = *done;
		record(std::move(r));
	}
	co_return done;
}

auto session::snapshot(const std::vector<std::string> &dns) -> task<change_record>
{
	change_record r{ .kind = write_kind::remove, .state = change_state::started, .dn = dns.empty() ? "" : dns.back() };
	auto attributes = readable();
	if (accounts() == account_kind::ppolicy) {
		attributes.emplace_back("pwdPolicySubentry");
	}
	std::unordered_map<std::string, ldap::error> failed;
	auto read = co_await read_entries(dns, std::move(attributes), &failed);
	std::unordered_set<std::string> deleted;
	std::size_t unread = 0;
	for (const auto &dn : dns) {
		const auto key = dn_key(dn);
		deleted.insert(key);
		if (!read) {
			++unread;
			continue;
		}
		const auto it = read->find(key);
		if (it == read->end()) {
			++unread;
			continue;
		}
		const auto whole = co_await complete_ranges(it->second);
		if (!whole) {
			++unread;
			continue;
		}
		r.entries.push_back({ .dn = dn, .attributes = restore_attributes(it->second, schema_.get()) });
	}
	const bool needs_password = schema_ && std::ranges::any_of(r.entries, [this](const auto &e) {
		for (const auto &a : e.attributes) {
			if (text::iequals(a.name, "objectClass")) {
				return std::ranges::any_of(schema_->allowed(a.values).must, [](const auto &m) { return secret_attribute(m); });
			}
		}
		return false;
	});
	if (needs_password) {
		r.blocked = "it cannot exist without a password, which is never read";
	}
	if (unread > 0) {
		r.blocked = std::format("{} of its {} entries could not be read before the delete", unread, dns.size());
	} else if (active_directory()) {
		r.blocked = "restore it from the Deleted tab: an entry created again would not have its SID";
	}
	if (active_directory()) {
		co_return r;// comes back with its groups, or not from here at all
	}
	// The groups that list them, some entries per search. They may be cleaned
	// up by the server (refint), or keep the name.
	constexpr std::size_t per_search = 40;
	std::vector<ldap::filter> filters;
	for (std::size_t i = 0; i < dns.size(); i += per_search) {
		ldap::filter any;
		for (std::size_t j = i; j < std::min(i + per_search, dns.size()); ++j) {
			for (const auto *type : { "member", "uniqueMember" }) {
				auto lists = ldap::filters::attr(ldap::attribute_description::unchecked(type)) == dns[j];
				any = any.empty() ? std::move(lists) : std::move(any) || std::move(lists);
			}
		}
		filters.push_back(std::move(any));
	}
	std::unordered_set<std::string> seen;
	bool complete = true;
	for (const auto &root : roots_) {
		auto base = ldap::dn::parse(root);
		if (root.empty() || !base) {
			continue;
		}
		for (const auto &filter : filters) {
			const ldap::search_params request{
				.base = *base, .filter = filter, .attributes = { "member", "uniqueMember" }
			};
			auto found = co_await find_paged(request, tree_page_size);
			if (!found || !found->is_success()) {
				complete = false;
				continue;
			}
			for (auto &group : found->entries) {
				const std::string dn(group.dn);
				if (deleted.contains(dn_key(dn))) {
					continue;// a group deleted too comes back with its members
				}
				const auto whole = co_await complete_ranges(group);
				if (!whole) {
					complete = false;
					continue;
				}
				for (const auto *type : { "member", "uniqueMember" }) {
					const auto *values = group.find(type);
					if (values == nullptr) {
						continue;
					}
					for (const auto &v : *values) {
						if (deleted.contains(dn_key(v))
							&& seen.insert(std::format("{}\n{}\n{}", dn_key(dn), type, dn_key(v))).second) {
							r.memberships.push_back({ .group = dn, .attribute = type, .value = std::string(v) });
						}
					}
				}
			}
		}
	}
	if (!complete) {
		r.note = "The groups that listed it could not all be read: check its memberships after an undo";
	}
	co_return r;
}

auto session::remove(const std::vector<std::string> &dns,
  const std::function<void(std::size_t)> &progress,
  std::stop_token stop) -> task<delete_report>
{
	if (!log_ || dns.empty()) {
		co_return co_await send_remove(dns, progress, std::move(stop));
	}
	// Saved before the first delete is sent: a crash halfway loses nothing.
	auto saved = co_await snapshot(dns);
	const auto id = record(std::move(saved));
	auto report = co_await send_remove(dns, progress, std::move(stop));
	if (report.deleted == dns.size()) {
		log_->set_state(id, change_state::done);
	} else if (report.deleted == 0 && !(report.failure && unsure(*report.failure))) {
		log_->set_state(id, change_state::dropped);
	}
	co_return report;
}

auto session::undo(std::vector<std::uint64_t> ids, std::stop_token stop, std::function<void(std::size_t)> progress)
  -> task<undo_report>
{
	undo_report report{ .total = ids.size() };
	if (!log_) {
		co_return report;
	}
	const auto batch = together("Undo");
	std::size_t tried = 0;
	for (const auto id : ids) {
		if (stop.stop_requested()) {
			report.stopped = true;
			break;
		}
		const auto r = log_->find(id);
		if (!r || r->state == change_state::undone) {
			--report.total;// undone from another tab meanwhile
			continue;
		}
		batch_->undoes = r->id;
		auto done = co_await undo_one(*r, report);
		if (done) {
			++report.undone;
			log_->set_state(id, change_state::undone);
			if (r->undoes != 0) {
				log_->set_state(r->undoes, change_state::done);// back in force
			}
		} else {
			report.failures.push_back(std::format("{}: {}", rdn_label(r->dn), done.error()));
		}
		if (progress) {
			progress(++tried);
		}
	}
	co_return report;
}

auto session::undo_one(const change_record &r, undo_report &report) -> task<std::expected<void, std::string>>
{
	using outcome = std::expected<void, std::string>;
	const auto why = [this](const ldap::error &e) { return explain(e, ad_family(kind_)).summary; };
	if (!r.blocked.empty()) {
		co_return std::unexpected(r.blocked);
	}
	switch (r.kind) {
	case write_kind::password:
		co_return std::unexpected("passwords are never recorded");
	case write_kind::modify: {
		const auto dn = log_->current_dn(r.dn, r.id);
		std::vector<std::string> attributes{ "entryCSN", "modifyTimestamp", "uSNChanged" };
		for (const auto &d : r.values) {
			attributes.push_back(d.attribute);
		}
		auto now = co_await read_one(dn, std::move(attributes));
		if (!now) {
			co_return std::unexpected(why(now.error()));
		}
		if (!*now) {
			co_return std::unexpected("the entry could not be read");
		}
		if (auto done = co_await complete_ranges(**now); !done) {
			co_return std::unexpected(why(done.error()));
		}
		auto changes = undo_changes(r.values, **now);
		if (!changes) {
			co_return std::unexpected(changes.error());
		}
		if (changes->empty()) {
			co_return outcome{};
		}
		auto done = co_await modify(dn, std::move(*changes), change_guard({ .user = **now, .operational = **now }));
		if (!done) {
			co_return std::unexpected(done.error().code == ldap::errc::assertion_failed
										? std::string("someone changed the entry just now: try again")
										: why(done.error()));
		}
		report.touched.push_back(dn);
		co_return outcome{};
	}
	case write_kind::rename: {
		const auto at = log_->current_dn(r.new_dn, r.id);
		const auto old_parent = log_->current_dn(parent_text(r.dn), r.id);
		const auto new_parent = log_->current_dn(parent_text(r.new_dn), r.id);
		if (!same_dn(rdn_text(at), rdn_text(r.new_dn)) || !same_dn(parent_text(at), new_parent)) {
			co_return std::unexpected("it was renamed or moved again since");
		}
		auto done = co_await rename(
		  at, rdn_text(r.dn), !r.keep_new_rdn, same_dn(old_parent, new_parent) ? std::string() : old_parent);
		if (!done) {
			co_return std::unexpected(why(done.error()));
		}
		report.touched.push_back(*done);
		report.moved.emplace_back(at, *done);
		co_return outcome{};
	}
	case write_kind::add: {
		const auto dn = log_->current_dn(r.dn, r.id);
		auto now = co_await read_one(dn, readable());
		if (!now && now.error().code == ldap::errc::no_such_object) {
			co_return outcome{};// gone already
		}
		if (!now) {
			co_return std::unexpected(why(now.error()));
		}
		if (!*now || r.entries.empty()) {
			co_return std::unexpected("the entry could not be read");
		}
		if (auto done = co_await complete_ranges(**now); !done) {
			co_return std::unexpected(why(done.error()));
		}
		if (const auto other = differing(r.entries.front().attributes, comparable(**now, schema_.get()));
			!other.empty()) {
			co_return std::unexpected(
			  std::format("it was changed since it was created ({}): delete it yourself if you still want to", other));
		}
		const std::vector<std::string> one{ dn };
		const auto done = co_await remove(one, {}, {});
		if (done.failure) {
			co_return std::unexpected(done.failure->code == ldap::errc::not_allowed_on_non_leaf
										? std::string("entries were created below it since")
										: why(*done.failure));
		}
		report.removed.push_back(dn);
		co_return outcome{};
	}
	case write_kind::remove:
		break;
	}
	// Parents first, the reverse of the delete.
	std::string failed;
	std::size_t failures = 0;
	for (auto it = r.entries.rbegin(); it != r.entries.rend(); ++it) {
		const auto dn = log_->current_dn(it->dn, r.id);
		auto done = co_await add(dn, it->attributes);
		const bool secret = std::ranges::any_of(it->attributes, [](const auto &a) { return secret_attribute(a.name); });
		if (!done && secret && done.error().code == ldap::errc::constraint_violation) {
			// A password policy that checks quality refuses a hash it cannot read.
			auto without = it->attributes;
			std::erase_if(without, [](const edit_attribute &a) { return secret_attribute(a.name); });
			done = co_await add(dn, without);
			if (done) {
				report.notes.push_back(
				  std::format("{} came back without its password: the server refuses its hash", rdn_label(dn)));
			}
		}
		if (done) {
			report.touched.push_back(dn);
		} else if (done.error().code != ldap::errc::entry_already_exists) {
			++failures;
			if (failed.empty()) {
				failed = std::format("{} was not created again: {}", rdn_label(dn), why(done.error()));
			}
		}
	}
	for (const auto &m : r.memberships) {
		const auto group = log_->current_dn(m.group, r.id);
		std::vector<ldap::modify_change> change{ ldap::mod::add(
		  m.attribute, std::vector<std::string>{ log_->current_dn(m.value, r.id) }) };
		auto done = co_await modify(group, std::move(change), std::nullopt);
		if (!done && done.error().code != ldap::errc::attribute_or_value_exists) {
			report.notes.push_back(
			  std::format("{} was not added back to {}: {}", rdn_label(m.value), rdn_label(group), why(done.error())));
		}
	}
	if (failures > 0) {
		co_return std::unexpected(failures == 1 ? failed : std::format("{} (and {} more)", failed, failures - 1));
	}
	co_return outcome{};
}

}// namespace browser
