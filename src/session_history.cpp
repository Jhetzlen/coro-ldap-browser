// session's side of the change history (change_log.hpp): every write
// recorded with what it takes to undo it, and the undo.
#include "session.hpp"

#include "fan_out.hpp"
#include "text.hpp"

#include "jhetz/ldap/dn.hpp"

#include <algorithm>
#include <format>
#include <iterator>
#include <unordered_set>
#include <utility>

namespace browser {

namespace {

	// Sent, its answer lost with the connection: it may have gone through.
	auto unsure(const ldap::error &e) -> bool
	{
		return e.code == ldap::cond::connection_lost && e.code != ldap::client_errc::not_sent;
	}

	// Answers to a delete that come before any entry is deleted.
	auto nothing_deleted(const ldap::error &e) -> bool
	{
		return no_operation(e) || e.code == ldap::errc::no_such_object
			   || e.code == ldap::errc::unavailable_critical_extension;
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

	// Whether one of them has a class that requires a password.
	auto needs_password(const std::vector<saved_entry> &entries, const directory_schema &schema) -> bool
	{
		return std::ranges::any_of(entries, [&schema](const auto &e) {
			for (const auto &a : e.attributes) {
				if (text::iequals(a.name, "objectClass")) {
					return std::ranges::any_of(
					  schema.allowed(a.values).must, [](const auto &m) { return secret_attribute(m); });
				}
			}
			return false;
		});
	}

	// The groups that list them, some entries per search. They may be cleaned
	// up by the server (refint), or keep the name.
	auto groups_listing(const std::vector<std::string> &dns) -> std::vector<ldap::filter>
	{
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
		return filters;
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
  const std::optional<std::pair<std::string, std::string>> &guard,
  std::vector<ldif_control> controls) -> task<ldap::result<void>>
{
	if (!log_) {
		co_return co_await send_modify(dn, std::move(changes), guard, controls);
	}
	// Values already there, or already gone, are then no error.
	const bool permissive = has_control(controls, permissive_modify_control);
	change_record r{ .dn = std::string(dn) };
	std::vector<std::string> names;
	for (const auto &c : changes) {
		std::string name(std::string_view(c.modification.type));
		if (std::ranges::none_of(names, [&name](const std::string &n) { return text::iequals(n, name); })) {
			names.push_back(std::move(name));
		}
	}
	std::optional<ldap::entry> before;
	if (!permissive && needs_before(changes)) {
		if (auto read = co_await read_one(dn, names); read && *read) {
			if (auto done = co_await complete_ranges(**read); done) {
				before = std::move(*read);
			}
		}
	}
	if (auto deltas = permissive ? std::unexpected<std::string>("Permissive modify does not tell which values it changed")
								 : deltas_of(changes, before ? &*before : nullptr)) {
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
	auto done = co_await send_modify(dn, std::move(changes), guard, controls);
	if (!done && unsure(done.error())) {
		r.state = change_state::started;
	}
	if ((done || unsure(done.error())) && !r.values.empty()) {
		record(std::move(r));
	}
	co_return done;
}

auto session::add(std::string_view dn,
  const std::vector<edit_attribute> &attributes,
  std::vector<ldif_control> controls) -> task<ldap::result<void>>
{
	auto done = co_await send_add(dn, attributes, controls);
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

auto session::rename(std::string_view dn,
  std::string_view new_rdn,
  bool delete_old_rdn,
  std::string_view new_superior,
  std::vector<ldif_control> controls) -> task<ldap::result<std::string>>
{
	if (!log_) {
		co_return co_await send_rename(dn, new_rdn, delete_old_rdn, new_superior, controls);
	}
	change_record r{ .kind = write_kind::rename, .dn = std::string(dn) };
	if (const auto rdn = ldap::rdn::parse(new_rdn)) {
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
	auto done = co_await send_rename(dn, new_rdn, delete_old_rdn, new_superior, controls);
	if (done) {
		r.new_dn = *done;
		record(std::move(r));
	}
	co_return done;
}

// What snapshot() reads of a delete of `dns`, into `r`.
struct session::snapshot_step
{
	session &s;
	const std::vector<std::string> &dns;
	change_record &r;
	std::unordered_set<std::string> deleted{};// `dns`, by dn_key()
	std::unordered_set<std::string> seen{};// the memberships in `r`

	// The entries themselves; how many could not be read.
	[[nodiscard]] auto save_entries() -> task<std::size_t>;
	// The memberships in the groups that list them; false: not all could be read.
	[[nodiscard]] auto save_memberships() -> task<bool>;
	[[nodiscard]] auto search_groups(const ldap::search_params &request) -> task<bool>;
	void save_memberships_in(const ldap::entry &group);
};

auto session::snapshot_step::save_entries() -> task<std::size_t>
{
	auto attributes = s.readable();
	if (s.accounts() == account_kind::ppolicy) {
		attributes.emplace_back("pwdPolicySubentry");
	}
	std::unordered_map<std::string, ldap::error> failed;
	auto read = co_await s.read_entries(dns, std::move(attributes), &failed);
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
		const auto whole = co_await s.complete_ranges(it->second);
		if (!whole) {
			++unread;
			continue;
		}
		r.entries.push_back({ .dn = dn, .attributes = restore_attributes(it->second, s.schema_.get()) });
	}
	co_return unread;
}

auto session::snapshot_step::save_memberships() -> task<bool>
{
	const auto filters = groups_listing(dns);
	bool complete = true;
	for (const auto &root : s.roots_) {
		auto base = ldap::dn::parse(root);
		if (root.empty() || !base) {
			continue;
		}
		for (const auto &filter : filters) {
			const ldap::search_params request{
				.base = *base, .filter = filter, .attributes = { "member", "uniqueMember" }
			};
			if (!co_await search_groups(request)) {
				complete = false;
			}
		}
	}
	co_return complete;
}

auto session::snapshot_step::search_groups(const ldap::search_params &request) -> task<bool>
{
	auto found = co_await s.find_paged(request, tree_page_size);
	if (!found || !found->is_success()) {
		co_return false;
	}
	bool complete = true;
	for (auto &group : found->entries) {
		if (deleted.contains(dn_key(group.dn))) {
			continue;// a group deleted too comes back with its members
		}
		const auto whole = co_await s.complete_ranges(group);
		if (!whole) {
			complete = false;
			continue;
		}
		save_memberships_in(group);
	}
	co_return complete;
}

void session::snapshot_step::save_memberships_in(const ldap::entry &group)
{
	const std::string dn(group.dn);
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

auto session::snapshot(const std::vector<std::string> &dns) -> task<change_record>
{
	change_record r{ .kind = write_kind::remove, .state = change_state::started, .dn = dns.empty() ? "" : dns.back() };
	snapshot_step step{ .s = *this, .dns = dns, .r = r };
	const auto unread = co_await step.save_entries();
	if (schema_ && needs_password(r.entries, *schema_)) {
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
	if (!co_await step.save_memberships()) {
		r.note = "The groups that listed it could not all be read: check its memberships after an undo";
	}
	co_return r;
}

auto session::remove(const std::vector<std::string> &dns,
  const std::function<void(std::size_t)> &progress,
  std::stop_token stop,
  std::vector<ldif_control> controls) -> task<delete_report>
{
	if (!log_ || dns.empty()) {
		co_return co_await send_remove(dns, progress, std::move(stop), controls);
	}
	const bool tree = may_delete_tree(controls);
	bool listed = true;
	// Each of `dns` after what is below it.
	const auto subtrees = [&]() -> task<std::vector<std::string>> {
		std::vector<std::string> out;
		for (const auto &dn : dns) {
			auto all = co_await subtree(dn);
			if (!all || all->empty()) {
				listed = false;
				out.push_back(dn);
				continue;
			}
			out.insert(out.end(), std::make_move_iterator(all->begin()), std::make_move_iterator(all->end()));
		}
		co_return out;
	};
	std::vector<std::string> below;
	if (tree) {
		below = co_await subtrees();
	}
	const auto &taken = tree ? below : dns;
	// Saved before the first delete is sent: a crash halfway loses nothing.
	auto saved = co_await snapshot(taken);
	if (tree) {
		if (!listed && saved.blocked.empty()) {
			saved.blocked = "the entries below it could not be listed before the delete";
		}
		saved.note += saved.note.empty() ? "" : ". ";
		saved.note += "Entries below it that this identity cannot see may have been deleted too, and are not kept here";
	}
	const auto id = record(std::move(saved));
	auto report = co_await send_remove(dns, progress, std::move(stop), controls);
	if (report.deleted == dns.size()) {
		log_->set_state(id, change_state::done);
	} else if (report.deleted == 0 && !(report.failure && unsure(*report.failure))) {
		// A tree delete that fails may have deleted some of the entries.
		bool untouched = !tree || !report.failure || nothing_deleted(*report.failure);
		if (!untouched) {
			const auto left = co_await subtrees();
			untouched = listed && left.size() == taken.size();
		}
		if (untouched) {
			log_->set_state(id, change_state::dropped);
		}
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

// The undo of one change, `r`: what it touches goes to `report`.
struct session::undo_step
{
	using outcome = std::expected<void, std::string>;

	session &s;
	const change_record &r;
	undo_report &report;

	[[nodiscard]] auto why(const ldap::error &e) const -> std::string { return explain(e, ad_family(s.kind_)).summary; }
	// Where the entry `dn` of the change is now.
	[[nodiscard]] auto current(std::string dn) const -> std::string { return s.log_->current_dn(std::move(dn), r.id); }

	[[nodiscard]] auto undo_modify() -> task<outcome>;
	[[nodiscard]] auto undo_rename() -> task<outcome>;
	[[nodiscard]] auto undo_add() -> task<outcome>;
	[[nodiscard]] auto undo_remove() -> task<outcome>;
	// Without its password when the server refuses the hash.
	[[nodiscard]] auto create_again(const std::string &dn, const std::vector<edit_attribute> &attributes)
	  -> task<ldap::result<void>>;
	// Only the entries in `present` (by dn_key(), as deleted); a note for each other one.
	[[nodiscard]] auto rejoin_groups(const std::unordered_set<std::string> &present) -> task<void>;
};

auto session::undo_step::undo_modify() -> task<outcome>
{
	const auto dn = current(r.dn);
	std::vector<std::string> attributes{ "entryCSN", "modifyTimestamp", "uSNChanged" };
	for (const auto &d : r.values) {
		attributes.push_back(d.attribute);
	}
	auto now = co_await s.read_one(dn, std::move(attributes));
	if (!now) {
		co_return std::unexpected(why(now.error()));
	}
	if (!*now) {
		co_return std::unexpected("the entry could not be read");
	}
	if (auto done = co_await s.complete_ranges(**now); !done) {
		co_return std::unexpected(why(done.error()));
	}
	auto changes = undo_changes(r.values, **now);
	if (!changes) {
		co_return std::unexpected(changes.error());
	}
	if (changes->empty()) {
		co_return outcome{};
	}
	auto done = co_await s.modify(dn, std::move(*changes), change_guard({ .user = **now, .operational = **now }));
	if (!done) {
		co_return std::unexpected(done.error().code == ldap::errc::assertion_failed
									? std::string("someone changed the entry just now: try again")
									: why(done.error()));
	}
	report.touched.push_back(dn);
	co_return outcome{};
}

auto session::undo_step::undo_rename() -> task<outcome>
{
	const auto at = current(r.new_dn);
	const auto old_parent = current(parent_text(r.dn));
	const auto new_parent = current(parent_text(r.new_dn));
	if (!same_dn(rdn_text(at), rdn_text(r.new_dn)) || !same_dn(parent_text(at), new_parent)) {
		co_return std::unexpected("it was renamed or moved again since");
	}
	auto done = co_await s.rename(
	  at, rdn_text(r.dn), !r.keep_new_rdn, same_dn(old_parent, new_parent) ? std::string() : old_parent);
	if (!done) {
		co_return std::unexpected(why(done.error()));
	}
	report.touched.push_back(*done);
	report.moved.emplace_back(at, *done);
	co_return outcome{};
}

auto session::undo_step::undo_add() -> task<outcome>
{
	const auto dn = current(r.dn);
	auto now = co_await s.read_one(dn, s.readable());
	if (!now && now.error().code == ldap::errc::no_such_object) {
		co_return outcome{};// gone already
	}
	if (!now) {
		co_return std::unexpected(why(now.error()));
	}
	if (!*now || r.entries.empty()) {
		co_return std::unexpected("the entry could not be read");
	}
	if (auto done = co_await s.complete_ranges(**now); !done) {
		co_return std::unexpected(why(done.error()));
	}
	if (const auto other = differing(r.entries.front().attributes, comparable(**now, s.schema_.get()));
	  !other.empty()) {
		co_return std::unexpected(
		  std::format("it was changed since it was created ({}): delete it yourself if you still want to", other));
	}
	const std::vector<std::string> one{ dn };
	const auto done = co_await s.remove(one, {}, {});
	if (done.failure) {
		co_return std::unexpected(done.failure->code == ldap::errc::not_allowed_on_non_leaf
									? std::string("entries were created below it since")
									: why(*done.failure));
	}
	report.removed.push_back(dn);
	co_return outcome{};
}

auto session::undo_step::undo_remove() -> task<outcome>
{
	// Parents first, the reverse of the delete.
	std::string failed;
	std::size_t failures = 0;
	std::unordered_set<std::string> present;
	for (auto it = r.entries.rbegin(); it != r.entries.rend(); ++it) {
		const auto dn = current(it->dn);
		const auto done = co_await create_again(dn, it->attributes);
		if (done) {
			report.touched.push_back(dn);
		}
		if (done || done.error().code == ldap::errc::entry_already_exists) {
			present.insert(dn_key(it->dn));
		} else {
			++failures;
			if (failed.empty()) {
				failed = std::format("{} was not created again: {}", rdn_label(dn), why(done.error()));
			}
		}
	}
	co_await rejoin_groups(present);
	if (failures > 0) {
		co_return std::unexpected(failures == 1 ? failed : std::format("{} (and {} more)", failed, failures - 1));
	}
	co_return outcome{};
}

auto session::undo_step::create_again(const std::string &dn, const std::vector<edit_attribute> &attributes)
  -> task<ldap::result<void>>
{
	auto done = co_await s.add(dn, attributes);
	const bool secret = std::ranges::any_of(attributes, [](const auto &a) { return secret_attribute(a.name); });
	if (!done && secret && done.error().code == ldap::errc::constraint_violation) {
		// A password policy that checks quality refuses a hash it cannot read.
		auto without = attributes;
		std::erase_if(without, [](const edit_attribute &a) { return secret_attribute(a.name); });
		done = co_await s.add(dn, without);
		if (done) {
			report.notes.push_back(
			  std::format("{} came back without its password: the server refuses its hash", rdn_label(dn)));
		}
	}
	co_return done;
}

auto session::undo_step::rejoin_groups(const std::unordered_set<std::string> &present) -> task<void>
{
	for (const auto &m : r.memberships) {
		const auto group = current(m.group);
		if (!present.contains(dn_key(m.value))) {
			report.notes.push_back(std::format(
			  "{} was not added back to {}: the entry was not created again", rdn_label(m.value), rdn_label(group)));
			continue;
		}
		std::vector<ldap::modify_change> change{ ldap::mod::add(
		  m.attribute, std::vector<std::string>{ current(m.value) }) };
		auto done = co_await s.modify(group, std::move(change), std::nullopt);
		if (!done && done.error().code != ldap::errc::attribute_or_value_exists) {
			report.notes.push_back(
			  std::format("{} was not added back to {}: {}", rdn_label(m.value), rdn_label(group), why(done.error())));
		}
	}
}

auto session::undo_one(const change_record &r, undo_report &report) -> task<std::expected<void, std::string>>
{
	if (!r.blocked.empty()) {
		co_return std::unexpected(r.blocked);
	}
	undo_step step{ .s = *this, .r = r, .report = report };
	switch (r.kind) {
	case write_kind::password:
		co_return std::unexpected("passwords are never recorded");
	case write_kind::modify:
		co_return co_await step.undo_modify();
	case write_kind::rename:
		co_return co_await step.undo_rename();
	case write_kind::add:
		co_return co_await step.undo_add();
	case write_kind::remove:
		break;
	}
	co_return co_await step.undo_remove();
}

}// namespace browser
