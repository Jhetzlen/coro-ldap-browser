#include "live_feed.hpp"

#include "runtime.hpp"
#include "session.hpp"

#include "jhetz/ldap/ad/controls.hpp"
#include "jhetz/ldap/ad/dirsync.hpp"
#include "jhetz/ldap/content_sync.hpp"

#include <boost/corosio/delay.hpp>

#include <algorithm>
#include <format>
#include <iterator>
#include <utility>
#include <variant>

namespace browser {

namespace {

	constexpr std::chrono::seconds poll_interval{ 30 };
	// LDAP_SERVER_DOMAIN_SCOPE_OID (MS-ADTS): no references to the other
	// naming contexts, which DirSync does not read either.
	constexpr std::string_view domain_scope_oid = "1.2.840.113556.1.4.1339";
	constexpr std::size_t progress_every = 500;

	auto has_value(const ldap::entry &e, std::string_view type, std::string_view value) -> bool
	{
		const auto *v = e.find(type);
		return v != nullptr && std::ranges::find(*v, value) != v->end();
	}

	struct query_target
	{
		ldap::dn base{};
		ldap::filter filter{};
	};

	auto parse_target(const live_query &q) -> ldap::result<query_target>
	{
		auto base = ldap::dn::parse(q.base);
		if (!base) {
			return std::unexpected(std::move(base.error()));
		}
		auto filter = ldap::filter::parse(q.filter.empty() ? std::string_view("(objectClass=*)") : q.filter);
		if (!filter) {
			return std::unexpected(std::move(filter.error()));
		}
		return query_target{ .base = std::move(*base), .filter = std::move(*filter) };
	}

	// The root of the naming context holding `base`; nullopt when the root DSE
	// names none.
	auto naming_context_of(ldap::connection &c, const std::string &base) -> task<std::optional<ldap::dn>>
	{
		auto dse = co_await c.search(ldap::root_dse({ "namingContexts" }));
		if (!dse || dse->entries.empty()) {
			co_return std::nullopt;
		}
		std::string best;
		if (const auto *ncs = dse->entries.front().find("namingContexts"); ncs != nullptr) {
			for (const auto &nc : *ncs) {
				if (nc.size() > best.size() && dn_within(base, nc)) {
					best = nc;
				}
			}
		}
		if (auto parsed = ldap::dn::parse(best); !best.empty() && parsed) {
			co_return std::move(*parsed);
		}
		co_return std::nullopt;
	}

	// What the DirSync polls of one connection share.
	struct dirsync_search
	{
		query_target target{};
		ldap::dn root{};// of the naming context
		ldap::ad::dirsync_flags flags = ldap::ad::dirsync_flags::none;
		deletion_check deletions = deletion_check::done;

		[[nodiscard]] auto object_security() const noexcept -> bool
		{
			return flags == ldap::ad::dirsync_flags::object_security;
		}
	};

}// namespace

auto take_deletions(dirsync_tracker &t,
  const ldap::result<ldap::search_result> &listed,
  std::vector<live_event> &events) -> deletion_check
{
	if (!listed || !listed->is_complete()) {
		return deletion_check::failed;
	}
	auto gone = t.vanished(listed->entries);
	events.insert(events.end(), std::make_move_iterator(gone.begin()), std::make_move_iterator(gone.end()));
	return deletion_check::done;
}

auto dirsync_message(std::size_t objects, bool object_security, deletion_check deletions, bool polled) -> std::string
{
	auto out = std::format("Watching {} objects", objects);
	if (object_security) {
		out += ", only what this account may read";
		if (deletions == deletion_check::too_many) {
			out += std::format("; deletions are not reported above {} objects", max_listed);
		} else if (deletions == deletion_check::failed) {
			out += "; deletions could not be checked";
		}
	}
	if (polled) {
		out += std::format(", polled every {} s", poll_interval.count());
	}
	return out;
}

// The feed's state, shared by the live_feed and its coroutine, which may
// outlive it (detached). Everything but `finished` is used on the I/O thread.
struct live_feed::core
{
	enum class outcome : std::uint8_t { stopped, retry, again, failed };

	connect_params server;
	std::shared_ptr<feed_resume> resume;
	sink out;
	std::string mode{};
	ldap::error last_error{};
	std::stop_source stop{};

	std::mutex mutex{};
	std::condition_variable ended{};
	bool finished = false;

	[[nodiscard]] auto stopped() const noexcept -> bool { return stop.stop_requested(); }

	void report(feed_status s)
	{
		s.mode = mode;
		if (out.status) {
			out.status(std::move(s));
		}
	}

	void emit(std::vector<live_event> events)
	{
		if (events.empty() || !out.events) {
			return;
		}
		const auto now = std::chrono::system_clock::now();
		for (auto &e : events) {
			e.time = now;
		}
		out.events(std::move(events));
	}

	auto failed(const ldap::error &e) -> outcome
	{
		if (stopped()) {
			return outcome::stopped;
		}
		if (worth_retrying(e)) {
			last_error = e;
			return outcome::retry;
		}
		auto why = explain(e);
		report({ .state = feed_state::failed, .message = std::move(why.summary), .details = std::move(why.details) });
		return outcome::failed;
	}

	// False when stopped first: the delay ends early on the task's stop token.
	auto wait(std::chrono::seconds delay) -> task<bool>
	{
		(void)co_await boost::corosio::delay(delay);
		co_return !stopped();
	}

	auto run() -> task<void>;
	auto watch(ldap::connection &c, int &attempt) -> task<outcome>;
	auto syncrepl(ldap::connection &c, int &attempt) -> task<outcome>;
	auto dirsync(ldap::connection &c, int &attempt) -> task<outcome>;
	// nullopt: polled to the end; else how the watch ends.
	auto dirsync_poll(ldap::connection &c, dirsync_search &s) -> task<std::optional<outcome>>;
	// nullopt: poll again, now with object security.
	auto dirsync_refused(const ldap::error &e, dirsync_search &s) -> std::optional<outcome>;
	auto dirsync_deletions(ldap::connection &c, dirsync_search &s) -> task<std::vector<live_event>>;
	auto dirsync_follow(ldap::connection &c, dirsync_search &s) -> task<outcome>;
};

live_feed::live_feed(connect_params p, std::shared_ptr<feed_resume> resume, sink out)
  : core_(std::make_shared<core>())
{
	core_->server = std::move(p);
	core_->resume = std::move(resume);
	core_->out = std::move(out);
	auto c = core_;
	runtime().spawn(
	  [c] { return c->run(); },
	  c->stop.get_token(),
	  [c] {
		  const std::scoped_lock lock(c->mutex);
		  c->finished = true;
		  c->ended.notify_all();
	  });
}

live_feed::~live_feed()
{
	stop();
	if (detached_) {
		return;
	}
	std::unique_lock lock(core_->mutex);
	core_->ended.wait(lock, [this] { return core_->finished; });
}

void live_feed::stop() noexcept { core_->stop.request_stop(); }

auto live_feed::core::run() -> task<void>
{
	int attempt = 0;
	outcome o = outcome::stopped;
	while (!stopped()) {
		report({ .state = feed_state::connecting, .message = attempt == 0 ? "Connecting…" : "Reconnecting…" });
		auto conn = co_await open_connection(server, feed_connect_timeout);
		if (!conn) {
			o = failed(conn.error());
		} else {
			o = outcome::stopped;
			if (!stopped()) {
				o = co_await watch(*conn, attempt);
			}
			conn->close();
		}
		if (o == outcome::stopped || o == outcome::failed) {
			break;
		}
		if (o == outcome::again) {
			continue;
		}
		const auto delay = backoff_delay(attempt++);
		report({
		  .state = feed_state::waiting,
		  .message = std::format("Reconnecting in {} s: {}", delay.count(), explain(last_error).summary),
		  .details = std::string(last_error.message()),
		});
		if (!co_await wait(delay)) {
			o = outcome::stopped;
			break;
		}
	}
	if (o != outcome::failed) {
		report({ .state = feed_state::stopped, .message = "Stopped" });
	}
}

auto live_feed::core::watch(ldap::connection &c, int &attempt) -> task<outcome>
{
	auto kind = server_kind::unknown;
	bool content_sync = true;
	ldap::string_list wanted{ "supportedControl" };
	wanted.insert(wanted.end(), server_kind_attributes.begin(), server_kind_attributes.end());
	auto dse = co_await c.search(ldap::root_dse(std::move(wanted)));
	if (!dse && worth_retrying(dse.error())) {
		co_return failed(dse.error());
	}
	if (dse && !dse->entries.empty()) {
		const auto &root = dse->entries.front();
		kind = detect_server(root);
		content_sync = has_value(root, "supportedControl", ldap::sync_request_oid);
	}
	if (domain_controller(kind)) {
		co_return co_await dirsync(c, attempt);
	}
	if (content_sync) {
		co_return co_await syncrepl(c, attempt);
	}
	report({ .state = feed_state::failed, .message = no_content_sync_message(kind) });
	co_return outcome::failed;
}

auto live_feed::core::syncrepl(ldap::connection &c, int &attempt) -> task<outcome>
{
	mode = "syncrepl";
	auto &t = resume->sync;
	const auto &q = resume->query;
	auto target = parse_target(q);
	if (!target) {
		co_return failed(target.error());
	}
	t.begin_refresh();
	ldap::search_params params{
		.base = std::move(target->base),
		.scope = q.scope,
		.filter = std::move(target->filter),
		.controls = { ldap::sync_request{ .mode = ldap::sync_mode::refresh_and_persist, .cookie = t.cookie() } },
		.timeout = ldap::no_timeout,
		.intermediate_responses = true,
	};
	for (const auto &a : q.attributes) {
		params.attributes.emplace_back(a);
	}
	if (params.attributes.empty()) {
		params.attributes.emplace_back("*");
	}
	report({
	  .state = feed_state::loading,
	  .message = t.size() > 0 ? "Catching up on the changes missed…" : "Loading the entries…",
	  .entries = t.size(),
	});
	auto stream = co_await c.search_stream(std::move(params));
	if (!stream) {
		co_return failed(stream.error());
	}
	std::size_t count = 0;
	for (;;) {
		auto item = co_await stream->next_item();
		if (!item) {
			if (stopped()) {
				co_return outcome::stopped;
			}
			if (item.error().code == ldap::errc::e_sync_refresh_required) {
				std::optional<std::string> cookie;
				if (auto done = ldap::find_sync_done(stream->controls()); done && *done && (*done)->cookie) {
					cookie = std::string(*(*done)->cookie);
				}
				t.refresh_required(std::move(cookie));
				co_return outcome::again;
			}
			co_return failed(item.error());
		}
		if (!*item) {
			if (auto done = ldap::find_sync_done(stream->controls()); done && *done && (*done)->cookie) {
				t.set_cookie(std::string(*(*done)->cookie));
			}
			last_error = ldap::fail(ldap::errc::unavailable, "the server ended the sync search").error();
			co_return outcome::retry;
		}
		const bool was_refreshing = t.refreshing();
		std::vector<live_event> events;
		if (const auto *e = std::get_if<ldap::search_entry>(&**item)) {
			auto state = ldap::find_sync_state(e->controls);
			if (state && *state) {
				++count;
				if (auto ev = t.on_entry(**state, cache_entry(*e))) {
					events.push_back(std::move(*ev));
				}
			}
		} else if (const auto *i = std::get_if<ldap::intermediate>(&**item)) {
			if (i->response_name && *i->response_name == ldap::sync_info_oid) {
				if (auto info = ldap::decode_sync_info(*i)) {
					events = t.on_info(*info);
				}
			}
		}
		emit(std::move(events));
		if (was_refreshing && !t.refreshing()) {
			attempt = 0;
			report({ .state = feed_state::live,
			  .message = std::format("Watching {} entries", t.size()),
			  .entries = t.size() });
		} else if (t.refreshing() && count > 0 && count % progress_every == 0) {
			report({ .state = feed_state::loading,
			  .message = std::format("Loading the entries… {}", count),
			  .entries = t.size() });
		}
	}
}

auto live_feed::core::dirsync(ldap::connection &c, int &attempt) -> task<outcome>
{
	mode = "DirSync";
	auto &t = resume->dirsync;
	const auto &q = resume->query;
	auto target = parse_target(q);
	if (!target) {
		co_return failed(target.error());
	}
	// DirSync and subtree notifications take the root of a naming context:
	// the one holding the base; the tracker keeps what is under the base.
	auto root = co_await naming_context_of(c, q.base);
	dirsync_search s{ .target = std::move(*target) };
	s.root = root ? std::move(*root) : s.target.base;
	t.watch(q.base);
	report({ .state = feed_state::loading,
	  .message = t.loaded() ? "Catching up on the changes missed…" : "Loading the objects…",
	  .entries = t.size() });
	if (auto o = co_await dirsync_poll(c, s)) {
		co_return *o;
	}
	attempt = 0;
	co_return co_await dirsync_follow(c, s);
}

auto live_feed::core::dirsync_poll(ldap::connection &c, dirsync_search &s) -> task<std::optional<outcome>>
{
	auto &t = resume->dirsync;
	for (;;) {
		auto r = co_await ldap::ad::dirsync(c,
		  ldap::search_params{ .base = s.root, .filter = s.target.filter },
		  ldap::ad::dirsync_request{ .flags = s.flags, .cookie = t.cookie() });
		if (!r) {
			if (auto o = dirsync_refused(r.error(), s)) {
				co_return o;
			}
			continue;
		}
		std::vector<live_event> events;
		for (const auto &e : r->entries) {
			if (auto ev = t.apply(e)) {
				events.push_back(std::move(*ev));
			}
		}
		t.finish_poll(std::move(r->cookie), r->more_results);
		if (!r->more_results && s.object_security()) {
			auto gone = co_await dirsync_deletions(c, s);
			events.insert(events.end(), std::make_move_iterator(gone.begin()), std::make_move_iterator(gone.end()));
		}
		emit(std::move(events));
		if (stopped()) {
			co_return outcome::stopped;
		}
		if (!r->more_results) {
			co_return std::nullopt;
		}
	}
}

auto live_feed::core::dirsync_refused(const ldap::error &e, dirsync_search &s) -> std::optional<outcome>
{
	if (stopped()) {
		return outcome::stopped;
	}
	if (!missing_replication_right(e)) {
		return failed(e);
	}
	if (s.flags == ldap::ad::dirsync_flags::none) {
		s.flags = ldap::ad::dirsync_flags::object_security;
		return std::nullopt;
	}
	report({
	  .state = feed_state::failed,
	  .message = std::format("DirSync needs the “Replicating Directory Changes” right on {}: "
							 "ask a domain administrator to grant it to this account",
		resume->query.base),
	  .details = std::string(e.message()),
	});
	return outcome::failed;
}

// Deleted objects stay out of the object security mode's results: what is no
// longer under the base was deleted (or moved away).
auto live_feed::core::dirsync_deletions(ldap::connection &c, dirsync_search &s) -> task<std::vector<live_event>>
{
	auto &t = resume->dirsync;
	std::vector<live_event> gone;
	if (t.size() > max_listed) {
		s.deletions = deletion_check::too_many;
		co_return gone;
	}
	auto listed = co_await c.search(ldap::search_params{ .base = s.target.base,
	  .scope = ldap::search_scope::whole_subtree,
	  .filter = s.target.filter,
	  .attributes = { "objectGUID" },
	  .controls = { ldap::control{ domain_scope_oid, false } } });
	s.deletions = take_deletions(t, listed, gone);
	co_return gone;
}

// Polls at each change notification, or every poll_interval without them.
auto live_feed::core::dirsync_follow(ldap::connection &c, dirsync_search &s) -> task<outcome>
{
	const auto &t = resume->dirsync;
	// With object security, deletions may not notify this account: polled.
	std::optional<ldap::result<ldap::search_stream>> notes;
	if (!s.object_security()) {
		// Deleted objects notify only with the show-deleted control (not critical:
		// an account that may not see them still gets the other changes).
		auto note_search = ldap::ad::notification_search(s.root, ldap::search_scope::whole_subtree, { "objectGUID" });
		note_search.controls.push_back(ldap::ad::show_deleted{ .critical = false });
		notes.emplace(co_await c.search_stream(std::move(note_search)));
	}
	bool notified = notes && notes->has_value();
	std::string shown;
	const auto watching = [&] {
		auto message = dirsync_message(t.size(), s.object_security(), s.deletions, !notified);
		if (message == shown) {
			return;
		}
		shown = message;
		report({ .state = feed_state::live, .message = std::move(message), .entries = t.size() });
	};
	watching();
	for (;;) {
		if (notified) {
			auto item = co_await (*notes)->next_item();
			if (!item) {
				if (stopped()) {
					co_return outcome::stopped;
				}
				if (item.error().code.category() != ldap::result_category()) {
					co_return failed(item.error());
				}
				notified = false;
				watching();
				continue;
			}
			if (!*item) {
				notified = false;
				watching();
				continue;
			}
		} else if (!co_await wait(poll_interval)) {
			co_return outcome::stopped;
		}
		if (auto o = co_await dirsync_poll(c, s)) {
			co_return *o;
		}
		if (s.object_security()) {
			notified = false;
			notes.reset();
		}
		watching();
	}
}

}// namespace browser
