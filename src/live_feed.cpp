#include "live_feed.hpp"

#include "runtime.hpp"
#include "session.hpp"

#include "jhetz/ldap/ad/controls.hpp"
#include "jhetz/ldap/ad/dirsync.hpp"
#include "jhetz/ldap/content_sync.hpp"

#include <boost/corosio/delay.hpp>

#include <algorithm>
#include <format>
#include <utility>
#include <variant>

namespace browser {

namespace {

	constexpr std::chrono::seconds poll_interval{ 30 };
	// DirSync with object security: the most objects listed to find deletions.
	constexpr std::size_t max_listed = 1000;
	constexpr std::size_t progress_every = 500;

	auto has_value(const ldap::entry &e, std::string_view type, std::string_view value) -> bool
	{
		const auto *v = e.find(type);
		return v != nullptr && std::ranges::find(*v, value) != v->end();
	}

}// namespace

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
	auto base = ldap::dn::parse(q.base);
	if (!base) {
		co_return failed(base.error());
	}
	auto filter = ldap::filter::parse(q.filter.empty() ? std::string_view("(objectClass=*)") : q.filter);
	if (!filter) {
		co_return failed(filter.error());
	}
	t.begin_refresh();
	ldap::search_params params{
		.base = std::move(*base),
		.scope = q.scope,
		.filter = std::move(*filter),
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
	auto base = ldap::dn::parse(q.base);
	if (!base) {
		co_return failed(base.error());
	}
	auto filter = ldap::filter::parse(q.filter.empty() ? std::string_view("(objectClass=*)") : q.filter);
	if (!filter) {
		co_return failed(filter.error());
	}
	// DirSync and subtree notifications take the root of a naming context:
	// the one holding the base; the tracker keeps what is under the base.
	auto root = *base;
	if (auto dse = co_await c.search(ldap::root_dse({ "namingContexts" })); dse && !dse->entries.empty()) {
		std::string best;
		if (const auto *ncs = dse->entries.front().find("namingContexts"); ncs != nullptr) {
			for (const auto &nc : *ncs) {
				if (nc.size() > best.size() && dn_within(q.base, nc)) {
					best = nc;
				}
			}
		}
		if (auto parsed = ldap::dn::parse(best); !best.empty() && parsed) {
			root = std::move(*parsed);
		}
	}
	t.watch(q.base);
	auto flags = ldap::ad::dirsync_flags::none;
	bool deletions_checked = true;
	// nullopt: polled to the end; else how the watch ends.
	const auto poll = [&]() -> task<std::optional<outcome>> {
		for (;;) {
			auto r = co_await ldap::ad::dirsync(c,
			  ldap::search_params{ .base = root, .filter = *filter },
			  ldap::ad::dirsync_request{ .flags = flags, .cookie = t.cookie() });
			if (!r) {
				if (stopped()) {
					co_return outcome::stopped;
				}
				if (missing_replication_right(r.error())) {
					if (flags == ldap::ad::dirsync_flags::none) {
						flags = ldap::ad::dirsync_flags::object_security;
						continue;
					}
					report({
					  .state = feed_state::failed,
					  .message = std::format("DirSync needs the “Replicating Directory Changes” right on {}: "
											 "ask a domain administrator to grant it to this account",
						q.base),
					  .details = std::string(r.error().message()),
					});
					co_return outcome::failed;
				}
				co_return failed(r.error());
			}
			std::vector<live_event> events;
			for (const auto &e : r->entries) {
				if (auto ev = t.apply(e)) {
					events.push_back(std::move(*ev));
				}
			}
			t.finish_poll(std::move(r->cookie), r->more_results);
			if (!r->more_results && flags == ldap::ad::dirsync_flags::object_security) {
				// Deleted objects stay out of this mode's results: what is no
				// longer under the base was deleted (or moved away).
				deletions_checked = t.size() <= max_listed;
				if (deletions_checked) {
					auto listed = co_await c.search(ldap::search_params{ .base = *base,
					  .scope = ldap::search_scope::whole_subtree,
					  .filter = *filter,
					  .attributes = { "objectGUID" } });
					if (listed) {
						auto gone = t.vanished(listed->entries);
						events.insert(
						  events.end(), std::make_move_iterator(gone.begin()), std::make_move_iterator(gone.end()));
					}
				}
			}
			emit(std::move(events));
			if (!r->more_results) {
				co_return std::nullopt;
			}
		}
	};
	report({ .state = feed_state::loading,
	  .message = t.loaded() ? "Catching up on the changes missed…" : "Loading the objects…",
	  .entries = t.size() });
	if (auto o = co_await poll()) {
		co_return *o;
	}
	attempt = 0;
	const bool limited_mode = flags == ldap::ad::dirsync_flags::object_security;
	const std::string limited = !limited_mode ? std::string()
								: deletions_checked
								  ? std::string(", only what this account may read")
								  : std::format(", only what this account may read; deletions are not reported above {} objects",
									  max_listed);
	// Deleted objects notify only with the show-deleted control (not critical:
	// an account that may not see them still gets the other changes).
	auto note_search = ldap::ad::notification_search(root, ldap::search_scope::whole_subtree, { "objectGUID" });
	note_search.controls.push_back(ldap::ad::show_deleted{ .critical = false });
	// With object security, deletions may not notify this account: polled.
	std::optional<ldap::result<ldap::search_stream>> notes;
	if (!limited_mode) {
		notes.emplace(co_await c.search_stream(std::move(note_search)));
	}
	bool notified = notes && notes->has_value();
	const auto watching = [&] {
		report({ .state = feed_state::live,
		  .message = std::format("Watching {} objects{}{}",
			t.size(),
			limited,
			notified ? std::string() : std::format(", polled every {} s", poll_interval.count())),
		  .entries = t.size() });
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
		if (auto o = co_await poll()) {
			co_return *o;
		}
	}
}

}// namespace browser
