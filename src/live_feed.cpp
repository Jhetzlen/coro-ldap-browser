#include "live_feed.hpp"

#include "session.hpp"

#include "jhetz/ldap/ad/sync.hpp"
#include "jhetz/ldap/content_sync.hpp"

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

live_feed::live_feed(connect_params p, std::shared_ptr<feed_resume> resume, sink out)
  : params_(std::move(p)), resume_(std::move(resume)), out_(std::move(out)),
	thread_([this](const std::stop_token &stop) { run(stop); })
{}

void live_feed::close_current()
{
	ldap::sync::connection closing;
	{
		const std::scoped_lock lock(mutex_);
		closing = std::exchange(current_, {});
	}
	closing.close();
}

auto live_feed::wait(const std::stop_token &stop, std::chrono::seconds delay) -> bool
{
	std::unique_lock lock(mutex_);
	(void)wake_.wait_for(lock, stop, delay, [] { return false; });
	return !stop.stop_requested();
}

void live_feed::report(feed_status s)
{
	s.mode = mode_;
	if (out_.status) {
		out_.status(std::move(s));
	}
}

void live_feed::emit(std::vector<live_event> events)
{
	if (events.empty() || !out_.events) {
		return;
	}
	const auto now = std::chrono::system_clock::now();
	for (auto &e : events) {
		e.time = now;
	}
	out_.events(std::move(events));
}

auto live_feed::failed(const ldap::error &e, const std::stop_token &stop) -> outcome
{
	if (stop.stop_requested()) {
		return outcome::stopped;
	}
	if (worth_retrying(e)) {
		last_error_ = e;
		return outcome::retry;
	}
	auto why = explain(e);
	report({ .state = feed_state::failed, .message = std::move(why.summary), .details = std::move(why.details) });
	return outcome::failed;
}

void live_feed::run(const std::stop_token &stop)
{
	const std::stop_callback closer(stop, [this] { close_current(); });
	int attempt = 0;
	outcome o = outcome::stopped;
	while (!stop.stop_requested()) {
		report({ .state = feed_state::connecting, .message = attempt == 0 ? "Connecting…" : "Reconnecting…" });
		auto conn = open_connection(params_, feed_connect_timeout);
		if (!conn) {
			o = failed(conn.error(), stop);
		} else {
			{
				const std::scoped_lock lock(mutex_);
				current_ = *conn;
			}
			o = stop.stop_requested() ? outcome::stopped : watch(*conn, stop, attempt);
			close_current();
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
		  .message = std::format("Reconnecting in {} s: {}", delay.count(), explain(last_error_).summary),
		  .details = std::string(last_error_.message()),
		});
		if (!wait(stop, delay)) {
			o = outcome::stopped;
			break;
		}
	}
	if (o != outcome::failed) {
		report({ .state = feed_state::stopped, .message = "Stopped" });
	}
}

auto live_feed::watch(ldap::sync::connection &c, const std::stop_token &stop, int &attempt) -> outcome
{
	bool active_directory = false;
	bool content_sync = true;
	auto dse = c.search(ldap::root_dse({ "supportedControl", "supportedCapabilities" }));
	if (!dse && worth_retrying(dse.error())) {
		return failed(dse.error(), stop);
	}
	if (dse && !dse->entries.empty()) {
		const auto &root = dse->entries.front();
		active_directory = has_value(root, "supportedCapabilities", active_directory_capability);
		content_sync = has_value(root, "supportedControl", ldap::sync_request_oid);
	}
	if (active_directory) {
		return dirsync(c, stop, attempt);
	}
	if (content_sync) {
		return syncrepl(c, stop, attempt);
	}
	report({
	  .state = feed_state::failed,
	  .message = "This server does not offer content synchronization (RFC 4533): on OpenLDAP, add the syncprov "
				 "overlay to the database",
	});
	return outcome::failed;
}

auto live_feed::syncrepl(ldap::sync::connection &c, const std::stop_token &stop, int &attempt) -> outcome
{
	mode_ = "syncrepl";
	auto &t = resume_->sync;
	const auto &q = resume_->query;
	auto base = ldap::dn::parse(q.base);
	if (!base) {
		return failed(base.error(), stop);
	}
	auto filter = ldap::filter::raw(q.filter.empty() ? std::string_view("(objectClass=*)") : q.filter);
	if (!filter) {
		return failed(filter.error(), stop);
	}
	t.begin_refresh();
	ldap::search_params params{
		.base = std::move(*base),
		.scope = q.scope,
		.filter = std::move(*filter),
		.attributes = { "*" },
		.controls = { ldap::sync_request{ .mode = ldap::sync_mode::refresh_and_persist, .cookie = t.cookie() } },
		.timeout = ldap::no_timeout,
		.intermediate_responses = true,
	};
	report({
	  .state = feed_state::loading,
	  .message = t.size() > 0 ? "Catching up on the changes missed…" : "Loading the entries…",
	  .entries = t.size(),
	});
	auto stream = c.search_stream(std::move(params));
	if (!stream) {
		return failed(stream.error(), stop);
	}
	std::size_t count = 0;
	for (;;) {
		auto item = stream->next_item();
		if (!item) {
			if (stop.stop_requested()) {
				return outcome::stopped;
			}
			if (item.error().code == ldap::errc::e_sync_refresh_required) {
				std::optional<std::string> cookie;
				if (auto done = ldap::find_sync_done(stream->controls()); done && *done && (*done)->cookie) {
					cookie = std::string(*(*done)->cookie);
				}
				t.refresh_required(std::move(cookie));
				return outcome::again;
			}
			return failed(item.error(), stop);
		}
		if (!*item) {
			if (auto done = ldap::find_sync_done(stream->controls()); done && *done && (*done)->cookie) {
				t.set_cookie(std::string(*(*done)->cookie));
			}
			last_error_ = ldap::fail(ldap::errc::unavailable, "the server ended the sync search").error();
			return outcome::retry;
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

auto live_feed::dirsync(ldap::sync::connection &c, const std::stop_token &stop, int &attempt) -> outcome
{
	mode_ = "DirSync";
	auto &t = resume_->dirsync;
	const auto &q = resume_->query;
	auto base = ldap::dn::parse(q.base);
	if (!base) {
		return failed(base.error(), stop);
	}
	auto filter = ldap::filter::raw(q.filter.empty() ? std::string_view("(objectClass=*)") : q.filter);
	if (!filter) {
		return failed(filter.error(), stop);
	}
	// DirSync and subtree notifications take the root of a naming context:
	// the one holding the base; the tracker keeps what is under the base.
	auto root = *base;
	if (auto dse = c.search(ldap::root_dse({ "namingContexts" })); dse && !dse->entries.empty()) {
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
	const auto poll = [&]() -> std::optional<outcome> {
		for (;;) {
			auto r = ldap::ad::dirsync(c,
			  ldap::search_params{ .base = root, .filter = *filter },
			  ldap::ad::dirsync_request{ .flags = flags, .cookie = t.cookie() });
			if (!r) {
				if (stop.stop_requested()) {
					return outcome::stopped;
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
					return outcome::failed;
				}
				return failed(r.error(), stop);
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
					auto listed = c.search(ldap::search_params{ .base = *base,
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
				return std::nullopt;
			}
		}
	};
	report({ .state = feed_state::loading,
	  .message = t.loaded() ? "Catching up on the changes missed…" : "Loading the objects…",
	  .entries = t.size() });
	if (auto o = poll()) {
		return *o;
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
	std::optional<decltype(c.search_stream(note_search))> notes;
	if (!limited_mode) {
		notes.emplace(c.search_stream(std::move(note_search)));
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
			auto item = (*notes)->next_item();
			if (!item) {
				if (stop.stop_requested()) {
					return outcome::stopped;
				}
				if (item.error().code.category() != ldap::result_category()) {
					return failed(item.error(), stop);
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
		} else if (!wait(stop, poll_interval)) {
			return outcome::stopped;
		}
		if (auto o = poll()) {
			return *o;
		}
	}
}

}// namespace browser
