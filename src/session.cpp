#include "session.hpp"

#include "cert_store.hpp"
#include "fan_out.hpp"
#include "text.hpp"

#include "jhetz/ldap/directory.hpp"
#include "jhetz/ldap/ad/diagnostic.hpp"
#include "jhetz/ldap/ad/ranged_values.hpp"
#include "jhetz/ldap/cancel.hpp"
#include "jhetz/ldap/controls.hpp"
#include "jhetz/ldap/extended_operations.hpp"
#include "jhetz/ldap/paged_search.hpp"
#include "jhetz/ldap/sasl_ntlm.hpp"
#include "jhetz/ldap/sasl_scram.hpp"

#include <algorithm>
#include <array>
#include <cctype>
#include <format>
#include <span>
#include <system_error>
#include <utility>

namespace browser {

namespace {

	auto parse_dn(std::string_view text) -> ldap::result<ldap::dn>
	{
		auto d = ldap::dn::parse(text);
		if (!d) {
			return std::unexpected(ldap::detail::with_context(std::move(d.error()), std::format("DN \"{}\"", text)));
		}
		return d;
	}

	// `controls` as a request's list.
	template<class List> auto as_sent(const std::vector<ldif_control> &controls) -> List
	{
		List out;
		for (const auto &c : controls) {
			out.push_back(ldap::control(c.oid, c.critical, c.value));
		}
		return out;
	}

	auto limit_code(std::int32_t code) noexcept -> bool
	{
		const auto c = static_cast<ldap::errc>(code);
		return c == ldap::errc::size_limit_exceeded || c == ldap::errc::time_limit_exceeded
			   || c == ldap::errc::admin_limit_exceeded;
	}

	// A search's result code other than success or a limit, as an error.
	auto refused(const ldap::search_result &r) -> std::optional<ldap::error>
	{
		if (r.is_success() || limit_code(r.result_code)) {
			return std::nullopt;
		}
		auto e = ldap::make_error(r.code(), "search");
		e.diagnostic_message = std::string(r.diagnostic_message);
		return e;
	}

	struct one_page
	{
		ldap::search_result found{};
		std::string cookie{};// empty: the last page
	};

	auto fetch_page(ldap::connection &c,
	  ldap::search_params params,
	  std::int32_t size,
	  std::string cookie,
	  std::stop_token stop) -> task<ldap::result<one_page>>
	{
		params.controls.emplace_back(ldap::paged{ .page_size = size, .cookie = std::move(cookie) });
		auto found = co_await ldap::with_stop(std::move(stop), c.search(std::move(params)));
		if (!found) {
			co_return std::unexpected(std::move(found.error()));
		}
		if (auto e = refused(*found)) {
			co_return std::unexpected(std::move(*e));
		}
		auto paged = ldap::find_paged(found->controls);
		std::string next = paged && *paged ? std::string((*paged)->cookie) : std::string();
		co_return one_page{ .found = std::move(*found), .cookie = std::move(next) };
	}

	// The page `from` points to; from the start, skipping what was loaded,
	// when the server refuses its cookie.
	auto page_from(ldap::connection &c,
	  const ldap::search_params &params,
	  std::int32_t size,
	  const page_token *from,
	  std::stop_token stop) -> task<ldap::result<one_page>>
	{
		if (from == nullptr || (from->cookie.empty() && from->loaded == 0)) {
			co_return co_await fetch_page(c, params, size, {}, stop);
		}
		if (!from->cookie.empty()) {
			auto page = co_await fetch_page(c, params, size, from->cookie, stop);
			if (page || page.error().code.category() != ldap::result_category()) {
				co_return page;
			}
		}
		std::size_t skip = from->loaded;
		std::string cookie;
		for (;;) {
			auto again = co_await fetch_page(c, params, size, std::move(cookie), stop);
			if (!again) {
				co_return again;
			}
			auto &entries = again->found.entries;
			if (entries.size() > skip) {
				entries.erase(entries.begin(), entries.begin() + static_cast<std::ptrdiff_t>(skip));
				co_return again;
			}
			skip -= entries.size();
			if (again->cookie.empty()) {
				entries.clear();
				co_return again;
			}
			cookie = std::move(again->cookie);
		}
	}

	auto to_children(const std::pmr::vector<ldap::entry> &entries) -> std::vector<tree_child>
	{
		std::vector<tree_child> out;
		out.reserve(entries.size());
		for (const auto &e : entries) {
			tree_child c{ .dn = std::string(e.dn), .kind = kind_of(e.find("objectClass")) };
			if (const auto *v = e.find("hasSubordinates"); v != nullptr && !v->empty()) {
				c.has_children = text::iequals(v->front(), "TRUE");
			}
			out.push_back(std::move(c));
		}
		return out;
	}

	auto one_level(const ldap::dn &base) -> ldap::search_params
	{
		return {
			.base = base,
			.scope = ldap::search_scope::single_level,
			.attributes = { "hasSubordinates", "objectClass" },
		};
	}

	// `rule`: the orderingRule to name, empty for the attribute's own ORDERING.
	auto sort_on(const std::string &key, const std::string &rule, bool critical) -> ldap::server_side_sort
	{
		return { .keys = { { .attribute = key, .ordering_rule = rule } }, .critical = critical };
	}

	// A sorted window of `size` entries from position `offset` (from 1).
	auto vlv_page(ldap::connection &c,
	  const ldap::dn &base,
	  std::int32_t offset,
	  std::int32_t count,
	  std::string context,
	  std::string key,
	  std::string rule,
	  std::size_t loaded,
	  std::int32_t size) -> task<ldap::result<children_page>>
	{
		auto params = one_level(base);
		params.controls.emplace_back(sort_on(key, rule, true));
		params.controls.emplace_back(ldap::virtual_list_view{
		  .before_count = 0,
		  .after_count = size - 1,
		  .target = ldap::vlv_by_offset{ .offset = offset, .content_count = count },
		  .context_id = context.empty() ? std::nullopt : std::optional<std::string>(context),
		  .critical = true,
		});
		auto found = co_await c.search(std::move(params));
		if (!found) {
			co_return std::unexpected(std::move(found.error()));
		}
		if (auto e = refused(*found)) {
			co_return std::unexpected(std::move(*e));
		}
		auto response = ldap::find_vlv_response(found->controls);
		if (!response) {
			co_return std::unexpected(std::move(response.error()));
		}
		if (!*response || (*response)->result_code != 0) {
			co_return ldap::fail(ldap::errc::virtual_list_view_error, "the server answered without a VLV window");
		}
		const auto &r = **response;
		children_page out{ .children = to_children(found->entries), .sorted = true };
		const auto n = static_cast<std::int32_t>(out.children.size());
		if (n > 0 && offset + n <= r.content_count) {
			out.next = page_token{
				.offset = offset + n,
				.context = r.context_id ? std::string(*r.context_id) : std::string(),
				.sort_key = key,
				.loaded = loaded + out.children.size(),
				.total = r.content_count,
			};
		}
		co_return out;
	}

	// One page of the children of `base`, sorted on `key` when not empty.
	auto paged_children(ldap::connection &c,
	  const ldap::dn &base,
	  std::string key,
	  std::string rule,
	  const page_token *at,
	  std::int32_t page_size) -> task<ldap::result<children_page>>
	{
		auto params = one_level(base);
		if (!key.empty()) {
			params.controls.emplace_back(sort_on(key, rule, false));
		}
		auto page = co_await page_from(c, params, page_size, at, {});
		if (!page) {
			co_return std::unexpected(std::move(page.error()));
		}
		auto sorted = ldap::find_sort_result(page->found.controls);
		const bool server_sorted = !key.empty() && sorted && *sorted && (*sorted)->result_code == 0;
		children_page out{ .children = to_children(page->found.entries), .sorted = server_sorted };
		if (!page->cookie.empty()) {
			out.next = page_token{
				.cookie = std::move(page->cookie),
				.sort_key = server_sorted ? key : std::string(),
				.loaded = (at != nullptr ? at->loaded : 0) + out.children.size(),
			};
		}
		co_return out;
	}

	// The certificates that are not plain PEM files: a store's trust
	// anchors, a store's client certificate, a PKCS#12 file. Read here, on
	// the I/O thread, each time a connection opens; they reach coro-ldap as
	// text.
	auto add_certificates(const connect_params &p, ldap::net::tls_options &tls) -> std::expected<void, std::string>
	{
		if (!uses_tls(p.security)) {
			return {};
		}
		if (!p.ca_store.empty()) {
			auto pem = trust_store_pem(p.ca_store);
			if (!pem) {
				return std::unexpected(std::move(pem.error()));
			}
			tls.ca_file.clear();
			tls.ca_pem = std::pmr::string(*pem);
		}
		std::expected<pem_credentials, std::string> client = pem_credentials{};
		if (!p.cert_store.empty()) {
			client = export_client_certificate(p.cert_store);
		} else if (!p.cert_file.empty() && is_pkcs12(p.cert_file)) {
			client = read_pkcs12(p.cert_file, p.cert_password);
		} else {
			return {};
		}
		if (!client) {
			return std::unexpected(std::move(client.error()));
		}
		tls.cert_file.clear();
		tls.key_file.clear();
		tls.cert_pem = std::pmr::string(client->cert);
		tls.key_pem = std::pmr::string(client->key);
		return {};
	}

	// The SASL mechanism of `p`, new each time (a pool binds every connection);
	// null for anonymous and simple binds, and for GSSAPI without support.
	auto make_mechanism(const connect_params &p) -> std::unique_ptr<ldap::sasl_mechanism>
	{
		switch (p.auth) {
		case auth_method::anonymous:
		case auth_method::simple:
			return nullptr;
		case auth_method::external:
			return std::make_unique<ldap::sasl_external>(p.authz_id);
		case auth_method::scram:
			return std::make_unique<ldap::sasl_scram_sha256>(p.username, p.password, p.authz_id);
		case auth_method::ntlm: {
			ldap::sasl_ntlm_options options;
			if (!uses_tls(p.security) && p.security != transport::ldapi) {
				// Plain ldap://: NTLM signs and seals instead (Active Directory requires signing).
				options.require_tls = false;
				options.security_layer = ldap::sasl_protection::confidentiality;
			}
			if (p.channel_binding == ntlm_binding::none) {
				options.channel_binding = ldap::ntlm_channel_binding::none;
			}
			return std::make_unique<ldap::sasl_ntlm>(p.username, p.password, std::move(options));
		}
		case auth_method::gssapi:
			return gssapi_mechanism(p);
		}
		return nullptr;
	}

	// What the pool runs on each new connection: the same bind.
	auto session_setup_for(const connect_params &p) -> ldap::result<ldap::session_setup>
	{
		switch (p.auth) {
		case auth_method::anonymous:
			return ldap::session_setup{};
		case auth_method::simple: {
			auto name = parse_dn(p.bind_dn);
			if (!name) {
				return std::unexpected(std::move(name.error()));
			}
			return ldap::simple_bind_setup(std::move(*name), p.password);
		}
		default:
			return ldap::sasl_bind_setup([p] { return make_mechanism(p); });
		}
	}

	// session_setup_for(*credentials) as they are when a connection opens:
	// a password changed meanwhile (session::use_password()) is the one used.
	auto bind_with(std::shared_ptr<const connect_params> credentials, ldap::connection &c)
	  -> task<ldap::result<void>>
	{
		auto setup = session_setup_for(*credentials);
		if (!setup) {
			co_return std::unexpected(std::move(setup.error()));
		}
		if (!*setup) {
			co_return ldap::result<void>{};
		}
		co_return co_await (*setup)(c);
	}

	// The entries sorted by depth: parents first, or children first.
	template<class T> auto by_depth(std::vector<std::pair<std::size_t, T>> depth, bool deepest_first) -> std::vector<T>
	{
		if (deepest_first) {
			std::ranges::stable_sort(depth, std::ranges::greater{}, &std::pair<std::size_t, T>::first);
		} else {
			std::ranges::stable_sort(depth, {}, &std::pair<std::size_t, T>::first);
		}
		std::vector<T> out;
		out.reserve(depth.size());
		for (auto &d : depth) {
			out.push_back(std::move(d.second));
		}
		return out;
	}

}// namespace

// The pool's reconnections, as a sentence for the status line.
class session::notices final : public ldap::client_observer
{
  public:
	explicit notices(std::function<void(std::string)> out) : out_(std::move(out)) {}
	// Out of memory only.
	// NOLINTNEXTLINE(bugprone-exception-escape)
	void on_retry(const ldap::url &, const ldap::error &failure, std::chrono::milliseconds delay) noexcept override
	{
		if (!out_) {
			return;
		}
		const auto why = explain(failure).summary;
		const auto ms = delay.count();
		out_(ms < 1000 ? std::format("Connection lost: reconnecting… ({})", why)
					   : std::format("Connection lost: reconnecting in {} s ({})", (ms + 999) / 1000, why));
	}

  private:
	std::function<void(std::string)> out_;
};

session::session() = default;
session::session(session &&) noexcept = default;
auto session::operator=(session &&) noexcept -> session & = default;
session::~session() = default;

auto session::find(const ldap::search_params &request) -> task<ldap::result<ldap::search_result>>
{
	return on_lease(true, [&request](ldap::connection &conn) { return conn.search(ldap::search_params(request)); });
}

auto session::read_one(ldap::connection &conn,
  const ldap::dn &dn,
  std::vector<std::string> attributes,
  ldap::search_controls controls) -> task<ldap::result<std::optional<ldap::entry>>>
{
	ldap::search_params request{
		.base = dn, .scope = ldap::search_scope::base_object, .controls = std::move(controls)
	};
	for (const auto &a : attributes) {
		if (!secret_attribute(a)) {
			request.attributes.emplace_back(a);
		}
	}
	if (request.attributes.empty()) {
		request.attributes.emplace_back("1.1");// none at all would mean every one
	}
	auto found = co_await conn.search(std::move(request));
	if (!found) {
		co_return std::unexpected(std::move(found.error()));
	}
	if (auto e = refused(*found)) {
		co_return std::unexpected(std::move(*e));
	}
	if (found->entries.empty()) {
		co_return std::optional<ldap::entry>{};
	}
	drop_secrets(found->entries.front());
	co_return std::optional<ldap::entry>(std::move(found->entries.front()));
}

auto session::readable(bool operational) const -> std::vector<std::string>
{
	// Active Directory never sends a password, and would compute costly
	// attributes asked for by name.
	if (!active_directory() && schema_) {
		if (auto names = schema_->readable_names(operational); !names.empty()) {
			return names;
		}
	}
	return { operational ? "+" : "*" };
}

auto session::has_password(std::string dn) -> task<ldap::result<bool>>
{
	auto base = parse_dn(dn);
	if (!base) {
		co_return std::unexpected(std::move(base.error()));
	}
	co_return co_await on_lease(true, [&base](ldap::connection &conn) -> task<ldap::result<bool>> {
		auto found = co_await conn.search(ldap::search_params{ .base = *base,
		  .scope = ldap::search_scope::base_object,
		  .attributes = { "userPassword" },
		  .types_only = true });
		if (!found) {
			co_return std::unexpected(std::move(found.error()));
		}
		co_return !found->entries.empty() && found->entries.front().find("userPassword") != nullptr;
	});
}

auto session::read_one(const ldap::dn &dn, std::vector<std::string> attributes, ldap::search_controls controls)
  -> task<ldap::result<std::optional<ldap::entry>>>
{
	return on_lease(
	  true, [&dn, attributes = std::move(attributes), controls = std::move(controls)](ldap::connection &conn) {
		  return read_one(conn, dn, attributes, controls);
	  });
}

auto session::read_one(std::string_view dn, std::vector<std::string> attributes, ldap::search_controls controls)
  -> task<ldap::result<std::optional<ldap::entry>>>
{
	auto base = parse_dn(dn);
	if (!base) {
		co_return std::unexpected(std::move(base.error()));
	}
	co_return co_await read_one(*base, std::move(attributes), std::move(controls));
}

auto session::find_paged(const ldap::search_params &request, std::int32_t page_size)
  -> task<ldap::result<ldap::search_result>>
{
	return in_paged_slot([this, &request, page_size] {
		return on_lease(true, [&request, page_size](ldap::connection &conn) {
			return ldap::search_paged(conn, ldap::search_params(request), page_size);
		});
	});
}

auto open_connection(connect_params p, std::optional<std::chrono::milliseconds> connect_timeout)
  -> task<ldap::result<ldap::connection>>
{
	const auto url = server_url(p);
	if (url.empty()) {
		co_return ldap::fail(ldap::client_errc::invalid_url, "no usable host, port or socket path");
	}
	auto options = connection_options(p);
	if (auto material = add_certificates(p, options.tls); !material) {
		co_return ldap::fail(std::make_error_code(std::errc::invalid_argument), material.error());
	}
	if (connect_timeout) {
		options.timeout = std::min(options.timeout, *connect_timeout);
	}
	auto conn = co_await ldap::connect(runtime().context(), std::string_view(url), std::move(options));
	if (!conn) {
		co_return std::unexpected(std::move(conn.error()));
	}
	// Binds return a new handle on the same session: this one is kept.
	ldap::result<ldap::connection> bound = *conn;
	switch (p.auth) {
	case auth_method::anonymous:
		break;
	case auth_method::simple: {
		auto name = parse_dn(p.bind_dn);
		if (!name) {
			co_return std::unexpected(std::move(name.error()));
		}
		bound = co_await conn->simple_bind(std::move(*name), p.password);
		break;
	}
	case auth_method::external:
	case auth_method::scram:
	case auth_method::ntlm:
	case auth_method::gssapi: {
		auto mechanism = make_mechanism(p);
		if (!mechanism) {
			co_return ldap::fail(ldap::client_errc::unsupported_operation, "built without SASL GSSAPI");
		}
		bound = co_await conn->sasl_bind(*mechanism);
		break;
	}
	}
	if (!bound) {
		co_return std::unexpected(std::move(bound.error()));
	}
	co_return std::move(*conn);
}

auto published_mechanisms(connect_params p) -> task<ldap::result<std::vector<std::string>>>
{
	p.auth = auth_method::anonymous;// connects and encrypts, sends no bind
	p.password.clear();
	auto conn = co_await open_connection(std::move(p));
	if (!conn) {
		co_return std::unexpected(std::move(conn.error()));
	}
	auto dse = co_await conn->search(ldap::root_dse({ "supportedSASLMechanisms" }));
	conn->close();
	if (!dse) {
		co_return std::unexpected(std::move(dse.error()));
	}
	std::vector<std::string> out;
	if (!dse->entries.empty()) {
		if (const auto *values = dse->entries.front().find("supportedSASLMechanisms")) {
			for (const auto &v : *values) {
				out.emplace_back(v);
			}
		}
	}
	co_return out;
}

auto session::open(connect_params p, std::function<void(std::string)> notice) -> task<ldap::result<session>>
{
	auto conn = co_await open_connection(p);
	if (!conn) {
		co_return std::unexpected(std::move(conn.error()));
	}
	auto setup = session_setup_for(p);
	if (!setup) {
		co_return std::unexpected(std::move(setup.error()));
	}
	ldap::client_options pool;
	pool.server_urls = { server_url(p) };
	pool.connection = connection_options(p);
	if (auto material = add_certificates(p, pool.connection.tls); !material) {
		co_return ldap::fail(std::make_error_code(std::errc::invalid_argument), material.error());
	}
	session s;
	s.credentials_ = std::make_shared<connect_params>(p);
	// The setup owns the observer: client::close() and the client's destructor
	// post their work, which calls on_disconnect() after the session is gone.
	auto observer = std::make_shared<notices>(std::move(notice));
	pool.observer = observer.get();
	pool.setup = [credentials = s.credentials_, observer = std::move(observer)](
				   ldap::connection &c) { return bind_with(credentials, c); };
	pool.max_connections = 1;// paged and VLV cookies stay on it
	pool.acquire_timeout = std::chrono::seconds(15);
	s.client_ = std::make_unique<ldap::client>(runtime().context(), std::move(pool));
	// Every attribute ("*", "+"): read_server_info() describes the server from
	// it too; the ones used here named as well, for servers that hold back some.
	ldap::string_list wanted{
		"*", "+", "namingContexts", "subschemaSubentry", "supportedControl", "supportedExtension"
	};
	wanted.insert(wanted.end(), server_kind_attributes.begin(), server_kind_attributes.end());
	auto dse = co_await conn->search(ldap::root_dse(std::move(wanted)));
	if (!dse && p.base_dn.empty()) {
		co_return std::unexpected(std::move(dse.error()));
	}
	const ldap::entry *root = dse && !dse->entries.empty() ? &dse->entries.front() : nullptr;
	if (!p.base_dn.empty()) {
		auto base = parse_dn(p.base_dn);
		if (!base) {
			co_return std::unexpected(std::move(base.error()));
		}
		s.roots_.emplace_back(base->to_string());
	} else if (root != nullptr) {
		if (const auto *contexts = root->find("namingContexts")) {
			for (const auto &c : *contexts) {
				s.roots_.emplace_back(c);
			}
		}
	}
	if (s.roots_.empty()) {
		s.roots_.emplace_back();
	}
	if (const auto *controls = root != nullptr ? root->find("supportedControl") : nullptr) {
		const auto lists = [controls](
							 std::string_view oid) { return std::ranges::find(*controls, oid) != controls->end(); };
		s.support_ = {
			.paged = lists(ldap::paged_results_oid),
			.sort = lists(ldap::sort_request_oid),
			.vlv = lists(ldap::vlv_request_oid),
			.effective_rights = lists(effective_rights_oid),
			.assertion = lists(ldap::assertion_oid),
		};
	}
	if (root != nullptr) {
		s.kind_ = detect_server(*root);
		s.live_changes_ = live_changes_available(*root);
		if (ad_family(s.kind_)) {
			s.paged_slots_ = std::make_unique<request_slots>(request_window);
		}
		const auto *extensions = root->find("supportedExtension");
		s.password_modify_ = extensions != nullptr && std::ranges::find(*extensions, ldap::password_modify_oid) != extensions->end();
	}
	co_await s.load_schema(*conn, root);
	if (root != nullptr) {
		s.root_dse_ = *root;
	}
	if (conn->is_open()) {
		(void)co_await conn->unbind();
	}
	co_return ldap::result<session>(std::move(s));
}

auto session::load_schema(ldap::connection &c, const ldap::entry *root_dse) -> task<void>
{
	search_attributes_ = default_search_attributes();
	if (root_dse == nullptr) {
		co_return;
	}
	if (domain_controller(kind_)) {
		search_attributes_ = active_directory_attributes();
	}
	auto schema = co_await ldap::load_schema(c);
	if (!schema) {
		co_return;
	}
	if (!domain_controller(kind_)) {
		if (auto picked = searchable_attributes(*schema); !picked.empty()) {
			search_attributes_ = std::move(picked);
		}
	}
	schema_ = std::make_shared<const directory_schema>(std::move(*schema));
}

auto session::children(std::string_view dn) -> task<ldap::result<std::vector<tree_child>>>
{
	std::vector<tree_child> out;
	std::optional<page_token> next;
	do {
		auto page = co_await children_page(dn, next ? &*next : nullptr);
		if (!page) {
			co_return std::unexpected(std::move(page.error()));
		}
		out.insert(
		  out.end(), std::make_move_iterator(page->children.begin()), std::make_move_iterator(page->children.end()));
		next = std::move(page->next);
	} while (next);
	co_return out;
}

auto session::ordering_rule_for(const std::string &attribute) const -> std::string
{
	if (attribute.empty() || !schema_ || active_directory() || !schema_->ordering(attribute).empty()) {
		return {};
	}
	// Equality rule (name or OID) -> its ordering rule (RFC 4517 section 4.2).
	static constexpr std::array<std::array<std::string_view, 3>, 6> pairs{ {
	  { "caseIgnoreMatch", "2.5.13.2", "caseIgnoreOrderingMatch" },
	  { "caseExactMatch", "2.5.13.5", "caseExactOrderingMatch" },
	  { "numericStringMatch", "2.5.13.8", "numericStringOrderingMatch" },
	  { "integerMatch", "2.5.13.14", "integerOrderingMatch" },
	  { "octetStringMatch", "2.5.13.17", "octetStringOrderingMatch" },
	  { "generalizedTimeMatch", "2.5.13.27", "generalizedTimeOrderingMatch" },
	} };
	const std::string equality = schema_->equality(attribute);
	for (const auto &[name, oid, ordering] : pairs) {
		if (text::iequals(equality, name) || equality == oid) {
			return std::string(ordering);
		}
	}
	return {};
}

auto session::children_page(std::string_view dn, const page_token *from, std::int32_t page_size)
  -> task<ldap::result<browser::children_page>>
{
	auto base = parse_dn(dn);
	if (!base) {
		co_return std::unexpected(std::move(base.error()));
	}
	// One slot for the whole sequence: the unsorted page, its end, the sorted or VLV one.
	co_return co_await in_paged_slot([&] {
		return on_lease(true, [&](ldap::connection &conn) -> task<ldap::result<browser::children_page>> {
			if (from != nullptr && from->offset > 0) {
				auto window = co_await vlv_page(conn,
				  *base,
				  from->offset,
				  from->total,
				  from->context,
				  from->sort_key,
				  ordering_rule_for(from->sort_key),
				  from->loaded,
				  page_size);
				if (window || window.error().code.category() != ldap::result_category()) {
					co_return window;
				}
				// The window failed: paged, from where it got to.
				const page_token restart{ .sort_key = from->sort_key, .loaded = from->loaded };
				co_return co_await paged_children(
				  conn, *base, restart.sort_key, ordering_rule_for(restart.sort_key), &restart, page_size);
			}
			if (from != nullptr) {
				co_return co_await paged_children(
				  conn, *base, from->sort_key, ordering_rule_for(from->sort_key), from, page_size);
			}
			auto first = co_await paged_children(conn, *base, {}, {}, nullptr, page_size);
			if (!first || !first->next || first->children.empty() || !support_.sort) {
				co_return first;
			}
			std::string key;
			if (auto d = ldap::dn::parse(first->children.front().dn);
			  d && !d->empty() && !d->rdns().front().avas.empty()) {
				key = std::string(d->rdns().front().avas.front().type.name());
			}
			if (key.empty()) {
				co_return first;
			}
			// Ends the unsorted paged search (a page size of 0, RFC 2696 section 3).
			(void)co_await fetch_page(conn, one_level(*base), 0, first->next->cookie, {});
			if (support_.vlv) {
				auto window = co_await vlv_page(conn, *base, 1, 0, {}, key, ordering_rule_for(key), 0, page_size);
				if (window) {
					co_return window;
				}
			}
			auto sorted = co_await paged_children(conn, *base, key, ordering_rule_for(key), nullptr, page_size);
			if (sorted) {
				co_return sorted;
			}
			// The first page's cookie may be gone: the next page restarts and skips.
			first->next = page_token{ .loaded = first->children.size() };
			co_return first;
		});
	});
}

auto session::read(std::string_view dn) -> task<ldap::result<entry_data>>
{
	auto base = parse_dn(dn);
	if (!base) {
		co_return std::unexpected(std::move(base.error()));
	}
	// The user and the operational attributes at once, each with its
	// ranged values completed.
	const auto half = [this, &base, dn](bool operational) -> task<ldap::result<ldap::entry>> {
		auto found = co_await read_one(*base, readable(operational));
		if (!found) {
			co_return std::unexpected(std::move(found.error()));
		}
		if (!*found) {
			co_return ldap::fail(ldap::errc::no_such_object, std::format("\"{}\" was not returned", dn));
		}
		if (auto done = co_await complete_ranges(**found); !done) {
			co_return std::unexpected(std::move(done.error()));
		}
		co_return std::move(**found);
	};
	auto [ec, user, operational, password] =
	  co_await boost::capy::when_all(settle(half(false)), settle(half(true)), settle(has_password(std::string(dn))));
	if (ec) {
		co_return ldap::fail(ec, "reading the entry");
	}
	for (auto *r : { &user, &operational }) {
		if (!*r) {
			co_return std::unexpected(std::move(r->error()));
		}
	}
	const auto *set_at = operational->find("pwdChangedTime");
	co_return entry_data{ .user = std::move(*user),
		.operational = std::move(*operational),
		.has_password = (password && *password) || (set_at != nullptr && !set_at->empty()) };
}

auto session::complete_ranges(ldap::entry &e) -> task<ldap::result<void>>
{
	merge_complete(e);
	const auto ranged = ranged_attributes(e);
	if (ranged.empty()) {
		co_return ldap::result<void>{};
	}
	auto object = parse_dn(e.dn);
	if (!object) {
		co_return std::unexpected(std::move(object.error()));
	}
	// The attributes at once; the windows of one, one after the other.
	std::vector<std::string> types;
	for (const auto &r : ranged) {
		types.emplace_back(r.type);
	}
	auto all = co_await fan_out<ldap::string_list>(
	  types, [this, &object](const std::string &type) { return ldap::ad::read_all_values(*client_, *object, type); });
	if (!all) {
		co_return std::unexpected(std::move(all.error()));
	}
	for (std::size_t i = 0; i < types.size(); ++i) {
		merge_values(e, types[i], std::move((*all)[i]));
	}
	co_return ldap::result<void>{};
}

auto session::search(std::string_view base, ldap::search_scope scope, std::string_view filter)
  -> task<ldap::result<search_hits>>
{
	co_return co_await run_search(base, scope, filter, {}, match_mode::contains, {}, search_size_limit, nullptr);
}

auto session::quick_search(std::string_view base,
  ldap::search_scope scope,
  std::string_view text,
  match_mode mode,
  std::stop_token stop,
  int size_limit,
  const page_token *from,
  std::vector<std::string> columns) -> task<ldap::result<search_hits>>
{
	const std::string filter = build_quick_filter(text, search_attributes_, mode, active_directory());
	const auto start = text.find_first_not_of(" \t");
	const bool raw = start != std::string_view::npos && text[start] == '(';
	const auto words = raw ? std::vector<std::string>{} : split_words(text);
	co_return co_await run_search(base, scope, filter, words, mode, std::move(stop), size_limit, from, columns);
}

auto session::run_search(std::string_view base,
  ldap::search_scope scope,
  std::string_view filter,
  const std::vector<std::string> &words,
  match_mode mode,
  std::stop_token stop,
  int size_limit,
  const page_token *from,
  const std::vector<std::string> &columns) -> task<ldap::result<search_hits>>
{
	auto b = parse_dn(base);
	if (!b) {
		co_return std::unexpected(std::move(b.error()));
	}
	auto f = ldap::filter::parse(filter.empty() ? std::string_view("(objectClass=*)") : filter);
	if (!f) {
		co_return std::unexpected(std::move(f.error()));
	}
	ldap::string_list attributes{ "objectClass", "cn", "displayName" };
	if (!words.empty()) {
		for (const auto &a : search_attributes_) {
			attributes.emplace_back(a);
		}
	}
	for (const auto &c : columns) {
		if (!secret_attribute(c)) {
			attributes.emplace_back(c);
		}
	}
	const ldap::search_params params{
		.base = std::move(*b),
		.scope = scope,
		.filter = std::move(*f),
		.attributes = std::move(attributes),
		.size_limit = support_.paged ? 0 : size_limit,
		.time_limit = search_time_limit,
	};
	auto page = co_await in_paged_slot([&] {
		return on_lease(true, [&](ldap::connection &conn) { return page_from(conn, params, size_limit, from, stop); });
	});
	if (!page) {
		co_return std::unexpected(std::move(page.error()));
	}
	const auto &found = page->found;
	search_hits hits;
	for (const auto &e : found.entries) {
		hits.entries.push_back(describe_hit(e, words, search_attributes_, mode));
		for (const auto &c : columns) {
			auto &cell = hits.entries.back().cells.emplace_back();
			if (const auto *values = e.find(c)) {
				for (const auto &v : *values) {
					cell.emplace_back(std::string_view(v));
				}
			}
		}
	}
	const std::size_t before = from != nullptr ? from->loaded : 0;
	// A page can be empty and still have a cookie (entries the identity cannot see): more may follow.
	if (!page->cookie.empty()) {
		hits.next = page_token{ .cookie = std::move(page->cookie), .loaded = before + hits.entries.size() };
	}
	if (hits.next || limit_code(found.result_code)) {
		hits.limited = true;
		hits.note = hits.note_for(before + hits.entries.size());
	} else if (!found.is_success()) {
		hits.note = std::format("Partial result: {}", found.code().message());
		if (!found.diagnostic_message.empty()) {
			hits.note += std::format(": {}", found.diagnostic_message);
		}
	} else if (!found.references.empty()) {
		hits.note = std::format("{} search references not followed", found.references.size());
	}
	co_return hits;
}

auto search_hits::note_for(std::size_t shown) const -> std::string
{
	return limited ? std::format("Showing the first {} results — refine your search", shown) : note;
}

auto change_guard(const entry_data &e) -> std::optional<std::pair<std::string, std::string>>
{
	// Active Directory's own counter: every change of the entry moves it.
	if (const auto *usn = e.user.find("uSNChanged"); usn != nullptr && !usn->empty()) {
		return std::pair<std::string, std::string>{ "uSNChanged", std::string(usn->front()) };
	}
	for (const auto *type : { "entryCSN", "modifyTimestamp" }) {
		if (const auto *v = e.operational.find(type); v != nullptr && !v->empty()) {
			return std::pair<std::string, std::string>{ type, std::string(v->front()) };
		}
	}
	return std::nullopt;
}

auto session::send_modify(std::string_view dn,
  std::vector<ldap::modify_change> changes,
  const std::optional<std::pair<std::string, std::string>> &guard,
  const std::vector<ldif_control> &controls) -> task<ldap::result<void>>
{
	auto entry = parse_dn(dn);
	if (!entry) {
		co_return std::unexpected(std::move(entry.error()));
	}
	ldap::modify_params request{ .object = std::move(*entry), .controls = as_sent<ldap::modify_controls>(controls) };
	request.changes.assign(std::make_move_iterator(changes.begin()), std::make_move_iterator(changes.end()));
	// Without the Assertion control (Active Directory, Samba), a guard on the
	// attribute the request replaces with one value becomes a delete of the
	// value read and an add of the new one: refused (noSuchAttribute) when the
	// value changed meanwhile, reported as the assertion's failure. Any other
	// guard is compared just before the request there.
	bool swapped = false;
	if (guard && support_.assertion) {
		request.controls.push_back(ldap::assertion{
		  .filter = ldap::filters::attr(ldap::attribute_description::unchecked(guard->first)) == guard->second });
	} else if (guard) {
		const auto it = std::ranges::find_if(request.changes, [&guard](const ldap::modify_change &c) {
			return c.operation == ldap::modify_operation::replace && c.modification.values.size() == 1
				   && text::iequals(c.modification.type, guard->first);
		});
		if (it != request.changes.end()) {
			const std::string value(it->modification.values.front());
			const auto index = it - request.changes.begin();
			request.changes[static_cast<std::size_t>(index)] =
			  ldap::mod::remove(guard->first, std::vector<std::string>{ guard->second });
			request.changes.insert(request.changes.begin() + index + 1,
			  ldap::mod::add(guard->first, std::vector<std::string>{ value }));
			swapped = true;
		} else if (auto now = co_await read_one(dn, { guard->first }); now && *now) {
			const auto *value = (*now)->find(guard->first);
			if (value != nullptr && !value->empty() && std::string_view(value->front()) != guard->second) {
				co_return ldap::fail(ldap::errc::assertion_failed,
				  std::format("modify {}: {} changed since it was read", dn, guard->first));
			}
		}
	}
	auto done = co_await on_lease(
	  false, [&request](ldap::connection &conn) { return conn.modify(ldap::modify_params(request)); });
	if (!done) {
		if (swapped && done.error().code == ldap::errc::no_such_attribute) {
			auto changed = ldap::make_error(ldap::make_error_code(ldap::errc::assertion_failed),
			  std::format("modify {}: {} changed since it was read", dn, guard->first));
			changed.diagnostic_message = done.error().diagnostic_message;
			co_return std::unexpected(std::move(changed));
		}
		co_return std::unexpected(std::move(done.error()));
	}
	co_return ldap::result<void>{};
}

auto session::send_add(std::string_view dn,
  const std::vector<edit_attribute> &attributes,
  const std::vector<ldif_control> &controls) -> task<ldap::result<void>>
{
	auto entry = parse_dn(dn);
	if (!entry) {
		co_return std::unexpected(std::move(entry.error()));
	}
	ldap::add_params request{ .entry = std::move(*entry), .controls = as_sent<ldap::add_controls>(controls) };
	for (const auto &a : attributes) {
		request.attributes.emplace_back(a.name, a.values);
	}
	auto done =
	  co_await on_lease(false, [&request](ldap::connection &conn) { return conn.add(ldap::add_params(request)); });
	if (!done) {
		co_return std::unexpected(std::move(done.error()));
	}
	co_return ldap::result<void>{};
}

auto session::send_rename(std::string_view dn,
  std::string_view new_rdn,
  bool delete_old_rdn,
  std::string_view new_superior,
  const std::vector<ldif_control> &controls) -> task<ldap::result<std::string>>
{
	auto entry = parse_dn(dn);
	if (!entry) {
		co_return std::unexpected(std::move(entry.error()));
	}
	auto rdn = ldap::rdn::parse(new_rdn);
	if (!rdn) {
		co_return std::unexpected(
		  ldap::detail::with_context(std::move(rdn.error()), std::format("RDN \"{}\"", new_rdn)));
	}
	ldap::modify_dn_params request{ .entry = *entry,
		.new_rdn = *rdn,
		.delete_old_rdn = delete_old_rdn,
		.controls = as_sent<ldap::modify_dn_controls>(controls) };
	ldap::dn parent = entry->parent();
	if (!new_superior.empty()) {
		auto superior = parse_dn(new_superior);
		if (!superior) {
			co_return std::unexpected(std::move(superior.error()));
		}
		parent = *superior;
		request.new_superior = std::move(*superior);
	}
	auto moved = parent.child(std::move(*rdn));
	if (!moved) {
		co_return std::unexpected(std::move(moved.error()));
	}
	auto done = co_await on_lease(
	  false, [&request](ldap::connection &conn) { return conn.modify_dn(ldap::modify_dn_params(request)); });
	if (!done) {
		co_return std::unexpected(std::move(done.error()));
	}
	co_return std::string(moved->to_string());
}

auto session::set_password(std::string_view dn, std::string new_password)
  -> task<ldap::result<std::optional<std::string>>>
{
	ldap::password_modify_params request{ .user = std::string(dn) };
	if (!new_password.empty()) {
		request.new_password = std::move(new_password);
	}
	auto done = co_await on_lease(false, [&request](ldap::connection &conn) {
		return ldap::password_modify(conn, ldap::password_modify_params(request));
	});
	if (done) {
		record_password(dn);
	}
	co_return done;
}

auto session::subtree(std::string_view dn) -> task<ldap::result<std::vector<std::string>>>
{
	auto base = parse_dn(dn);
	if (!base) {
		co_return std::unexpected(std::move(base.error()));
	}
	const ldap::search_params request{ .base = std::move(*base), .attributes = { "1.1" } };
	auto found = co_await find_paged(request, tree_page_size);
	if (!found) {
		co_return std::unexpected(std::move(found.error()));
	}
	if (!found->is_success()) {
		co_return ldap::fail(found->code(), "listing the entries to delete");
	}
	std::vector<std::pair<std::size_t, std::string>> depth;
	for (const auto &e : found->entries) {
		auto parsed = ldap::dn::parse(e.dn);
		depth.emplace_back(parsed ? parsed->rdns().size() : 0, std::string(e.dn));
	}
	co_return by_depth(std::move(depth), true);
}

auto session::send_remove(const std::vector<std::string> &dns,
  const std::function<void(std::size_t)> &progress,
  std::stop_token stop,
  const std::vector<ldif_control> &controls) -> task<delete_report>
{
	delete_report report{ .total = dns.size() };
	// A level (a run of DNs as deep) at a time, its deletes in flight
	// together: none is the parent of another. The deepest come first, so a
	// level's parents go once their children have.
	std::vector<ldap::dn> parsed;
	parsed.reserve(dns.size());
	for (const auto &dn : dns) {
		auto entry = parse_dn(dn);
		if (!entry) {
			report.failure = std::move(entry.error());
			report.failed_dn = dn;
			co_return report;
		}
		parsed.push_back(std::move(*entry));
	}
	const auto sent_controls = as_sent<ldap::del_controls>(controls);
	// One delete: not sent once stopped, else its error if it failed.
	struct deleted_one
	{
		bool sent = false;
		std::optional<ldap::error> error{};
	};
	for (std::size_t start = 0; start < parsed.size();) {
		if (stop.stop_requested()) {
			report.stopped = true;
			co_return report;
		}
		std::size_t end = start + 1;
		while (end < parsed.size() && parsed[end].rdns().size() == parsed[start].rdns().size()) {
			++end;
		}
		std::vector<std::size_t> level;
		for (std::size_t i = start; i < end; ++i) {
			level.push_back(i);
		}
		auto outcomes =
		  co_await fan_out<deleted_one>(std::move(level), [&](std::size_t i) -> task<ldap::result<deleted_one>> {
			  if (stop.stop_requested()) {
				  co_return deleted_one{};
			  }
			  auto done = co_await on_lease(false, [&parsed, &sent_controls, i](ldap::connection &conn) {
				  return conn.del(ldap::del_params{ .entry = parsed[i], .controls = sent_controls });
			  });
			  if (!done) {
				  co_return deleted_one{ .sent = true, .error = std::move(done.error()) };
			  }
			  ++report.deleted;
			  if (progress) {
				  progress(report.deleted);
			  }
			  co_return deleted_one{ .sent = true };
		  });
		if (!outcomes) {
			report.failure = std::move(outcomes.error());
			report.failed_dn = dns[start];
			co_return report;
		}
		// The first failure in order; the level's others went through or not, as counted.
		for (std::size_t i = 0; i < outcomes->size(); ++i) {
			if ((*outcomes)[i].error) {
				report.failure = std::move((*outcomes)[i].error);
				report.failed_dn = dns[start + i];
				co_return report;
			}
		}
		if (std::ranges::any_of(*outcomes, [](const deleted_one &d) { return !d.sent; })) {
			report.stopped = true;
			co_return report;
		}
		start = end;
	}
	co_return report;
}

auto session::entries(std::string_view base, ldap::search_scope scope) -> task<ldap::result<std::vector<ldap::entry>>>
{
	auto b = parse_dn(base);
	if (!b) {
		co_return std::unexpected(std::move(b.error()));
	}
	ldap::search_params request{ .base = std::move(*b), .scope = scope };
	for (const auto &a : readable()) {
		request.attributes.emplace_back(a);
	}
	auto found = co_await find_paged(request, tree_page_size);
	if (!found) {
		co_return std::unexpected(std::move(found.error()));
	}
	if (auto e = refused(*found)) {
		co_return std::unexpected(std::move(*e));
	}
	std::vector<std::pair<std::size_t, ldap::entry>> depth;
	for (auto &e : found->entries) {
		drop_secrets(e);
		if (auto done = co_await complete_ranges(e); !done) {
			co_return std::unexpected(std::move(done.error()));
		}
		auto parsed = ldap::dn::parse(e.dn);
		depth.emplace_back(parsed ? parsed->rdns().size() : 0, std::move(e));
	}
	co_return by_depth(std::move(depth), false);
}

auto session::entries_page(std::string_view base,
  ldap::search_scope scope,
  const page_token *from,
  std::int32_t page_size,
  std::stop_token stop) -> task<ldap::result<entry_page>>
{
	auto b = parse_dn(base);
	if (!b) {
		co_return std::unexpected(std::move(b.error()));
	}
	ldap::search_params params{
		.base = std::move(*b),
		.scope = scope,
		.size_limit = support_.paged ? 0 : page_size,
	};
	for (const auto &a : readable()) {
		params.attributes.emplace_back(a);
	}
	auto page = co_await in_paged_slot([&] {
		return on_lease(true, [&](ldap::connection &conn) { return page_from(conn, params, page_size, from, stop); });
	});
	if (!page) {
		co_return std::unexpected(std::move(page.error()));
	}
	entry_page out{ .limited = limit_code(page->found.result_code) };
	out.entries.reserve(page->found.entries.size());
	for (auto &e : page->found.entries) {
		drop_secrets(e);
		if (auto done = co_await complete_ranges(e); !done) {
			co_return std::unexpected(std::move(done.error()));
		}
		out.entries.emplace_back(std::move(e));
	}
	const std::size_t before = from != nullptr ? from->loaded : 0;
	if (support_.paged && !page->cookie.empty() && !out.entries.empty()) {
		out.next = page_token{ .cookie = std::move(page->cookie), .loaded = before + out.entries.size() };
	}
	co_return out;
}

auto session::entries(std::span<const std::string> dns) -> task<ldap::result<std::vector<ldap::entry>>>
{
	std::unordered_map<std::string, ldap::error> failed;
	auto read = co_await read_entries(std::vector<std::string>(dns.begin(), dns.end()), readable(), &failed);
	if (!read) {
		co_return std::unexpected(std::move(read.error()));
	}
	// Each entry once, in the order first asked for.
	std::vector<ldap::entry> unique;
	std::vector<std::size_t> pick;// per DN, its entry in `unique`
	std::unordered_map<std::string, std::size_t> placed;
	for (const auto &dn : dns) {
		auto key = dn_key(dn);
		if (const auto at = placed.find(key); at != placed.end()) {
			pick.push_back(at->second);
			continue;
		}
		const auto it = read->find(key);
		if (const auto why = failed.find(key); it == read->end() && why != failed.end()) {
			co_return std::unexpected(
			  ldap::detail::with_context(ldap::error(why->second), std::format("DN \"{}\"", dn)));
		}
		if (it == read->end()) {
			co_return ldap::fail(ldap::errc::no_such_object, std::format("\"{}\" was not returned", dn));
		}
		placed.emplace(std::move(key), unique.size());
		pick.push_back(unique.size());
		unique.push_back(std::move(it->second));
	}
	std::vector<std::size_t> order(unique.size());
	for (std::size_t i = 0; i < order.size(); ++i) {
		order[i] = i;
	}
	if (!order.empty()) {
		auto done =
		  co_await fan_out<bool>(std::move(order), [this, &unique](std::size_t i) -> task<ldap::result<bool>> {
			  if (auto r = co_await complete_ranges(unique[i]); !r) {
				  co_return std::unexpected(std::move(r.error()));
			  }
			  co_return true;
		  });
		if (!done) {
			co_return std::unexpected(std::move(done.error()));
		}
	}
	std::vector<std::size_t> uses(unique.size());
	for (const auto i : pick) {
		++uses[i];
	}
	std::vector<ldap::entry> out;
	out.reserve(pick.size());
	for (const auto i : pick) {
		out.push_back(--uses[i] == 0 ? std::move(unique[i]) : unique[i]);
	}
	co_return out;
}

auto session::exists(std::string_view dn, ldap::search_controls controls) -> task<ldap::result<bool>>
{
	auto found = co_await read_one(dn, { "1.1" }, std::move(controls));
	if (!found) {
		if (found.error().code == ldap::errc::no_such_object) {
			co_return false;
		}
		co_return std::unexpected(std::move(found.error()));
	}
	co_return found->has_value();
}

auto session::supports(std::string_view oid) const -> std::optional<bool>
{
	return root_dse_ ? control_supported(*root_dse_, oid) : std::nullopt;
}

auto session::changes_nothing(const std::vector<ldif_control> &controls) const -> bool
{
	return std::ranges::any_of(controls, [this](const ldif_control &c) {
		return (c.oid == no_op_control || c.oid == openldap_no_op_control)
			   && (c.critical || supports(c.oid).value_or(false));
	});
}

auto session::may_delete_tree(const std::vector<ldif_control> &controls) const -> bool
{
	return std::ranges::any_of(controls, [this](const ldif_control &c) {
		return deletes_tree(std::span(&c, 1)) && supports(c.oid).value_or(true);
	});
}

void session::close()
{
	if (client_) {
		client_->close();
	}
}

auto session::ping() -> task<ldap::result<void>>
{
	co_return co_await on_lease(true, [](ldap::connection &conn) -> task<ldap::result<void>> {
		auto found = co_await conn.search(ldap::root_dse({ "1.1" }));
		if (!found) {
			co_return std::unexpected(std::move(found.error()));
		}
		co_return ldap::result<void>{};
	});
}

namespace {

	// Active Directory's reason for refusing a sign-in: "… AcceptSecurityContext
	// error, data 532, v4563". Empty for a plain wrong password, or none given.
	auto sign_in_refusal(std::string_view diagnostic) -> std::string_view
	{
		constexpr std::string_view marker = "AcceptSecurityContext error, data ";
		const auto at = diagnostic.find(marker);
		if (at == std::string_view::npos) {
			return {};
		}
		auto code = diagnostic.substr(at + marker.size());
		code = code.substr(0, code.find(','));
		if (code == "530") {
			return "This account may not sign in at this time of day";
		}
		if (code == "531") {
			return "This account may not sign in from this computer";
		}
		if (code == "532") {
			return "This account's password has expired: change it first, from Windows for instance";
		}
		if (code == "533") {
			return "This account is disabled";
		}
		if (code == "701") {
			return "This account has expired";
		}
		if (code == "773") {
			return "This account's password must be changed before it can sign in";
		}
		if (code == "775") {
			return "This account is locked out: too many wrong passwords";
		}
		return {};
	}

}// namespace

auto no_operation(const ldap::error &e) -> bool
{
	constexpr int code = 0x410e;
	return e.code == std::error_code(code, ldap::result_category());
}

auto explain(const ldap::error &e, bool active_directory) -> friendly_error
{
	friendly_error out{ .details = std::string(e.message()) };
	const auto with_diagnostic = [&e](std::string text) {
		if (!e.diagnostic_message.empty()) {
			text += std::format(" (server: {})", e.diagnostic_message);
		}
		return text;
	};
	if (e.code.category() == ldap::result_category()) {
		// 00000005 is left to the access rights' sentence: ldap::ad::explain() words it for passwords.
		constexpr std::uint32_t access_denied = 0x5;
		if (const auto text = active_directory ? ldap::ad::explain(e) : std::string_view();
			!text.empty() && ad_error_code(e.diagnostic_message) != access_denied) {
			out.summary = with_diagnostic(sentence(text));
			return out;
		}
		if (const auto why = sign_in_refusal(e.diagnostic_message);
			!why.empty() && e.code == ldap::errc::invalid_credentials) {
			out.summary = why;
			return out;
		}
		switch (static_cast<ldap::errc>(e.code.value())) {
		case ldap::errc::invalid_credentials:
			out.summary = "Wrong user or password (the server does not say which)";
			break;
		case ldap::errc::no_such_object:
			out.summary = e.matched_dn.empty()
							? std::string("No such entry")
							: std::format("No such entry (the closest existing one is {})", e.matched_dn);
			break;
		case ldap::errc::unavailable_critical_extension:
			out.summary = with_diagnostic("The server cannot do this with a control the request marks as critical");
			break;
		case ldap::errc::insufficient_access_rights:
			out.summary = with_diagnostic("Your bind identity is not allowed to do this (insufficient access rights)");
			break;
		case ldap::errc::assertion_failed:
			out.summary = "This entry was changed by someone else — Reload";
			break;
		case ldap::errc::object_class_violation:
			out.summary = with_diagnostic("The entry would break its object classes' rules");
			break;
		case ldap::errc::not_allowed_on_non_leaf:
			out.summary = "The entry has entries below it: delete or move them first";
			break;
		case ldap::errc::not_allowed_on_rdn:
			out.summary = "This value names the entry: use Rename to change it";
			break;
		case ldap::errc::entry_already_exists:
			out.summary = "An entry with this name already exists";
			break;
		case ldap::errc::constraint_violation:
			out.summary = with_diagnostic("A constraint refused the value");
			break;
		case ldap::errc::undefined_attribute_type:
			out.summary = with_diagnostic("The server does not know this attribute");
			break;
		case ldap::errc::invalid_attribute_syntax:
			out.summary = with_diagnostic("A value does not fit its attribute's syntax");
			break;
		case ldap::errc::attribute_or_value_exists:
			out.summary = with_diagnostic("This value is already there");
			break;
		case ldap::errc::no_such_attribute:
			out.summary = with_diagnostic("A value to remove is no longer there: reload the entry");
			break;
		case ldap::errc::confidentiality_required:
			out.summary = "The server requires an encrypted connection: use StartTLS or ldaps://";
			break;
		case ldap::errc::inappropriate_authentication:
		case ldap::errc::stronger_auth_required:
			out.summary = with_diagnostic("The server refuses this kind of bind");
			break;
		case ldap::errc::invalid_dn_syntax:
			out.summary = with_diagnostic("The server rejected the DN syntax");
			break;
		case ldap::errc::size_limit_exceeded:
		case ldap::errc::time_limit_exceeded:
		case ldap::errc::admin_limit_exceeded:
			out.summary = with_diagnostic("The server stopped at a limit");
			break;
		case ldap::errc::busy:
		case ldap::errc::unavailable:
		case ldap::errc::unwilling_to_perform:
			out.summary = with_diagnostic("The server refuses to do this, or is busy");
			break;
		default:
			out.summary = with_diagnostic(std::format("The server answered: {}", e.code.message()));
			break;
		}
		return out;
	}
	if (e.code == ldap::client_errc::tls_required) {
		out.summary = "The password would cross the network unencrypted: use ldaps:// or StartTLS, or allow it";
	} else if (e.code == ldap::client_errc::invalid_url) {
		out.summary = "Not a valid LDAP URL";
	} else if (e.code == ldap::client_errc::invalid_dn) {
		out.summary = "Not a valid DN";
	} else if (e.code == ldap::client_errc::invalid_filter) {
		out.summary = "Not a valid search filter";
	} else if (e.code == ldap::client_errc::gssapi_failure) {
#ifdef _WIN32
		out.summary = "Kerberos sign-in failed: use the server's full host name, and sign in to Windows with a domain account";
#else
		out.summary = "Kerberos sign-in failed: get a ticket first (kinit), and use the server's full host name";
#endif
	} else if (e.code == std::errc::connection_refused) {
		out.summary = "Connection refused: nothing listens at that address and port. LDAP uses 389, LDAPS 636";
	} else if (e.code == ldap::cond::tls_failure) {
		out.summary = "TLS failure: either this port does not speak TLS (LDAPS uses 636, StartTLS 389), or the server's certificate is not trusted: add its CA under Advanced";
	} else if (e.code == ldap::cond::timeout) {
		out.summary = "The server did not answer in time";
	} else if (e.code == ldap::cond::connection_lost) {
		out.summary = "The connection to the server was lost";
	} else if (e.code == std::errc::invalid_argument && !e.context.empty()) {
		// The certificates set up before connecting: a store, a PKCS#12 file.
		out.summary = std::string(e.context);
	} else {
		out.summary = e.code.message();
		if (!out.summary.empty()) {
			out.summary.front() = static_cast<char>(std::toupper(static_cast<unsigned char>(out.summary.front())));
		}
	}
	return out;
}

}// namespace browser
