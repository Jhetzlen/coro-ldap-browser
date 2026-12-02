// The Active Directory features against a real domain controller (Windows AD
// or Samba AD): Member of by tokenGroups and the in-chain test, the Deleted
// view and its undelete, bulk disable, and the entry photo. Skipped unless
// BROWSER_TEST_AD_HOST is set; the same variables as dirsync_server_tests.cpp
// (BROWSER_TEST_AD_PORT, _BASE, _ADMIN, _ADMIN_PASSWORD). Binds with NTLM as
// the domain admin; writes in OU=sandbox-ad-features under the base.
#include "blocking_session.hpp"
#include "bulk_edit.hpp"
#include "edit.hpp"
#include "model.hpp"
#include "photo.hpp"
#include "recycle_bin.hpp"
#include "session.hpp"
#include "token_groups.hpp"

#include <catch2/catch_test_macros.hpp>

#include <algorithm>
#include <cstdint>
#include <cstdlib>
#include <format>
#include <string>
#include <vector>

using namespace browser;

namespace {

auto env(const char *name) -> std::string
{
	const char *v = std::getenv(name);// NOLINT(concurrency-mt-unsafe): read-only
	return v != nullptr ? v : "";
}

auto ad_base() -> std::string
{
	if (env("BROWSER_TEST_AD_HOST").empty()) {
		SKIP("BROWSER_TEST_AD_HOST not set: no Active Directory to test against");
	}
	return env("BROWSER_TEST_AD_BASE");
}

auto admin() -> blocking_session
{
	(void)ad_base();
	auto s = blocking_session::open({
	  .host = env("BROWSER_TEST_AD_HOST"),
	  .port = env("BROWSER_TEST_AD_PORT"),
	  .auth = auth_method::ntlm,
	  .username = env("BROWSER_TEST_AD_ADMIN"),
	  .password = env("BROWSER_TEST_AD_ADMIN_PASSWORD"),
	});
	REQUIRE(s);
	REQUIRE(s->active_directory());
	return std::move(*s);
}

void clean(blocking_session &s, const std::string &base)
{
	if (auto all = s.subtree(base)) {
		(void)s.remove(*all);
	}
}

// A fresh OU for one test, emptied first.
auto sandbox(blocking_session &s, std::string_view name) -> std::string
{
	const auto dn = std::format("OU={},{}", name, ad_base());
	clean(s, dn);
	REQUIRE(s.add(dn,
	  add_attributes(template_classes(entry_template::unit), { { .name = "ou", .values = { std::string(name) } } })));
	return dn;
}

// An enabled account with no password (PASSWD_NOTREQD | NORMAL_ACCOUNT).
auto add_user(blocking_session &s, std::string_view name, std::string_view parent) -> std::string
{
	const auto dn = child_dn("CN", name, parent);
	REQUIRE(s.add(dn,
	  add_attributes({ "top", "person", "organizationalPerson", "user" },
		{ { .name = "cn", .values = { std::string(name) } },
		  { .name = "sAMAccountName", .values = { std::string(name) } },
		  { .name = "userAccountControl", .values = { "544" } } })));
	return dn;
}

// A global group: security unless `distribution`.
auto add_group(blocking_session &s, std::string_view name, std::string_view parent, bool distribution = false)
  -> std::string
{
	const auto dn = child_dn("CN", name, parent);
	REQUIRE(s.add(dn,
	  add_attributes({ "top", "group" },
		{ { .name = "cn", .values = { std::string(name) } },
		  { .name = "sAMAccountName", .values = { std::string(name) } },
		  { .name = "groupType", .values = { distribution ? "2" : "-2147483646" } } })));
	return dn;
}

void add_member(blocking_session &s, const std::string &group, const std::string &member)
{
	REQUIRE(s.modify(group, { ldap::mod::add("member", std::vector<std::string>{ member }) }, std::nullopt));
}

auto row_of(const group_listing &l, std::string_view dn) -> const group_row *
{
	const auto it = std::ranges::find_if(l.rows, [dn](const group_row &r) { return same_dn(r.dn, dn); });
	return it == l.rows.end() ? nullptr : &*it;
}

auto first_value(const ldap::entry &e, std::string_view name) -> std::string
{
	const auto *v = e.find(name);
	return v != nullptr && !v->empty() ? std::string(v->front()) : std::string();
}

}// namespace

TEST_CASE("AD: Member of by tokenGroups lists nested security groups, direct distribution groups", "[ad-server]")
{
	auto s = admin();
	const auto base = sandbox(s, "sandbox-ad-features-tg");
	const auto user = add_user(s, "tg-user", base);
	const auto g1 = add_group(s, "tg-g1", base);
	const auto g2 = add_group(s, "tg-g2", base);
	const auto g3 = add_group(s, "tg-g3", base);
	const auto dist = add_group(s, "tg-dist", base, true);
	const auto outside = add_group(s, "tg-outside", base);
	add_member(s, g1, user);
	add_member(s, g2, g1);
	add_member(s, g3, g2);
	add_member(s, dist, user);

	auto listing = s.run([&](session &x) { return x.token_memberships(user); });
	REQUIRE(listing);
	CHECK(listing->server_resolved);
	const auto *r1 = row_of(*listing, g1);
	const auto *r2 = row_of(*listing, g2);
	const auto *r3 = row_of(*listing, g3);
	const auto *rd = row_of(*listing, dist);
	REQUIRE(r1 != nullptr);
	REQUIRE(r2 != nullptr);
	REQUIRE(r3 != nullptr);
	REQUIRE(rd != nullptr);
	CHECK(r1->depth == 0);
	CHECK(r2->depth == 1);
	CHECK(r3->depth == 1);
	CHECK(rd->depth == 0);
	CHECK(row_of(*listing, outside) == nullptr);
	// The primary group (Domain Users) is direct too.
	CHECK(std::ranges::any_of(listing->rows, [](const group_row &r) { return r.depth == 0 && r.title == "Domain Users"; }));

	auto in3 = s.run([&](session &x) { return x.nested_member(user, g3); });
	REQUIRE(in3);
	CHECK(*in3);
	auto in_outside = s.run([&](session &x) { return x.nested_member(user, outside); });
	REQUIRE(in_outside);
	CHECK_FALSE(*in_outside);
	clean(s, base);
}

TEST_CASE("AD: a user deleted elsewhere is listed and restored to its OU", "[ad-server]")
{
	auto s = admin();
	const auto base = sandbox(s, "sandbox-ad-features-rb");
	const auto user = add_user(s, "rb-user", base);
	REQUIRE(s.remove({ user }).deleted == 1);
	REQUIRE_FALSE(s.read(user));

	auto listing = s.run([](session &x) { return x.deleted_objects(); });
	REQUIRE(listing);
	REQUIRE(listing->recycle_bin.has_value());
	const auto it = std::ranges::find_if(listing->items, [&base](const deleted_object &o) {
		return o.name == "rb-user" && same_dn(o.last_known_parent, base);
	});
	REQUIRE(it != listing->items.end());
	CHECK(it->object_class == "user");
	CHECK(it->deleted_at.has_value());

	const auto target = restore_dn(*it, it->last_known_parent);
	REQUIRE(target);
	CHECK(same_dn(*target, user));
	auto undone = s.run([&](session &x) { return x.undelete(it->dn, *target); });
	REQUIRE(undone);
	auto back = s.read(user);
	REQUIRE(back);
	CHECK(first_value(back->user, "sAMAccountName") == "rb-user");

	auto after = s.run([](session &x) { return x.deleted_objects(); });
	REQUIRE(after);
	CHECK(std::ranges::none_of(after->items, [&it](const deleted_object &o) { return o.dn == it->dn; }));
	clean(s, base);
}

TEST_CASE("AD: bulk disable of several accounts, outcomes in order", "[ad-server]")
{
	auto s = admin();
	const auto base = sandbox(s, "sandbox-ad-features-bulk");
	std::vector<std::string> dns;
	std::vector<bulk_target> targets;
	for (int i = 0; i < 5; ++i) {
		dns.push_back(add_user(s, std::format("bulk-user-{}", i), base));
		targets.push_back({ .dn = dns.back() });
	}
	const bulk_request request{ .op = bulk_op::disable };
	auto context = s.run([&](session &x) { return x.bulk_state(request, dns); });
	REQUIRE(context);
	const auto plan = plan_bulk(request, targets, *context);
	REQUIRE(plan.changes() == 5);
	const auto outcomes = s.run([&](session &x) { return x.apply_bulk(plan); });
	REQUIRE(outcomes.size() == 5);
	for (const auto &o : outcomes) {
		INFO((o.error ? std::format("{}: {}", o.error->message(), o.error->diagnostic_message) : std::string()));
		CHECK(o.result == bulk_result::done);
	}
	for (const auto &dn : dns) {
		auto e = s.read(dn);
		REQUIRE(e);
		const auto uac = std::stoul(first_value(e->user, "userAccountControl"));
		CHECK((uac & 2U) != 0);
	}
	// Planned again: all unchanged now.
	auto again = s.run([&](session &x) { return x.bulk_state(request, dns); });
	REQUIRE(again);
	CHECK(plan_bulk(request, targets, *again).changes() == 0);
	clean(s, base);
}

TEST_CASE("AD: a photo is written to thumbnailPhoto and read back", "[ad-server]")
{
	const auto encoder = platform_jpeg_encoder();
	if (!encoder) {
		SKIP("no JPEG encoder on this platform");
	}
	auto s = admin();
	const auto base = sandbox(s, "sandbox-ad-features-photo");
	const auto user = add_user(s, "photo-user", base);
	// A 300x200 gradient.
	constexpr std::uint32_t w = 300;
	constexpr std::uint32_t h = 200;
	std::vector<std::uint8_t> rgba(static_cast<std::size_t>(w) * h * 4);
	for (std::uint32_t y = 0; y < h; ++y) {
		for (std::uint32_t x = 0; x < w; ++x) {
			auto *p = &rgba[(static_cast<std::size_t>(y) * w + x) * 4];
			p[0] = static_cast<std::uint8_t>(x * 255 / w);
			p[1] = static_cast<std::uint8_t>(y * 255 / h);
			p[2] = 128;
			p[3] = 255;
		}
	}
	const auto limits = limits_for(thumbnail_photo);
	auto photo = prepare_photo("", std::span<const std::uint8_t>(rgba), { .width = w, .height = h }, limits, encoder);
	REQUIRE(photo);
	CHECK(photo->size() <= limits.max_bytes);

	auto read = s.read(user);
	REQUIRE(read);
	entry_edit e(read->user, s.schema());
	REQUIRE(set_photo(e, thumbnail_photo, *photo).empty());
	REQUIRE(s.modify(user, e.changes(), std::nullopt));
	auto back = s.read(user);
	REQUIRE(back);
	CHECK(photo_value(back->user) == *photo);

	entry_edit removing(back->user, s.schema());
	REQUIRE(set_photo(removing, thumbnail_photo, {}).empty());
	REQUIRE(s.modify(user, removing.changes(), std::nullopt));
	auto gone = s.read(user);
	REQUIRE(gone);
	CHECK(photo_value(gone->user).empty());
	clean(s, base);
}

TEST_CASE("AD: a guarded change without the Assertion control is refused once the value changed", "[ad-server]")
{
	auto s = admin();
	const auto base = sandbox(s, "sandbox-ad-features-guard");
	const auto user = add_user(s, "guard-user", base);
	// Read as 544; a stale guard (512) is refused as a failed assertion, and nothing changes.
	auto stale = s.modify(user,
	  { ldap::mod::replace("userAccountControl", std::vector<std::string>{ "546" }) },
	  std::pair<std::string, std::string>("userAccountControl", "512"));
	REQUIRE_FALSE(stale);
	CHECK(stale.error().code == ldap::errc::assertion_failed);
	auto read = s.read(user);
	REQUIRE(read);
	CHECK(first_value(read->user, "userAccountControl") == "544");
	// The right guard: the change goes through.
	REQUIRE(s.modify(user,
	  { ldap::mod::replace("userAccountControl", std::vector<std::string>{ "546" }) },
	  std::pair<std::string, std::string>("userAccountControl", "544")));
	read = s.read(user);
	REQUIRE(read);
	CHECK(first_value(read->user, "userAccountControl") == "546");
	clean(s, base);
}
