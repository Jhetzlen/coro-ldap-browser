#include "ranged.hpp"

#include <catch2/catch_test_macros.hpp>

#include <format>
#include <string>
#include <vector>

using namespace browser;

namespace {

void put(ldap::entry &e, std::string_view type, const std::vector<std::string> &values)
{
	ldap::attribute a;
	a.type = ldap::attribute_description::unchecked(type);
	for (const auto &v : values) {
		a.values.emplace_back(v);
	}
	e.attributes.push_back(std::move(a));
}

auto members(std::size_t from, std::size_t to) -> std::vector<std::string>
{
	std::vector<std::string> out;
	for (auto i = from; i < to; ++i) {
		out.push_back(std::format("CN=User {:04},OU=Staff,DC=corp,DC=example,DC=com", i));
	}
	return out;
}

auto list_of(const std::vector<std::string> &values) -> ldap::string_list
{
	ldap::string_list out;
	for (const auto &v : values) {
		out.emplace_back(v);
	}
	return out;
}

auto names(const ldap::entry &e) -> std::vector<std::string>
{
	std::vector<std::string> out;
	for (const auto &a : e.attributes) {
		out.emplace_back(a.type.text());
	}
	return out;
}

// A group of 3200 as AD sends it to a "*" read: member empty, then its first window.
auto big_group() -> ldap::entry
{
	ldap::entry e;
	e.dn = "CN=Everyone,OU=Groups,DC=corp,DC=example,DC=com";
	put(e, "objectClass", { "top", "group" });
	put(e, "cn", { "Everyone" });
	put(e, "member", {});
	put(e, "member;range=0-1499", members(0, 1500));
	put(e, "sAMAccountName", { "Everyone" });
	return e;
}

}// namespace

TEST_CASE("ranged attributes: AD's windows of values are found")
{
	auto e = big_group();
	put(e, "msDS-Example;range=0-*", { "a", "b" });
	put(e, "description;lang-fr", { "tous" });// an option, not a range
	put(e, "broken;range=x-y", { "kept" });// malformed: left as sent
	const auto ranged = ranged_attributes(e);
	REQUIRE(ranged.size() == 2);
	CHECK(ranged[0].type == "member");
	CHECK(ranged[0].range == ldap::ad::value_range{ .low = 0, .high = 1499 });
	CHECK_FALSE(ranged[0].complete());
	CHECK(ranged[1].type == "msDS-Example");
	CHECK(ranged[1].complete());

	ldap::entry plain;
	put(plain, "member", members(0, 3));
	CHECK(ranged_attributes(plain).empty());
}

TEST_CASE("ranged attributes: every value merged in place of the window")
{
	auto e = big_group();
	merge_values(e, "MEMBER", list_of(members(0, 3200)));// AD's names ignore case
	CHECK(names(e) == std::vector<std::string>{ "objectClass", "cn", "member", "sAMAccountName" });
	const auto *all = e.find("member");
	REQUIRE(all != nullptr);
	REQUIRE(all->size() == 3200);
	CHECK(std::string_view(all->front()) == members(0, 1).front());
	CHECK(std::string_view(all->back()) == members(3199, 3200).front());
	CHECK(ranged_attributes(e).empty());

	// Without the value-less plain attribute too; another attribute untouched.
	ldap::entry lone;
	lone.dn = "CN=x";
	put(lone, "cn", { "x" });
	put(lone, "member;range=0-1499", members(0, 1500));
	put(lone, "memberOf;range=0-1499", members(0, 1500));
	merge_values(lone, "member", list_of(members(0, 2000)));
	CHECK(names(lone) == std::vector<std::string>{ "cn", "member", "memberOf;range=0-1499" });
	CHECK(lone.find("member")->size() == 2000);

	// No window of that type: nothing changes, a plain value list included.
	ldap::entry other;
	put(other, "member", members(0, 2));
	merge_values(other, "member", list_of(members(0, 5)));
	CHECK(other.find("member")->size() == 2);
}

TEST_CASE("ranged attributes: a window holding every value needs no read")
{
	ldap::entry e;
	put(e, "member;range=0-*", members(0, 4));
	put(e, "memberOf;range=0-1499", members(0, 1500));
	merge_complete(e);
	CHECK(names(e) == std::vector<std::string>{ "member", "memberOf;range=0-1499" });
	CHECK(e.find("member")->size() == 4);
	const auto left = ranged_attributes(e);
	REQUIRE(left.size() == 1);
	CHECK(left[0].type == "memberOf");
}
