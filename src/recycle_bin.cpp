#include "recycle_bin.hpp"

#include "text.hpp"
#include "values.hpp"

#include "jhetz/ldap/ad/controls.hpp"
#include "jhetz/ldap/dn.hpp"

#include <algorithm>
#include <utility>

namespace browser {

namespace {

	// AD's mangling of a deleted object's RDN value (MS-ADTS 3.1.1.5.5.1.2):
	// a line feed, "DEL:" and the object's GUID.
	constexpr std::string_view mangling = "\nDEL:";

	auto first_value(const ldap::entry &e, std::string_view type) -> std::string
	{
		const auto *v = e.find(type);
		return v && !v->empty() ? std::string(v->front()) : std::string();
	}

	// "TRUE" ignoring case.
	auto is_true(const ldap::entry &e, std::string_view type) -> bool
	{
		return text::iequals(first_value(e, type), "TRUE");
	}

}// namespace

auto deleted_object_attributes() -> std::vector<std::string>
{
	return { "objectClass", "msDS-LastKnownRDN", "lastKnownParent", "whenChanged", "isRecycled" };
}

auto deleted_name(std::string_view rdn_value) -> std::string
{
	return std::string(rdn_value.substr(0, rdn_value.find(mangling)));
}

auto is_deleted_dn(std::string_view dn) -> bool
{
	auto parsed = ldap::dn::parse(dn);
	return parsed && std::ranges::any_of(parsed->rdns(), [](const ldap::rdn &r) {
		return std::ranges::any_of(r.avas,
		  [](const ldap::ava &a) { return std::string_view(a.value).find(mangling) != std::string_view::npos; });
	});
}

auto read_deleted_object(const ldap::entry &e) -> std::optional<deleted_object>
{
	auto parsed = ldap::dn::parse(e.dn);
	if (!parsed || parsed->empty() || parsed->rdns().front().avas.size() != 1) {
		return std::nullopt;
	}
	const ldap::ava &rdn = parsed->rdns().front().avas.front();
	const std::string_view value(rdn.value);
	if (value.find(mangling) == std::string_view::npos) {
		return std::nullopt;// the container itself
	}
	deleted_object o{
		.dn = std::string(e.dn),
		.rdn_type = std::string(rdn.type.text()),
		.name = first_value(e, "msDS-LastKnownRDN"),
		.last_known_parent = first_value(e, "lastKnownParent"),
		.kind = kind_of(e.find("objectClass")),
		.recycled = is_true(e, "isRecycled"),
	};
	if (o.name.empty()) {
		o.name = deleted_name(value);
	}
	// AD lists objectClass from top down to the most specific class.
	if (const auto *classes = e.find("objectClass"); classes && !classes->empty()) {
		o.object_class = std::string(classes->back());
	}
	if (const auto when = parse_generalized_time(first_value(e, "whenChanged"))) {
		o.deleted_at = std::chrono::floor<std::chrono::seconds>(*when);
	}
	return o;
}

auto deleted_objects_container(const std::vector<std::string> &well_known_objects, std::string_view nc) -> std::string
{
	// DN-Binary (MS-ADTS 3.1.1.2.2.2.1): "B:<char count>:<hex>:<dn>".
	for (const std::string_view v : well_known_objects) {
		if (!v.starts_with("B:32:") || v.size() < 5 + 32 + 1 || v[5 + 32] != ':') {
			continue;
		}
		if (text::iequals(v.substr(5, 32), deleted_objects_guid)) {
			return std::string(v.substr(5 + 32 + 1));
		}
	}
	return std::string("CN=Deleted Objects,") + std::string(nc);
}

auto recycle_bin_enabled(const std::vector<std::string> &enabled_features) -> bool
{
	return std::ranges::any_of(enabled_features, [](const std::string &feature) {
		auto parsed = ldap::dn::parse(feature);
		if (!parsed || parsed->empty() || parsed->rdns().front().avas.size() != 1) {
			return false;
		}
		const auto &a = parsed->rdns().front().avas.front();
		return text::iequals(a.type.text(), "cn") && text::iequals(a.value, "Recycle Bin Feature");
	});
}

auto restore_dn(const deleted_object &o, std::string_view parent) -> ldap::result<std::string>
{
	auto base = ldap::dn::parse(parent);
	if (!base) {
		return std::unexpected(std::move(base.error()));
	}
	if (o.rdn_type.empty() || o.name.empty()) {
		return ldap::fail(ldap::client_errc::invalid_dn, "the deleted object's name is not known");
	}
	ldap::rdn rdn{ ldap::ava(ldap::attribute_description::unchecked(o.rdn_type), o.name) };
	auto moved = base->child(std::move(rdn));
	if (!moved) {
		return std::unexpected(std::move(moved.error()));
	}
	return std::string(moved->to_string());
}

auto undelete_request(std::string_view deleted_dn, std::string_view new_dn) -> ldap::result<ldap::modify_params>
{
	auto object = ldap::dn::parse(deleted_dn);
	if (!object) {
		return std::unexpected(std::move(object.error()));
	}
	if (auto target = ldap::dn::parse(new_dn); !target || target->empty()) {
		return target ? ldap::fail(ldap::client_errc::invalid_dn, "no new DN")
					  : std::unexpected(std::move(target.error()));
	}
	ldap::modify_params request{ .object = std::move(*object) };
	request.changes.push_back(ldap::mod::remove("isDeleted"));
	request.changes.push_back(ldap::mod::replace("distinguishedName", { new_dn }));
	request.controls.emplace_back(ldap::control(ldap::ad::show_deleted{}));
	return request;
}

auto filter_deleted(const std::vector<deleted_object> &all, std::string_view text)
  -> std::vector<const deleted_object *>
{
	std::vector<const deleted_object *> out;
	for (const auto &o : all) {
		if (text.empty() || text::contains_ci(o.name, text) || text::contains_ci(o.object_class, text)
			|| text::contains_ci(o.last_known_parent, text)) {
			out.push_back(&o);
		}
	}
	std::ranges::stable_sort(out, [](const deleted_object *a, const deleted_object *b) {
		return a->deleted_at.value_or(std::chrono::sys_seconds{}) > b->deleted_at.value_or(std::chrono::sys_seconds{});
	});
	return out;
}

auto find_deletion(const std::deque<live_event> &newest_first, std::string_view dn) -> const live_event *
{
	const auto it = std::ranges::find_if(
	  newest_first, [dn](const live_event &e) { return e.kind == change_kind::deleted && same_dn(e.dn, dn); });
	return it == newest_first.end() ? nullptr : &*it;
}

}// namespace browser
