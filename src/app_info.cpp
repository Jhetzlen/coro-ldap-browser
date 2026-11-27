// The schema browser and the server page of a tab.
#include "app_detail.hpp"

#include <format>
#include <utility>

namespace browser {

namespace {

	using detail::assign;
	using detail::to_string;

	constexpr int view_browse = 0;
	constexpr int view_schema = 1;
	constexpr int view_server = 2;
	constexpr int view_compare = 3;
	constexpr int view_reports = 4;

	auto item(const schema_ref &r) -> SchemaItem
	{
		return {
			.kind = static_cast<int>(r.kind), .name = slint::SharedString(r.name), .note = slint::SharedString(r.note)
		};
	}

	auto oid_rows(const std::vector<named_oid> &oids) -> std::vector<InfoRow>
	{
		std::vector<InfoRow> rows;
		for (const auto &o : oids) {
			rows.push_back({ .label = slint::SharedString(o.name.empty() ? std::string("Unknown") : o.name),
			  .mono = true,
			  .value = slint::SharedString(o.oid) });
		}
		return rows;
	}

	auto info_section(std::string title, std::vector<InfoRow> rows, std::string note = {}) -> InfoSection
	{
		return { .note = slint::SharedString(note),
			.rows = std::make_shared<slint::VectorModel<InfoRow>>(std::move(rows)),
			.title = slint::SharedString(title) };
	}

	auto line(std::string_view label, std::string_view value) -> InfoRow
	{
		return { .label = slint::SharedString(label), .mono = false, .value = slint::SharedString(value) };
	}

	auto schema_counts(const schema_catalog *catalog) -> std::shared_ptr<slint::VectorModel<int>>
	{
		std::vector<int> counts(4, 0);
		if (catalog != nullptr) {
			for (std::size_t k = 0; k < counts.size(); ++k) {
				counts[k] = static_cast<int>(catalog->count(static_cast<schema_kind>(k)));
			}
		}
		return std::make_shared<slint::VectorModel<int>>(std::move(counts));
	}

	auto joined(const std::vector<std::string> &values) -> std::string
	{
		std::string out;
		for (const auto &v : values) {
			out += (out.empty() ? "" : ", ") + v;
		}
		return out;
	}

}// namespace

void app::connect_info_callbacks()
{
	const auto &b = ui_->global<Browser>();
	const auto with_active = [this](auto f) {
		return [this, f](auto... args) {
			if (auto t = active()) {
				f(t, args...);
			}
		};
	};
	b.on_view_changed(with_active([this](const auto &t) {
		t->view = std::clamp(ui_->global<Browser>().get_view(), view_browse, view_reports);
		load_view(t);
	}));
	b.on_schema_kind_changed(with_active([this](const auto &t) {
		t->schema_kind = std::clamp(ui_->global<Browser>().get_schema_kind(), 0, 3);
		push_schema_list(*t);
	}));
	b.on_schema_filter_changed(with_active([this](const auto &t) {
		t->schema_filter = to_string(ui_->global<Browser>().get_schema_filter());
		push_schema_list(*t);
	}));
	b.on_schema_open(with_active([this](const auto &t, int kind, const slint::SharedString &name) {
		t->schema_shown = std::pair{ std::clamp(kind, 0, 3), to_string(name) };
		if (t->schema_kind != t->schema_shown->first) {
			t->schema_kind = t->schema_shown->first;
			t->schema_filter.clear();
			ui_->global<Browser>().set_schema_kind(t->schema_kind);
			ui_->global<Browser>().set_schema_filter("");
			push_schema_list(*t);
		}
		push_schema_info(*t);
	}));
}

void app::load_view(const std::shared_ptr<tab> &t, bool force)
{
	if (t->view == view_compare) {
		init_compare(*t);
		if (force && t->compare.done && !t->compare.running) {
			start_compare(t);
		}
	}
	push_view(*t);
	if (t->view == view_schema && (force || (!t->catalog && !t->schema_loading))) {
		t->schema_loading = true;
		t->schema_error.clear();
		push_schema_list(*t);
		run(
		  t,
		  [](std::unique_ptr<session> &s) -> task<ldap::result<std::shared_ptr<const schema_catalog>>> {
			  auto c = co_await s->read_schema();
			  if (!c) {
				  co_return std::unexpected(std::move(c.error()));
			  }
			  co_return std::make_shared<const schema_catalog>(std::move(*c));
		  },
		  [this](const std::shared_ptr<tab> &t, ldap::result<std::shared_ptr<const schema_catalog>> c) {
			  t->schema_loading = false;
			  if (!c) {
				  t->schema_error = explain(c.error()).summary;
			  } else {
				  t->catalog = std::move(*c);
				  set_status(*t,
					std::format("Schema: {} object classes, {} attribute types",
					  t->catalog->count(schema_kind::object_class),
					  t->catalog->count(schema_kind::attribute)));
			  }
			  push_schema_list(*t);
			  push_schema_info(*t);
		  });
	}
	if (t->view == view_server && (force || (!t->server && !t->server_loading))) {
		t->server_loading = true;
		t->server_error.clear();
		push_server(*t);
		run(
		  t,
		  [](std::unique_ptr<session> &s) { return s->read_server_info(); },
		  [this](const std::shared_ptr<tab> &t, ldap::result<server_info> info) {
			  t->server_loading = false;
			  if (!info) {
				  t->server_error = explain(info.error()).summary;
			  } else {
				  t->server = std::move(*info);
			  }
			  push_server(*t);
		  });
	}
}

void app::push_view(const tab &t)
{
	if (active().get() != &t) {
		return;
	}
	const auto &b = ui_->global<Browser>();
	b.set_view(t.view);
	b.set_schema_kind(t.schema_kind);
	b.set_schema_filter(slint::SharedString(t.schema_filter));
	b.set_schema_items(t.schema_model);
	b.set_schema_counts(schema_counts(t.catalog.get()));
	b.set_schema_loading(t.schema_loading);
	b.set_schema_error(slint::SharedString(t.schema_error));
	push_schema_info(t);
	push_server(t);
	push_compare(t);
}

void app::push_schema_list(tab &t)
{
	std::vector<SchemaItem> rows;
	if (t.catalog) {
		for (const auto &r : t.catalog->list(static_cast<schema_kind>(t.schema_kind), t.schema_filter)) {
			rows.push_back(item(r));
		}
	}
	detail::patch(*t.schema_model, std::move(rows));
	if (active().get() != &t) {
		return;
	}
	const auto &b = ui_->global<Browser>();
	b.set_schema_counts(schema_counts(t.catalog.get()));
	b.set_schema_loading(t.schema_loading);
	b.set_schema_error(slint::SharedString(t.schema_error));
}

void app::push_schema_info(const tab &t)
{
	if (active().get() != &t) {
		return;
	}
	const auto &b = ui_->global<Browser>();
	const auto d = t.catalog && t.schema_shown
					 ? t.catalog->details(static_cast<schema_kind>(t.schema_shown->first), t.schema_shown->second)
					 : std::nullopt;
	b.set_schema_has_info(d.has_value());
	if (!d) {
		return;
	}
	std::vector<SchemaField> fields;
	for (const auto &f : d->fields) {
		std::vector<SchemaItem> links;
		for (const auto &l : f.links) {
			links.push_back(item(l));
		}
		fields.push_back({ .label = slint::SharedString(f.label),
		  .links = std::make_shared<slint::VectorModel<SchemaItem>>(std::move(links)),
		  .text = slint::SharedString(f.text) });
	}
	b.set_schema_info({
	  .definition = slint::SharedString(d->definition),
	  .desc = slint::SharedString(d->desc),
	  .fields = std::make_shared<slint::VectorModel<SchemaField>>(std::move(fields)),
	  .kind = slint::SharedString(d->kind),
	  .name = slint::SharedString(d->name),
	  .obsolete = d->obsolete,
	  .oid = slint::SharedString(d->oid),
	});
}

void app::push_server(const tab &t)
{
	if (active().get() != &t) {
		return;
	}
	const auto &b = ui_->global<Browser>();
	b.set_server_loading(t.server_loading);
	b.set_server_error(slint::SharedString(t.server_error));
	std::vector<InfoSection> sections;
	if (t.server) {
		const auto &s = *t.server;
		std::vector<InfoRow> about;
		about.push_back(line("Server", server_url(t.params)));
		about.push_back(line("Vendor", s.vendor.empty() ? std::string("Not published") : s.vendor));
		if (!s.version.empty()) {
			about.push_back(line("Version", s.version));
		}
		about.push_back(line("LDAP versions", joined(s.ldap_versions)));
		for (const auto &c : s.naming_contexts) {
			about.push_back(line("Naming context", c));
		}
		if (!s.subschema.empty()) {
			about.push_back(line("Schema", s.subschema));
		}
		about.push_back(
		  line("SASL mechanisms", s.sasl_mechanisms.empty() ? std::string("None") : joined(s.sasl_mechanisms)));
		sections.push_back(info_section("Server", std::move(about)));
		sections.push_back(info_section("Controls", oid_rows(s.controls)));
		sections.push_back(info_section("Extended operations", oid_rows(s.extensions)));
		sections.push_back(info_section("Features", oid_rows(s.features)));
		if (!s.capabilities.empty()) {
			sections.push_back(info_section("Capabilities", oid_rows(s.capabilities)));
		}
		std::vector<InfoRow> monitor;
		for (const auto &m : s.monitor) {
			monitor.push_back(line(m.name, m.value));
		}
		sections.push_back(info_section("Monitor", std::move(monitor), s.monitor_note));
		std::vector<InfoRow> other;
		for (const auto &[name, value] : s.other) {
			other.push_back(line(name, value));
		}
		if (!other.empty()) {
			sections.push_back(info_section("Other root DSE attributes", std::move(other)));
		}
	}
	b.set_server_sections(std::make_shared<slint::VectorModel<InfoSection>>(std::move(sections)));
}

}// namespace browser
