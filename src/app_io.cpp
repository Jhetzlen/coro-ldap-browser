// LDIF and CSV export, LDIF import with a preview, a dry run and per-record results.
#include "app_io.hpp"
#include "app_edit.hpp"
#include "app_files.hpp"
#include "app_table.hpp"
#include "file_io.hpp"

#include <expected>
#include <filesystem>
#include <format>
#include <functional>
#include <set>
#include <span>

namespace browser {

namespace {

	using detail::expand_home;
	using detail::to_string;

	constexpr std::uintmax_t max_import_size = 64U << 20U;

	// A file name from an RDN's value, UTF-8 kept.
	auto file_stem(std::string_view dn) -> std::string
	{
		std::string label = rdn_label(dn);
		if (const auto eq = label.find('='); eq != std::string::npos) {
			label.erase(0, eq + 1);
		}
		for (char &c : label) {
			if (c == '/' || c == '\\' || c == ':' || c == '*' || c == '?' || c == '"' || c == '<' || c == '>'
				|| c == '|') {
				c = '_';
			}
		}
		return label.empty() ? std::string("export") : label;
	}

	auto with_extension(std::string path, std::string_view extension) -> std::string
	{
		for (const std::string_view old : { ".ldif", ".csv" }) {
			if (path.ends_with(old)) {
				path.resize(path.size() - old.size());
				return path + std::string(extension);
			}
		}
		return path;
	}

	auto row_of(const ldif_record &r) -> ImportRow
	{
		return {
			.dn = slint::SharedString(r.dn),
			.kind = static_cast<int>(r.change),
			.label = slint::SharedString(change_label(r.change)),
			.message = {},
			.status = 0,
			.summary = slint::SharedString(record_summary(r)),
		};
	}

	struct read_result
	{
		ldif_document document{};
		std::vector<std::string> files{};// read for "attribute:< file://…" values
	};

	struct import_outcome
	{
		std::size_t done = 0;
		std::size_t failed = 0;
		bool stopped = false;
		bool cancelled = false;// Cancel: the records left not tried
		std::vector<std::string> touched{};// DNs whose parents' children changed
	};

	struct import_job
	{
		std::vector<ldif_record> records{};
		bool dry = false;
		bool stop_on_error = false;
		std::stop_token stop{};
	};

	// The record tried at `index`, why it failed (empty if it did not) and how many are done.
	using import_progress = std::function<void(std::size_t index, const std::string &problem, std::size_t done)>;

	void note_touched(std::vector<std::string> &touched, const ldif_record &r)
	{
		touched.push_back(r.dn);
		if (r.change == ldif_change::modrdn) {
			// The new DN: under the new superior, else the same parent.
			const std::string parent = r.new_superior.empty() ? parent_text(r.dn) : r.new_superior;
			touched.push_back(parent.empty() ? r.new_rdn : std::format("{},{}", r.new_rdn, parent));
		}
		if (auto restored = undeleted_dn(r); !restored.empty()) {
			touched.push_back(std::move(restored));
		}
	}

	// `job` and `progress` outlive the task.
	auto import_all(session &s, const import_job &job, const import_progress &progress) -> task<import_outcome>
	{
		import_outcome out;
		dry_run state;
		const auto batch = s.together("LDIF import");
		if (job.dry) {
			co_await s.prefetch(job.records, state);// every DN asked about, in one batched pass
		}
		for (std::size_t i = 0; i < job.records.size(); ++i) {
			// Between records only: one sent is let finish.
			if (job.stop.stop_requested()) {
				out.cancelled = true;
				break;
			}
			const auto &r = job.records[i];
			std::string problem;
			if (job.dry) {
				problem = co_await s.check(r, state);
			} else if (auto done = co_await s.apply(r); !done) {
				problem = done.error().code == ldap::errc::assertion_failed
							? std::string(assertion_does_not_hold)
							: explain(done.error()).summary;
			}
			++out.done;
			if (problem.empty()) {
				note_touched(out.touched, r);
			} else {
				++out.failed;
			}
			progress(i, problem, out.done);
			if (!problem.empty() && job.stop_on_error) {
				out.stopped = i + 1 < job.records.size();
				break;
			}
		}
		co_return out;
	}

	auto import_summary(const import_outcome &out, bool dry, std::size_t total) -> std::string
	{
		const std::size_t ok = out.done - out.failed;
		std::string result = dry ? std::format("Dry run: {} of {} records would go through", ok, total)
								 : std::format("Applied {} of {} records", ok, total);
		if (out.failed > 0) {
			result += std::format(", {} failed", out.failed);
		}
		if (out.stopped) {
			result += std::format("; stopped at the first error, {} not tried", total - out.done);
		}
		if (out.cancelled) {
			result += std::format("; cancelled, {} not tried", total - out.done);
		}
		return result;
	}

	void set_outcome(slint::VectorModel<ImportRow> &model, std::size_t i, int status, const std::string &message)
	{
		auto row = *model.row_data(i);
		row.status = status;
		row.message = slint::SharedString(message);
		model.set_row_data(i, row);
	}

}// namespace

void ldif_dialogs::connect_callbacks()
{
	const auto &b = ui_->global<Browser>();
	b.set_import_records(import_model_);
	b.on_export_format_changed([this] {
		const auto &b = ui_->global<Browser>();
		b.set_export_path(slint::SharedString(
		  with_extension(to_string(b.get_export_path()), b.get_export_format() == 1 ? ".csv" : ".ldif")));
	});
	b.on_run_export(with_active([this](const auto &t) { run_export(t); }));
	b.on_import_path_changed([this] {
		// What was read came from another file: never applied under this one's name.
		forget_import();
		const auto &b = ui_->global<Browser>();
		b.set_import_state(0);
		b.set_import_deletes(0);
		b.set_import_deletes_below(false);
		b.set_import_problems("");
		b.set_import_result("");
		b.set_dialog_busy(false);
		b.set_dialog_error("");
	});
	b.on_import_read(with_active([this](const auto &t) { read_import(t); }));
	b.on_import_run(with_active([this](const auto &t, bool dry) { run_import(t, dry); }));
}

void ldif_dialogs::prepare_export(const tab &t, const std::string &dn, bool subtree)
{
	const auto &b = ui_->global<Browser>();
	app_.files().forget_replace();
	b.set_export_scope(dn.empty() ? 2 : subtree ? 1 : 0);
	b.set_export_format(0);
	b.set_export_results(static_cast<int>(t.result_model->row_count()));
	b.set_export_more(t.results.next.has_value());
	b.set_export_all(true);
	b.set_export_path(slint::SharedString(std::format("~/{}.ldif", file_stem(dn))));
}

// The pages not loaded yet, one after the other, then the export itself.
void ldif_dialogs::export_rest(const std::shared_ptr<tab> &t)
{
	const auto &b = ui_->global<Browser>();
	b.set_dialog_busy(true);
	b.set_dialog_stopping(false);
	b.set_dialog_error("");
	const auto [stop, op] = app_.start_operation();
	load_rest(t, stop, op);
}

void ldif_dialogs::load_rest(const std::shared_ptr<tab> &t, const std::stop_token &stop, int op)
{
	t->results.when_loaded = [this, stop, op, ticket = app_.editor().dialog_ticket()](
							   const std::shared_ptr<tab> &t, const std::string &error) {
		if (op != app_.operation() || !app_.editor().still_open(ticket)) {
			return;
		}
		const auto &b = ui_->global<Browser>();
		b.set_export_results(static_cast<int>(t->result_model->row_count()));
		b.set_export_more(t->results.next.has_value());
		if (!error.empty() || stop.stop_requested()) {
			b.set_dialog_busy(false);
			b.set_dialog_stopping(false);
			b.set_dialog_error(slint::SharedString(
			  error.empty() ? std::string("Export cancelled: nothing was written") : "Nothing was written: " + error));
			return;
		}
		if (t->results.next) {
			load_rest(t, stop, op);
			return;
		}
		b.set_dialog_busy(false);
		run_export(t);
	};
	app_.more_results(t);
}

void ldif_dialogs::run_export(const std::shared_ptr<tab> &t)
{
	const auto &b = ui_->global<Browser>();
	const int scope = std::clamp(b.get_export_scope(), 0, 2);
	const bool csv = b.get_export_format() == 1;
	const std::string path = expand_home(to_string(b.get_export_path()));
	if (path.empty()) {
		b.set_dialog_error("Choose the file to write");
		return;
	}
	if (!app_.files().may_write(to_string(b.get_export_path()))) {
		return;
	}
	if (scope == 0 && t->deleted && same_dn(app_.editor().dialog_dn(), t->deleted->dn)) {
		if (!t->deleted->copy) {
			b.set_dialog_error("The live feed kept no copy of this deleted entry");
			return;
		}
		const std::vector<ldap::entry> copy{ to_entry(*t->deleted->copy) };
		const std::span<const ldap::entry> entries(copy);
		if (!write_file(path, csv ? to_csv(entries) : to_ldif(entries))) {
			b.set_dialog_error(slint::SharedString(std::format("Could not write {}", path)));
			return;
		}
		app_.editor().close_dialog();
		set_status(*t, std::format("Exported the deleted entry's copy to {}", path));
		return;
	}
	if (scope == 2 && t->results.next && b.get_export_all()) {
		export_rest(t);
		return;
	}
	if (scope == 2 && app_.results().export_shown(*t, path, csv)) {
		return;// the table's columns, in its order
	}
	std::vector<std::string> dns;
	if (scope == 2) {
		for (std::size_t i = 0; i < t->result_model->row_count(); ++i) {
			dns.push_back(to_string(t->result_model->row_data(i)->dn));
		}
		if (dns.empty()) {
			b.set_dialog_error("There are no search results to export");
			return;
		}
	} else {
		if (app_.editor().dialog_dn().empty()) {
			b.set_dialog_error("Select an entry first, or export the search results");
			return;
		}
		dns.push_back(app_.editor().dialog_dn());
	}
	b.set_dialog_busy(true);
	b.set_dialog_stopping(false);
	b.set_dialog_error("");
	const auto operation = app_.start_operation();
	const int op = operation.second;
	const std::stop_token stop = operation.first;
	run(
	  t,
	  [scope, csv, path, dns = std::move(dns), stop](
		std::unique_ptr<session> &s) -> task<std::expected<std::size_t, std::string>> {
		  // Reads only: Cancel abandons them.
		  auto found = co_await ldap::with_stop(
			stop, scope == 1 ? s->entries(dns.front(), ldap::search_scope::whole_subtree) : s->entries(dns));
		  if (stop.stop_requested()) {
			  co_return std::unexpected(std::string("Export cancelled: nothing was written"));
		  }
		  if (!found) {
			  co_return std::unexpected(explain(found.error()).summary);
		  }
		  const std::span<const ldap::entry> entries(*found);
		  if (!write_file(path, csv ? to_csv(entries) : to_ldif(entries))) {
			  co_return std::unexpected(std::format("Could not write {}", path));
		  }
		  co_return found->size();
	  },
	  [this, path, op, ticket = app_.editor().dialog_ticket()](
		const std::shared_ptr<tab> &t, std::expected<std::size_t, std::string> written) {
		  const auto &b = ui_->global<Browser>();
		  if (op != app_.operation() || !app_.editor().still_open(ticket)) {
			  set_status(*t, written ? std::format("Exported {} to {}", *written, path) : written.error(), !written);
			  return;
		  }
		  b.set_dialog_busy(false);
		  b.set_dialog_stopping(false);
		  if (!written) {
			  b.set_dialog_error(slint::SharedString(written.error()));
			  return;
		  }
		  app_.editor().close_dialog();
		  const std::string what = *written == 1 ? std::string("1 entry") : std::format("{} entries", *written);
		  b.set_toast(slint::SharedString(std::format("Exported {}", what)));
		  set_status(*t, std::format("Exported {} to {}", what, path));
	  },
	  { .read = true });
}

void ldif_dialogs::forget_import()
{
	++import_generation_;
	import_records_.clear();
	detail::assign(*import_model_, {});
}

void ldif_dialogs::read_import(const std::shared_ptr<tab> &t)
{
	const auto &b = ui_->global<Browser>();
	const std::string path = expand_home(to_string(b.get_import_path()));
	if (path.empty()) {
		b.set_dialog_error("Choose an LDIF file");
		return;
	}
	const int generation = ++import_generation_;
	import_records_.clear();
	detail::assign(*import_model_, {});
	b.set_import_state(0);
	b.set_import_problems("");
	b.set_import_result("");
	b.set_dialog_error("");
	b.set_dialog_busy(true);
	run(
	  t,
	  [path](std::unique_ptr<session> &) -> std::expected<read_result, std::string> {
		  auto text = read_file(path, max_import_size);
		  if (!text) {
			  return std::unexpected(std::format("Cannot read {} (64 MB at most)", path));
		  }
		  read_result r;
		  r.document = parse_ldif(*text, [&r](std::string_view url) -> std::optional<std::string> {
			  const auto file = file_url_path(url);
			  if (!file) {
				  return std::nullopt;
			  }
			  r.files.push_back(*file);
			  return read_file(*file, max_import_size);
		  });
		  return r;
	  },
	  [this, generation, ticket = app_.editor().dialog_ticket()](
		const std::shared_ptr<tab> &, std::expected<read_result, std::string> read) {
		  const auto &b = ui_->global<Browser>();
		  if (generation != import_generation_ || !app_.editor().still_open(ticket)) {
			  return;
		  }
		  b.set_dialog_busy(false);
		  if (!read) {
			  b.set_dialog_error(slint::SharedString(read.error()));
			  return;
		  }
		  auto *doc = &read->document;
		  std::string problems;
		  if (!read->files.empty()) {
			  // An LDIF file from someone else could send them any file of this user's.
			  problems = "Importing this sends the contents of files on this computer: " + text::joined(read->files, ", ");
		  }
		  if (!doc->problems.empty()) {
			  problems += problems.empty() ? "Left out:" : "\nLeft out:";
		  }
		  for (const auto &p : doc->problems) {
			  problems += std::format("\nLine {}: {}", p.line, p.message);
		  }
		  b.set_import_problems(slint::SharedString(problems));
		  std::vector<ImportRow> rows;
		  for (const auto &r : doc->records) {
			  rows.push_back(row_of(r));
		  }
		  detail::assign(*import_model_, std::move(rows));
		  import_records_ = std::move(doc->records);
		  b.set_import_deletes_below(std::ranges::any_of(import_records_, [](const auto &r) { return r.change == ldif_change::remove && deletes_tree(r.controls); }));
		  b.set_import_deletes(static_cast<int>(std::ranges::count_if(import_records_, [](const auto &r) { return r.change == ldif_change::remove; })));
		  b.set_import_state(import_records_.empty() ? 0 : 1);
		  if (import_records_.empty()) {
			  b.set_dialog_error("No record to import in this file");
		  }
	  },
	  { .read = true });
}

void ldif_dialogs::run_import(const std::shared_ptr<tab> &t, bool dry)
{
	const auto &b = ui_->global<Browser>();
	if (import_records_.empty() || b.get_import_state() == 2) {
		return;
	}
	const int generation = ++import_generation_;
	const bool stop_on_error = b.get_import_stop_on_error();
	for (std::size_t i = 0; i < import_model_->row_count(); ++i) {
		set_outcome(*import_model_, i, 0, "");
	}
	b.set_import_state(2);
	b.set_import_dry(dry);
	b.set_import_done(0);
	b.set_import_result("");
	b.set_dialog_error("");
	b.set_dialog_stopping(false);
	const auto operation = app_.start_operation();
	const int op = operation.second;
	import_job job{ .records = import_records_, .dry = dry, .stop_on_error = stop_on_error, .stop = operation.first };
	import_progress progress = [this, generation](std::size_t i, const std::string &problem, std::size_t done) {
		slint::invoke_from_event_loop([this, generation, i, problem, done] {
			if (generation != import_generation_ || i >= import_model_->row_count()) {
				return;
			}
			set_outcome(*import_model_, i, problem.empty() ? 1 : 2, problem);
			ui_->global<Browser>().set_import_done(static_cast<int>(done));
		});
	};
	run(
	  t,
	  [job = std::move(job), progress = std::move(progress)](
		std::unique_ptr<session> &s) { return import_all(*s, job, progress); },
	  [this, generation, dry, op, total = import_records_.size()](
		const std::shared_ptr<tab> &t, const import_outcome &out) {
		  if (generation != import_generation_) {
			  return;
		  }
		  const auto &b = ui_->global<Browser>();
		  b.set_import_state(3);
		  if (op == app_.operation()) {
			  b.set_dialog_stopping(false);
		  }
		  const std::string result = import_summary(out, dry, total);
		  b.set_import_result(slint::SharedString(result));
		  if (!dry) {
			  set_status(*t, result);
			  refresh_after(t, out.touched);
		  }
	  },
	  { .read = dry });// a dry run only reads
}

void ldif_dialogs::refresh_after(const std::shared_ptr<tab> &t, const std::vector<std::string> &dns)
{
	std::set<std::string> parents;
	bool shown = false;
	for (const auto &dn : dns) {
		parents.insert(parent_text(dn));
		shown |= same_dn(dn, t->selected);
	}
	// Listings run together now: a node below another one reloaded would
	// land first and be cleared by its ancestor's, which lists it anew anyway.
	std::vector<std::string> reloaded;
	for (const auto &p : parents) {
		if (t->tree.loaded(p)) {
			reloaded.push_back(dn_key(p));
		}
	}
	const auto below_another = [&reloaded](const std::string &key) {
		return std::ranges::any_of(
		  reloaded, [&key](const std::string &a) { return !a.empty() && key.ends_with("," + a); });
	};
	for (const auto &p : parents) {
		if (t->tree.loaded(p) && !below_another(dn_key(p)) && t->tree.reload(p)) {
			app_.load_children(t, p);
		}
	}
	if (shown) {
		select(t, t->selected);
	}
}

}// namespace browser
