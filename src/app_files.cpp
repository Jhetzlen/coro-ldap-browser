// "Browse…" beside every path, and the question before a file is replaced.

// After Slint's headers on Windows: the window's handle.
#include "app_files.hpp"
#include "app_edit.hpp"
#include "file_dialog.hpp"

#include <filesystem>

namespace browser {

namespace {

	using detail::expand_home;
	using detail::to_string;

	auto request_for(std::string_view kind, bool csv) -> file_request
	{
		if (kind == "ca") {
			return { .title = "Choose the CA certificates file",
				.filters = { { .name = "Certificates (PEM)", .extensions = { "pem", "crt", "cer" } } } };
		}
		if (kind == "cert") {
			return { .title = "Choose your certificate",
				.filters = { { .name = "Certificates", .extensions = { "pem", "crt", "cer", "pfx", "p12" } } } };
		}
		if (kind == "key") {
			return { .title = "Choose the private key",
				.filters = { { .name = "Private keys (PEM)", .extensions = { "key", "pem" } } } };
		}
		if (kind == "photo") {
			return { .title = "Choose a photo",
				.filters = { { .name = "Images", .extensions = { "jpg", "jpeg", "png", "gif", "bmp", "webp" } } } };
		}
		if (kind == "import") {
			return { .title = "Choose the LDIF file to import",
				.filters = { { .name = "LDIF files", .extensions = { "ldif", "ldf" } } } };
		}
		if (kind == "export" && csv) {
			return { .save = true,
				.title = "Export to",
				.filters = { { .name = "CSV files", .extensions = { "csv" } } } };
		}
		if (kind == "export" || kind == "bulk") {
			return { .save = true,
				.title = "Export to",
				.filters = { { .name = "LDIF files", .extensions = { "ldif" } } } };
		}
		if (kind == "live") {
			return { .save = true,
				.title = "Export to",
				.filters = { { .name = "JSON files", .extensions = { "json" } } } };
		}
		return { .title = "Choose a file" };
	}

}// namespace

void file_paths::connect_callbacks()
{
	ui_->global<Files>().on_browse([this](const slint::SharedString &kind) { browse(to_string(kind)); });
}

auto file_paths::typed_path(const std::string &kind) const -> std::string
{
	const auto &b = ui_->global<Browser>();
	return to_string(kind == "ca"		? b.get_form_ca_file()
					 : kind == "cert"	? b.get_form_cert_file()
					 : kind == "key"	? b.get_form_key_file()
					 : kind == "import" ? b.get_import_path()
					 : kind == "export" ? b.get_export_path()
					 : kind == "live"	? b.get_live_export_path()
					 : kind == "bulk"	? ui_->global<BulkEdit>().get_export_path()
										: b.get_file_path());
}

void file_paths::browse(const std::string &kind)
{
	const auto &b = ui_->global<Browser>();
	auto request = request_for(kind, b.get_export_format() == 1);
	request.start = expand_home(typed_path(kind));
#ifdef _WIN32
	request.owner = reinterpret_cast<std::uintptr_t>(ui_->window().win32_hwnd());
#endif
	// What the path is for: the window does not block this one everywhere, and
	// the user may have gone elsewhere by the time they choose.
	const auto place = [this] {
		const auto &b = ui_->global<Browser>();
		return std::tuple(b.get_page(), b.get_profile_index(), to_string(b.get_dialog()), app_.editor().dialog_dn(), active().get());
	};
	const int serial = ++picker_serial_;
	// Assigned over: one still open is closed first.
	picker_ = std::jthread([this, kind, request = std::move(request), serial, place, before = place()](
							 const std::stop_token &stop) mutable {
		auto chosen = choose_file(request, stop);
		if (stop.stop_requested()) {
			return;
		}
		slint::invoke_from_event_loop(
		  [this, kind, serial, place, before = std::move(before), chosen = std::move(chosen)] {
			  if (serial != picker_serial_ || place() != before) {
				  return;
			  }
			  if (!chosen) {
				  ui_->global<Browser>().set_toast(slint::SharedString(chosen.error()));
			  } else if (*chosen) {
				  path_chosen(kind, **chosen);
			  }
		  });
	});
}

void file_paths::path_chosen(const std::string &kind, const std::string &path)
{
	const auto &b = ui_->global<Browser>();
	const slint::SharedString text(path);
	if (kind == "ca") {
		b.set_form_ca_file(text);
	} else if (kind == "cert") {
		b.set_form_cert_file(text);
	} else if (kind == "key") {
		b.set_form_key_file(text);
	} else if (kind == "import") {
		b.set_import_path(text);
		b.invoke_import_path_changed();
		b.invoke_import_read();// chosen, not half typed: shown at once
	} else if (kind == "export" || kind == "live" || kind == "bulk") {
		if (kind == "export") {
			b.set_export_path(text);
		} else if (kind == "live") {
			b.set_live_export_path(text);
		} else {
			ui_->global<BulkEdit>().set_export_path(text);
		}
		replace_agreed_ = path;// the window asked already
		ui_->global<Files>().set_replace_asked("");
	} else {
		b.set_file_path(text);
		b.invoke_file_path_changed();
	}
}

auto file_paths::may_write(const std::string &typed) -> bool
{
	const auto &f = ui_->global<Files>();
	const std::filesystem::path path(expand_home(typed));
	std::error_code ec;
	if (!std::filesystem::exists(path, ec) || std::filesystem::is_directory(path, ec) || typed == replace_agreed_) {
		return true;
	}
	if (to_string(f.get_replace_asked()) == typed) {
		replace_agreed_ = typed;// the same export may come back here, once all results are read
		return true;
	}
	f.set_replace_asked(slint::SharedString(typed));
	return false;
}

void file_paths::forget_replace()
{
	replace_agreed_.clear();
	ui_->global<Files>().set_replace_asked("");
}

}// namespace browser
