// The entry's photo in edit mode: thumbnailPhoto (Active Directory) or
// jpegPhoto, picked from a file, cropped, downscaled and re-encoded
// (photo.hpp), or removed, as pending edits like any other value.
#include "app_photo.hpp"
#include "app_edit.hpp"
#include "file_io.hpp"
#include "photo.hpp"

#include <cstdint>
#include <format>
#include <optional>
#include <span>
#include <string>
#include <utility>
#include <vector>

namespace browser {

namespace {

	using detail::to_string;

	constexpr std::uintmax_t max_photo_file = 16U << 20U;

	// Where a photo goes for the entry being edited (an tab, private: deduced);
	// empty when it cannot take one.
	template<class Tab> auto photo_target(const Tab &t) -> std::string
	{
		if (!t.edit) {
			return {};
		}
		const auto &e = *t.edit;
		std::vector<std::string> present;
		for (const auto &a : e.attributes()) {
			if (!a.values.empty()) {
				present.push_back(a.name);
			}
		}
		const auto allowed = e.addable();
		auto attribute = photo_attribute(ad_family(t.server_type), present, allowed);
		return !attribute.empty() && e.editable(attribute) ? attribute : std::string();
	}

	auto image_of(std::string_view bytes) -> slint::Image
	{
		return bytes.empty() ? slint::Image{}
							 : slint::Image::load_from_data(
								 std::span(reinterpret_cast<const std::uint8_t *>(bytes.data()), bytes.size()));
	}

}// namespace

void photo_editor::connect_callbacks()
{
	const auto &b = ui_->global<Browser>();
	b.on_photo_pick(with_active([this](const auto &t) { pick(t); }));
	b.on_photo_chosen(with_active([this](const auto &t) { use(t); }));
	b.on_photo_removed(with_active([this](const auto &t) {
		if (!t->edit) {
			return;
		}
		const auto attribute = photo_target(*t);
		if (!attribute.empty()) {
			t->edit_error = set_photo(*t->edit, attribute, {});
		}
		app_.editor().push_attributes(*t);
		app_.editor().push(*t);
	}));
}

void photo_editor::push(const tab &t)
{
	if (active().get() != &t) {
		return;
	}
	const auto &b = ui_->global<Browser>();
	if (!t.editing || !t.edit) {
		b.set_photo_attribute("");
		b.set_photo_present(false);
		b.set_entry_photo(t.entry_photo);
		b.set_entry_has_photo(t.entry_has_photo);
		return;
	}
	b.set_photo_attribute(slint::SharedString(photo_target(t)));
	// The pending photo: decoded again only when it changed (this runs on each keystroke).
	const auto bytes = photo_value(t.edit->attributes());
	if (bytes != photo_shown_bytes_) {
		photo_shown_bytes_ = bytes;
		photo_shown_ = image_of(bytes);
	}
	b.set_photo_present(!bytes.empty());
	b.set_entry_photo(photo_shown_);
	b.set_entry_has_photo(!bytes.empty() && photo_shown_.size().width > 0);
}

void photo_editor::pick(const std::shared_ptr<tab> &t)
{
	photo_attribute_ = photo_target(*t);
	if (photo_attribute_.empty() || t->selected.empty()) {
		return;
	}
	const auto &b = ui_->global<Browser>();
	const auto limits = limits_for(photo_attribute_);
	app_.editor().dialog_dn() = t->selected;
	b.set_dialog_error("");
	b.set_dialog_busy(false);
	b.set_target_dn(slint::SharedString(t->selected));
	b.set_target_label(slint::SharedString(rdn_label(t->selected)));
	b.set_file_attribute(slint::SharedString(photo_attribute_));
	b.set_file_path("");
	b.set_file_has_preview(false);
	b.set_file_info("");
	b.set_photo_hint(slint::SharedString(
	  platform_jpeg_encoder()
		? std::format("An image file (JPEG, PNG, GIF, BMP…), {} to {} pixels at most and saved as a JPEG of {} KB "
					  "at most.",
			limits.square ? "cropped to a square, resized" : "resized",
			limits.max_side,
			limits.max_bytes / 1024)
		: std::format("A JPEG file of {} KB at most, written as it is.", limits.max_bytes / 1024)));
	b.set_dialog("photo");
}

void photo_editor::use(const std::shared_ptr<tab> &t)
{
	const auto &b = ui_->global<Browser>();
	const auto file = read_file(detail::expand_home(to_string(b.get_file_path())), max_photo_file);
	if (!file) {
		b.set_dialog_error("Cannot read that file (16 MB at most)");
		return;
	}
	if (!t->edit || photo_attribute_.empty()) {
		return;
	}
	// Slint's image loader decodes; photo.hpp crops, resizes and encodes.
	const auto image = image_of(*file);
	const auto pixels = image.size().width > 0 ? image.to_rgba8() : std::nullopt;
	std::optional<std::span<const std::uint8_t>> rgba;
	image_size size{};
	if (pixels) {
		size = { .width = pixels->width(), .height = pixels->height() };
		rgba = std::span(reinterpret_cast<const std::uint8_t *>(pixels->begin()),
		  static_cast<std::size_t>(size.width) * size.height * 4);
	}
	auto photo = prepare_photo(*file, rgba, size, limits_for(photo_attribute_), platform_jpeg_encoder());
	if (!photo) {
		b.set_dialog_error(slint::SharedString(photo.error()));
		return;
	}
	if (auto error = set_photo(*t->edit, photo_attribute_, std::move(*photo)); !error.empty()) {
		b.set_dialog_error(slint::SharedString(error));
		return;
	}
	app_.editor().close_dialog();
	app_.editor().push_attributes(*t);
	app_.editor().push(*t);
}

}// namespace browser
