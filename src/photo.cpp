#include "photo.hpp"
#include "model.hpp"
#include "text.hpp"

#include <algorithm>
#include <array>
#include <format>
#include <utility>

namespace browser {

namespace {

	using text::iequals;

	auto has(std::span<const std::string> names, std::string_view name) -> bool
	{
		return std::ranges::any_of(names, [name](const std::string &n) { return iequals(n, name); });
	}

	auto first_value(const std::vector<edit_attribute> &attributes, std::string_view name) -> std::string_view
	{
		for (const auto &a : attributes) {
			if (iequals(a.name, name)) {
				for (const auto &v : a.values) {
					if (!v.empty()) {
						return v;
					}
				}
			}
		}
		return {};
	}

	auto attribute_of(const std::vector<edit_attribute> &attributes, std::string_view name) -> const edit_attribute *
	{
		const auto it =
		  std::ranges::find_if(attributes, [name](const edit_attribute &a) { return iequals(a.name, name); });
		return it == attributes.end() ? nullptr : &*it;
	}

	constexpr std::uint32_t min_side = 16;

}// namespace

auto photo_value(const ldap::entry &user) -> std::string_view
{
	for (const auto name : { thumbnail_photo, jpeg_photo }) {
		if (const auto *values = user.find(name); values != nullptr && !values->empty()) {
			const std::string_view v = values->front();
			if (!v.empty()) {
				return v;
			}
		}
	}
	return {};
}

auto photo_value(const std::vector<edit_attribute> &attributes) -> std::string_view
{
	const auto thumbnail = first_value(attributes, thumbnail_photo);
	return thumbnail.empty() ? first_value(attributes, jpeg_photo) : thumbnail;
}

auto photo_attribute(bool active_directory, std::span<const std::string> present, std::span<const std::string> allowed)
  -> std::string
{
	for (const auto name : { thumbnail_photo, jpeg_photo }) {
		if (has(present, name)) {
			return std::string(name);
		}
	}
	const auto order =
	  active_directory ? std::array{ thumbnail_photo, jpeg_photo } : std::array{ jpeg_photo, thumbnail_photo };
	for (const auto name : order) {
		if (allowed.empty() || has(allowed, name)) {
			return std::string(name);
		}
	}
	return {};
}

auto limits_for(std::string_view attribute) -> photo_limits
{
	if (iequals(attribute, thumbnail_photo)) {
		return { .max_side = 96, .max_bytes = std::size_t{ 100 } * 1024, .square = true };
	}
	return { .max_side = 256, .max_bytes = std::size_t{ 100 } * 1024, .square = false };
}

auto fit_within(image_size size, std::uint32_t max_side) -> image_size
{
	const auto longer = std::max(size.width, size.height);
	if (longer <= max_side || longer == 0) {
		return size;
	}
	const auto scale = [&](std::uint32_t side) {
		const auto scaled = (static_cast<std::uint64_t>(side) * max_side + longer / 2) / longer;
		return static_cast<std::uint32_t>(std::max<std::uint64_t>(scaled, 1));
	};
	return { .width = scale(size.width), .height = scale(size.height) };
}

auto flatten(std::span<const std::uint8_t> rgba, std::uint32_t width, std::uint32_t height) -> rgb_image
{
	rgb_image out{ .width = width, .height = height, .pixels = {} };
	const std::size_t count = static_cast<std::size_t>(width) * height;
	if (rgba.size() < count * 4) {
		return {};
	}
	out.pixels.resize(count * 3);
	for (std::size_t i = 0; i < count; ++i) {
		const unsigned alpha = rgba[i * 4 + 3];
		for (std::size_t c = 0; c < 3; ++c) {
			// Over white: c * a + 255 * (1 - a), rounded.
			const unsigned v = rgba[i * 4 + c] * alpha + 255U * (255U - alpha);
			out.pixels[i * 3 + c] = static_cast<std::uint8_t>((v + 127U) / 255U);
		}
	}
	return out;
}

auto crop_square(const rgb_image &image) -> rgb_image
{
	const auto side = std::min(image.width, image.height);
	if (side == image.width && side == image.height) {
		return image;
	}
	const auto x0 = (image.width - side) / 2;
	const auto y0 = (image.height - side) / 2;
	rgb_image out{ .width = side, .height = side, .pixels = {} };
	out.pixels.reserve(static_cast<std::size_t>(side) * side * 3);
	for (std::uint32_t y = 0; y < side; ++y) {
		const auto row = (static_cast<std::size_t>(y0 + y) * image.width + x0) * 3;
		out.pixels.insert(out.pixels.end(),
		  image.pixels.begin() + static_cast<std::ptrdiff_t>(row),
		  image.pixels.begin() + static_cast<std::ptrdiff_t>(row + static_cast<std::size_t>(side) * 3));
	}
	return out;
}

auto downscale(const rgb_image &image, image_size size) -> rgb_image
{
	if (size.width == 0 || size.height == 0 || image.width == 0 || image.height == 0) {
		return {};
	}
	rgb_image out{ .width = size.width, .height = size.height, .pixels = {} };
	out.pixels.resize(static_cast<std::size_t>(size.width) * size.height * 3);
	// The source span of target index i on an axis of `from` pixels shrunk to `to`.
	const auto span_of = [](std::uint32_t i, std::uint32_t from, std::uint32_t to) {
		const auto begin = static_cast<std::uint32_t>(static_cast<std::uint64_t>(i) * from / to);
		const auto end = static_cast<std::uint32_t>(static_cast<std::uint64_t>(i + 1) * from / to);
		return std::pair{ begin, std::max(end, begin + 1) };
	};
	for (std::uint32_t y = 0; y < size.height; ++y) {
		const auto [y0, y1] = span_of(y, image.height, size.height);
		for (std::uint32_t x = 0; x < size.width; ++x) {
			const auto [x0, x1] = span_of(x, image.width, size.width);
			std::array<std::uint64_t, 3> sum{};
			for (auto sy = y0; sy < y1; ++sy) {
				for (auto sx = x0; sx < x1; ++sx) {
					const auto p = (static_cast<std::size_t>(sy) * image.width + sx) * 3;
					for (std::size_t c = 0; c < 3; ++c) {
						sum[c] += image.pixels[p + c];
					}
				}
			}
			const std::uint64_t n = static_cast<std::uint64_t>(y1 - y0) * (x1 - x0);
			const auto q = (static_cast<std::size_t>(y) * size.width + x) * 3;
			for (std::size_t c = 0; c < 3; ++c) {
				out.pixels[q + c] = static_cast<std::uint8_t>((sum[c] + n / 2) / n);
			}
		}
	}
	return out;
}

auto encode_within(const rgb_image &image, std::size_t max_bytes, const jpeg_encoder &encode)
  -> std::expected<std::string, std::string>
{
	constexpr std::array qualities{ 90, 80, 70, 60, 50, 40, 30 };
	rgb_image current = image;
	while (true) {
		for (const int quality : qualities) {
			auto bytes = encode(current, quality);
			if (!bytes) {
				return std::unexpected(std::string("This image could not be encoded as a JPEG"));
			}
			if (bytes->size() <= max_bytes) {
				return std::move(*bytes);
			}
		}
		const image_size smaller{ .width = current.width * 3 / 4, .height = current.height * 3 / 4 };
		if (std::max(smaller.width, smaller.height) < min_side || smaller.width == 0 || smaller.height == 0) {
			return std::unexpected(std::format("This image does not fit in {} KB", max_bytes / 1024));
		}
		current = downscale(current, smaller);
	}
}

auto prepare_photo(std::string_view file,
  std::optional<std::span<const std::uint8_t>> rgba,
  image_size size,
  const photo_limits &limits,
  const jpeg_encoder &encode) -> std::expected<std::string, std::string>
{
	if (!encode) {
		if (sniff_media_type(file) == "image/jpeg" && file.size() <= limits.max_bytes) {
			return std::string(file);
		}
		return std::unexpected(std::format(
		  "Resizing a photo is not available on this system: pick a JPEG of {} KB at most", limits.max_bytes / 1024));
	}
	if (!rgba || size.width == 0 || size.height == 0) {
		return std::unexpected(std::string("Not an image this app can read (JPEG, PNG, GIF, BMP…)"));
	}
	auto image = flatten(*rgba, size.width, size.height);
	if (image.pixels.empty()) {
		return std::unexpected(std::string("Not an image this app can read (JPEG, PNG, GIF, BMP…)"));
	}
	if (limits.square) {
		image = crop_square(image);
	}
	const auto target = fit_within({ .width = image.width, .height = image.height }, limits.max_side);
	if (target.width != image.width || target.height != image.height) {
		image = downscale(image, target);
	}
	return encode_within(image, limits.max_bytes, encode);
}

auto set_photo(entry_edit &edit, std::string_view attribute, std::string bytes) -> std::string
{
	if (bytes.empty()) {
		while (const auto *a = attribute_of(edit.attributes(), attribute)) {
			if (auto error = edit.remove_value(a->name, 0); !error.empty()) {
				return error;
			}
		}
		return {};
	}
	if (const auto *a = attribute_of(edit.attributes(), attribute); a != nullptr && !a->values.empty()) {
		return edit.set_value(a->name, 0, std::move(bytes));
	}
	return edit.add_value(attribute, std::move(bytes));
}

}// namespace browser
