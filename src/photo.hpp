// Entry photos: Active Directory's thumbnailPhoto, inetOrgPerson's jpegPhoto.
// Which attribute shows and takes the photo, and a picked image turned into a
// JPEG small enough for it (cropped, downscaled, re-encoded). Decoding is the
// caller's (Slint's image loader); encoding is the platform's (photo_codec.cpp).
#pragma once

#include "edit.hpp"

#include "jhetz/ldap/entry.hpp"

#include <cstddef>
#include <cstdint>
#include <expected>
#include <functional>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace browser {

inline constexpr std::string_view thumbnail_photo = "thumbnailPhoto";
inline constexpr std::string_view jpeg_photo = "jpegPhoto";

// The photo shown for an entry: thumbnailPhoto first (AD's small picture),
// else jpegPhoto; empty when it has neither.
[[nodiscard]] auto photo_value(const ldap::entry &user) -> std::string_view;
[[nodiscard]] auto photo_value(const std::vector<edit_attribute> &attributes) -> std::string_view;

// The attribute a new photo goes to: the one the entry already has (thumbnailPhoto
// first), else thumbnailPhoto on Active Directory and jpegPhoto elsewhere, else
// the other one. `present` are the attributes the entry has, `allowed` what it
// may add (empty: unknown, anything goes). Empty when neither is possible.
[[nodiscard]] auto photo_attribute(bool active_directory,
  std::span<const std::string> present,
  std::span<const std::string> allowed) -> std::string;

struct photo_limits
{
	std::uint32_t max_side = 96;// pixels, the longer side
	std::size_t max_bytes = std::size_t{ 100 } * 1024;
	bool square = true;// center-cropped first
};

// thumbnailPhoto: 96x96, 100 KB (AD's rangeUpper is 102400 bytes). jpegPhoto:
// up to 256 pixels on the longer side, the picture's own shape, 100 KB.
[[nodiscard]] auto limits_for(std::string_view attribute) -> photo_limits;

struct image_size
{
	std::uint32_t width = 0;
	std::uint32_t height = 0;

	friend auto operator==(const image_size &, const image_size &) -> bool = default;
};

// `size` shrunk to fit `max_side` on its longer side, its shape kept (each side
// at least 1); never enlarged.
[[nodiscard]] auto fit_within(image_size size, std::uint32_t max_side) -> image_size;

// 8-bit RGB pixels, row after row, no padding.
struct rgb_image
{
	std::uint32_t width = 0;
	std::uint32_t height = 0;
	std::vector<std::uint8_t> pixels{};
};

// Decoded RGBA pixels (straight alpha) composited over white: JPEG has no alpha.
[[nodiscard]] auto flatten(std::span<const std::uint8_t> rgba, std::uint32_t width, std::uint32_t height) -> rgb_image;
// The largest centered square.
[[nodiscard]] auto crop_square(const rgb_image &image) -> rgb_image;
// Shrunk to `size` by averaging each target pixel's source area (box filter).
[[nodiscard]] auto downscale(const rgb_image &image, image_size size) -> rgb_image;

// A JPEG of `image` at `quality` (1-100); none when it could not be encoded.
using jpeg_encoder = std::function<std::optional<std::string>(const rgb_image &image, int quality)>;

// The image encoded within `max_bytes`: quality lowered step by step, then the
// image shrunk by a quarter and tried again. An error sentence when nothing fits.
[[nodiscard]] auto encode_within(const rgb_image &image, std::size_t max_bytes, const jpeg_encoder &encode)
  -> std::expected<std::string, std::string>;

// The value to write for a picked image file: its decoded pixels (RGBA, none when
// it could not be decoded) cropped, downscaled and re-encoded within `limits`.
// Without an encoder (`encode` empty) a JPEG file already within the size budget
// is taken as is; anything else is an error sentence.
[[nodiscard]] auto prepare_photo(std::string_view file,
  std::optional<std::span<const std::uint8_t>> rgba,
  image_size size,
  const photo_limits &limits,
  const jpeg_encoder &encode) -> std::expected<std::string, std::string>;

// The photo set (`bytes`), or removed (empty `bytes`), as pending edits: the
// attribute's first value replaced, else added; removing drops every value.
// An error sentence, empty on success.
[[nodiscard]] auto set_photo(entry_edit &edit, std::string_view attribute, std::string bytes) -> std::string;

// The platform's JPEG encoder: Windows Imaging Component on Windows; elsewhere
// none (empty), and prepare_photo() takes JPEG files within the budget as they are.
[[nodiscard]] auto platform_jpeg_encoder() -> jpeg_encoder;

}// namespace browser
