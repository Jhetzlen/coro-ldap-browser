#include "photo.hpp"

#include <catch2/catch_test_macros.hpp>

#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <vector>

using namespace browser;

namespace {

const std::vector<std::pmr::string> attribute_types{
	"( 2.5.4.0 NAME 'objectClass' EQUALITY objectIdentifierMatch SYNTAX 1.3.6.1.4.1.1466.115.121.1.38 )",
	"( 2.5.4.3 NAME 'cn' SYNTAX 1.3.6.1.4.1.1466.115.121.1.15 )",
	"( 2.5.4.4 NAME 'sn' SYNTAX 1.3.6.1.4.1.1466.115.121.1.15 )",
	"( 0.9.2342.19200300.100.1.60 NAME 'jpegPhoto' SYNTAX 1.3.6.1.4.1.1466.115.121.1.28 )",
	"( 1.2.840.113556.1.4.7000.102.0.0.3 NAME 'thumbnailPhoto' SYNTAX 1.3.6.1.4.1.1466.115.121.1.40 SINGLE-VALUE )",
};

const std::vector<std::pmr::string> object_classes{
	"( 2.5.6.0 NAME 'top' ABSTRACT MUST objectClass )",
	"( 2.5.6.6 NAME 'person' SUP top STRUCTURAL MUST ( sn $ cn ) )",
	"( 2.16.840.1.113730.3.2.2 NAME 'inetOrgPerson' SUP person STRUCTURAL MAY jpegPhoto )",
	"( 1.2.840.113556.1.5.9 NAME 'user' SUP person STRUCTURAL MAY thumbnailPhoto )",
};

auto schema() -> std::shared_ptr<const directory_schema>
{
	return std::make_shared<const directory_schema>(ldap::server_schema::parse(attribute_types, object_classes));
}

auto entry_of(std::string_view structural, std::initializer_list<std::pair<const char *, std::string_view>> extra)
  -> ldap::entry
{
	ldap::entry e;
	e.dn = "cn=Jane,dc=example,dc=org";
	const auto add = [&e](const char *type, std::initializer_list<std::string_view> values) {
		e.attributes.emplace_back(ldap::attribute_description::unchecked(type), values);
	};
	add("objectClass", { "top", "person", structural });
	add("cn", { "Jane" });
	add("sn", { "Doe" });
	for (const auto &[type, value] : extra) {
		add(type, { value });
	}
	return e;
}

// A fake encoder: `bytes_per_pixel` bytes per pixel at quality 100, scaled
// down linearly with the quality; records each call.
struct fake_encoder
{
	std::size_t bytes_per_pixel = 1;
	std::shared_ptr<std::vector<std::pair<int, std::uint32_t>>> calls =
	  std::make_shared<std::vector<std::pair<int, std::uint32_t>>>();

	auto operator()(const rgb_image &image, int quality) const -> std::optional<std::string>
	{
		calls->emplace_back(quality, image.width);
		const std::size_t n = static_cast<std::size_t>(image.width) * image.height * bytes_per_pixel
							  * static_cast<std::size_t>(quality) / 100;
		return std::string("\xFF\xD8\xFF") + std::string(n, 'x');
	}
};

auto solid(std::uint32_t w, std::uint32_t h, std::uint8_t r, std::uint8_t g, std::uint8_t b) -> rgb_image
{
	rgb_image out{ .width = w, .height = h, .pixels = {} };
	for (std::uint32_t i = 0; i < w * h; ++i) {
		out.pixels.insert(out.pixels.end(), { r, g, b });
	}
	return out;
}

}// namespace

TEST_CASE("photo_value prefers thumbnailPhoto, then jpegPhoto")
{
	CHECK(photo_value(entry_of("inetOrgPerson", {})).empty());
	CHECK(photo_value(entry_of("inetOrgPerson", { { "jpegPhoto", "JPEG" } })) == "JPEG");
	CHECK(photo_value(entry_of("user", { { "jpegPhoto", "JPEG" }, { "thumbnailPhoto", "THUMB" } })) == "THUMB");

	std::vector<edit_attribute> attributes{ { .name = "jpegPhoto", .values = { "", "J" } } };
	CHECK(photo_value(attributes) == "J");
	attributes.push_back({ .name = "THUMBNAILPHOTO", .values = { "T" } });
	CHECK(photo_value(attributes) == "T");
}

TEST_CASE("photo_attribute keeps the entry's attribute, else follows the server")
{
	const std::vector<std::string> none;
	const std::vector<std::string> jpeg{ "jpegPhoto" };
	const std::vector<std::string> thumb{ "thumbnailPhoto" };
	const std::vector<std::string> both{ "thumbnailPhoto", "jpegPhoto" };
	CHECK(photo_attribute(false, thumb, none) == "thumbnailPhoto");
	CHECK(photo_attribute(true, jpeg, none) == "jpegPhoto");
	CHECK(photo_attribute(true, none, none) == "thumbnailPhoto");
	CHECK(photo_attribute(false, none, none) == "jpegPhoto");
	CHECK(photo_attribute(true, none, jpeg) == "jpegPhoto");// the classes allow only jpegPhoto
	CHECK(photo_attribute(false, none, thumb) == "thumbnailPhoto");
	CHECK(photo_attribute(true, none, both) == "thumbnailPhoto");
	CHECK(photo_attribute(false, none, std::vector<std::string>{ "mail" }).empty());
}

TEST_CASE("limits_for and fit_within size the photo")
{
	CHECK(limits_for("thumbnailphoto").max_side == 96);
	CHECK(limits_for("thumbnailPhoto").max_bytes == 102400);
	CHECK(limits_for("thumbnailPhoto").square);
	CHECK_FALSE(limits_for("jpegPhoto").square);

	CHECK(fit_within({ 4000, 3000 }, 96) == image_size{ 96, 72 });
	CHECK(fit_within({ 3000, 4000 }, 96) == image_size{ 72, 96 });
	CHECK(fit_within({ 50, 40 }, 96) == image_size{ 50, 40 });// never enlarged
	CHECK(fit_within({ 10000, 10 }, 96) == image_size{ 96, 1 });// at least one pixel
	CHECK(fit_within({ 200, 200 }, 96) == image_size{ 96, 96 });
}

TEST_CASE("flatten, crop_square and downscale")
{
	// One opaque red pixel, one transparent one (white), one half-transparent black (grey).
	const std::vector<std::uint8_t> rgba{ 255, 0, 0, 255, 0, 0, 0, 0, 0, 0, 0, 128 };
	const auto flat = flatten(rgba, 3, 1);
	CHECK(flat.pixels == std::vector<std::uint8_t>{ 255, 0, 0, 255, 255, 255, 127, 127, 127 });
	CHECK(flatten(rgba, 4, 1).pixels.empty());// too few bytes

	const auto wide = solid(10, 4, 1, 2, 3);
	const auto square = crop_square(wide);
	CHECK(square.width == 4);
	CHECK(square.height == 4);
	CHECK(square.pixels.size() == 4 * 4 * 3);

	// Left half black, right half white: halved, each side keeps its colour.
	rgb_image halves{ .width = 4, .height = 2, .pixels = {} };
	for (int y = 0; y < 2; ++y) {
		for (int x = 0; x < 4; ++x) {
			const std::uint8_t v = x < 2 ? 0 : 255;
			halves.pixels.insert(halves.pixels.end(), { v, v, v });
		}
	}
	const auto small = downscale(halves, { 2, 1 });
	CHECK(small.pixels == std::vector<std::uint8_t>{ 0, 0, 0, 255, 255, 255 });
	// Averaged: four pixels into one.
	const auto one = downscale(halves, { 1, 1 });
	CHECK(one.pixels == std::vector<std::uint8_t>{ 128, 128, 128 });
}

TEST_CASE("encode_within lowers the quality, then the size, until it fits")
{
	const auto image = solid(96, 96, 10, 20, 30);
	fake_encoder enc{ .bytes_per_pixel = 10 };
	// 96*96*10 = 92160 bytes at quality 100: 90 is 82944, within 100 KB at once.
	auto out = encode_within(image, 100U * 1024U, enc);
	REQUIRE(out);
	CHECK(enc.calls->size() == 1);
	CHECK(enc.calls->front() == std::pair{ 90, 96U });

	// 40 KB: quality 40 gives 36864 + 3.
	enc.calls->clear();
	out = encode_within(image, 40U * 1024U, enc);
	REQUIRE(out);
	CHECK(enc.calls->back().first == 40);
	CHECK(out->size() <= 40U * 1024U);

	// 10 KB: nothing fits at 96 pixels; 72 neither (72*72*10*0.3 = 15552); 54 does at 30 (8748).
	enc.calls->clear();
	out = encode_within(image, 10U * 1024U, enc);
	REQUIRE(out);
	CHECK(enc.calls->back().second == 54U);
	CHECK(out->size() <= 10U * 1024U);

	// Never fits: an error, not a loop.
	CHECK_FALSE(encode_within(image, 2, enc));
	const jpeg_encoder failing = [](const rgb_image &, int) -> std::optional<std::string> { return std::nullopt; };
	CHECK_FALSE(encode_within(image, 100U * 1024U, failing));
}

TEST_CASE("prepare_photo crops, downscales and encodes")
{
	std::vector<std::uint8_t> rgba(200 * 100 * 4, 200);
	fake_encoder enc{ .bytes_per_pixel = 1 };
	const auto thumb =
	  prepare_photo("file", std::span<const std::uint8_t>(rgba), { 200, 100 }, limits_for("thumbnailPhoto"), enc);
	REQUIRE(thumb);
	CHECK(enc.calls->front().second == 96U);// 100x100 cropped, then 96x96

	enc.calls->clear();
	const auto photo =
	  prepare_photo("file", std::span<const std::uint8_t>(rgba), { 200, 100 }, limits_for("jpegPhoto"), enc);
	REQUIRE(photo);
	CHECK(enc.calls->front().second == 200U);// within 256: kept, not cropped

	CHECK_FALSE(prepare_photo("not an image", std::nullopt, {}, limits_for("jpegPhoto"), enc));
}

TEST_CASE("prepare_photo without an encoder takes small JPEG files as they are")
{
	const std::string jpeg("\xFF\xD8\xFF\xE0 small", 10);
	const auto as_is = prepare_photo(jpeg, std::nullopt, {}, limits_for("thumbnailPhoto"), {});
	REQUIRE(as_is);
	CHECK(*as_is == jpeg);
	CHECK_FALSE(prepare_photo("\x89PNG\r\n\x1a\n", std::nullopt, {}, limits_for("thumbnailPhoto"), {}));
	const std::string big = std::string("\xFF\xD8\xFF", 3) + std::string(200 * 1024, 'x');
	CHECK_FALSE(prepare_photo(big, std::nullopt, {}, limits_for("thumbnailPhoto"), {}));
}

TEST_CASE("set_photo turns into the right modify request")
{
	SECTION("AD thumbnailPhoto added, then replaced")
	{
		entry_edit e(entry_of("user", {}), schema());
		REQUIRE(set_photo(e, "thumbnailPhoto", "NEW").empty());
		auto changes = e.changes();
		REQUIRE(changes.size() == 1);
		CHECK(changes[0].modification.type == "thumbnailPhoto");
		CHECK(changes[0].modification.values == ldap::string_list{ "NEW" });

		entry_edit has(entry_of("user", { { "thumbnailPhoto", "OLD" } }), schema());
		REQUIRE(set_photo(has, "thumbnailPhoto", "NEW").empty());
		changes = has.changes();
		REQUIRE(changes.size() == 1);
		CHECK(changes[0].operation == ldap::modify_operation::replace);// single-valued
		CHECK(changes[0].modification.values == ldap::string_list{ "NEW" });
	}
	SECTION("jpegPhoto removed")
	{
		entry_edit e(entry_of("inetOrgPerson", { { "jpegPhoto", "OLD" } }), schema());
		REQUIRE(set_photo(e, "jpegPhoto", {}).empty());
		CHECK(photo_value(e.attributes()).empty());
		const auto changes = e.changes();
		REQUIRE(changes.size() == 1);
		CHECK(changes[0].operation == ldap::modify_operation::delete_);
		CHECK(changes[0].modification.type == "jpegPhoto");
		// Nothing to remove: nothing to do.
		REQUIRE(set_photo(e, "jpegPhoto", {}).empty());
	}
	SECTION("refused by the classes")
	{
		entry_edit e(entry_of("inetOrgPerson", {}), schema());
		CHECK_FALSE(set_photo(e, "thumbnailPhoto", "NEW").empty());
	}
}

#ifdef _WIN32
TEST_CASE("platform_jpeg_encoder writes a JPEG with Windows Imaging Component")
{
	const auto encode = platform_jpeg_encoder();
	REQUIRE(encode);
	rgb_image image{ .width = 97, .height = 61, .pixels = {} };// odd sizes: padded rows
	for (std::uint32_t i = 0; i < image.width * image.height; ++i) {
		image.pixels.insert(
		  image.pixels.end(), { static_cast<std::uint8_t>(i), 128, static_cast<std::uint8_t>(i / 7) });
	}
	const auto high = encode(image, 95);
	const auto low = encode(image, 20);
	REQUIRE(high);
	REQUIRE(low);
	CHECK(high->starts_with("\xFF\xD8\xFF"));
	CHECK(high->ends_with("\xFF\xD9"));
	CHECK(low->size() < high->size());

	std::vector<std::uint8_t> rgba(1200 * 900 * 4, 90);
	const auto thumb =
	  prepare_photo("", std::span<const std::uint8_t>(rgba), { 1200, 900 }, limits_for("thumbnailPhoto"), encode);
	REQUIRE(thumb);
	CHECK(thumb->starts_with("\xFF\xD8\xFF"));
	CHECK(thumb->size() <= 102400);
}
#else
TEST_CASE("platform_jpeg_encoder: none here") { CHECK_FALSE(platform_jpeg_encoder()); }
#endif
