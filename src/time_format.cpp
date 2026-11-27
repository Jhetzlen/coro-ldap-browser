#include "time_format.hpp"

#include <unicode/datefmt.h>
#include <unicode/locid.h>
#include <unicode/smpdtfmt.h>
#include <unicode/timezone.h>
#include <unicode/unistr.h>

#include <cstdlib>
#include <format>
#include <mutex>

namespace browser {

struct date_formatter::impl
{
	std::mutex lock{};// ICU formatters are not thread-safe
	std::unique_ptr<icu::DateFormat> date{};
	std::unique_ptr<icu::DateFormat> time{};
	std::unique_ptr<icu::SimpleDateFormat> zone{};

	auto run(icu::DateFormat *f, std::chrono::sys_seconds t) -> std::string
	{
		icu::UnicodeString text;
		f->format(static_cast<UDate>(t.time_since_epoch().count()) * 1000.0, text);
		std::string out;
		text.toUTF8String(out);
		return out;
	}
};

namespace {

	auto system_zone() -> std::string
	{
		try {
			return std::string(std::chrono::current_zone()->name());
		} catch (const std::exception &) {
			return "UTC";
		}
	}

	auto system_locale() -> std::string
	{
		for (const auto *name : { "LC_ALL", "LC_TIME", "LANG" }) {
			const char *v = std::getenv(name);// NOLINT(concurrency-mt-unsafe): read-only
			if (v != nullptr && *v != '\0') {
				return v;
			}
		}
		return "C";
	}

}// namespace

auto icu_locale_id(std::string_view posix) -> std::string
{
	const auto id = posix.substr(0, posix.find_first_of(".@"));
	if (id.empty() || id == "C" || id == "POSIX") {
		return "en_US_POSIX";
	}
	return std::string(id);
}

date_formatter::date_formatter(std::string_view zone, std::string_view locale) : impl_(std::make_shared<impl>())
{
	const icu::Locale where(icu_locale_id(locale.empty() ? system_locale() : std::string(locale)).c_str());
	const std::unique_ptr<icu::TimeZone> tz(
	  icu::TimeZone::createTimeZone(icu::UnicodeString::fromUTF8(zone.empty() ? system_zone() : std::string(zone))));
	impl_->date.reset(icu::DateFormat::createDateInstance(icu::DateFormat::kShort, where));
	impl_->time.reset(icu::DateFormat::createTimeInstance(icu::DateFormat::kMedium, where));
	UErrorCode status = U_ZERO_ERROR;
	impl_->zone = std::make_unique<icu::SimpleDateFormat>(icu::UnicodeString("z"), where, status);
	if (U_FAILURE(status)) {
		impl_->zone.reset();
	}
	for (icu::DateFormat *f :
	  { impl_->date.get(), impl_->time.get(), static_cast<icu::DateFormat *>(impl_->zone.get()) }) {
		if (f != nullptr) {
			f->setTimeZone(*tz);
		}
	}
}

auto date_formatter::date_time(std::chrono::sys_seconds t) const -> std::string
{
	const std::scoped_lock hold(impl_->lock);
	if (!impl_->date || !impl_->time) {
		return std::format("{:%Y-%m-%d %H:%M:%S} UTC", t);
	}
	std::string out = impl_->run(impl_->date.get(), t) + ' ' + impl_->run(impl_->time.get(), t);
	if (impl_->zone) {
		out += ' ' + impl_->run(impl_->zone.get(), t);
	}
	return out;
}

auto date_formatter::date(std::chrono::sys_seconds t) const -> std::string
{
	const std::scoped_lock hold(impl_->lock);
	if (!impl_->date) {
		return std::format("{:%Y-%m-%d}", t);
	}
	return impl_->run(impl_->date.get(), t);
}

auto date_formatter::time_of_day(std::chrono::sys_seconds t) const -> std::string
{
	const std::scoped_lock hold(impl_->lock);
	if (!impl_->time) {
		return std::format("{:%H:%M:%S}", t);
	}
	return impl_->run(impl_->time.get(), t);
}

auto system_dates() -> const date_formatter &
{
	static const date_formatter dates;
	return dates;
}

}// namespace browser
