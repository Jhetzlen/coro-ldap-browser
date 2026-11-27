// Dates as the user reads them: in a time zone (the system's by default) and
// the locale's format (ICU), e.g. "24/11/2026 11:00:00 UTC+1" for fr_FR.
#pragma once

#include <chrono>
#include <memory>
#include <string>
#include <string_view>

namespace browser {

class date_formatter
{
  public:
	// `zone`: an IANA name, empty for the system's; `locale`: an ICU or POSIX
	// id ("fr_FR.UTF-8"), empty for LC_ALL, LC_TIME or LANG.
	explicit date_formatter(std::string_view zone = {}, std::string_view locale = {});

	// The locale's short date, medium time and the zone's abbreviation.
	[[nodiscard]] auto date_time(std::chrono::sys_seconds t) const -> std::string;
	// The locale's short date alone.
	[[nodiscard]] auto date(std::chrono::sys_seconds t) const -> std::string;
	// The locale's medium time alone.
	[[nodiscard]] auto time_of_day(std::chrono::sys_seconds t) const -> std::string;

  private:
	struct impl;
	std::shared_ptr<impl> impl_;
};

// The system's zone and locale.
[[nodiscard]] auto system_dates() -> const date_formatter &;

// "fr_FR.UTF-8@euro" as "fr_FR"; "C" and "POSIX" as "en_US_POSIX".
[[nodiscard]] auto icu_locale_id(std::string_view posix) -> std::string;

}// namespace browser
