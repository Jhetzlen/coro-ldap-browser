// UTF-8 to and from Windows' UTF-16.
#pragma once

#ifdef _WIN32

#include <windows.h>

#include <cstddef>
#include <string>
#include <string_view>

namespace browser {

[[nodiscard]] inline auto to_utf8(std::wstring_view text) -> std::string
{
	if (text.empty()) {
		return {};
	}
	const int size = static_cast<int>(text.size());
	const int n = WideCharToMultiByte(CP_UTF8, 0, text.data(), size, nullptr, 0, nullptr, nullptr);
	std::string out(static_cast<std::size_t>(n), '\0');
	WideCharToMultiByte(CP_UTF8, 0, text.data(), size, out.data(), n, nullptr, nullptr);
	return out;
}

[[nodiscard]] inline auto to_wide(std::string_view text) -> std::wstring
{
	if (text.empty()) {
		return {};
	}
	const int size = static_cast<int>(text.size());
	const int n = MultiByteToWideChar(CP_UTF8, 0, text.data(), size, nullptr, 0);
	std::wstring out(static_cast<std::size_t>(n), L'\0');
	MultiByteToWideChar(CP_UTF8, 0, text.data(), size, out.data(), n);
	return out;
}

}// namespace browser

#endif
