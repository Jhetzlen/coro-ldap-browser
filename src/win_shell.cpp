#include "win_shell.hpp"

#ifdef _WIN32

#include <windows.h>

#include <cstdio>
#include <iostream>
#include <string>

namespace browser::win_shell {

namespace {

	auto usable(DWORD which) -> bool
	{
		const HANDLE h = GetStdHandle(which);
		return h != nullptr && h != INVALID_HANDLE_VALUE;
	}

	struct find_window
	{
		DWORD pid;
		std::wstring_view title;
		HWND found = nullptr;
	};

	auto CALLBACK match(HWND h, LPARAM data) -> BOOL
	{
		auto &f = *reinterpret_cast<find_window *>(data);
		DWORD pid = 0;
		GetWindowThreadProcessId(h, &pid);
		if (pid != f.pid || IsWindowVisible(h) == FALSE) {
			return TRUE;
		}
		wchar_t text[256]{};
		const int n = GetWindowTextW(h, text, 256);
		if (std::wstring_view(text, static_cast<std::size_t>(n)) == f.title) {
			f.found = h;
			return FALSE;
		}
		return TRUE;
	}

	auto load_icon(int size) -> HICON
	{
		return static_cast<HICON>(
		  LoadImageW(GetModuleHandleW(nullptr), MAKEINTRESOURCEW(1), IMAGE_ICON, size, size, LR_DEFAULTCOLOR));
	}

}// namespace

void attach_parent_console()
{
	// Redirected output (a file, a pipe) is already there: keep it.
	const bool out = usable(STD_OUTPUT_HANDLE);
	const bool err = usable(STD_ERROR_HANDLE);
	if ((out && err) || AttachConsole(ATTACH_PARENT_PROCESS) == FALSE) {
		return;
	}
	FILE *f = nullptr;
	if (!out) {
		(void)freopen_s(&f, "CONOUT$", "w", stdout);
		std::cout.clear();
	}
	if (!err) {
		(void)freopen_s(&f, "CONOUT$", "w", stderr);
		std::cerr.clear();
	}
}

auto set_window_icons(std::wstring_view title) -> bool
{
	find_window f{ .pid = GetCurrentProcessId(), .title = title };
	EnumWindows(match, reinterpret_cast<LPARAM>(&f));
	if (f.found == nullptr) {
		return false;
	}
	// Loaded once per size, kept for the life of the process.
	static const HICON big_icon = load_icon(GetSystemMetrics(SM_CXICON));
	static const HICON small_icon = load_icon(GetSystemMetrics(SM_CXSMICON));
	if (big_icon != nullptr) {
		SendMessageW(f.found, WM_SETICON, ICON_BIG, reinterpret_cast<LPARAM>(big_icon));
	}
	if (small_icon != nullptr) {
		SendMessageW(f.found, WM_SETICON, ICON_SMALL, reinterpret_cast<LPARAM>(small_icon));
	}
	return true;
}

}// namespace browser::win_shell

#else

namespace browser::win_shell {

void attach_parent_console() {}

auto set_window_icons(std::wstring_view) -> bool { return true; }

}// namespace browser::win_shell

#endif
