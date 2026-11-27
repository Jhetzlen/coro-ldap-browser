// Windows desktop integration: the executable is a GUI program (no console
// window of its own), so its text output and icons need a little help.
// No-ops elsewhere.
#pragma once

#include <string_view>

namespace browser::win_shell {

// When started from a console without redirected output, writes to it
// (stdout, stderr), as a console program would. Call first thing in main().
void attach_parent_console();

// Gives the process's visible top-level window titled `title` the
// executable's icon (resource 1), big (taskbar, Alt+Tab) and small (title
// bar). False until that window exists.
[[nodiscard]] auto set_window_icons(std::wstring_view title) -> bool;

}// namespace browser::win_shell
