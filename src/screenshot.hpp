// A windowless Slint platform for --screenshot: the software renderer draws
// the one window into memory.
#pragma once

#include <filesystem>

namespace browser::headless {

// Before any Slint component is created; false without the software renderer.
[[nodiscard]] auto install(int width, int height) -> bool;

// Renders the window and writes it as a binary PPM.
[[nodiscard]] auto save_ppm(const std::filesystem::path &file) -> bool;

}// namespace browser::headless
