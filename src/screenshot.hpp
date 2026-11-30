// A windowless Slint platform for --screenshot: the software renderer draws
// the one window into memory; and the scenes it draws.
#pragma once

#include "connect_params.hpp"

#include <cstddef>
#include <filesystem>
#include <string>

namespace browser {
class app;
}

namespace browser::headless {

// What --screenshot draws: the scene, the connection and the entry it shows.
struct scene_options
{
	connect_params params{};
	std::string name{};
	std::string screenshot{};
	std::string select{};
	std::string scene{ "browse" };
	int tabs = 2;// the browse scene's tabs, the given connection first
	std::string search{};
};

// Before any Slint component is created; false without the software renderer.
[[nodiscard]] auto install(int width, int height) -> bool;

// Renders the window and writes it as a binary PPM.
[[nodiscard]] auto save_ppm(const std::filesystem::path &file) -> bool;

// The threads of this process now, for the scenes' report; 0 if unknown.
[[nodiscard]] auto thread_count() -> std::size_t;

// Plays the scene on the app, each step once the previous one's work is done,
// then saves the screenshot and leaves the event loop; the exit status.
[[nodiscard]] auto run_scene(app &a, const scene_options &o) -> int;

}// namespace browser::headless
