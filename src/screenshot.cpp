#include "screenshot.hpp"

#include <slint-platform.h>

#ifdef _WIN32
#include <windows.h>
// After windows.h.
#include <tlhelp32.h>
#endif

#include <chrono>
#include <condition_variable>
#include <cstdio>
#include <deque>
#include <fstream>
#include <memory>
#include <mutex>
#include <vector>

namespace browser::headless {

#ifdef SLINT_FEATURE_RENDERER_SOFTWARE

namespace {

	class headless_window : public slint::platform::WindowAdapter
	{
	  public:
		explicit headless_window(slint::PhysicalSize size) : size_(size) {}

		auto renderer() -> slint::platform::AbstractRenderer & override { return renderer_; }
		auto size() -> slint::PhysicalSize override { return size_; }

		void set_visible(bool visible) override
		{
			if (visible) {
				this->window().dispatch_scale_factor_change_event(1.0F);
				this->window().dispatch_resize_event(
				  slint::LogicalSize({ static_cast<float>(size_.width), static_cast<float>(size_.height) }));
			}
		}

		auto render() const -> std::vector<slint::Rgb8Pixel>
		{
			std::vector<slint::Rgb8Pixel> pixels(static_cast<std::size_t>(size_.width) * size_.height);
			renderer_.render(pixels, size_.width);
			return pixels;
		}

		[[nodiscard]] auto width() const noexcept -> std::uint32_t { return size_.width; }
		[[nodiscard]] auto height() const noexcept -> std::uint32_t { return size_.height; }

	  private:
		slint::PhysicalSize size_;
		slint::platform::SoftwareRenderer renderer_{ slint::platform::SoftwareRenderer::RepaintBufferType::NewBuffer };
	};

	headless_window *the_window = nullptr;

	class platform : public slint::platform::Platform
	{
	  public:
		explicit platform(slint::PhysicalSize size) : size_(size) {}

		auto create_window_adapter() -> std::unique_ptr<slint::platform::WindowAdapter> override
		{
			auto w = std::make_unique<headless_window>(size_);
			the_window = w.get();
			return w;
		}

		void run_event_loop() override
		{
			while (true) {
				slint::platform::update_timers_and_animations();
				std::deque<Task> tasks;
				{
					std::unique_lock lock(mutex_);
					if (quit_) {
						return;
					}
					tasks.swap(tasks_);
				}
				for (auto &t : tasks) {
					std::move(t).run();
				}
				std::unique_lock lock(mutex_);
				const auto wait =
				  slint::platform::duration_until_next_timer_update().value_or(std::chrono::milliseconds(100));
				wake_.wait_for(lock, wait, [this] { return quit_ || !tasks_.empty(); });
			}
		}

		void quit_event_loop() override
		{
			{
				const std::scoped_lock lock(mutex_);
				quit_ = true;
			}
			wake_.notify_one();
		}

		void run_in_event_loop(Task task) override
		{
			{
				const std::scoped_lock lock(mutex_);
				tasks_.push_back(std::move(task));
			}
			wake_.notify_one();
		}

	  private:
		slint::PhysicalSize size_;
		std::mutex mutex_;
		std::condition_variable wake_;
		std::deque<Task> tasks_;
		bool quit_ = false;
	};

}// namespace

auto install(int width, int height) -> bool
{
	slint::platform::set_platform(std::make_unique<platform>(
	  slint::PhysicalSize({ static_cast<std::uint32_t>(width), static_cast<std::uint32_t>(height) })));
	return true;
}

auto save_ppm(const std::filesystem::path &file) -> bool
{
	if (the_window == nullptr) {
		return false;
	}
	const auto pixels = the_window->render();
	std::ofstream out(file, std::ios::binary);
	out << "P6\n" << the_window->width() << ' ' << the_window->height() << "\n255\n";
	for (const auto &p : pixels) {
		out.put(static_cast<char>(p.r)).put(static_cast<char>(p.g)).put(static_cast<char>(p.b));
	}
	return static_cast<bool>(out);
}

#else

auto install(int, int) -> bool { return false; }
auto save_ppm(const std::filesystem::path &) -> bool { return false; }

#endif

auto thread_count() -> std::size_t
{
#ifdef _WIN32
	const HANDLE snapshot = ::CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
	if (snapshot == INVALID_HANDLE_VALUE) {
		return 0;
	}
	const DWORD self = ::GetCurrentProcessId();
	std::size_t n = 0;
	THREADENTRY32 t{};
	t.dwSize = sizeof(t);
	for (BOOL more = ::Thread32First(snapshot, &t); more != FALSE; more = ::Thread32Next(snapshot, &t)) {
		n += t.th32OwnerProcessID == self ? 1 : 0;
	}
	::CloseHandle(snapshot);
	return n;
#else
	std::error_code ec;
	std::size_t n = 0;
	for (std::filesystem::directory_iterator it("/proc/self/task", ec), end; !ec && it != end; it.increment(ec)) {
		++n;
	}
	return n;
#endif
}

}// namespace browser::headless
