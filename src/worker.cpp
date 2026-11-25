#include "worker.hpp"

#include <utility>

namespace browser {

worker::worker() : thread_([this](const std::stop_token &stop) { run(stop); }) {}

worker::~worker()
{
	thread_.request_stop();
	thread_.join();
}

void worker::post(std::function<void()> job)
{
	{
		const std::scoped_lock lock(mutex_);
		jobs_.push_back(std::move(job));
	}
	ready_.notify_one();
}

void worker::run(const std::stop_token &stop)
{
	while (true) {
		std::function<void()> job;
		{
			std::unique_lock lock(mutex_);
			if (!ready_.wait(lock, stop, [this] { return !jobs_.empty(); })) {
				return;
			}
			job = std::move(jobs_.front());
			jobs_.pop_front();
		}
		job();
	}
}

}// namespace browser
