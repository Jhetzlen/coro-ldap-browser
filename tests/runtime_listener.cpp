// Ends the I/O thread once the tests are done, as the app's main() does: before the
// libraries' exit handlers (OpenSSL's), which would leave that thread's memory behind.
#include "runtime.hpp"

#include <catch2/catch_test_case_info.hpp>
#include <catch2/reporters/catch_reporter_event_listener.hpp>
#include <catch2/reporters/catch_reporter_registrars.hpp>

namespace {

class runtime_listener : public Catch::EventListenerBase
{
  public:
	using Catch::EventListenerBase::EventListenerBase;
	void testRunEnded(const Catch::TestRunStats & /*stats*/) override { browser::runtime().shutdown(); }
};

}// namespace

CATCH_REGISTER_LISTENER(runtime_listener)
