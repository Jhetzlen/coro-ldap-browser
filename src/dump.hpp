// The --dump mode: the tree under each root, with every entry's attributes,
// as the GUI would load it.
#pragma once

#include "session.hpp"

#include <ostream>

namespace browser {

// 0, or 1 after printing the error to `err`.
[[nodiscard]] auto dump(const connect_params &p, std::ostream &out, std::ostream &err) -> int;

}// namespace browser
