// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Cirraya

#include "json_output.hpp"

#include <iomanip>
#include <iostream>
#include <stdexcept>

namespace kanhe::cli {

void print_json(const Json& value) {
    // A long history can fill many megabytes. Write the two-space format
    // directly so the complete report never needs a second string buffer.
    std::cout << std::setw(2) << value << '\n';
    if (!std::cout.flush()) {
        throw std::runtime_error("cannot write JSON to standard output");
    }
}

} // namespace kanhe::cli
