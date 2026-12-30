// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Cirraya

#pragma once

#include <algorithm>
#include <cctype>
#include <string_view>

namespace kanhe::test {

/// Independent expectation for the test console on port 7470. Match the Host
/// header without using the console's URL parser. Origin has separate rules.
[[nodiscard]] inline bool console_test_host(std::string_view authority) {
    const auto colon = authority.rfind(':');
    if (colon == std::string_view::npos) {
        return false;
    }

    // Decimal leading zeros do not change the port. Comparing the entire
    // remainder avoids integer overflow and rejects trailing characters.
    auto port = authority.substr(colon + 1);
    while (port.starts_with('0')) {
        port.remove_prefix(1);
    }
    if (port != "7470") {
        return false;
    }
    const auto host = authority.substr(0, colon);
    return host == "127.0.0.1" || host == "[::1]" ||
           std::ranges::equal(
               host, std::string_view{"localhost"},
               [](unsigned char c, char expected) { return std::tolower(c) == expected; });
}

} // namespace kanhe::test
