// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Cirraya

#pragma once

#include <span>
#include <string_view>

namespace kanhe::console {

struct WebAsset {
    std::string_view path;
    std::string_view content_type;
    std::span<const unsigned char> bytes;
};

/// Exact path lookup in the executable's read-only files. No filesystem access.
[[nodiscard]] const WebAsset* web_asset(std::string_view path) noexcept;

} // namespace kanhe::console
