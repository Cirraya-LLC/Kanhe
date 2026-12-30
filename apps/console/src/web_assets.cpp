// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Cirraya

#include "web_assets.hpp"

#include <algorithm>
#include <array>

namespace kanhe::console {

namespace {

#if defined(__clang__)
#pragma clang diagnostic push
// Clang 23 accepts #embed in C++ as an extension of C23.
#pragma clang diagnostic ignored "-Wc23-extensions"
#endif
// Generated from web-files.txt. Keep the page bytes separate from the
// request handlers so editing a screen rebuilds just this translation unit.
#include "web_assets.inc"
#if defined(__clang__)
#pragma clang diagnostic pop
#endif

static_assert(std::ranges::is_sorted(files, {}, &WebAsset::path));

} // namespace

const WebAsset* web_asset(std::string_view path) noexcept {
    const auto it = std::ranges::lower_bound(files, path, {}, &WebAsset::path);
    return it != files.end() && it->path == path ? &*it : nullptr;
}

} // namespace kanhe::console
