// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Cirraya

#pragma once

#include <optional>
#include <string>
#include <string_view>

#include <nlohmann/json_fwd.hpp>

#include <kanhe/node/http.hpp>

namespace console_tests {

namespace http = kanhe::node::http;

/// Make a request with an already decoded path and simple query values.
http::Request request(std::string method, std::string path, std::string host,
                      std::string origin = {});
std::string header(const http::Response& r, std::string_view name);
std::string body(const http::Response& r);
nlohmann::json json_of(const http::Response& r);

/// The console's JSON routes accept both anonymous and signed-in requests.
http::Request json_request(std::string method, std::string path, const nlohmann::json& value,
                           std::optional<std::string_view> token,
                           std::string origin = "http://localhost:7470");

} // namespace console_tests
