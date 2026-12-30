// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Cirraya

#include "requests.hpp"

#include <algorithm>
#include <cstddef>
#include <optional>
#include <string>
#include <string_view>
#include <utility>

#include <nlohmann/json.hpp>

namespace console_tests {

http::Request request(std::string method, std::string path, std::string host, std::string origin) {
    http::Request r;
    r.method = std::move(method);
    r.target = path;
    // As the server parses a target: its path, and its query (here without
    // percent-encoding).
    if (const std::size_t question = path.find('?'); question != std::string::npos) {
        std::string_view query = std::string_view(path).substr(question + 1);
        while (!query.empty()) {
            const std::string_view pair = query.substr(0, query.find('&'));
            const std::size_t equals = pair.find('=');
            r.query.emplace(std::string(pair.substr(0, equals)),
                            equals == std::string_view::npos
                                ? std::string()
                                : std::string(pair.substr(equals + 1)));
            query.remove_prefix(std::min(query.size(), pair.size() + 1));
        }
        path.resize(question);
    }
    r.path = std::move(path);
    r.headers.emplace_back("host", std::move(host));
    if (!origin.empty()) {
        r.headers.emplace_back("origin", std::move(origin));
    }
    return r;
}

std::string header(const http::Response& r, std::string_view name) {
    for (const auto& [key, value] : r.headers) {
        if (key == name) {
            return value;
        }
    }
    return {};
}

std::string body(const http::Response& r) {
    return {r.body.begin(), r.body.end()};
}

nlohmann::json json_of(const http::Response& r) {
    return nlohmann::json::parse(r.body.begin(), r.body.end());
}

http::Request json_request(std::string method, std::string path, const nlohmann::json& value,
                           std::optional<std::string_view> token, std::string origin) {
    auto r = request(std::move(method), std::move(path), "localhost:7470", std::move(origin));
    if (token) {
        std::string authorization{"Bearer "};
        authorization.append(*token);
        r.headers.emplace_back("authorization", std::move(authorization));
    }
    const std::string text = value.dump();
    r.body.assign(text.begin(), text.end());
    return r;
}

} // namespace console_tests
