// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Cirraya

#include <string>
#include <string_view>

#include <catch2/catch_test_macros.hpp>
#include <nlohmann/json.hpp>

#include <kanhe/console/console.hpp>
#include <kanhe/node/http.hpp>

#include "requests.hpp"
#include "support/console_host.hpp"

namespace console_tests {

namespace console = kanhe::console;

TEST_CASE("the console serves its page with its security headers", "[console]") {
    console::Console c;
    c.set_origins(console::loopback_origins(7470));
    const auto page = c.handle(request("GET", "/console/", "localhost:7470"));
    CHECK(page.status == 200);
    CHECK(page.content_type == "text/html; charset=utf-8");
    CHECK(body(page).starts_with("<!doctype html>"));
    CHECK(header(page, "Content-Security-Policy") == console::content_security_policy);
    CHECK(header(page, "X-Content-Type-Options") == "nosniff");
    CHECK(header(page, "X-Frame-Options") == "DENY");
    CHECK(header(page, "Cache-Control") == "no-store");
    for (const std::string host : {"127.0.0.1:7470", "[::1]:7470", "LOCALHOST:7470"}) {
        INFO(host);
        CHECK(c.handle(request("GET", "/console/console.js", host)).status == 200);
        CHECK(c.handle(request("GET", "/console/work.js", host)).status == 200);
    }
    const auto script = c.handle(request("GET", "/console/console.js", "localhost:7470"));
    CHECK(script.content_type == "text/javascript; charset=utf-8");
    const auto moved = c.handle(request("GET", "/console", "localhost:7470"));
    CHECK(moved.status == 308);
    CHECK(header(moved, "Location") == "/console/");
    const auto missing = c.handle(request("GET", "/console/nothing", "localhost:7470"));
    CHECK(missing.status == 404);
    CHECK(header(missing, "Content-Security-Policy") == console::content_security_policy);
    const auto api = c.handle(request("GET", "/console/api/nothing", "localhost:7470"));
    CHECK(api.status == 404);
    CHECK(api.content_type == "application/json");
}

TEST_CASE("the desktop shortcut opens the console root on the same server", "[console]") {
    console::Console c;
    c.set_origins(console::loopback_origins(7470));
    const auto manifest =
        c.handle(request("GET", "/console/console.webmanifest", "localhost:7470"));
    REQUIRE(manifest.status == 200);
    CHECK(manifest.content_type == "application/manifest+json");
    CHECK(header(manifest, "Cache-Control") == "no-store");
    const auto app = json_of(manifest);
    CHECK(app.at("id") == "/console/");
    CHECK(app.at("start_url") == "./");
    CHECK(app.at("scope") == "./");
    CHECK(app.at("display") == "standalone");
    CHECK(app.at("icons").at(0).at("src") == "kanhe.svg");
    const auto icon = c.handle(request("GET", "/console/kanhe.svg", "localhost:7470"));
    CHECK(icon.status == 200);
    CHECK(icon.content_type == "image/svg+xml");
    CHECK(header(icon, "Content-Security-Policy") == console::content_security_policy);
}

TEST_CASE("the console answers only for its own names (DNS rebinding)", "[console]") {
    console::Console c;
    CHECK(c.handle(request("GET", "/console/", "localhost:7470")).status == 503);
    c.set_origins(console::loopback_origins(7470));
    for (const std::string host : {"attacker.example:7470", "localhost:7471", "localhost",
                                   "localhost:0", "localhost:x", "local host:7470", ""}) {
        INFO(host);
        CHECK(c.handle(request("GET", "/console/", host)).status != 200);
    }
    http::Request no_host;
    no_host.method = "GET";
    no_host.path = "/console/";
    CHECK(c.handle(no_host).status == 400);
}

TEST_CASE("the console refuses other sites' pages", "[console]") {
    console::Console c;
    c.set_origins(console::loopback_origins(7470));
    const std::string host = "localhost:7470";
    CHECK(c.handle(request("GET", "/console/", host, "http://localhost:7470")).status == 200);
    CHECK(c.handle(request("GET", "/console/", host, "https://attacker.example")).status == 403);
    CHECK(c.handle(request("GET", "/console/", host, "http://localhost:7471")).status == 403);
    CHECK(c.handle(request("GET", "/console/", host, "null")).status == 403);
    // A request that changes something must say it comes from the console.
    CHECK(c.handle(request("POST", "/console/api/session", host)).status == 403);
    CHECK(c.handle(request("POST", "/console/api/nothing", host, "http://localhost:7470")).status ==
          404);
    CHECK(c.handle(request("POST", "/console/", host, "http://localhost:7470")).status == 405);
}

TEST_CASE("a request whose JSON nests too deep is refused before anything reads it", "[console]") {
    console::Console c;
    c.set_origins(console::loopback_origins(7470));
    auto sent = [&](const std::string& path, const std::string& text) {
        auto r = request("POST", path, "localhost:7470", "http://localhost:7470");
        r.body.assign(text.begin(), text.end());
        return c.handle(r);
    };
    // Copying or writing such JSON out would recurse 100,000 deep.
    const std::string deep =
        R"({"sheet": )" + std::string(100'000, '[') + std::string(100'000, ']') + "}";
    const auto refused = sent("/console/api/rules/form", deep);
    CHECK(refused.status == 400);
    CHECK(body(refused).contains("nests deeper than 64"));
    // Brackets in a string are text; 64 levels pass this check.
    const std::string in_text = R"({"sheet": ")" + std::string(1000, '[') + R"("})";
    CHECK(sent("/console/api/nothing", in_text).status == 404);
    CHECK(sent("/console/api/nothing", std::string(64, '[') + std::string(64, ']')).status == 404);
    CHECK(sent("/console/api/nothing", std::string(65, '[') + std::string(65, ']')).status == 400);
}

TEST_CASE("a public URL is the console's only name", "[console]") {
    const auto origin = console::parse_origin("https://Ledger.Example.com/");
    REQUIRE(origin);
    CHECK(origin->text() == "https://ledger.example.com");
    CHECK(origin->authority() == "ledger.example.com");
    CHECK(console::parse_origin("https://ledger.example.com:8443")->text() ==
          "https://ledger.example.com:8443");
    CHECK(console::parse_origin("http://ledger.example.com:80")->port == 0);
    for (const std::string_view bad :
         {"ftp://ledger.example.com", "https://", "https://ledger.example.com/path",
          "https://user@ledger.example.com", "https://ledger.example.com:99999",
          "https://ledger.example.com?x", "ledger.example.com"}) {
        INFO(bad);
        CHECK_FALSE(console::parse_origin(bad));
    }
    console::Console c;
    c.set_origins({*origin});
    CHECK(c.handle(request("GET", "/console/", "ledger.example.com")).status == 200);
    CHECK(c.handle(request("GET", "/console/", "ledger.example.com:443")).status == 200);
    CHECK(c.handle(request("GET", "/console/", "localhost:7470")).status == 421);
}

TEST_CASE("loopback Host ports are decimal and Origin uses its canonical spelling",
          "[console][requests]") {
    console::Console c;
    c.set_origins(console::loopback_origins(7470));
    // Check both the handler and the independent expectation used by the
    // request fuzzer. Neither should depend on how many zeros pad the port.
    for (const std::string host : {"localhost:7470", "LOCALHOST:07470", "127.0.0.1:007470",
                                   "[::1]:0007470", "localhost:0000000000000007470"}) {
        INFO(host);
        CHECK(kanhe::test::console_test_host(host));
        CHECK(c.handle(request("GET", "/console/", host)).status == 200);
    }
    // The last value would wrap to 7470 if parsed into an unchecked 32-bit integer.
    for (const std::string host : {"localhost:07471", "localhost:7470x", "[::1]", "127.0.0.2:07470",
                                   "127.0.0.1:", "localhost:+7470", "localhost:0",
                                   "localhost:65536", "localhost:4294974766"}) {
        INFO(host);
        CHECK_FALSE(kanhe::test::console_test_host(host));
        CHECK(c.handle(request("GET", "/console/", host)).status == 421);
    }

    const std::string host = "localhost:007470";
    CHECK(c.handle(request("GET", "/console/", host, "http://localhost:7470")).status == 200);
    CHECK(c.handle(request("GET", "/console/", host, "http://localhost:007470")).status == 403);
    CHECK(c.handle(request("POST", "/console/api/session", host)).status == 403);
}

TEST_CASE("console modules are read-only and served only at their exact paths",
          "[console][requests]") {
    console::Console c;
    c.set_origins(console::loopback_origins(7470));
    const std::string host = "localhost:7470";
    for (const std::string path : {"/console/sign-in.js", "/console/work.js"}) {
        INFO(path);
        const auto script = c.handle(request("GET", path, host));
        REQUIRE(script.status == 200);
        CHECK_FALSE(script.body.empty());
        CHECK(script.content_type == "text/javascript; charset=utf-8");
        CHECK(header(script, "Cache-Control") == "no-store");
        CHECK(header(script, "Content-Security-Policy") == console::content_security_policy);
        const auto head = c.handle(request("HEAD", path, host));
        CHECK(head.status == 200);
        CHECK(head.content_type == script.content_type);
        CHECK(c.handle(request("POST", path, host, "http://localhost:7470")).status == 405);
    }
    for (const std::string path :
         {"/console/sign-in.j", "/console/sign-in.js/", "/console/index.html"}) {
        INFO(path);
        CHECK(c.handle(request("GET", path, host)).status == 404);
    }
}

} // namespace console_tests
