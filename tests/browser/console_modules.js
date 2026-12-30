// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Cirraya
//
// Exercise the real module loader on a separate signed-out tab. Deliberately
// hold or fail one read at a time. No fixed delay stands in for a response.
"use strict";

const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");

async function checkModules(browser, base) {
  const page = await browser.newPage({ locale: "en-GB" });
  const errors = [];
  const writes = [];
  const scripts = new Set();
  const catalogs = [];
  page.on("pageerror", (error) => errors.push(error.message));
  page.on("request", (request) => {
    const name = new URL(request.url()).pathname;
    if (name.endsWith(".js")) scripts.add(path.basename(name));
    if (name.startsWith("/console/i18n/")) catalogs.push(path.basename(name));
    if (request.method() !== "GET") writes.push(request.method());
  });
  const heading = (name) => page.getByRole("heading", { name, exact: true });
  const retry = page.getByRole("button", { name: "Retry", exact: true });
  const fail = (route) => route.fulfill({ status: 503, body: "" });

  try {
    await page.goto(base);
    await page.locator(".welcome button.primary:enabled").waitFor();
    assert.deepEqual(catalogs, ["en.json"]);
    assert.ok(scripts.has("sign-in.js"));
    for (const name of ["home.js", "work.js", "projects.js", "cases.js", "verify.js", "onboarding.js"]) {
      assert.ok(!scripts.has(name), "sign-in loaded " + name);
    }

    // A failed catalog read must leave the previous language usable.
    await page.route("**/i18n/zh-Hans-CN.json", fail, { times: 1 });
    const language = page.locator("#language");
    await language.selectOption("zh-Hans-CN");
    await page.getByText("Could not load that language. Select it again to retry.").waitFor();
    assert.equal(await language.inputValue(), "en");
    await language.selectOption("zh-Hans-CN");
    await page.locator('html[lang="zh-Hans-CN"] .welcome').waitFor();
    // A saved language needs just one catalog. If it becomes unavailable,
    // use English temporarily and keep the person's choice for the next visit.
    catalogs.length = 0;
    await page.reload();
    await page.locator('html[lang="zh-Hans-CN"] .welcome').waitFor();
    assert.deepEqual(catalogs, ["zh-Hans-CN.json"]);
    catalogs.length = 0;
    await page.route("**/i18n/zh-Hans-CN.json", fail, { times: 1 });
    await page.reload();
    await page.locator('html[lang="en"] .welcome').waitFor();
    assert.deepEqual(catalogs, ["zh-Hans-CN.json", "en.json"]);
    await page.reload();
    await page.locator('html[lang="zh-Hans-CN"] .welcome').waitFor();
    await language.selectOption("en");
    await page.locator('html[lang="en"] .welcome').waitFor();

    // A late import cannot replace a screen the person reached meanwhile.
    let resume;
    const held = new Promise((resolve) => { resume = resolve; });
    await page.route("**/verify.js", async (route) => {
      await held;
      await route.continue();
    }, { times: 1 });
    const requested = page.waitForRequest("**/verify.js");
    await page.locator(".welcome .check-proof").click();
    await requested;
    try {
      await page.evaluate(() => { location.hash = "#/recover"; });
      await heading("Recover with your recovery code").waitFor();
    } finally {
      resume();
    }
    await page.evaluate(async () => { await import("./verify.js"); });
    assert.ok(await heading("Recover with your recovery code").isVisible());
    assert.equal(await page.locator("#main").getAttribute("aria-busy"), null);

    // Failed module fetches can be remembered by the browser until reload.
    await page.route("**/verify.js", fail, { times: 1 });
    await page.goto(base + "#/verify", { waitUntil: "commit" });
    await page.reload();
    await page.getByText("Could not load this screen.", { exact: false }).waitFor();
    await retry.click();
    await heading("Verify a proof").waitFor();

    // Check every export/import binding, including less common screens.
    const web = path.resolve(__dirname, "../../apps/console/web");
    const modules = fs.readdirSync(web).filter((name) => name.endsWith(".js"));
    await page.evaluate(async (names) => {
      await Promise.all(names.map((name) => import("./" + name)));
    }, modules);
    assert.deepEqual(errors, []);
    assert.deepEqual(writes, []);
    console.log("Console modules: deferred screens, navigation, recovery and module imports passed");
  } finally {
    await page.close();
  }
}

module.exports = { checkModules };
