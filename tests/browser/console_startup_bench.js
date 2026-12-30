// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Cirraya

// On an idle runner with the same build flags and Playwright Chromium installed:
// node tests/browser/console_startup_bench.js /base/bin/kanhe /new/bin/kanhe [pairs] [language]
// Each bin directory contains kanhe, kanhe-console and bo. No existing ledger
// is used. Exclude setup, enrollment, browser launch and one warm-up per build.
//
// With HTTP cache disabled, time navigation start (or a link activation)
// to a laid-out control. Paint is outside this measurement. Static requests
// include HTML and non-API Resource Timing entries. JS bytes are decoded bodies.
// Project steps count only additional loads. Heap after GC and Linux console RSS
// are snapshots of the whole page and server respectively, not peak memory.
// Keep paired samples so timing changes can be checked against their spread.
"use strict";

const assert = require("node:assert/strict");
const { spawn } = require("node:child_process");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { chromium } = require("playwright");
const { api, delay, enroll, freePort, violations } = require("./console_team");

const language = process.argv[5] ?? "en";
const phases = {
  signIn: "#main .welcome button.primary:enabled",
  home: "#main:has(.work-refresh:enabled):not(:has(.work-warning)) .work-row",
  projects: "#projects [data-project] a",
  tasks: "#project-results [data-task] a",
  editor: '#project-editor [name="title"]',
};

// Runs inside the document. Timestamp the DOM change itself so the Playwright
// polling interval and transport latency do not enter the measured time.
function observe({ phase, selector, link }) {
  const start = link ? performance.now() : 0;
  const observer = new MutationObserver(() => {
    if (!document.querySelector(selector)?.getClientRects().length) return;
    observer.disconnect();
    performance.measure(phase, { start, end: performance.now() });
  });
  observer.observe(document, { childList: true, attributes: true, subtree: true });
  if (link) document.querySelector(link).click();
}

async function instrument(page, phase) {
  const cdp = await page.context().newCDPSession(page);
  await cdp.send("Network.enable");
  await cdp.send("Network.setCacheDisabled", { cacheDisabled: true });
  await page.addInitScript(observe, { phase, selector: phases[phase] });
  return { page, cdp };
}

async function measure({ page, cdp }, phase, server) {
  await page.waitForFunction((name) => performance.getEntriesByName(name, "measure").length,
    phase, { timeout: 15000 });
  const result = await page.evaluate(({ name, expectedLanguage }) => {
    if (document.documentElement.lang !== expectedLanguage) throw new Error("Unexpected language");
    const timing = performance.getEntriesByName(name, "measure")[0];
    const resources = performance.getEntriesByType("resource").filter((entry) =>
      entry.startTime >= timing.startTime && entry.responseEnd <= timing.startTime + timing.duration &&
      !new URL(entry.name).pathname.startsWith("/console/api/"));
    const scripts = resources.filter((entry) => new URL(entry.name).pathname.endsWith(".js"));
    const catalogs = resources.filter((entry) => new URL(entry.name).pathname.startsWith("/console/i18n/"));
    if (scripts.some((entry) => !entry.decodedBodySize)) throw new Error("Missing JS size");
    const html = timing.startTime === 0 ? performance.getEntriesByType("navigation") : [];
    return {
      readyMs: timing.duration,
      staticRequests: resources.length + html.length,
      staticBytes: [...html, ...resources].reduce((total, entry) => total + entry.encodedBodySize, 0),
      jsRequests: scripts.length,
      jsBytes: scripts.reduce((total, entry) => total + entry.decodedBodySize, 0),
      catalogRequests: catalogs.length,
      catalogBytes: catalogs.reduce((total, entry) => total + entry.decodedBodySize, 0),
    };
  }, { name: phase, expectedLanguage: language });
  if (phase === "signIn" || phase === "home") assert.ok(result.jsBytes > 0);
  await cdp.send("HeapProfiler.collectGarbage");
  result.jsHeapBytes = (await cdp.send("Runtime.getHeapUsage")).usedSize;
  if (process.platform === "linux") {
    const status = fs.readFileSync(`/proc/${server.pid}/status`, "utf8");
    const rss = status.match(/^VmRSS:\s+(\d+) kB/m);
    if (rss) result.consoleRssBytes = Number(rss[1]) * 1024;
    const anon = status.match(/^RssAnon:\s+(\d+) kB/m);
    if (anon) result.consoleAnonBytes = Number(anon[1]) * 1024;
  }
  return result;
}

async function start(browser, work, binary, servers) {
  fs.mkdirSync(work, { mode: 0o700 });
  const ledger = path.join(work, "ledger");
  const env = Object.fromEntries(Object.entries(process.env).filter(([k]) => !k.startsWith("KANHE_")));
  Object.assign(env, { HOME: work, KANHE_LEDGER: ledger, KANHE_NO_BROWSER: "1" });
  const port = await freePort();
  const app = path.join(path.dirname(binary), "kanhe-console");
  const server = spawn(app, ["run", "--port", String(port), "--quiet"], { cwd: work, env, stdio: "ignore" });
  servers.push(server);
  let failed = false;
  server.on("error", () => { failed = true; });
  const setup = path.join(ledger, "console", "setup-link");
  for (let i = 0; i < 300 && !fs.existsSync(setup); ++i) {
    if (failed || server.exitCode !== null || server.signalCode) throw new Error("Console exited");
    await delay(100);
  }
  const url = `http://localhost:${port}/console/`;
  const link = fs.readFileSync(setup, "utf8").trim();
  assert.ok(link.startsWith(url + "#/enroll/"));
  const owner = await enroll(browser, link, "Owen", true);
  const profile = await api(owner, "projects");
  assert.equal(profile.status, 200);
  const project = await api(owner, "projects", { action: "create_project", title: "Open day" });
  assert.equal(project.status, 200);
  const task = await api(owner, "projects", { action: "create_task", project: project.data.project,
    revision: project.data.revision, title: "Confirm venue", owner: profile.data.me });
  assert.equal(task.status, 200);
  // The guest uses the browser preference. The enrolled owner has a saved
  // choice that must survive reloading the document in the same tab.
  const guest = await browser.newPage({ locale: language === "en" ? "en-GB" : language });
  await owner.evaluate((value) => localStorage.setItem("kanhe.language", value), language);
  guest.on("pageerror", () => violations.push("Sign-in error"));
  return { url, server, guest: await instrument(guest, "signIn"), owner: await instrument(owner, "home") };
}

async function sample({ url, server, guest, owner }, label) {
  stage = label + " sign-in";
  await guest.page.bringToFront();
  await guest.page.goto(url);
  const signIn = await measure(guest, "signIn", server);
  stage = label + " home";
  await owner.page.bringToFront();
  // Keep the passkey session in its original tab, but load a fresh document.
  await owner.page.evaluate(() => history.replaceState(null, "", location.pathname));
  await owner.page.reload();
  const home = await measure(owner, "home", server);
  const result = { signIn, home };
  // Time the list, its first project and the empty editor separately.
  // Never submit a form or change the shared fixture between samples.
  for (const [phase, link] of [
    ["projects", '#nav [data-route="projects"]'],
    ["tasks", phases.projects],
    ["editor", "#project-create_task"],
  ]) {
    stage = label + " " + phase;
    await owner.page.evaluate(observe, { phase, selector: phases[phase], link });
    result[phase] = await measure(owner, phase, server);
  }
  await owner.page.keyboard.press("Escape");
  await owner.page.locator("#project-dialog").waitFor({ state: "detached" });
  assert.equal(violations.length, 0);
  return result;
}

function medians(samples) {
  const result = {};
  for (const phase of Object.keys(phases)) {
    result[phase] = {};
    for (const key of Object.keys(samples[0][phase])) {
      const values = samples.map((row) => row[phase][key]).sort((a, b) => a - b);
      const middle = Math.floor(values.length / 2);
      const median = (values[middle] + values[values.length - 1 - middle]) / 2;
      result[phase][key] = Number(median.toFixed(2));
    }
  }
  return result;
}

async function stop(server) {
  if (!server.pid || server.exitCode !== null || server.signalCode) return;
  const closed = new Promise((resolve) => server.once("close", resolve));
  server.kill("SIGTERM");
  const timer = setTimeout(() => server.kill("SIGKILL"), 5000);
  await closed;
  clearTimeout(timer);
}

let stage = "arguments";
(async () => {
  const binaries = process.argv.slice(2, 4);
  const pairs = Number(process.argv[4] ?? 10);
  assert.ok(binaries.length === 2 && process.argv.length <= 6 && binaries.every(path.isAbsolute));
  assert.ok(["en", "zh-Hant-HK", "zh-Hans-CN"].includes(language));
  assert.ok(Number.isInteger(pairs) && pairs >= 1 && pairs <= 100);
  for (const file of binaries) fs.accessSync(file, fs.constants.X_OK);
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "kanhe-bench-"));
  const servers = [];
  let browser;
  try {
    stage = "Chromium launch";
    // Fail closed for non-loopback traffic without intercepting each local
    // request through Playwright, which would penalize smaller ES modules.
    browser = await chromium.launch({ args: [
      "--disable-background-networking", "--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE localhost",
      "--proxy-server=http://blocked.invalid:80", "--proxy-bypass-list=localhost",
    ] });
    const runs = [];
    for (const [index, name] of ["base", "candidate"].entries()) {
      stage = name + " setup";
      const instance = await start(browser, path.join(root, name), binaries[index], servers);
      await sample(instance, name + " warm-up");
      runs.push({ name, instance, samples: [] });
    }
    for (let i = 0; i < pairs; ++i) {
      for (const run of i % 2 ? [runs[1], runs[0]] : runs) {
        run.samples.push(await sample(run.instance, `${run.name} pair ${i + 1}`));
      }
    }
    const median = Object.fromEntries(runs.map(({ name, samples }) => [name, medians(samples)]));
    const samples = Object.fromEntries(runs.map(({ name, samples }) => [name, samples]));
    console.log(JSON.stringify({ chromium: browser.version(), language, pairs, median, samples }));
  } finally {
    try {
      await browser?.close();
    } finally {
      await Promise.all(servers.map(stop));
      fs.rmSync(root, { recursive: true, force: true });
    }
  }
})().catch((error) => {
  // Playwright errors can embed the private one-use enrollment link.
  console.error(`Console comparison failed at ${stage} (${error.name}).`);
  process.exitCode = 1;
});
