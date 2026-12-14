// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Cirraya
//
// Exercise partial reads with the signed-in page from console_test.js.
// The other browser suites cover the actions against real records.
"use strict";
const assert = require("node:assert/strict");

const sources = ["approvals", "inbox", "access", "automation"];
const complete = (page) => page.locator(".work-refresh:enabled").waitFor();
const rows = (page) => page.locator(".work-row");
const queue = (page) => page.locator("#work");
const refresh = async (page) => {
  await page.locator(".work-refresh").click();
  await complete(page);
};

// Deliberately independent of the browser's clock.
const time = Date.UTC(2034, 2, 10, 12);
const hour = 3600000;
const id = (n) => n.toString(16).padStart(64, "0");

function empty() {
  return {
    approvals: { time, waiting: [], sent: [], proposals: [] },
    inbox: { time, inbox: [], problems: [] },
    access: { time, asked_of_us: [], asked_by_us: [], granted: [], answered: [], may_act: true },
    automation: { time, requests: [], due: [], refused: [], locked: false, scan: "complete" },
  };
}

async function checkWork(page) {
  await complete(page);
  const failures = new Map();
  const calls = [];
  const data = empty();
  const network = "**/console/api/**";
  const route = (r) => {
    const url = new URL(r.request().url());
    const name = url.pathname.split("/").pop();
    calls.push([r.request().method(), name]);
    if (failures.has(name)) return r.fulfill({ status: failures.get(name), json: {} });
    if (name in data) return r.fulfill({ json: data[name] });
    return r.continue();
  };
  await page.route(network, route);
  const warning = (name) => queue(page).locator(`.work-warning[data-source="${name}"]`);
  const retry = async (name) => {
    calls.length = 0;
    await warning(name).getByRole("button").click();
    await complete(page);
    assert.deepEqual(calls, [["GET", name]], "only the affected read was repeated");
  };
  const emptyText = "No open items across the four sources.";
  await refresh(page);
  await page.getByText(emptyText).waitFor();
  for (const failed of [["inbox"], ["access"], ["inbox", "access"]]) {
    for (const name of failed) failures.set(name, 503);
    await refresh(page);
    assert.equal(await page.getByText(emptyText).count(), 0, "unknown is not empty");
    for (const name of sources) {
      assert.equal(await warning(name).count(), Number(failed.includes(name)));
    }
    for (const name of failed) {
      await warning(name).getByText(/Last complete check/).waitFor();
      failures.delete(name);
      await retry(name);
      assert.equal(await warning(name).count(), 0);
    }
    await page.getByText(emptyText).waitFor();
  }

  // A partial 200 keeps readable items. The reference, presentation, and
  // role of an entry must not come from the order the network replies in.
  data.inbox.problems.push({ peer: "<em>outside</em>", problem: "unavailable" });
  data.inbox.inbox.push({ peer: "Workshop", function: "inspect", arguments: "Room 10",
                          call: id(1), asks_us: true, until: new Date(time + 30 * hour).toISOString() });
  data.access.asked_of_us.push({ request: id(2), peer: "Studio", problem: "bad signature" });
  data.access.asked_by_us.push({ request: id(3), status: "waiting", purpose: "A reply",
                                peer: "Studio", record: id(30), until: time + 48 * hour });
  data.automation.requests.push({ id: id(4), instance: id(24), kind: "dispatch", overdue: true,
                                  deadline: time - hour });
  data.automation.due.push({ kind: "expiry", request: id(4), instance: id(24) });
  data.approvals.waiting.push({ id: id(5), type: "test", summary: "Room handover", signer: { name: "Sam" },
                                held_at: time - hour, state: "open", lapses_at: time + hour });
  data.approvals.proposals.push({ instance: id(6), position: 0, contract_name: "Workshop",
                                  function: "inspect", may_approve: true });
  data.approvals.sent.push({ id: id(7), type: "test", summary: "Finished", state: "registered" });
  await refresh(page);
  assert.equal(await rows(page).count(), 5, "skip completed work and merge duplicate expiries");
  assert.match(await rows(page).first().innerText(), /dispatch[\s\S]*Overdue/);
  await warning("inbox").getByText(/<em>outside<\/em>/).waitFor();
  assert.equal(await warning("inbox").locator("em").count(), 0);
  await warning("access").getByText(/Could not verify 1/).waitFor();
  await queue(page).getByRole("button", { name: "Urgent 2" }).click();
  assert.equal(await rows(page).count(), 2);
  await rows(page).first().focus();
  await page.keyboard.press("ArrowDown");
  await page.locator(".work-preview").getByText("Room handover").waitFor();
  assert.match(await page.locator(".work-row:focus").innerText(), /Within 24 h/);
  await page.keyboard.press("Home");
  assert.match(await page.locator(".work-row:focus").innerText(), /dispatch/);

  // Follow a stale reference by keyboard and preserve the selected item
  // and filter on return. No pending decision is submitted on the way.
  await page.route("**/console/api/instances/**", (r) => r.fulfill({ status: 404, json: {} }), { times: 1 });
  await page.keyboard.press("Enter");
  await page.getByText("This item is unavailable. Check the queue for its current status.").waitFor();
  await page.getByRole("link", { name: "Back to work queue" }).click();
  await complete(page);
  await page.locator(".work-row:focus").filter({ hasText: "dispatch" }).waitFor();
  assert.equal(await rows(page).count(), 2);

  // No retry replays a consent read, even after a mid-visit role change.
  await queue(page).getByRole("button", { name: "Team 2" }).click();
  await rows(page).filter({ hasText: "inspect" }).click();
  failures.set("open", 403);
  calls.length = 0;
  await page.getByRole("button", { name: "Read inspect from Workshop" }).click();
  await queue(page).getByRole("alert").waitFor();
  assert.deepEqual(calls, [["POST", "open"]]);
  failures.delete("open");
  data.inbox.problems = [];
  data.access.asked_of_us = [];
  await retry("access");
  await retry("inbox");
  assert.match(await page.locator('[role="option"][aria-selected="true"]').innerText(), /Workshop/);
  data.inbox.inbox.push({ peer: "Site", asks_us: true, call: "invalid", function: "inspect" });
  data.access.asked_by_us.push({ request: id(9), status: "delivered", purpose: "Restricted",
                                peer: "Studio", may_open: false });
  await refresh(page);
  await warning("inbox").getByText(/Some entries could not be read/).waitFor();
  assert.equal(await rows(page).count(), 3);
  await rows(page).filter({ hasText: "Restricted" }).click();
  await queue(page).getByText(/Only an authorized reader/).waitFor();
  assert.equal(await queue(page).getByRole("link").count(), 0);
  data.inbox.inbox.pop();
  data.access.asked_by_us.pop();
  await refresh(page);

  // The selected source and view survive a reload. Free text and references
  // are not added to browser storage or the address.
  await queue(page).getByLabel("Source", { exact: true }).selectOption("inbox");
  await queue(page).getByRole("searchbox").fill("Workshop");
  assert.equal(await page.evaluate(() => JSON.stringify(sessionStorage).includes("Workshop")), false);
  assert.ok(!page.url().includes("Workshop"));
  await page.reload();
  await complete(page);
  assert.equal(await queue(page).getByRole("searchbox").inputValue(), "");
  assert.equal(await rows(page).count(), 1);
  assert.equal(await queue(page).getByLabel("Source", { exact: true }).inputValue(), "inbox");
  assert.equal(await queue(page).getByRole("button", { name: "Team 1" }).getAttribute("aria-pressed"), "true");
  assert.equal(await queue(page).getByRole("button", { name: "Mine 0" }).count(), 1);
  await queue(page).getByRole("button", { name: "Reset" }).click();
  await queue(page).getByRole("searchbox").fill(id(6));
  assert.equal(await rows(page).count(), 1);
  assert.equal(await queue(page).getByRole("button", { name: "All 1" }).count(), 1);
  assert.equal(await queue(page).getByRole("button", { name: "Mine 1" }).count(), 1);
  assert.match(await rows(page).first().innerText(), /No deadline listed/);
  await queue(page).getByRole("searchbox").fill("");

  // A failed refresh drops stale rows, reports access denial without a
  // retry button, and leaves the other sources usable.
  failures.set("approvals", 403);
  failures.set("automation", 503);
  await refresh(page);
  await warning("approvals").getByText(/permission/).waitFor();
  assert.equal(await warning("approvals").getByRole("button").count(), 0);
  assert.equal(await rows(page).count(), 2);
  failures.delete("automation");
  data.automation.scan = "partial";
  data.automation.refused = [{ instance: id(10), function: "close", reason: "Rule would be refused" }];
  await retry("automation");
  assert.match(await rows(page).first().innerText(), /Blocked/);
  await rows(page).first().click();
  await page.getByText("Rule would be refused", { exact: true }).waitFor();
  await warning("automation").getByText(/incomplete/).waitFor();
  data.automation.scan = "complete";
  failures.clear();
  await refresh(page);
  // The shortcut also opens the queue and focuses the selected row.
  await page.keyboard.press("Control+k");
  await page.locator("#jump-query").fill("work queue");
  await page.keyboard.press("Enter");
  await page.waitForURL("**/#/work");
  await complete(page);
  await page.locator(".work-row:focus").waitFor();

  // A long list stays keyboard navigable at narrow widths. A letter in
  // a filter must not act as a shortcut elsewhere.
  for (let i = 50; i < 110; ++i) {
    data.inbox.inbox.push({ asks_us: true, call: id(i), peer: "Studio",
                            function: "inspect " + i, arguments: "a".repeat(420),
                            until: new Date(time + i * hour).toISOString() });
  }
  await refresh(page);
  const wide = page.viewportSize();
  for (const width of [320, 375, 768, 1024]) {
    await page.setViewportSize({ width, height: 720 });
    assert.ok(await queue(page).evaluate((q) => q.scrollWidth <= q.clientWidth + 1), `queue at ${width}`);
    if (width === 320) {
      await queue(page).getByRole("searchbox").fill("not in this queue");
      await queue(page).getByText("No items match these filters.").waitFor();
      await queue(page).getByRole("searchbox").fill("");
      await queue(page).locator(".work-compact").selectOption("team");
      await queue(page).getByLabel("Source", { exact: true }).selectOption("inbox");
      await rows(page).first().focus();
      await page.keyboard.press("End");
      assert.match(await page.locator(".work-row:focus").innerText(), /inspect 109/);
      await queue(page).getByRole("button", { name: "Reset" }).click();
    }
  }
  await page.setViewportSize(wide);
  // A 401 from the previous visit must not end the new one.
  let release;
  const gate = new Promise((resolve) => { release = resolve; });
  await page.route("**/console/api/access", async (r) => {
    await gate;
    await r.fulfill({ status: 401, json: {} });
  }, { times: 1 });
  const reading = page.waitForRequest("**/console/api/access");
  await page.locator(".work-refresh").click();
  await reading;
  await queue(page).getByText(/Checking Document requests…/).waitFor();
  assert.equal(await page.getByText(emptyText).count(), 0);
  await page.getByRole("link", { name: "Things" }).click();
  await page.locator("#search-text").waitFor();
  const late = page.waitForResponse("**/console/api/access");
  release();
  await (await late).finished();
  await page.waitForLoadState("networkidle");
  assert.equal(await page.locator("#search-text").isVisible(), true);
  await page.unroute(network, route);

  // In contrast, a failed top-level read or a transient session check
  // needs a way back without a new passkey ceremony.
  for (const name of ["home", "session"]) {
    await page.route(`**/console/api/${name}`, (r) => r.fulfill({ status: 503, json: {} }), { times: 1 });
    if (name === "home") await page.getByRole("link", { name: "Home" }).click();
    else await page.reload();
    await page.getByRole("button", { name: "Retry", exact: true }).click();
    await complete(page);
  }
  await page.locator(".recent a").first().waitFor();
  await page.route("**/console/api/inbox?refresh=1", (r) => r.abort("failed"), { times: 1 });
  await refresh(page);
  await warning("inbox").getByRole("button").click();
  await complete(page);
  assert.equal(await warning("inbox").count(), 0);
  await page.route("**/console/api/search/records?limit=5", (r) => r.fulfill({ status: 500, json: {} }), { times: 1 });
  await page.reload();
  await page.locator(".records").getByRole("button", { name: "Retry" }).click();
  await page.locator(".recent a").first().waitFor();
  console.log("work queue browser checks: passed");
}

async function expireWork(page) {
  await page.route("**/console/api/access", (r) => r.fulfill({ status: 401, json: {} }), { times: 1 });
  await page.reload();
  await page.getByRole("heading", { name: "登录", exact: true }).waitFor();
  assert.equal(await page.locator("#work").count(), 0);
  assert.equal(await page.evaluate(() => sessionStorage.getItem("kanhe.session")), null);
  assert.equal(await page.evaluate(() => sessionStorage.getItem("kanhe.filters")), null);
}

module.exports = { checkWork, expireWork };
