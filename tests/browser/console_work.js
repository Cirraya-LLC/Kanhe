// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Cirraya
//
// Exercise partial reads with the signed-in page from console_test.js.
// The other browser suites cover the actions against real records.
"use strict";
const assert = require("node:assert/strict");

const sources = ["approvals", "inbox", "access", "automation", "cases", "projects"];
const emptyText = "No open items across all sources.";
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
    cases: { time, as_of: 130, next: null, complete: true, scan: "complete", instances: [] },
    projects: { time, items: [], unread: 0, latest: "", complete: true },
  };
}

async function checkCases(page, data, failures, warning, retry) {
  const work = queue(page);
  const source = work.getByLabel("Source", { exact: true });
  const search = work.getByRole("searchbox");
  const preview = work.locator(".work-preview");
  const link = preview.getByRole("link");
  const incomplete = async () => {
    assert.equal(await warning("cases").count(), 1);
    assert.equal(await work.getByText(emptyText).count(), 0);
    assert.equal(await work.locator(".work-resolved").count(), 0);
  };

  // A truncated or lagging index cannot establish that nothing is left,
  // even if the visible page contains no rows.
  Object.assign(data.cases, { complete: false, scan: "partial", next: "more" });
  await refresh(page);
  await incomplete();
  assert.ok(await work.locator(".work-empty").isVisible());
  const partial = await warning("cases").locator("div").innerText();
  Object.assign(data.cases, { scan: "lagging", next: null });
  await retry("cases");
  await incomplete();
  assert.notEqual(await warning("cases").locator("div").innerText(), partial);
  data.cases = { time, complete: true, scan: "complete" };
  await retry("cases");
  await incomplete();

  // Two instances can have the same human label. Only the full instance
  // id connects a case to an approval or a request.
  data.cases = empty().cases;
  const assigned = { id: id(11), reference: "Desk-7", contract_name: "Review", status: "new",
                     next_action: "collect_copy", next_role: "clerk", remaining: 3,
                     people: [{ id: id(77), name: "Alice", reader: true }] };
  data.cases.instances = [
    assigned,
    { ...assigned, id: id(12), people: [{ id: id(78), name: "Jo", reader: false }] },
    { id: id(13), reference: "Desk-8", contract_name: "Review", pending: 1 },
    { id: id(14), reference: "Desk-9", contract_name: "Review", open_requests: 1 },
  ];
  data.approvals.proposals.push({ instance: id(13), function: "confirm", contract_name: "Review",
                                 may_approve: true, arguments_cbor: "a0", proposed_at: time - hour });
  data.automation.requests.push({ id: id(15), instance: id(14), kind: "dispatch", overdue: true,
                                  deadline: time - hour });
  await refresh(page);
  assert.equal(await warning("cases").count(), 0);
  assert.equal(await rows(page).count(), 4, "linked work appears once");
  assert.equal(await source.locator('option[value="cases"]').textContent(), "Cases");
  assert.equal(await rows(page).filter({ hasText: "Desk-8" }).count(), 1);
  assert.equal(await rows(page).filter({ hasText: "Desk-9" }).count(), 1);
  const twins = rows(page).filter({ hasText: "Desk-7" });
  assert.equal(await twins.count(), 2);
  for (const [number, name] of [[11, "Alice"], [12, "Jo"]]) {
    await twins.filter({ hasText: name }).click();
    assert.equal(await link.getAttribute("href"), `#/instance/${id(number)}`);
    assert.match(await preview.locator(".work-note").innerText(), /collect copy[\s\S]*3/);
  }
  await search.fill(id(14));
  assert.equal(await rows(page).count(), 1);
  assert.match(await rows(page).first().innerText(), /Desk-9[\s\S]*dispatch/);
  assert.equal(await preview.locator(".work-ref .id").textContent(), id(15));
  await search.fill("");
  assert.match(await rows(page).filter({ hasText: "Desk-8" }).innerText(), /confirm/);
  assert.equal(await work.getByRole("button", { name: "Mine 2" }).count(), 1);

  // The case view keeps both the urgency of the request and the personal
  // approval assignment, while linking to the underlying instance.
  await source.selectOption("cases");
  assert.equal(await rows(page).count(), 4);
  assert.equal(await rows(page).first().getAttribute("data-urgency"), "late");
  assert.equal(await preview.locator(".work-ref .id").textContent(), id(14));
  assert.equal(await link.getAttribute("href"), `#/instance/${id(14)}`);
  await work.getByRole("button", { name: "Mine 2" }).click();
  assert.equal(await rows(page).count(), 2);
  await rows(page).filter({ hasText: "Desk-8" }).click();
  assert.equal(await link.getAttribute("href"), `#/instance/${id(13)}`);
  await page.route(`**/console/api/instances/${id(13)}*`,
                   (r) => r.fulfill({ status: 404, json: {} }), { times: 1 });
  await link.click();
  await page.getByText("This item is unavailable. Check the queue for its current status.").waitFor();
  failures.set("cases", 503);
  await page.getByRole("link", { name: "Back to work queue" }).click();
  await complete(page);
  await incomplete();
  assert.equal(await source.inputValue(), "cases");
  assert.equal(await rows(page).count(), 0, "no stale action on return");
  await work.getByRole("button", { name: "Reset" }).click();
  assert.equal(await rows(page).count(), 2, "both independent actions are still available");
  assert.equal(await rows(page).filter({ hasText: "dispatch" }).count(), 1);
  assert.equal(await rows(page).filter({ hasText: "confirm" }).count(), 1);
  assert.equal(await rows(page).filter({ hasText: "Desk-" }).count(), 0);
  failures.delete("cases");
  Object.assign(data.cases, { complete: false, scan: "partial", next: "more" });
  await retry("cases");
  await incomplete();
  assert.equal(await rows(page).count(), 4, "partial data is still useful");
  data.cases.instances.push({ id: id(16), reference: "Closed", final: true },
                            { id: "unknown", reference: "Invalid" });
  Object.assign(data.cases, { complete: true, scan: "complete", next: null });
  await retry("cases");
  await incomplete();
  assert.equal(await rows(page).count(), 4);
  data.cases.instances.length = 4;
  await retry("cases");
  assert.equal(await warning("cases").count(), 0);
  assert.equal(await rows(page).count(), 4);
  Object.assign(data, empty());
  await refresh(page);
  await work.getByText(emptyText).waitFor();
}

async function checkProjectWork(page, data) {
  const work = queue(page);
  const task = { project: id(20), name: "Open day", owner: "Lee", status: "todo", priority: "normal",
                 due: "", mine: false, incoming: false, handoff: false, former: false, waiting: false };
  const offered = { ...task, incoming: true, handoff: true };
  data.projects.items = [
    { ...task, id: id(21), title: "Routine", mine: true },
    { ...task, id: id(22), title: "Expedite", priority: "urgent" },
    { ...offered, id: id(23), title: "Future", due: "2034-05-20" },
    { ...offered, id: id(24), title: "Undated" },
    { ...offered, id: id(25), title: "Missed", due: "2034-03-08" },
    { ...task, id: id(26), title: "Outgoing", handoff: true, mine: true },
  ];
  await refresh(page);
  assert.equal(await rows(page).count(), 6);
  assert.match(await rows(page).first().innerText(), /Missed[\s\S]*Overdue/);
  const titles = await rows(page).locator(".work-description strong").allTextContents();
  assert.deepEqual(titles.slice(4), ["Open day · Routine", "Open day · Outgoing"]);
  await work.getByRole("button", { name: "Urgent 4", exact: true }).click();
  assert.equal(await rows(page).count(), 4);
  assert.equal(await rows(page).filter({ hasText: /Routine|Outgoing/ }).count(), 0);
  const urgent = rows(page).filter({ hasText: "Expedite" });
  assert.match(await urgent.innerText(), /Urgent[\s\S]*No deadline listed/);
  const future = rows(page).filter({ hasText: "Future" });
  assert.match(await future.innerText(), /Handover for you/);
  assert.equal(await future.locator(".work-when").innerText(), "2034-05-20");
  const undated = rows(page).filter({ hasText: "Undated" });
  assert.equal(await undated.locator(".work-when").innerText(), "No deadline listed");
  await future.click();
  assert.equal(await work.locator(".work-preview a.button").getAttribute("href"), `#/projects/${id(20)}/${id(23)}`);
  await work.getByRole("button", { name: "Reset" }).click();
  // The combined queue ranks blockers first, but the dedicated project
  // source preserves the service's handover and priority order.
  data.projects.items = [
    { ...offered, id: id(24), title: "Undated" },
    { ...task, id: id(22), title: "Expedite", priority: "urgent" },
    { ...task, id: id(27), title: "Waiting", status: "blocked" },
  ];
  data.projects.unread = 2;
  data.projects.latest = id(28);
  await refresh(page);
  assert.match(await rows(page).first().innerText(), /Waiting/);
  await work.getByLabel("Source", { exact: true }).selectOption("projects");
  assert.deepEqual(await rows(page).locator(".work-description strong").allTextContents(), [
    "Unread project updates · 2", "Open day · Undated", "Open day · Expedite", "Open day · Waiting",
  ]);
  await work.getByRole("button", { name: "Reset" }).click();
  data.projects = empty().projects;
  await refresh(page);
  await work.getByText(emptyText).waitFor();
}

async function checkWork(page) {
  await complete(page);
  const failures = new Map();
  const calls = [];
  const data = empty();
  const network = "**/console/api/**";
  const route = (r) => {
    const url = new URL(r.request().url());
    const name = url.pathname.endsWith("/search/instances") && url.searchParams.get("work") === "1"
      ? "cases" : url.pathname.endsWith("/projects/work") ? "projects" : url.pathname.split("/").pop();
    calls.push([r.request().method(), name]);
    if (failures.has(name)) {
      const json = name === "cases" ? { error: { code: "index_unavailable" } } : {};
      return r.fulfill({ status: failures.get(name), json });
    }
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
  await refresh(page);
  await page.getByText(emptyText).waitFor();
  assert.equal(await queue(page).locator(".work-checks li").count(), sources.length);
  for (const failed of [["inbox"], ["access"], ["cases"], ["projects"], ["inbox", "access"]]) {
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
  await checkCases(page, data, failures, warning, retry);
  data.projects.complete = false;
  await refresh(page);
  await warning("projects").waitFor();
  assert.equal(await page.getByText(emptyText).count(), 0);
  data.projects = empty().projects;
  await retry("projects");
  await page.getByText(emptyText).waitFor();
  await checkProjectWork(page, data);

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
