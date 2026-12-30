// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Cirraya

// One isolated team. There are no mocked requests or shared sign-in tokens.
// Usage: node console_projects_test.js KANHE
"use strict";

const assert = require("node:assert/strict");
const { spawn, execFileSync } = require("node:child_process");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { chromium } = require("playwright");
const { delay, violations, freePort, button, heading, enroll, api } = require("./console_team");

const work = fs.mkdtempSync(path.join(os.tmpdir(), "kanhe-projects-"));
const ledger = path.join(work, "ledger");
const kanhe = path.resolve(process.argv[2]);
const app = path.join(path.dirname(kanhe), "kanhe-console");
const env = Object.fromEntries(Object.entries(process.env).filter(([name]) => !name.startsWith("KANHE_")));
Object.assign(env, { HOME: work, KANHE_LEDGER: ledger, KANHE_NO_BROWSER: "1" });
const cli = (...args) => execFileSync(app, args, { cwd: work, env, encoding: "utf8", timeout: 30000 });
const snapshot = (page) => api(page, "projects").then(({ status, data }) => {
  assert.equal(status, 200);
  return data;
});
const control = (page, name) => page.locator('#project-editor [name="' + name + '"]');
const row = (page, id) => page.locator('#project-results [data-task="' + id + '"]');
const editor = (page, action) => page.locator("#project-" + action).click();
const open = async (page, project = "", task = "") => {
  await page.bringToFront();
  const hash = ["#/projects", project, task].filter(Boolean).join("/");
  if (new URL(page.url()).hash === hash) {
    await page.reload();
  } else {
    const old = await page.locator("#projects").elementHandle({ timeout: 200 }).catch(() => null);
    await page.goto(new URL(hash, page.url()).href);
    if (old) await old.waitForElementState("hidden");
  }
  await page.locator("#projects h1").waitFor();
};

// The first navigation may fetch the workspace and its screen together.
// Hold the controller while the response and helper modules arrive.
// The list must reuse them and leave the task views for a later visit.
async function firstVisit(page) {
  let release;
  const held = new Promise((resolve) => { release = resolve; });
  await page.route("**/projects.js", async (route) => {
    await held;
    await route.continue();
  }, { times: 1 });
  const helpers = ["project-discussion.js", "project-editor.js", "project-schedule.js"];
  const requests = [];
  const count = (r) => {
    if (r.method() !== "GET") return;
    const name = path.basename(new URL(r.url()).pathname);
    if (name === "projects" || /^projects?(-[a-z]+)?\.js$/.test(name)) requests.push(name);
  };
  page.on("request", count);
  try {
    const script = page.waitForRequest("**/projects.js");
    const ready = ["api/projects", ...helpers].map((name) => page.waitForResponse("**/" + name));
    await page.locator('#nav [data-route="projects"]').click();
    const [, ...responses] = await Promise.all([script, ...ready]);
    for (const response of responses) assert.equal(response.status(), 200);
  } finally {
    release();
  }
  await page.locator("#projects h1").waitFor();
  page.off("request", count);
  assert.deepEqual(requests.sort(), ["projects", "projects.js", ...helpers].sort());
}

async function join(owner, name, role = "member") {
  await owner.bringToFront();
  await owner.locator("#invite-name").fill(name);
  await owner.locator("#invite-role").selectOption(role);
  await button(owner, "Make an invitation link").click();
  const url = await owner.getByLabel("The invitation for " + name + ":").inputValue();
  return enroll(owner.context().browser(), url, name);
}

async function submit(page, expected = 200) {
  const old = await page.locator("#projects").elementHandle();
  const written = page.waitForResponse((r) => r.url().endsWith("/api/projects") && r.request().method() === "POST");
  await page.locator('#project-editor button[type="submit"]').click();
  const response = await written;
  const data = await response.json();
  assert.equal(response.status(), expected, JSON.stringify(data));
  if (expected === 200) {
    await old.waitForElementState("hidden");
    await page.locator("#projects h1").waitFor();
  }
  return data;
}

async function makeTask(page, title, owner, date, { before, status, milestone } = {}) {
  await editor(page, "create_task");
  await control(page, "title").fill(title);
  await control(page, "owner").selectOption(owner);
  await control(page, "estimate").fill("45");
  await control(page, "due").fill("2027-07-" + date);
  if (before) await page.locator('#project-editor [name="depends"][value="' + before + '"]').check();
  if (milestone) await control(page, "milestone").check();
  if (status) await control(page, "status").selectOption(status);
  const added = await submit(page);
  await heading(page, title);
  await page.locator("#project-back").click();
  await page.locator("#project-view-list").waitFor();
  return added.task;
}

async function narrow(page, width) {
  await page.setViewportSize({ width, height: 760 });
  const overflow = await page.evaluate(() => [document.documentElement, document.querySelector("main"),
    document.querySelector("#projects"), document.querySelector("#project-dialog")].filter(Boolean)
    .filter((el) => el.scrollWidth > el.clientWidth + 1).map((el) => [el.id, el.scrollWidth, el.clientWidth]));
  assert.deepEqual(overflow, [], "horizontal overflow at " + width + ": " + JSON.stringify(overflow));
}

async function views(page, first, second, last) {
  for (const width of [320, 375, 1280]) {
    for (const view of ["list", "board", "calendar", "timeline", "workload"]) {
      await page.locator("#project-view-" + view).click();
      await narrow(page, width);
      for (const id of [first, second, last]) await row(page, id).first().waitFor();
      if (view === "calendar") {
        assert.equal(await page.locator('[data-date="2027-07-14"] [data-task="' + second + '"]').count(), 1);
      } else if (view === "timeline") {
        assert.equal(await page.locator(".project-timeline [data-task]").first().getAttribute("data-task"), first);
        assert.equal(await row(page, last).locator("svg .milestone").count(), 1);
        assert.equal(await row(page, last).locator('a[href$="/' + second + '"]').count(), 1);
      }
    }
  }
  // Find a task outside the displayed month, then browse away deliberately.
  await page.locator("#project-view-calendar").click();
  const month = page.locator('#project-results input[type="month"]');
  await button(page, "Next month").click();
  assert.equal(await month.inputValue(), "2027-08");
  await page.locator("#project-search").fill("guest");
  assert.equal(await month.inputValue(), "2027-07");
  assert.equal(await row(page, second).count(), 1);
  await button(page, "Next month").click();
  await page.locator("#project-view-list").click();
  await page.locator("#project-view-calendar").click();
  assert.equal(await month.inputValue(), "2027-08");
  await page.locator("#project-search").fill("");
  await page.locator("#project-view-board").click();
  await page.locator("#project-filter-focus").selectOption("waiting");
  assert.equal(await row(page, last).count(), 1);
  assert.equal(await row(page, second).count(), 0);
  await page.locator("#project-filter-focus").selectOption("");
  await page.locator("#project-search").fill("guest");
  assert.equal(await page.locator("#project-results [data-task]").count(), 1);
  await row(page, second).getByRole("link").press("Enter");
  await page.locator("#project-back").click();
  assert.equal(await page.locator("#project-search").inputValue(), "guest");
  assert.equal(await page.locator("#project-view-board").getAttribute("aria-pressed"), "true");
  await page.locator("#project-search").fill("");
  // The same keyboard action exists without dragging. Dependencies guard
  // both forms, including a direct API submission.
  await row(page, last).dragTo(page.locator(".project-board [data-status=done] h3"));
  await page.locator(".project-board [data-status=done] [role=alert]").waitFor();
  assert.equal(await page.locator("#project-editor").count(), 0);
  await row(page, last).locator(".project-move").press("Enter");
  assert.equal(await control(page, "status").locator('option[value="done"]').isDisabled(), true);
  await page.keyboard.press("Escape");
  await row(page, second).locator(".project-move").press("Enter");
  // Cancel and reopen in the same frame, before a queued close event fires.
  const editors = await row(page, second).locator(".project-move").evaluate((move) => {
    document.querySelector('#project-editor .actions button[type="button"]').click();
    move.click();
    return document.querySelectorAll("#project-editor").length;
  });
  assert.equal(editors, 1);
  await control(page, "status").selectOption("doing");
  await submit(page);
  await page.locator('[data-status="doing"] [data-task="' + second + '"]').waitFor();
}

async function handover(owner, clara, kim, project, task, to) {
  await open(clara, project, task);
  await editor(clara, "comment");
  await control(clara, "text").fill("Can you check the guest list? <em>Draft</em>");
  await clara.locator('#project-editor [name="mentions"][value="' + to + '"]').check();
  const note = (await submit(clara)).comment;
  const first = clara.locator('[data-comment="' + note + '"]');
  assert.equal(await first.locator("em").count(), 0);
  assert.match(await first.innerText(), /<em>Draft<\/em>/);
  assert.equal((await snapshot(kim)).notifications[0].action, "mention");
  await editor(clara, "offer");
  await control(clara, "to").selectOption(to);
  await control(clara, "note").fill("Confirm the final headcount before sending invitations.");
  await narrow(clara, 320);
  await submit(clara);
  const state = await snapshot(clara);
  const current = state.projects[0];
  assert.equal(current.tasks.find((t) => t.id === task).owner, state.me);
  assert.equal((await api(owner, "projects", {
    project, task, revision: current.revision, action: "accept",
  })).status, 403, "even a manager cannot accept for Kim");

  await kim.bringToFront();
  await kim.locator(".work-refresh:enabled").click();
  await kim.locator(".work-refresh:enabled").waitFor();
  await kim.locator(".work-filters select:has(option[value=projects])").selectOption("projects");
  await kim.locator(".work-filters input[type=search]").fill("guest");
  const item = kim.locator(".work-row").filter({ hasText: "guest" });
  await item.press("Enter");
  await kim.locator("#project-accept").waitFor();
  assert.equal(new URL(kim.url()).hash, "#/projects/" + project + "/" + task);
  await kim.locator('#projects [data-comment="' + note + '"] [data-action=reply]').click();
  await control(kim, "text").fill("Yes, I will take over.");
  await submit(kim);
  assert.equal((await snapshot(clara)).notifications[0].action, "reply");
  await narrow(kim, 375);
  await kim.setViewportSize({ width: 1280, height: 840 });
  await editor(kim, "accept");
  await submit(kim);
  assert.equal((await snapshot(kim)).projects[0].tasks.find((t) => t.id === task).owner, to);
  await editor(kim, "log_time");
  await control(kim, "minutes").fill("30");
  await submit(kim);
  assert.equal((await snapshot(kim)).projects[0].tasks.find((t) => t.id === task).spent, 30);
  await kim.locator("main > a.return").click();
  await kim.locator(".work-refresh:enabled").waitFor();
  assert.equal(await kim.locator(".work-row:focus").count(), 1);
  await open(kim);
  // A direct queue action should reveal messages even after closing the
  // inbox to work on the team schedule.
  await kim.locator("#project-notifications[open] summary").click();
  await kim.locator("#project-schedule").click();
  await kim.locator('#nav [data-route="home"]').click();
  await kim.locator(".work-refresh:enabled").waitFor();
  await kim.locator(".work-filters input[type=search]").fill("Unread project updates");
  await kim.locator(".work-row").filter({ hasText: "Unread project updates" }).press("Enter");
  await kim.locator("#project-notifications[open]:focus").waitFor();
  assert.equal(await kim.locator("#project-schedule-panel").count(), 1);
  // A new mention races with clearing the messages shown on the page.
  const revision = (await snapshot(clara)).projects[0].revision;
  assert.equal((await api(clara, "projects", { action: "comment", project, revision,
    text: "Please check the venue too.", mentions: [to] })).status, 200);
  await kim.evaluate(() => window.dispatchEvent(new Event("focus")));
  await kim.locator("#project-updates").waitFor();
  assert.doesNotMatch(await kim.locator("#project-updates").innerText(), /null/);
  const oldInbox = await kim.locator("#project-notifications").elementHandle();
  await kim.locator("#project-read-all").click();
  await oldInbox.waitForElementState("hidden");
  assert.equal((await snapshot(kim)).notifications.filter((n) => !n.read).length, 1);
  await kim.locator("#project-read-all").click();
  await kim.locator("#project-read-all").waitFor({ state: "detached" });
  assert.ok((await snapshot(kim)).notifications.every((n) => n.read));
  assert.ok((await snapshot(clara)).notifications.some((n) => !n.read));

  await open(clara, project, task);
  assert.equal(await clara.locator("#project-edit_task").count(), 0);
  await first.locator("[data-action=edit_comment]").click();
  await control(clara, "text").fill("List reviewed.");
  await submit(clara);
  await first.locator("[data-action=remove_comment]").click();
  await submit(clara);
  assert.ok(!(await first.innerText()).includes("List reviewed."));
}

async function conflicts(owner, kim, viewer, project, task) {
  await open(owner, project, task);
  await open(viewer, project, task);
  assert.equal(await viewer.locator("#project-comment, #project-log_time, #project-edit_task").count(), 0);
  const before = (await snapshot(viewer)).projects[0];
  assert.equal((await api(viewer, "projects", {
    project, task, revision: before.revision, action: "comment", text: "not allowed",
  })).status, 403);

  await editor(owner, "edit_task");
  await control(owner, "description").fill("Review closes at noon.");
  await open(kim, project, task);
  await editor(kim, "edit_task");
  await control(kim, "priority").selectOption("urgent");
  await submit(kim);
  await owner.bringToFront();
  await submit(owner, 409);
  await owner.locator("#project-review").click();
  await owner.locator("#project-latest").waitFor();
  assert.equal(await control(owner, "description").inputValue(), "Review closes at noon.");
  await submit(owner);
  const combined = (await snapshot(kim)).projects[0].tasks.find((t) => t.id === task);
  assert.equal(combined.priority, "urgent");
  assert.equal(combined.description, "Review closes at noon.");
  await editor(owner, "edit_task");
  await control(owner, "status").selectOption("done");
  await submit(owner);
  await owner.locator("#project-back").click();
  await editor(owner, "archive_project");
  await submit(owner);
  assert.equal(await owner.locator("#project-create_task, #project-comment").count(), 0);
  assert.deepEqual((await api(kim, "projects/work")).data.items, []);
  await editor(owner, "restore_project");
  await submit(owner);
  await owner.locator("#project-create_task").waitFor();
}

async function concurrentDependencies(owner, kim, project, task, original) {
  // Kim adds a new prerequisite while Owen's form has no checkbox for it.
  const existing = await makeTask(owner, "Check accessibility", "", "11", { status: "done" });
  await open(owner, project, task);
  await editor(owner, "edit_task");
  await owner.locator('#project-editor [name="depends"][value="' + existing + '"]').check();
  const revision = (await snapshot(kim)).projects[0].revision;
  const added = await api(kim, "projects", { action: "create_task", project, revision,
    title: "Check transport", status: "done" });
  assert.equal(added.status, 200);
  const other = await api(kim, "projects", { action: "edit_task", project, task,
    revision: added.data.revision, depends: [original, added.data.task] });
  assert.equal(other.status, 200);
  await submit(owner, 409);
  await owner.locator("#project-review").click();
  await owner.locator("#project-latest").waitFor();
  await submit(owner);
  const latest = (await snapshot(kim)).projects[0].tasks.find((row) => row.id === task);
  assert.deepEqual(latest.depends.sort(), [original, added.data.task, existing].sort());
  await owner.locator("#project-back").click();
  await owner.locator("#project-view-list").waitFor();
}

async function capacityPlan(owner, viewer, people, invitations) {
  // The same person has work in two different projects on the same day.
  const next = await api(owner, "projects", { action: "create_project", title: "Welcome pack" });
  assert.equal(next.status, 200);
  const extra = await api(owner, "projects", { action: "create_task", project: next.data.project,
    revision: next.data.revision, title: "Review map", owner: people.Kim, estimate: 30, due: "2027-07-16" });
  assert.equal(extra.status, 200);
  const path = "projects/schedule?start=2027-07-13";
  for (const invalid of ["projects/schedule", path + "&capacity=1.5", path + "&capacity=0",
                         path + "&capacity=1441", path + "&unrelated=value"]) {
    assert.equal((await api(viewer, invalid)).status, 400, invalid);
  }
  assert.equal((await api(owner, path, { action: "create_project", title: "No" })).status, 405);
  const report = await api(viewer, path + "&capacity=60");
  assert.equal(report.status, 200);
  assert.equal(report.data.people.find((p) => p.id === people.Kim).minutes[3], 75);
  const command = JSON.parse(cli("project", "schedule", "--start", "2027-07-13", "--capacity", "60", "--json"));
  assert.deepEqual(command.people, report.data.people);
  await open(owner);
  await owner.locator("#project-schedule").click();
  await owner.locator("#project-schedule-start").fill("2027-07-13");
  await owner.locator("#project-schedule-capacity").fill("60");
  await owner.locator("#project-schedule-apply").click();
  const grid = owner.locator("#project-schedule-results");
  const day = grid.locator('[data-person="' + people.Kim + '"] [data-date="2027-07-16"]');
  await grid.locator('[data-minutes="75"][data-over="15"]').first().waitFor();
  assert.equal(await day.getAttribute("data-over"), "15");
  await narrow(owner, 320);
  await owner.setViewportSize({ width: 1280, height: 840 });
  assert.equal(await grid.locator('[data-task="' + invitations + '"]').count(), 1);
  await grid.locator('[data-task="' + extra.data.task + '"] a').first().click();
  await heading(owner, "Review map");
  await editor(owner, "edit_task");
  await control(owner, "owner").selectOption(people.Clara);
  await submit(owner);
  await open(owner);
  await grid.locator('[data-person="' + people.Clara + '"] [data-minutes="30"]').first().waitFor();
  assert.equal(await day.getAttribute("data-minutes"), "45");
  assert.equal(await day.getAttribute("data-over"), null);
}

async function exercise(owner) {
  await owner.locator('#nav [data-route="people"]').click();
  const clara = await join(owner, "Clara");
  const kim = await join(owner, "Kim");
  const viewer = await join(owner, "Val", "viewer");
  const people = Object.fromEntries((await snapshot(owner)).people.map(({ name, id }) => [name, id]));
  assert.deepEqual(Object.keys(people).sort(), ["Clara", "Kim", "Owen"]);
  await owner.bringToFront();
  await firstVisit(owner);
  await editor(owner, "create_project");
  await control(owner, "title").fill("July open day");
  await control(owner, "start").fill("2027-07-01");
  await control(owner, "due").fill("2027-07-24");
  const project = (await submit(owner)).project;
  await heading(owner, "July open day");
  const first = await makeTask(owner, "Confirm venue", people.Clara, "07", { status: "done" });
  const second = await makeTask(owner, "Check guest list", people.Clara, "14", { before: first });
  const last = await makeTask(owner, "Send invitations", people.Kim, "16", { before: second, milestone: true });
  await views(owner, first, second, last);
  await handover(owner, clara, kim, project, second, people.Kim);
  await conflicts(owner, kim, viewer, project, second);
  await concurrentDependencies(owner, kim, project, last, second);
  for (const language of ["zh-Hans-CN", "zh-Hant-HK", "en"]) {
    const old = await owner.locator("#projects").elementHandle();
    await owner.locator("#language").selectOption(language);
    await old.waitForElementState("hidden");
    await owner.locator("#project-view-board").click();
    assert.equal(await owner.locator("html").getAttribute("lang"), language);
    await narrow(owner, 320);
    const text = await owner.locator("#projects").innerText();
    assert.doesNotMatch(text, /(?:project|work)\.[a-z]+/);
    if (language !== "en") assert.match(text, /\p{Script=Han}/u);
    await owner.setViewportSize({ width: 1280, height: 840 });
  }
  assert.equal(JSON.parse(cli("project", "show", project, "--json")).tasks.length, 5);
  await capacityPlan(owner, viewer, people, last);
  if (process.env.KANHE_CONSOLE_CAPTURES) {
    await require("./console_project_pictures")(owner, clara, kim, people, process.env.KANHE_CONSOLE_CAPTURES);
  }
}

(async () => {
  const port = await freePort();
  const server = spawn(app, ["run", "--port", String(port), "--quiet"], { cwd: work, env, stdio: "ignore" });
  let browser;
  try {
    const setup = path.join(ledger, "console", "setup-link");
    for (let i = 0; i < 300 && !fs.existsSync(setup); i++) await delay(100);
    browser = await chromium.launch();
    const owner = await enroll(browser, fs.readFileSync(setup, "utf8").trim(), "Owen", true);
    await exercise(owner);
    assert.deepEqual(violations, []);
    console.log("Projects, views, discussion, handover and concurrent edit checks passed.");
  } finally {
    await browser?.close();
    try { cli("stop"); } catch { server.kill(); }
    fs.rmSync(work, { recursive: true, force: true });
  }
})().catch((error) => { console.error(error); process.exitCode = 1; });
