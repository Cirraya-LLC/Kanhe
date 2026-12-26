// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Cirraya

// Optional illustrations of the real console on the team's temporary ledger.
// Only the project area and the selected task are captured.
"use strict";
const assert = require("node:assert/strict");
const path = require("node:path");
const { api } = require("./console_team");

const labels = {
  en: ["July open day", "Confirm venue", "Check guest list", "Send invitations", "Prepare signs",
       "Please review the list and confirm you can take over.", "I can take over on Thursday.",
       "Check the headcount before sending invitations.", "Volunteers", "Review the rota"],
  "zh-Hans-CN": ["7 月开放日", "确认场地", "复核名单", "发出邀请", "准备指示牌",
      "请复核名单，并确认能否接手。", "可以，我周四接手。", "发出邀请前，请再核对一次人数。", "志愿者", "核对值班表"],
  "zh-Hant-HK": ["七月開放日", "確認場地", "覆核名單", "發出邀請", "準備指示牌",
      "請覆核名單，並確認能否接手。", "可以，我星期四接手。", "發出邀請前，請再核對一次人數。", "義工", "核對當值表"],
};

async function capture(page, area, file) {
  await page.evaluate(() => document.fonts.ready);
  await area.scrollIntoViewIfNeeded();
  const fits = await area.evaluate((node) => {
    const box = node.getBoundingClientRect();
    const body = node.closest("main").getBoundingClientRect();
    return box.top >= body.top && box.bottom <= body.bottom && box.left >= body.left && box.right <= body.right;
  });
  assert.ok(fits, "The illustration must fit the console without clipping");
  await area.screenshot({ path: file });
}

module.exports = async (owner, clara, kim, people, directory) => {
  for (const page of [owner, kim]) {
    await page.bringToFront();
    await page.setViewportSize({ width: 1320, height: 1550 });
    if (await page.locator("#expand").getAttribute("aria-pressed") !== "true") await page.locator("#expand").click();
  }
  for (const [language, words] of Object.entries(labels)) {
    const [title, first, second, last, signs, note, response, offer, group, rota] = words;
    // Use just this language's two projects for the weekly overview.
    for (const old of (await api(owner, "projects")).data.projects) {
      if (!old.archived) assert.equal((await api(owner, "projects", {
        action: "archive_project", project: old.id, revision: old.revision,
      })).status, 200);
    }
    const picture = (name) => path.join(directory, language, name + ".png");
    let revision, project;
    const change = async (page, action, fields) => {
      const input = project ? { project, revision, action, ...fields } : { action, ...fields };
      const result = await api(page, "projects", input);
      assert.equal(result.status, 200, JSON.stringify(result.data));
      ({ revision, project } = result.data);
      return result.data;
    };
    await change(owner, "create_project", { title, start: "2027-07-01", due: "2027-07-24" });
    const venue = await change(owner, "create_task", { title: first, owner: people.Clara,
      start: "2027-07-01", due: "2027-07-07", status: "done", estimate: 30 });
    const { task } = await change(owner, "create_task", { title: second, owner: people.Clara,
      depends: [venue.task], status: "doing", start: "2027-07-08", due: "2027-07-14", priority: "high", estimate: 45 });
    await change(owner, "create_task", { title: last, owner: people.Kim, due: "2027-07-16",
      depends: [task], milestone: true });
    await change(owner, "create_task", { title: signs, owner: people.Owen, status: "blocked", due: "2027-07-20" });
    await change(clara, "log_time", { task, minutes: 20 });
    const { comment } = await change(clara, "comment", { task, text: note, mentions: [people.Kim] });
    await change(clara, "offer", { task, to: people.Kim, note: offer });
    await change(kim, "comment", { task, text: response, reply: comment });
    for (const [page, name, route] of [[owner, "board", project], [kim, "discussion", project + "/" + task]]) {
      await page.bringToFront();
      await page.goto(new URL("#/projects/" + route, page.url()).href);
      const heading = page.locator("#projects h1").filter({ hasText: page === owner ? title : second });
      await heading.waitFor();
      if (await page.locator("#language").inputValue() !== language) {
        const old = await heading.elementHandle();
        await page.locator("#language").selectOption(language);
        await old.waitForElementState("hidden");
        await heading.waitFor();
      }
      if (page === owner) await page.locator("#project-view-board").click();
      else await page.locator("#project-accept").waitFor();
      await capture(page, page.locator("#projects"), picture(name));
      if (page === owner) {
        for (const view of ["calendar", "timeline"]) {
          await page.locator("#project-view-" + view).click();
          await capture(page, page.locator(".project-views"), picture(view));
        }
      }
    }
    await owner.bringToFront();
    project = "";
    await change(owner, "create_project", { title: group });
    await change(owner, "create_task", { title: rota, owner: people.Clara, due: "2027-07-09", estimate: 60 });
    await owner.goto(new URL("#/projects", owner.url()).href);
    await owner.locator("#project-schedule").click();
    await owner.locator("#project-schedule-start").fill("2027-07-08");
    await owner.locator("#project-schedule-capacity").fill("60");
    await owner.locator("#project-schedule-apply").click();
    await owner.locator('[data-date="2027-07-09"][data-over="4"]').waitFor();
    await capture(owner, owner.locator("#project-schedule-panel"), picture("schedule"));
  }
};
