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
       "Check the headcount before sending invitations."],
  "zh-Hans-CN": ["7 月开放日", "确认场地", "复核名单", "发出邀请", "准备指示牌",
      "请复核名单，并确认能否接手。", "可以，我周四接手。", "发出邀请前，请再核对一次人数。"],
  "zh-Hant-HK": ["七月開放日", "確認場地", "覆核名單", "發出邀請", "準備指示牌",
      "請覆核名單，並確認能否接手。", "可以，我星期四接手。", "發出邀請前，請再核對一次人數。"],
};

module.exports = async (owner, clara, kim, people, directory) => {
  await owner.setViewportSize({ width: 1376, height: 996 });
  await kim.setViewportSize({ width: 1240, height: 1060 });
  for (const [language, [title, first, second, last, signs, note, response, offer]] of Object.entries(labels)) {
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
      await page.evaluate(() => document.fonts.ready);
      await page.locator("#projects").screenshot({ path: path.join(directory, language, name + ".png") });
    }
  }
};
