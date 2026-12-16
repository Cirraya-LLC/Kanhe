// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Cirraya
//
// The walkthrough must work directly from a checkout with the network off.
"use strict";
const assert = require("node:assert/strict");
const path = require("node:path");
const { pathToFileURL } = require("node:url");
const { chromium } = require("playwright");

(async () => {
  const url = pathToFileURL(path.resolve(process.argv[2])).href;
  const browser = await chromium.launch();
  try {
    const page = await browser.newPage({ offline: true, reducedMotion: "reduce" });
    const errors = [];
    page.on("pageerror", (error) => errors.push(error.message));
    page.on("request", (r) => {
      if (!/^(file|data|blob):/.test(r.url())) errors.push(r.url());
    });
    await page.goto(url);
    assert.equal(await page.textContent("#play"), "Play");
    assert.ok(await page.isDisabled("#prev"));
    const steps = Number((await page.textContent("#step")).split("/")[1]);
    assert.ok(steps > 0);
    const firstCommand = await page.textContent("#command");
    const chapters = new Set();
    for (let i = 1; i <= steps; ++i) {
      assert.equal(Number((await page.textContent("#step")).split("/")[0]), i);
      chapters.add(await page.locator("nav [aria-current]").getAttribute("data-chapter"));
      for (const id of ["#title", "#action", "#why"]) assert.ok((await page.textContent(id)).trim());
      if (await page.isVisible("#screen")) {
        const size = await page.locator("#screen").evaluate(async (image) => {
          await image.decode();
          return [image.naturalWidth, image.naturalHeight];
        });
        assert.deepEqual(size, [1280, 900], "step " + i);
        assert.ok(await page.isVisible("#original"));
      } else {
        assert.ok(await page.textContent("#command"));
        assert.ok(await page.textContent("#output"));
      }
      if (i < steps) await page.click("#next");
    }
    assert.deepEqual([...chapters], ["receive", "review", "recover"]);
    assert.ok(await page.isDisabled("#next"));
    await page.setViewportSize({ width: 320, height: 640 });
    for (const chapter of chapters) {
      await page.click('[data-chapter="' + chapter + '"]');
      assert.equal(await page.evaluate(() => document.documentElement.scrollWidth), 320);
    }
    await page.keyboard.press("Home");
    assert.equal(await page.inputValue("#time"), "0");
    await page.click("#play");
    await page.waitForFunction(() => Number(document.querySelector("#time").value) > 0);
    // Pause with a frame in the middle of the click, as on a real press.
    const play = page.locator("#play");
    await play.hover();
    await page.mouse.down();
    const label = await play.evaluateHandle((button) => button.firstChild);
    const pressed = Number(await page.inputValue("#time"));
    await page.waitForFunction((start) => Number(document.querySelector("#time").value) > start, pressed);
    assert.ok(await label.evaluate((node) => node.isConnected), "keep the pressed label across frames");
    await label.dispose();
    await page.mouse.up();
    assert.equal(await page.textContent("#play"), "Play");
    await page.emulateMedia({ reducedMotion: "no-preference" });
    await page.reload();
    await page.locator("#time").evaluate((slider) => {
      slider.value = "1";
      slider.dispatchEvent(new Event("input"));
    });
    const typed = await page.textContent("#command");
    assert.ok(typed.length > 0 && typed.length < firstCommand.length && firstCommand.startsWith(typed));
    assert.equal(await page.textContent("#output"), "");
    await page.keyboard.press("ArrowRight");
    assert.ok((await page.textContent("#step")).startsWith("02 "));
    assert.deepEqual(errors, []);
    console.log("offline guide: " + steps + " steps, screen sizes, chapters, keyboard and playback passed");
  } finally {
    await browser.close();
  }
})().catch((error) => { console.error(error); process.exitCode = 1; });
