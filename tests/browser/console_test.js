// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Cirraya
//
// The web console in a real browser: Chromium's virtual WebAuthn
// authenticator plays the person's passkey. The owner sets the console up
// from the setup link, signs out and in again, reads Home and Things in each
// language, by keyboard, with no Content-Security-Policy violation.
// Usage: node console_test.js KANHE
"use strict";
const assert = require("node:assert/strict");
const { spawn, execFileSync } = require("node:child_process");
const fs = require("node:fs");
const net = require("node:net");
const os = require("node:os");
const path = require("node:path");
const { chromium } = require("playwright");

const kanhe = path.resolve(process.argv[2]);
// The programs beside kanhe: a command line's first word may name one.
const programOf = (args) =>
  ["bo", "kanhe-console", "kanhe-index"].includes(args[0])
    ? [path.join(path.dirname(kanhe), args[0]), args.slice(1)]
    : [kanhe, args];
const work = fs.mkdtempSync(path.join(os.tmpdir(), "kanhe-console-"));
const env = { ...process.env, KANHE_PASSPHRASE: "console test", KANHE_LEDGER: path.join(work, "ledger") };
const run = (...args) => execFileSync(...programOf(args), { cwd: work, env, encoding: "utf8" });

function freePort() {
  return new Promise((resolve) => {
    const server = net.createServer();
    server.listen(0, "127.0.0.1", () => {
      const { port } = server.address();
      server.close(() => resolve(port));
    });
  });
}

async function waitRunning() {
  for (let i = 0; i < 300; i++) {
    if (JSON.parse(run("kanhe-console", "status", "--json")).running) return;
    await new Promise((r) => setTimeout(r, 100));
  }
  throw new Error("the console did not start");
}

(async () => {
  for (const k of ["root", "log"]) run("key", "generate", "--out", k + ".key");
  const idFrom = (text) => text.match(/[0-9a-f]{64}/)[0];
  const ledgerId = idFrom(run("init", "--org", "Console Test Org", "--root-key", "root.key", "--log-key",
                              "log.key"));
  const record = idFrom(run("record", "issue", "--as", "root.key", "--type", "example.document/1",
                            "--field", "result=pass"));
  // Sealed keys, the log key among them: the console starts locked, and
  // serves the ledger once unlocked.
  fs.writeFileSync(path.join(work, "unlock.txt"), "the unlock passphrase of this test\n");
  run("kanhe-console", "key", "init", "--unlock-file", "unlock.txt");
  run("kanhe-console", "key", "import", "log", "log.key");

  const port = await freePort();
  const start = () => spawn(...programOf(["kanhe-console", "run", "--port", String(port), "--quiet"]), { cwd: work, env });
  let consoleProcess = start();
  let browser;
  try {
    await waitRunning();
    const base = `http://localhost:${port}/console/`;
    const setup = JSON.parse(run("kanhe-console", "setup-link", "--json")).link;
    assert.ok(setup.startsWith(base + "#/enroll/khi_"));

    browser = await chromium.launch();
    await require("./console_modules").checkModules(browser, base);
    const context = await browser.newContext({ locale: "en-GB" });
    const page = await context.newPage();
    const violations = [];
    page.on("console", (m) => {
      if (/Content Security Policy|Refused to/.test(m.text())) violations.push(m.text());
    });
    page.on("pageerror", (e) => violations.push(String(e)));
    const cdp = await context.newCDPSession(page);
    await cdp.send("WebAuthn.enable");
    await cdp.send("WebAuthn.addVirtualAuthenticator", { options: {
      protocol: "ctap2", transport: "internal", hasResidentKey: true, hasUserVerification: true,
      isUserVerified: true, automaticPresenceSimulation: true, hasPrf: true } });

    // The invitation stays in memory through a failed initial read. Retrying
    // must not require pasting the code back into the address bar.
    await page.route("**/i18n/en.json", (route) => route.fulfill({ status: 503 }), { times: 1 });
    await page.goto(setup);
    await page.getByText("Could not load the console.").waitFor();
    assert.equal(new URL(page.url()).hash, "#/enroll");
    await page.getByRole("button", { name: "Retry", exact: true }).click();
    await page.getByRole("heading", { name: "Register your passkey" }).waitFor();
    assert.ok(!page.url().includes("khi_"), "the code is taken out of the address");
    // A shortcut installed during setup must open the console, never the invitation.
    const manifest = await cdp.send("Page.getAppManifest");
    assert.equal(manifest.url, base + "console.webmanifest");
    assert.deepEqual(manifest.errors, []);
    assert.equal(manifest.manifest.id, base);
    assert.equal(manifest.manifest.startUrl, base);
    assert.equal(manifest.manifest.scope, base);
    assert.equal(manifest.manifest.display, "kStandalone");
    const icon = await page.evaluate(async () => {
      const image = new Image();
      image.src = document.querySelector('link[rel="icon"]').href;
      await image.decode();
      return image.naturalWidth;
    });
    assert.ok(icon >= 512);
    await page.getByLabel("Your name").fill("Alice");
    await page.getByLabel("This device's name (optional)").fill("test laptop");
    await page.getByRole("button", { name: "Register a passkey" }).click();
    await page.getByRole("heading", { name: "Home" }).waitFor();
    await page.getByText("Signed in as Alice (owner)").waitFor();
    // Locked: the ledger waits, and the owner unlocks it with the passphrase.
    await page.getByText("This console is locked").waitFor();
    await page.getByText("The ledger shows here once the console is unlocked.").waitFor();
    await page.getByLabel("Passphrase or recovery code").fill("not it");
    await page.getByRole("button", { name: "Unlock" }).click();
    await page.getByText("That does not unlock the console.").waitFor();
    await page.getByLabel("Passphrase or recovery code").fill("the unlock passphrase of this test");
    await page.getByRole("button", { name: "Unlock" }).click();
    await page.getByText("This console is locked").waitFor({ state: "detached" });
    await page.getByRole("heading", { name: "Home" }).waitFor();
    await page.getByText("Console Test Org").waitFor();
    const people = JSON.parse(run("kanhe-console", "user", "list", "--json"));
    assert.equal(people.users[0].name, "Alice");
    assert.equal(people.users[0].role, "owner");
    assert.equal(people.users[0].passkeys[0].label, "test laptop");

    // Home links to the actual record. The complete ID is available without
    // taking up the whole header, and the backup shortcut reaches its form.
    const recent = page.locator(".recent a").first();
    await recent.waitFor();
    const scripts = await page.evaluate(() => performance.getEntriesByType("resource")
      .map((entry) => new URL(entry.name).pathname));
    for (const name of ["projects.js", "cases.js", "case-evidence.js", "rules.js", "verify.js"]) {
      assert.ok(!scripts.includes("/console/" + name), "Home loaded " + name);
    }
    assert.equal(await recent.getAttribute("href"), `#/thing/${record}`);
    await require("./console_work").checkWork(page);
    assert.equal(await page.locator(".cover .id").isVisible(), false);
    await page.locator(".cover summary").click();
    assert.equal(await page.locator(".cover .id").innerText(), ledgerId);
    await page.getByRole("link", { name: "Find a record" }).click();
    await page.locator("#search-text:focus").waitFor();
    await page.getByRole("link", { name: "Home" }).click();
    await page.getByRole("link", { name: "Manage backups" }).click();
    await page.locator("#backups-title:focus").waitFor();
    await page.getByLabel("Backup folder").fill("unfinished");
    await page.getByLabel("Jump to section").selectOption({ label: "Keys" });
    assert.equal(await page.getByLabel("Backup folder").inputValue(), "unfinished");

    // Both window controls resize the existing page without discarding edits.
    const main = page.locator("main");
    const width = (await main.boundingBox()).width;
    await page.getByRole("button", { name: "Hide navigation" }).click();
    assert.equal(await page.locator("#nav").isVisible(), false);
    assert.ok((await main.boundingBox()).width > width);
    await page.getByRole("button", { name: "Maximize workspace" }).click();
    assert.equal(await page.locator("#expand").getAttribute("aria-pressed"), "true");
    assert.equal(await page.locator("body").evaluate((body) => body.clientWidth + body.clientLeft * 2),
                 page.viewportSize().width);
    await page.getByRole("button", { name: "Restore workspace" }).click();
    await page.getByRole("button", { name: "Show navigation" }).click();
    assert.equal((await main.boundingBox()).width, width);
    assert.equal(await page.getByLabel("Backup folder").inputValue(), "unfinished");

    // Move past a closed branch, enter it, return to its parent and close
    // it again. Go to must still find and reveal a link inside that branch.
    const branch = page.locator("#nav summary").nth(1);
    await branch.focus();
    await page.keyboard.press("ArrowLeft");
    assert.equal(await page.locator('#nav [data-route="certificates"]').isVisible(), false);
    await page.keyboard.press("ArrowDown");
    assert.equal(await page.locator("#nav summary:focus").innerText(), "Administration");
    await page.keyboard.press("ArrowUp");
    await page.keyboard.press("ArrowRight");
    await page.keyboard.press("ArrowRight");
    assert.equal(await page.locator("#nav a:focus").innerText(), "Kinds");
    await page.keyboard.press("ArrowLeft");
    await page.keyboard.press("ArrowLeft");

    // The switcher is local, keyboard operable and dismissible. The
    // currently selected section also covers the certificates page.
    await page.keyboard.press("Control+k");
    const switcher = page.getByRole("dialog");
    const query = switcher.getByRole("textbox");
    await query.fill("zzz missing");
    await switcher.getByText("No matching pages or actions.").waitFor();
    await page.keyboard.press("Escape");
    await switcher.waitFor({ state: "hidden" });
    assert.equal(await page.getByLabel("Backup folder").inputValue(), "unfinished");
    await page.keyboard.press("Meta+k");
    await query.fill("cert");
    await page.keyboard.press("ArrowDown");
    assert.equal(await page.locator("#switcher a:focus").innerText(), "Certificates");
    await page.keyboard.press("Enter");
    await page.locator('#nav [data-route="certificates"][aria-current="page"]').waitFor();
    await page.getByRole("heading", { name: "Certificates", level: 1 }).waitFor();

    // A complete ID opens the existing record route, only on confirmation.
    const reads = [];
    const trackRecord = (request) => {
      if (request.url().includes("/console/api/records/")) reads.push(request.url());
    };
    page.on("request", trackRecord);
    await page.keyboard.press("Control+k");
    await query.fill(record.slice(1));
    assert.equal(await switcher.getByRole("link").count(), 0);
    await query.fill(` ${record.toUpperCase()} `);
    assert.equal(await switcher.getByRole("link", { name: /^Open record/ }).getAttribute("href"),
                 `#/thing/${record}`);
    await query.fill(record + "x");
    assert.equal(await switcher.getByRole("link").count(), 0);
    await query.fill(record);
    assert.equal(reads.length, 0);
    await page.keyboard.press("Enter");
    await page.locator("main dd.id").filter({ hasText: record }).waitFor();
    page.off("request", trackRecord);
    assert.ok(reads[0].endsWith(`/records/${record}`));

    // Things, reached by keyboard.
    await page.getByRole("link", { name: "Things" }).focus();
    await page.keyboard.press("Enter");
    await page.getByRole("heading", { name: "Things" }).waitFor();
    await page.getByRole("cell", { name: "example.document/1", exact: true }).waitFor();
    const snapshot = await page.locator("main").ariaSnapshot();
    assert.match(snapshot, /heading "Things" \[level=1\]/);
    assert.match(snapshot, /table "Records"/);
    assert.equal(await page.getByRole("link", { name: "Things" }).getAttribute("aria-current"), "page");

    // Skipping the navigation must keep the current route and its content.
    await page.locator(".skip").focus();
    await page.keyboard.press("Enter");
    assert.equal(await page.locator("main:focus").count(), 1);
    assert.ok(page.url().endsWith("#/things"));
    await page.locator("#search-text").fill("this tab only");
    await page.locator("#search-text").press("Enter");
    assert.equal(await page.evaluate(() => JSON.stringify(localStorage).includes("this tab only")), false);
    assert.ok(page.url().endsWith("#/things"));

    // A delayed page cannot replace the next destination. Its previous
    // content stops taking input as soon as navigation starts.
    let releaseHome;
    const gate = new Promise((resolve) => { releaseHome = resolve; });
    await page.route("**/console/api/home", async (route) => {
      await gate;
      await route.continue();
    }, { times: 1 });
    const fetching = page.waitForRequest("**/console/api/home");
    await page.getByRole("link", { name: "Home" }).click();
    await fetching;
    assert.equal(await page.locator("main").evaluate((main) => main.inert), true);
    await page.getByRole("link", { name: "Verify", exact: true }).click();
    await page.locator("#verify-proof").waitFor();
    const late = page.waitForResponse("**/console/api/home");
    releaseHome();
    await (await late).finished();
    await page.waitForLoadState("networkidle");
    assert.equal(await page.locator("#verify-proof").isVisible(), true);

    // Nodes without a search index still link to their newest records.
    await page.route("**/console/api/search/**", (route) => route.fulfill({ status: 503, json: {} }));
    await page.getByRole("link", { name: "Home" }).click();
    await recent.waitFor();
    assert.equal(await recent.getAttribute("href"), `#/thing/${record}`);
    await page.getByRole("link", { name: "Find a record" }).click();
    await page.getByRole("cell", { name: "example.document/1", exact: true }).waitFor();
    assert.equal(await page.locator("#search-text").count(), 0);
    await page.unroute("**/console/api/search/**");

    // Signing out forgets the session; signing in takes the passkey again.
    await branch.click();
    await page.locator("#pane").click();
    await page.locator("#expand").click();
    await page.getByRole("button", { name: "Sign out" }).click();
    await page.getByRole("heading", { name: "Sign in" }).waitFor();
    assert.equal(JSON.parse(run("kanhe-console", "status", "--json")).sessions, 0);
    assert.equal(await page.evaluate(() => sessionStorage.getItem("kanhe.filters")), null);
    assert.equal(await page.locator("#jump").isVisible(), false);
    assert.equal(await page.locator("#nav").isVisible(), false);
    await page.getByRole("button", { name: "Sign in with a passkey" }).click();
    await page.getByRole("heading", { name: "Home" }).waitFor();
    assert.equal(await page.locator('#nav [data-route="certificates"]').isVisible(), true);
    assert.equal(await page.locator("#expand").getAttribute("aria-pressed"), "false");
    // Signed in while unlocked, the owner's passkey got a slot of its own...
    const slots = JSON.parse(run("kanhe-console", "key", "list", "--json")).slots.map((x) => x.kind).sort();
    assert.deepEqual(slots, ["passkey", "passphrase", "recovery"]);
    // ...so after a restart, signing in with it unlocks the console.
    run("kanhe-console", "stop");
    consoleProcess = start();
    await waitRunning();
    await page.goto(base);
    await page.getByRole("button", { name: "Sign in with a passkey" }).click();
    await page.getByRole("heading", { name: "Home" }).waitFor();
    assert.equal(await page.getByText("This console is locked").count(), 0);

    // Alice acts as a person of the ledger: her key sealed in the console,
    // her console passkey registered for her on the ledger, and a delegation
    // that requires her presence.
    run("key", "generate", "--out", "alice.key");
    const alice = idFrom(run("actor", "add", "--as", "root.key", "--kind", "person", "--name", "Alice",
                             "--key", "alice.key"));
    run("kanhe-console", "key", "import", "alice", "alice.key");
    run("kanhe-console", "user", "link", "Alice", "--actor", alice, "--key", "alice");
    run("kanhe-console", "user", "passkeys", "Alice", "--out", "passkeys");
    run("actor", "set-presence", alice, "--as", "root.key", "--add", "--credential", "passkeys/Alice-1.passkey");
    run("delegation", "grant", "--as", "root.key", "--to", alice, "--allow", "record-endorse,record-revoke",
        "--days", "30", "--require-presence");

    // Prepared, then cancelled: nothing is signed.
    await page.getByRole("link", { name: "Things" }).click();
    await page.getByRole("button", { name: "Endorse or revoke this example.document/1 record" }).click();
    await page.getByLabel("Role of the endorsement").fill("cancelled");
    await page.getByRole("button", { name: "Prepare" }).click();
    await page.getByRole("heading", { name: "Confirm with your passkey" }).waitFor();
    await page.getByRole("button", { name: "Cancel" }).click();
    await page.getByRole("heading", { name: "Things" }).waitFor();

    // Prepared and approved with one tap.
    await page.getByRole("button", { name: "Endorse or revoke this example.document/1 record" }).click();
    await page.getByLabel("Role of the endorsement").fill("reviewed");
    await page.getByRole("button", { name: "Prepare" }).click();
    await page.getByText("Endorse a record").waitFor();
    await page.getByText("reviewed").waitFor();
    // The page decoded the bytes and computed their challenge itself.
    await page.getByText("Checked in this browser").waitFor();
    await page.getByRole("button", { name: "Confirm with your passkey" }).click();
    await page.getByRole("heading", { name: "Done" }).waitFor();
    let shown = JSON.parse(run("record", "show", record, "--json"));
    assert.deepEqual(shown.endorsements.map((e) => e.role), ["reviewed"]);

    // A console answer that describes something else than what it would have
    // signed: the page notices, and nothing is signed.
    await page.route("**/console/api/prepare", async (route) => {
      const response = await route.fetch();
      const answer = await response.json();
      answer.summary.role = "something else";
      await route.fulfill({ response, json: answer });
    });
    await page.getByRole("button", { name: "Things" }).click();
    await page.getByRole("button", { name: "Endorse or revoke this example.document/1 record" }).click();
    await page.getByLabel("Role of the endorsement").fill("tampered");
    await page.getByRole("button", { name: "Prepare" }).click();
    await page.getByText("does not match what it asked you to sign").waitFor();
    assert.equal(await page.getByRole("button", { name: "Confirm with your passkey" }).count(), 0);
    await page.unroute("**/console/api/prepare");
    shown = JSON.parse(run("record", "show", record, "--json"));
    assert.deepEqual(shown.endorsements.map((e) => e.role), ["reviewed"]);

    // A tap the console refuses (its signature damaged on the way) ends that
    // approval: the console took what it prepared, so the page offers no
    // second try of the same, only going back to prepare it again.
    await page.route("**/console/api/approve", async (route) => {
      const sent = JSON.parse(route.request().postData());
      await route.continue({ postData: JSON.stringify({ ...sent, signature: "AAAA" }) });
    });
    await page.getByRole("button", { name: "Things" }).click();
    await page.getByRole("button", { name: "Endorse or revoke this example.document/1 record" }).click();
    await page.getByLabel("Role of the endorsement").fill("refused");
    await page.getByRole("button", { name: "Prepare" }).click();
    await page.getByText("Checked in this browser").waitFor();
    await page.getByRole("button", { name: "Confirm with your passkey" }).click();
    await page.getByText("go back and prepare it again").waitFor();
    assert.equal(await page.getByRole("button", { name: "Confirm with your passkey" }).isDisabled(), true);
    await page.unroute("**/console/api/approve");
    await page.getByRole("button", { name: "Cancel" }).click();
    await page.getByRole("heading", { name: "Things" }).waitFor();
    shown = JSON.parse(run("record", "show", record, "--json"));
    assert.deepEqual(shown.endorsements.map((e) => e.role), ["reviewed"]);

    // Anyone verifying the evidence sees Alice was present, verified, on this console.
    run("checkpoint", "create", "--log-key", "log.key");
    run("export", record, "--log-key", "log.key", "--out", "bundle.cbor");
    const report = JSON.parse(run("verify", "bundle.cbor", "--ledger-id", ledgerId, "--json"));
    assert.equal(report.verified, true);
    const present = report.events.filter((e) => e.presence);
    assert.equal(present.length, 1);
    assert.equal(present[0].presence.user_verified, true);
    assert.match(run("verify", "bundle.cbor", "--ledger-id", ledgerId), /present: passkey, user verified/);

    // The page in the other two languages, from its own catalogs.
    await page.getByRole("link", { name: "Home" }).click();
    await page.getByRole("heading", { name: "Home" }).waitFor();
    await page.getByLabel("Language").selectOption("zh-Hant-HK");
    await page.getByRole("heading", { name: "首頁" }).waitFor();
    assert.equal(await page.evaluate(() => document.documentElement.lang), "zh-Hant-HK");
    await page.getByLabel("語言").selectOption("zh-Hans-CN");
    await page.getByRole("heading", { name: "首页" }).waitFor();
    await page.getByRole("link", { name: "物件" }).click();
    await page.getByRole("heading", { name: "物件" }).waitFor();

    // A used setup link registers nothing more.
    await page.goto(setup);
    await page.getByRole("button", { name: "注册通行密钥" }).click();
    await page.getByRole("alert").waitFor();

    // On a phone's width, the page is one column and still reads.
    await page.setViewportSize({ width: 375, height: 800 });
    await page.goto(base);
    await page.getByRole("heading", { name: "首页" }).waitFor();

    assert.deepEqual(violations, [], "no CSP violation or script error");

    // Trusted Types are enforced: no string becomes HTML on the console's
    // pages (tried on a page of its own, whose refusal is expected).
    const probe = await context.newPage();
    await probe.goto(base);
    const sink = await probe.evaluate(() => {
      try {
        document.createElement("div").innerHTML = "<b>bold</b>";
        return "allowed";
      } catch (e) {
        return e.name;
      }
    });
    assert.equal(sink, "TypeError", "innerHTML with a string is refused");
    await probe.close();
    await require("./console_work").expireWork(page);
    assert.deepEqual(violations, [], "no CSP violation or script error on expiry");
    console.log("console browser test: passed");
  } finally {
    if (browser) await browser.close();
    try {
      run("kanhe-console", "stop");
    } catch {
      // Not running: nothing to stop.
    }
    consoleProcess.kill();
    fs.rmSync(work, { recursive: true, force: true });
  }
})().catch((e) => {
  console.error(e);
  process.exit(1);
});
