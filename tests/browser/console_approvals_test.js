// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Cirraya
//
// Approvals and guardians in the console, in real browsers, one for each
// person. Alice sets up a console and approves Chan, Lee, and Wong as
// people; what Wong signs needs 2 of Chan and Lee, within 7 days. Wong
// registers a purchase order: the page says before his tap who must
// approve it, and it is sent for approval instead of registered. Chan sees
// it waiting on Home, checks it in his browser (its id recomputed from its
// bytes, its fields against what it commits to), and approves it with his
// passkey; Lee approves it too, and it is registered with both approvals.
// An agent revises it through MCP. Only the reviewer with access to the
// prior private values can compare them. Each approval binds the revision.
// Then Alice sets 2 of Alice, Chan, and Lee as the organization's
// guardians: the new guardians approve, and the setting takes effect. The
// command line agrees at each step.
// Usage: node console_approvals_test.js KANHE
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
const work = fs.mkdtempSync(path.join(os.tmpdir(), "kanhe-approvals-"));

function freePort() {
  return new Promise((resolve) => {
    const server = net.createServer();
    server.listen(0, "127.0.0.1", () => {
      const { port } = server.address();
      server.close(() => resolve(port));
    });
  });
}

/// A browser context with a passkey of its own, and what goes wrong in it.
async function personIn(browser, name) {
  const context = await browser.newContext({ locale: "en-GB", acceptDownloads: true });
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
  return { name, page, violations };
}

/// Confirms what the page shows, checked in the browser, with the passkey.
async function confirm(page, what, button = "Confirm with your passkey") {
  await page.getByRole("heading", { name: "Confirm with your passkey" }).waitFor();
  await page.getByText("Checked in this browser").waitFor();
  if (what) await page.getByText(what, { exact: true }).first().waitFor();
  await page.getByRole("button", { name: button }).click();
}

/// Approves the first statement waiting for this person's approval, from
/// Home: checked in the browser, then the passkey's tap.
async function approveWaiting(page, what) {
  await page.getByRole("link", { name: "Home" }).click();
  await page.getByRole("link", { name: "1 waiting for your approval" }).waitFor();
  await page.getByRole("button", { name: "Mine 1" }).click();
  await page.getByRole("option", { name: new RegExp(what) }).click();
  await page.getByRole("link", { name: "Review request" }).click();
  await page.getByRole("heading", { name: "Approve someone else's statement" }).waitFor();
  await page.getByText("Checked in this browser: these are the statement's own bytes").waitFor();
  await page.getByRole("button", { name: "Approve with your passkey" }).click();
  await page.getByRole("heading", { name: "Approved" }).waitFor();
}

(async () => {
  const port = await freePort();
  const ledger = path.join(work, "ledger");
  const env = { ...process.env, KANHE_LEDGER: ledger, KANHE_NO_BROWSER: "1", HOME: work };
  const run = (...args) => execFileSync(...programOf(args), { cwd: work, env, encoding: "utf8" });
  const console_ = spawn(...programOf(["kanhe-console", "run", "--port", String(port), "--quiet"]),
                         { cwd: work, env });
  for (let i = 0; i < 300 && !fs.existsSync(path.join(ledger, "console", "setup-link")); i++) {
    await new Promise((r) => setTimeout(r, 100));
  }
  const browser = await chromium.launch();
  const people = [];
  let current;
  try {
    const alice = await personIn(browser, "Alice");
    people.push(alice);
    current = alice;
    const a = alice.page;
    await a.goto(fs.readFileSync(path.join(ledger, "console", "setup-link"), "utf8").trim());
    await a.getByLabel("Your name").fill("Alice");
    await a.getByRole("button", { name: "Create my passkey" }).click();
    await a.getByRole("heading", { name: "Your recovery code" }).waitFor();
    await a.getByLabel("I have printed or saved my recovery code").check();
    await a.getByRole("button", { name: "Continue" }).click();
    await a.getByRole("button", { name: "Not now" }).click();
    await a.getByRole("heading", { name: "Home" }).waitFor();
    const sheet = path.join(work, "po.json");
    fs.writeFileSync(sheet, JSON.stringify({
      sheet: 1, kind: "document", type: "example.org.po/1", name: "Purchase order", files: "none",
      fields: [{ name: "item", label: "Item", required: true },
               { name: "account", label: "Account" }, { name: "amount", label: "Amount" },
               { name: "counterparty", label: "Counterparty" },
               { name: "reference", label: "Reference", private: false }] }));
    run("kanhe-console", "kind", "add", sheet);

    // Chan, Lee, and Wong register passkeys in their own browsers; Alice
    // approves each. What Wong signs needs 2 of Chan and Lee.
    const others = {};
    await a.getByRole("link", { name: "People", exact: true }).click();
    await a.getByRole("heading", { name: "People", level: 1 }).waitFor();
    for (const name of ["Chan Tai Man", "Lee Ka Yan", "Wong Siu Ming"]) {
      current = alice;
      await a.getByLabel("Name", { exact: true }).fill(name);
      await a.getByRole("button", { name: "Make an invitation link" }).click();
      const link = await a.getByLabel(`The invitation for ${name}:`).inputValue();
      const person = await personIn(browser, name);
      people.push(person);
      others[name] = person.page;
      current = person;
      await person.page.goto(link);
      await person.page.getByLabel("Your name").fill(name);
      await person.page.getByRole("button", { name: "Register a passkey" }).click();
      await person.page.getByRole("heading", { name: "Home" }).waitFor();
      current = alice;
      await a.reload();
      await a.getByRole("button", { name: `Approve ${name}` }).click();
      await a.getByRole("heading", { name: `Approve ${name}` }).waitFor();
      // Lee can approve a proposal but has no access to the old record's vault.
      if (name === "Lee Ka Yan") {
        await a.locator("#may-register").uncheck();
        await a.locator("#may-act").uncheck();
      }
      if (name === "Wong Siu Ming") {
        await a.getByLabel("Others must approve what they sign").check();
        await a.getByLabel("How many must approve").fill("2");
        await a.getByLabel("Chan Tai Man", { exact: true }).check();
        await a.getByLabel("Lee Ka Yan", { exact: true }).check();
      }
      await a.getByRole("button", { name: "Approve (3 taps)" }).click();
      for (const [i, what] of [[1, "Register a person"], [2, "Register their passkeys"],
                               [3, "Grant what they may do"]]) {
        await a.getByText(`Step ${i} of 3`).waitFor();
        await confirm(a, what);
      }
      await a.getByRole("heading", { name: "Done" }).waitFor();
      // The address is still #/people: the link would not draw the screen
      // again, the button does.
      await a.getByRole("button", { name: "People" }).click();
      await a.getByRole("heading", { name: "People", level: 1 }).waitFor();
    }
    // The People screen says who approves for whom.
    // Approvers are listed as the rule keeps them, by their ids.
    const both = "(Chan Tai Man, Lee Ka Yan|Lee Ka Yan, Chan Tai Man)";
    await a.getByRole("cell", { name: new RegExp(`needs approval: 2 of ${both}, within 7 days`) }).waitFor();
    await a.getByRole("cell", { name: "Wong Siu Ming (2 of 2)" }).first().waitFor();

    // Wong registers a purchase order: before the tap, the page says who
    // must approve it; it is sent for approval, not registered.
    const w = others["Wong Siu Ming"];
    current = people.find((p) => p.page === w);
    await w.evaluate(() => { location.hash = "#/new"; });
    await w.getByLabel("Item (required)").fill("Ten chairs");
    await w.getByLabel("Account", { exact: true }).fill("001");
    await w.getByLabel("Amount", { exact: true }).fill("1200 HKD");
    await w.getByLabel("Counterparty", { exact: true }).fill("Example Workshop");
    await w.getByLabel("Reference", { exact: true }).fill("Order 7");
    await w.getByRole("button", { name: "Prepare" }).click();
    await w.getByText(new RegExp(`^Others must approve this before it is registered: 2 of ${both}, within 7 days\\.$`))
      .waitFor();
    await w.getByLabel("A note for them (optional)").fill("For the new meeting room");
    await confirm(w, "Register a document", "Confirm and send for approval");
    await w.getByRole("heading", { name: "Sent for approval" }).waitFor();
    const records = () => {
      const listed = JSON.parse(run("record", "list", "--json"));
      return (Array.isArray(listed) ? listed : listed.records)
        .filter((r) => (r.record_type ?? r.type) === "example.org.po/1");
    };
    assert.equal(records().length, 0, "held, not registered");
    await w.getByRole("button", { name: "Approvals" }).click();
    await w.getByRole("heading", { name: "Sent for approval", level: 2 }).waitFor();
    await w.getByText("2 more").first().waitFor();

    // Chan approves it, checked in his browser: its fields came with it.
    const c = others["Chan Tai Man"];
    current = people.find((p) => p.page === c);
    await c.reload();
    await approveWaiting(c, "Register a document");
    await c.getByText("Your approval is kept. It needs more before it is registered.").waitFor();
    assert.equal(records().length, 0, "one approval of two");

    // Lee looks first: the item as Wong typed it, and Wong's note.
    const l = others["Lee Ka Yan"];
    current = people.find((p) => p.page === l);
    await l.reload();
    await l.getByRole("link", { name: "1 waiting for your approval" }).click();
    await l.getByRole("heading", { name: "Approvals", level: 1 }).waitFor();
    await l.getByRole("link", { name: "Register a document" }).first().click();
    await l.getByText("Ten chairs", { exact: true }).waitFor();
    await l.getByText("For the new meeting room").first().waitFor();
    await l.getByText("Note (unsigned)", { exact: true }).waitFor();
    await l.getByText("Person with verified presence").waitFor();
    await l.getByText(/Chan Tai Man, in person with a passkey/).first().waitFor();
    await l.getByRole("button", { name: "Approve with your passkey" }).click();
    await l.getByRole("heading", { name: "Approved" }).waitFor();
    await l.getByText(/Your approval completed it: registered on the ledger as entry \d+\./).waitFor();
    assert.equal(records().length, 1, "registered with both approvals");

    // Wong sees what became of it.
    current = people.find((p) => p.page === w);
    await w.evaluate(() => { location.hash = "#/approvals"; });
    await w.reload();
    await w.getByText(/approved and registered on the ledger as entry \d+/).first().waitFor();

    // Admins can inspect machines but cannot complete a two-step grant.
    run("kanhe-console", "user", "role", "Wong Siu Ming", "admin");
    await w.evaluate(() => { location.hash = "#/automation"; });
    await w.getByRole("table", { name: "Machines", exact: true }).waitFor();
    assert.equal(await w.getByRole("heading", { name: /^Add an (executor|AI agent)$/ }).count(), 0);
    run("kanhe-console", "user", "role", "Wong Siu Ming", "member");

    // Give an agent only the right to submit after two human approvals.
    // An incomplete rule must not start registration.
    const first = records()[0].id;
    current = alice;
    await a.evaluate(() => { location.hash = "#/automation"; });
    async function prepareAgent(name) {
      await a.locator("#agent-name").fill(name);
      await a.getByLabel("Model", { exact: true }).fill("test-model");
      await a.locator("#agent-responsible").selectOption({ label: "Alice" });
      await a.locator("#agent-may-act").uncheck();
      await a.getByLabel("Others must approve what they sign").check();
      assert.equal(await a.locator("#approvals-open").count(), 0);
      await a.getByLabel("How many must approve").fill("2");
      await a.getByLabel("Chan Tai Man", { exact: true }).check();
      await a.getByRole("button", { name: "Add an AI agent" }).click();
      await a.getByText(/Choose 1 to 16 reviewers/).waitFor();
      await a.getByLabel("Lee Ka Yan", { exact: true }).check();
      await a.getByRole("button", { name: "Add an AI agent" }).click();
      await a.getByText("Register a machine", { exact: true }).first().waitFor();
    }
    // The raw scope is intact, but the displayed threshold has been changed.
    await prepareAgent("review-probe");
    await a.route("**/console/api/prepare", async (route) => {
      const response = await route.fetch();
      const json = await response.json();
      assert.equal(json.summary.scope.approvals.k, 2);
      json.summary.may.approvals.k = 1;
      await route.fulfill({ response, json });
    }, { times: 1 });
    await confirm(a, "Register a machine");
    await a.getByText(/does not match what it asked you to sign/).waitFor();
    assert.equal(await a.getByRole("button", { name: "Confirm with your passkey" }).count(), 0);
    await a.reload();
    await prepareAgent("drafter");
    await confirm(a, "Register a machine");
    await confirm(a, "Grant what they may do");

    // Use the generated configuration. Keep setup credentials out of error logs.
    current = null;
    await a.getByLabel("Passphrase for its key").fill("drafter passphrase");
    await a.getByRole("button", { name: "Get its key and token" }).click();
    const mcp = async () => JSON.parse(await a.getByLabel("For an MCP client:").inputValue()).mcpServers.kanhe.args;
    assert(!(await mcp()).includes("--show-approval-fields"));
    await a.locator("#agent-show-approval-fields").check();
    const args = await mcp();
    assert(args.includes("--show-approval-fields") && args.includes("--ledger-id"));
    assert.equal(args[args.indexOf("--files") + 1], "drafter-files");
    fs.mkdirSync(path.join(work, "drafter-files"), { mode: 0o700 });
    const saving = a.waitForEvent("download");
    saving.catch(() => {});
    await a.getByRole("button", { name: "Save drafter.key" }).click();
    await (await saving).saveAs(path.join(work, "drafter.key"));
    fs.writeFileSync(path.join(work, "drafter.token"), await a.getByLabel("Its API token (drafter):").inputValue(),
                     { mode: 0o600 });
    fs.writeFileSync(path.join(work, "drafter.passphrase"), "drafter passphrase\n", { mode: 0o600 });
    await a.getByRole("button", { name: "Automation" }).click();
    await a.getByRole("heading", { name: "Automation", level: 1 }).waitFor();
    current = alice;
    const request = { jsonrpc: "2.0", id: 1, method: "tools/call", params: {
      _meta: { "io.modelcontextprotocol/protocolVersion": "2026-07-28" }, name: "kanhe_issue_record",
      arguments: { record_type: "example.org.po/1", fields: { item: "Ten chairs", account: "002",
                   amount: "1400 HKD", counterparty: "Example Workshop" },
                   metadata: { reference: "Order 8" }, supersedes: first } } };
    const reply = JSON.parse(execFileSync(kanhe, [...args, "--cache", path.join(work, "agent-cache")],
        { cwd: work, env: { ...env, KANHE_LEDGER: undefined }, encoding: "utf8", input: JSON.stringify(request) + "\n" }));
    if (reply.error || reply.result.isError) throw new Error(reply.error?.message ?? reply.result.content[0].text);
    const held = reply.result.structuredContent;
    assert(held.held_for_approval && held.fields_shown && !held.recorded);
    const revision = held.statement_id;
    assert.equal(records().length, 1, "the agent cannot replace a record by itself");

    // A revision has new salts even for unchanged fields. Verify the old
    // registration and both sets of fields before highlighting changes.
    const review = (page) => page.evaluate((id) => { location.hash = `#/approval/${id}`; }, revision);
    const endpoint = `**/api/approvals/${revision}`;
    current = people.find((p) => p.page === c);
    await c.route(endpoint, async (route) => {
      const response = await route.fetch();
      const json = await response.json();
      json.previous.fields = json.fields;
      await route.fulfill({ response, json });
    }, { times: 1 });
    await review(c);
    await c.getByText(/does not match the statement's own bytes/).waitFor();
    assert.equal(await c.getByRole("button", { name: "Approve with your passkey" }).count(), 0);
    // A damaged old vault leaves public comparisons visible and never
    // sends a filesystem path back to the reviewer.
    const oldFile = path.join(ledger, "vault", "records", `${first}.cbor`);
    const savedVault = fs.readFileSync(oldFile);
    try {
      fs.writeFileSync(oldFile, "damaged");
      const reading = c.waitForResponse(endpoint);
      await c.reload();
      const response = await reading;
      assert.equal(response.status(), 200);
      const data = await response.json();
      assert.equal(data.previous.fields, null);
      assert(!JSON.stringify(data).includes(ledger));
      await c.getByText(/The private fields could not be compared/).waitFor();
      await c.getByText('"Order 7"', { exact: true }).waitFor();
    } finally {
      fs.writeFileSync(oldFile, savedVault);
    }
    await c.route(endpoint, async (route) => {
      const response = await route.fetch();
      const json = await response.json();
      json.fields = null;
      json.summary.fields_shown = false;
      json.previous.fields = null;
      await route.fulfill({ response, json });
    }, { times: 1 });
    await c.reload();
    const sign = c.getByRole("button", { name: "Approve with your passkey" });
    const accept = c.getByLabel(/I understand what this device could not check/);
    await accept.waitFor();
    assert(await sign.isDisabled());
    await accept.check();
    assert(await sign.isEnabled());
    await c.reload();
    const differences = c.getByRole("table", { name: "Field changes from the previous version" });
    await differences.waitFor();
    const account = differences.getByRole("row").filter({ hasText: "account (private)" });
    assert.deepEqual(await account.locator("code").allTextContents(), ['"001"', '"002"']);
    const amount = differences.getByRole("row").filter({ hasText: "amount (private)" });
    assert.deepEqual(await amount.locator("code").allTextContents(), ['"1200 HKD"', '"1400 HKD"']);
    await c.getByText("Example Workshop", { exact: true }).waitFor();
    const reference = differences.getByRole("row").filter({ hasText: "reference (public)" });
    assert.deepEqual(await reference.locator("code").allTextContents(), ['"Order 7"', '"Order 8"']);
    assert.equal(await differences.getByText("item (private)").count(), 0);
    assert.equal(await c.locator("#approval-statement-id").textContent(), revision);
    await c.getByText("drafter (an AI agent)", { exact: true }).waitFor();
    await c.getByText("Machine without verified human presence", { exact: true }).waitFor();
    await c.getByText("Responsible party", { exact: true }).waitFor();
    await c.getByText("Check identifiers on another device").click();
    const info = JSON.parse(run("approval", "show", revision, "--json"));
    await c.getByText(info.signer_key_id, { exact: true }).waitFor();

    // Leave during preparation, then return to the very same request.
    // The late answer must never open a passkey prompt on the new visit.
    await c.evaluate(() => {
      const get = navigator.credentials.get.bind(navigator.credentials);
      window.passkeyCalls = 0;
      navigator.credentials.get = (options) => { window.passkeyCalls++; return get(options); };
    });
    let release;
    const blocked = new Promise((resolve) => { release = resolve; });
    await c.route(`${endpoint}/prepare`, async (route) => {
      const response = await route.fetch();
      await blocked;
      await route.fulfill({ response });
    }, { times: 1 });
    const preparing = c.waitForRequest(`${endpoint}/prepare`);
    const late = c.waitForResponse(`${endpoint}/prepare`);
    await sign.click();
    await preparing;
    assert(await c.getByRole("button", { name: "Decline" }).isDisabled());
    await c.evaluate(() => { location.hash = "#/approvals"; });
    await c.getByRole("heading", { name: "Approvals", level: 1 }).waitFor();
    await review(c);
    await sign.waitFor();
    release();
    await (await late).finished();
    await c.waitForFunction(() => document.getElementById("status").textContent === "");
    assert.equal(await c.evaluate(() => window.passkeyCalls), 0);

    // A response substituted after review must stop before the passkey step.
    await c.route(`${endpoint}/prepare`, async (route) => {
      const response = await route.fetch();
      const json = await response.json();
      json.public_key.challenge = Buffer.alloc(32).toString("base64url");
      await route.fulfill({ response, json });
    }, { times: 1 });
    await sign.click();
    await c.getByText(/does not match the statement's own bytes/).waitFor();
    assert.equal(await c.evaluate(() => window.passkeyCalls), 0);
    assert.equal(JSON.parse(run("approval", "show", revision, "--json")).missing[0], 2);

    // Relink the account between a real tap and submission. The previous
    // actor and key are still live, but they no longer belong to this user.
    const reviewer = JSON.parse(run("kanhe-console", "user", "show", "Chan Tai Man", "--json"));
    const other = JSON.parse(run("kanhe-console", "user", "show", "Lee Ka Yan", "--json"));
    const link = (as) => run("kanhe-console", "user", "link", reviewer.name, "--actor", as.actor, "--key", as.key);
    await c.route(`${endpoint}/approve`, async (route) => {
      link(other);
      let response;
      try {
        response = await route.fetch();
      } finally {
        link(reviewer);
      }
      await route.fulfill({ response });
    }, { times: 1 });
    await sign.click();
    await c.getByText(/your signing identity changed/).waitFor();
    assert.equal(JSON.parse(run("approval", "show", revision, "--json")).missing[0], 2);
    await c.reload();
    await sign.click();
    await c.getByRole("heading", { name: "Approved" }).waitFor();

    current = people.find((p) => p.page === l);
    const answer = l.waitForResponse((r) => r.url().endsWith(`/api/approvals/${revision}`));
    await review(l);
    assert.equal((await (await answer).json()).previous.fields, null);
    await l.getByText(/The private fields could not be compared/).waitFor();
    await l.getByText('"Order 7"', { exact: true }).waitFor();
    assert.equal(await l.getByText('"001"', { exact: true }).count(), 0);
    assert.equal(await l.getByText('"1200 HKD"', { exact: true }).count(), 0);
    await l.getByRole("button", { name: "Approve with your passkey" }).click();
    await l.getByRole("heading", { name: "Approved" }).waitFor();
    assert.equal(JSON.parse(run("record", "show", first, "--json")).superseded_by, revision);

    // Alice sets guardians: 2 of Alice, Chan, and Lee, guarding everything
    // the organization signs. The warnings come first.
    current = alice;
    await a.getByRole("link", { name: "Settings" }).click();
    await a.getByRole("heading", { name: "Guardians of the top key" }).waitFor();
    await a.getByText("No guardians: the top key signs alone.").waitFor();
    await a.getByText(/If fewer of them than must approve can ever approve again/).waitFor();
    for (const name of ["Alice", "Chan Tai Man", "Lee Ka Yan"]) {
      await a.getByLabel(new RegExp(`^\\s*${name} \\(`)).check();
    }
    await a.getByRole("button", { name: "Prepare" }).click();
    await confirm(a, "Set the organization's guardians", "Confirm and send for approval");
    await a.getByRole("heading", { name: "Sent for approval" }).waitFor();
    for (const page of [c, l]) {
      current = people.find((p) => p.page === page);
      await page.reload();
      await approveWaiting(page, "Set the organization's guardians");
    }
    current = alice;
    await a.getByRole("link", { name: "Settings" }).click();
    await a.reload();
    await a.getByText(/^The top key is guarded by 2 of 3 guardians: /).waitFor();
    const shown = JSON.parse(run("ledger", "guardians", "show", "--json"));
    assert.equal(shown.in_effect.k, 2);
    assert.equal(shown.in_effect.of, 3);

    // In the reader's language.
    current = alice;
    await a.evaluate(() => { location.hash = "#/approvals"; });
    await a.getByRole("heading", { name: "Approvals", level: 1 }).waitFor();
    await a.getByLabel("Language").selectOption("zh-Hant-HK");
    await a.getByRole("heading", { name: "批核", level: 1 }).waitFor();
    await a.getByLabel("語言").selectOption("zh-Hans-CN");
    await a.getByRole("heading", { name: "审批", level: 1 }).waitFor();
    await a.getByLabel("语言").selectOption("en");

    for (const p of people) {
      assert.deepEqual(p.violations, [], `${p.name}: no CSP violation or script error`);
    }
    console.log("console approvals browser test: passed");
  } catch (error) {
    if (current) {
      console.error(`${current.name}'s page ${current.page.url()}:\n` +
                    `${await current.page.locator("main").innerText().catch(() => "")}`);
    }
    for (const p of people) {
      if (p.violations.length) console.error(`${p.name}: ${p.violations.join("\n")}`);
    }
    throw error;
  } finally {
    await browser.close();
    try {
      run("kanhe-console", "stop");
    } catch {
      // Not running: nothing to stop.
    }
    console_.kill();
    fs.rmSync(work, { recursive: true, force: true });
  }
})().catch((e) => {
  console.error(e);
  process.exit(1);
});
