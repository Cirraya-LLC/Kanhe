// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Cirraya
//
// A purchase and a duplicate on an isolated console. Five signers, a viewer,
// two deliveries, a changed account, two approvals and one simulated effect. The executor
// gets the proofs the operator downloaded, never the console's private files.
// Usage: node console_case_test.js KANHE [SOURCE_DIR]
"use strict";
const assert = require("node:assert/strict");
const { spawn, execFileSync } = require("node:child_process");
const { randomBytes } = require("node:crypto");
const fs = require("node:fs");
const net = require("node:net");
const os = require("node:os");
const path = require("node:path");
const { chromium } = require("playwright");

const kanhe = path.resolve(process.argv[2]);
const source = path.resolve(process.argv[3] ?? path.join(__dirname, "..", ".."));
const example = path.join(source, "examples", "procure-to-pay");
const program = (name) => path.join(path.dirname(kanhe), name);
const work = fs.mkdtempSync(path.join(os.tmpdir(), "kanhe-case-"));
const ledger = path.join(work, "ledger");
const evidence = path.join(work, "evidence");
const external = Object.fromEntries(Object.entries(process.env).filter(([k]) => !k.startsWith("KANHE_")));
external.HOME = work;
const local = { ...external, KANHE_LEDGER: ledger, KANHE_NO_BROWSER: "1" };
const execute = (exe, args, env = local) =>
  execFileSync(exe, args, { cwd: work, encoding: "utf8", env, timeout: 90000 });
const cli = (...args) => execute(program("kanhe-console"), args);
const read = (...args) => JSON.parse(execute(kanhe, [...args, "--json"]));
const offline = (...args) => JSON.parse(execute(kanhe, [...args, "--json"], external));
const actor = (name) => JSON.parse(cli("user", "show", name, "--json")).actor;
const kinds = ["order", "invoice", "delivery", "check", "match", "exception"];
const kindType = (name) => "example.buyer." + name + "/1";
const delay = (ms) => new Promise((resolve) => setTimeout(resolve, ms));
const violations = [];

function freePort() {
  return new Promise((resolve, reject) => {
    const server = net.createServer().on("error", reject);
    server.listen(0, "127.0.0.1", () => {
      const { port } = server.address();
      server.close(() => resolve(port));
    });
  });
}

const button = (root, name) => root.getByRole("button", { name, exact: true });
const link = (page, name) => page.getByRole("link", { name, exact: true });
const heading = (page, name) => page.getByRole("heading", { name, exact: true }).waitFor();

async function enroll(browser, url, name, owner = false) {
  const context = await browser.newContext({ locale: "en-GB", acceptDownloads: true });
  const page = await context.newPage();
  page.on("pageerror", (error) => violations.push(String(error)));
  page.on("console", (m) => {
    if (/Content Security Policy|Refused to/.test(m.text())) violations.push(m.text());
  });
  const cdp = await context.newCDPSession(page);
  await cdp.send("WebAuthn.enable");
  await cdp.send("WebAuthn.addVirtualAuthenticator", { options: {
    protocol: "ctap2", transport: "internal", hasResidentKey: true, hasUserVerification: true,
    isUserVerified: true, automaticPresenceSimulation: true, hasPrf: true } });
  await page.goto(url);
  await page.getByLabel("Your name").fill(name);
  await button(page, owner ? "Create my passkey" : "Register a passkey").click();
  if (owner) {
    await heading(page, "Your recovery code");
    await page.getByLabel("I have printed or saved my recovery code").check();
    await button(page, "Continue").click();
    await button(page, "Not now").click();
  }
  await heading(page, "Home");
  return page;
}

async function sign(page, count = 1, destination = "Done") {
  await page.bringToFront();
  for (let i = 1; i <= count; i++) {
    if (count > 1) await page.getByText("Step " + i + " of " + count).waitFor();
    await heading(page, "Confirm with your passkey");
    await page.getByText("Checked in this browser").waitFor();
    await button(page, "Confirm with your passkey").click();
  }
  await heading(page, destination);
}

async function invite(owner, name, functions, permitted = []) {
  await owner.getByLabel("Name", { exact: true }).fill(name);
  if (!functions) await owner.locator("#invite-role").selectOption("viewer");
  await button(owner, "Make an invitation link").click();
  const url = await owner.getByLabel("The invitation for " + name + ":").inputValue();
  const member = await enroll(owner.context().browser(), url, name);
  if (!functions) return member;
  await owner.reload();
  await button(owner, "Approve " + name).click();
  for (const right of ["endorse", "revoke", "rules"]) await owner.locator("#may-" + right).uncheck();
  await owner.locator("#may-register").setChecked(permitted.length > 0);
  if (permitted.length) {
    await owner.locator("#kinds-all").uncheck();
    for (const kind of kinds) {
      if (!permitted.includes(kind)) await owner.locator('input[value="' + kindType(kind) + '"]').uncheck();
    }
  }
  await owner.locator("#may-act").check();
  await owner.locator("#rules-all").uncheck();
  const all = owner.locator("#may-all-functions");
  const names = owner.locator("#may-functions");
  if (functions.length === 1) {
    await owner.locator('.case-checks input[value="' + functions[0] + '"]').check();
    assert.equal(await names.inputValue(), functions[0]);
  } else {
    // An empty restriction cannot turn into permission for every action.
    await all.uncheck();
    await button(owner, "Approve (3 taps)").click();
    await owner.getByRole("alert").waitFor();
    await names.fill(functions.join("\n"));
  }
  assert.equal(await all.isChecked(), false);
  await button(owner, "Approve (3 taps)").click();
  await sign(owner, 3);
  await button(owner, "People").click();
  await heading(owner, "People");
  await member.reload();
  await heading(member, "Home");
  return member;
}

async function register(page, kind, reference, fields, fromCase = false) {
  if (fromCase) {
    await page.locator("#case-add").click();
  } else {
    await link(page, "Things").click();
    await link(page, "Register a document").click();
  }
  await heading(page, "Register a document");
  await page.locator("#register-kind").selectOption(kindType(kind));
  const caseRef = page.getByLabel("case_ref (required)", { exact: true });
  if (fromCase) {
    assert.equal(await caseRef.inputValue(), "AP-1");
    assert.equal(await caseRef.isEditable(), false);
  } else {
    await caseRef.fill("AP-1");
  }
  for (const [key, value] of Object.entries({ reference, ...fields })) {
    await page.getByLabel(key + " (required)", { exact: true }).fill(String(value));
  }
  await button(page, "Prepare").click();
  await sign(page);
  const id = (await page.locator("main p.id").textContent()).trim();
  assert.match(id, /^[0-9a-f]{64}$/);
  if (fromCase) {
    await link(page, "Return to AP-1").click();
    await page.locator("#case-overview").waitFor();
  }
  return { id, reference, fields };
}

async function download(page, control, target) {
  const [file] = await Promise.all([page.waitForEvent("download"), control.click()]);
  await file.saveAs(target);
  assert.ok(fs.statSync(target).size > 0);
}

// Exercise the same authorization boundary even if a hidden action is
// submitted directly. The browser keeps its bearer token in this context.
async function api(page, route, body) {
  return page.evaluate(async ({ route, body }) => {
    const headers = { Authorization: "Bearer " + sessionStorage.getItem("kanhe.session") };
    if (body) headers["Content-Type"] = "application/json";
    const r = await fetch("api/" + route, { method: body ? "POST" : "GET", headers,
      body: body && JSON.stringify(body), credentials: "omit", cache: "no-store" });
    return { status: r.status, data: await r.json() };
  }, { route, body });
}

const field = (root, name) => root.locator('[data-name="' + name + '"]');
async function chooseDocument(root, name, document) {
  const picker = field(root, name).locator("select.case-record");
  const option = picker.locator("option").filter({ hasText: document.reference });
  assert.equal(await option.getAttribute("value"), document.id);
  await picker.selectOption({ label: await option.innerText() });
}

async function createForm(owner, order, invoice) {
  await link(owner, "Rules").click();
  await link(owner, "Create a thing under PurchaseCase").click();
  await heading(owner, "A new thing under PurchaseCase");
  const reference = owner.locator("#case-reference");
  await reference.fill("AP-1");
  await reference.press("Tab");
  // A record selected before a change of case must not follow it.
  await chooseDocument(owner, "order_record", order);
  const entry = field(owner, "invoice_record");
  await button(entry, "Enter identifier").click();
  await entry.locator("input").fill(invoice.id);
  await button(entry, "Choose from list").click();
  await reference.fill("AP-2");
  await reference.press("Tab");
  assert.equal(await field(owner, "order_record").locator("select.case-record").inputValue(), "");
  await button(entry, "Enter identifier").click();
  assert.equal(await entry.locator("input").inputValue(), "");
  await button(entry, "Choose from list").click();
  await reference.fill("AP-1");
  await reference.press("Tab");
  await chooseDocument(owner, "order_record", order);
  assert.equal(await field(owner, "order_record").locator("option").filter({ hasText: invoice.reference }).count(), 0);
  await chooseDocument(owner, "invoice_record", invoice);
  await field(owner, "pieces").locator("input").fill("100");
  await field(owner, "unit_cost").locator("input").fill("5000");
  for (const [key, people] of [["clerk", ["Clara"]], ["checker", ["Kim"]],
                               ["operator", ["Owen"]], ["directors", ["Ada", "Ben"]]]) {
    const picker = field(owner, key).locator("select.case-person");
    const labels = [];
    for (const name of people) {
      const choice = picker.locator("option").filter({ hasText: name });
      assert.equal(await choice.getAttribute("value"), actor(name));
      labels.push(await choice.innerText());
    }
    await picker.selectOption(labels.map((label) => ({ label })));
  }
  await button(owner, "Prepare").click();
}

async function openCase(page) {
  await button(page, "Open the thing").click();
  await page.locator("#case-overview").filter({ hasText: "AP-1" }).waitFor();
  await page.locator("#case-documents").waitFor();
  await page.locator("#case-timeline").waitFor();
}

async function fromQueue(page, id) {
  // Another person may have changed the case while this tab was at Home.
  await page.bringToFront();
  await link(page, "Home").click();
  await page.locator(".work-refresh:enabled").waitFor();
  await page.locator(".work-refresh").click();
  await page.locator(".work-refresh:enabled").waitFor();
  await page.locator(".work-filters select:has(option[value=cases])").selectOption("cases");
  await page.locator(".work-filters input[type=search]").fill("AP-1");
  const row = page.locator(".work-row").filter({ hasText: "AP-1" });
  await row.press("Enter");
  await page.locator("#case-overview").filter({ hasText: "AP-1" }).waitFor();
  assert.equal(new URL(page.url()).hash, "#/instance/" + id);
}

async function next(page, action) {
  await page.locator("[data-case-next]").press("Enter");
  const section = page.locator('.kind[data-function="' + action + '"]');
  await section.waitFor();
  assert.ok(await section.evaluate((el) => el.contains(document.activeElement)), "focus moves to " + action);
  return section;
}

async function act(page, section, status) {
  await button(section, "Prepare").click();
  await sign(page);
  await openCase(page);
  const id = new URL(page.url()).hash.split("/").pop();
  assert.equal(read("contract", "instance", id).status, status);
}

// Chromium's native directory chooser cannot be driven by Playwright.
// Only replace the picker and its file handles. The console still fetches
// and writes each real evidence blob, which the CLI verifies below.
async function installPicker(page) {
  await page.evaluate(() => {
    const state = window.caseFolderTest = {
      modes: [], opened: [], closed: [], files: new Map(),
      original: window.showDirectoryPicker,
      occupied: new Map([["notes.txt", new Blob(["keep me"])]]),
    };
    window.showDirectoryPicker = async ({ mode }) => {
      const visit = state.modes.push(mode);
      if (visit === 1) throw new DOMException("Cancelled", "AbortError");
      if (visit === 2) throw new DOMException("Access denied", "NotAllowedError");
      const files = visit === 3 ? state.occupied : state.files;
      return {
        keys: () => files.keys(),
        async getFileHandle(name, { create }) {
          state.opened.push(name);
          if (create && !files.has(name)) files.set(name, new Blob());
          return {
            getFile: async () => files.get(name),
            async createWritable() {
              let data;
              return {
                async write(blob) { data = blob; },
                async abort() { data = null; },
                async close() {
                  files.set(name, data);
                  state.closed.push(name);
                },
              };
            },
          };
        },
      };
    };
  });
}

async function saveFolder(page, panel, names) {
  const save = async () => {
    await button(panel, "Save to empty folder").click();
    await panel.locator("fieldset:enabled").waitFor();
  };
  await save();
  assert.equal(await panel.locator('[role="status"]').textContent(), "", "cancellation is quiet");
  await save();
  const denied = await panel.getByRole("alert").innerText();
  await save();
  assert.notEqual(await panel.getByRole("alert").innerText(), denied, "explain the non-empty folder");
  const untouched = await page.evaluate(async () => {
    const { occupied, opened } = window.caseFolderTest;
    return { names: [...occupied.keys()], text: await occupied.get("notes.txt").text(), opened };
  });
  assert.deepEqual(untouched, { names: ["notes.txt"], text: "keep me", opened: [] });

  await save();
  assert.equal(await panel.getByRole("alert").count(), 0);
  const { closed, modes, files } = await page.evaluate(async () => {
    const { closed, modes, files, original } = window.caseFolderTest;
    window.showDirectoryPicker = original;
    delete window.caseFolderTest;
    const contents = [];
    for (const [name, blob] of files) {
      const reader = new FileReader();
      const encoded = new Promise((resolve, reject) => {
        reader.onload = () => resolve(reader.result.split(",")[1]);
        reader.onerror = () => reject(reader.error);
      });
      reader.readAsDataURL(blob);
      contents.push([name, await encoded]);
    }
    return { closed, modes, files: contents };
  });
  assert.deepEqual(modes, Array(4).fill("readwrite"));
  assert.equal(closed.at(-1), "case.cbor", "publish the case only after every document");
  assert.deepEqual(closed.sort(), [...names].sort());
  assert.deepEqual(files.map(([name]) => name).sort(), [...names].sort());
  const folder = path.join(work, "folder");
  fs.mkdirSync(folder, { mode: 0o700 });
  for (const [name, data] of files) {
    fs.writeFileSync(path.join(folder, name), Buffer.from(data, "base64"), { mode: 0o600 });
  }
  return folder;
}

function verifySet(folder, documents, home) {
  const purchase = offline("contract", "verify", path.join(folder, "case.cbor"), "--ledger-id", home);
  assert.ok(purchase.verified && purchase.complete && purchase.instance.status === "processing");
  for (const doc of documents) {
    const file = path.join(folder, "record-" + doc.id + ".cbor");
    const report = offline("verify", file, "--ledger-id", home);
    assert.ok(report.verified && report.complete && report.events[0].presence);
    assert.equal(report.checkpoint.tree_size, purchase.checkpoint.tree_size);
    assert.equal(report.checkpoint.root, purchase.checkpoint.root);
    assert.equal(report.record.id, doc.id);
    assert.deepEqual(report.record.metadata, { reference: doc.reference, case_ref: "AP-1" });
    assert.deepEqual(report.disclosed_fields,
                     Object.fromEntries(Object.entries(doc.fields).map(([key, value]) => [key, String(value)])));
  }
  return purchase.instance.id;
}

async function checkDisclosure(owner, documents) {
  // Leave the private fields readable to this owner. A stale, unmarked or
  // unrelated link still cannot contribute openings to a case export.
  const changes = [
    (record) => { record.metadata.case_ref = "AP-2"; },
    (record) => { delete record.metadata.case_ref; },
    (record) => { record.revoked = true; },
    (record) => { record.superseded_by = documents[0].id; },
  ];
  for (const [i, change] of changes.entries()) {
    await owner.route("**/console/api/records/" + documents[i].id, async (route) => {
      const response = await route.fetch();
      const json = await response.json();
      assert.ok(json.private.allowed && json.private.fields.length);
      change(json);
      await route.fulfill({ response, json });
    }, { times: 1 });
  }
  const panel = owner.locator("#case-evidence");
  await panel.locator("#case-review-files").click();
  await panel.locator("#case-select-fields").click();
  for (const [i, doc] of documents.entries()) {
    const row = panel.locator(".case-file").filter({ hasText: doc.reference });
    assert.equal(await row.count(), 1);
    if (i < changes.length) {
      assert.equal(await row.locator(".bad").count(), 1);
      assert.equal(await row.getByRole("checkbox").count(), 0);
    } else {
      assert.equal(await row.locator("input:checked").count(), Object.keys(doc.fields).length);
    }
  }
  await owner.reload();
  await owner.locator("#case-overview").waitFor();
}

async function exportCase(owner, documents, home, id, testPicker = false) {
  if (testPicker) {
    await checkDisclosure(owner, documents);
    await installPicker(owner);
  }
  const panel = owner.locator("#case-evidence");
  await panel.locator("#case-review-files").click();
  const select = panel.locator("#case-select-fields");
  await select.waitFor();
  assert.equal(await panel.locator("input:checked").count(), 0, "disclosure needs a choice");
  await select.click();
  const names = ["case.cbor", ...documents.map((doc) => "record-" + doc.id + ".cbor")];
  if (testPicker) assert.equal(verifySet(await saveFolder(owner, panel, names), documents, home), id);

  // The individual buttons also work without directory access. Start
  // with the checkpoint covering the last approval.
  fs.mkdirSync(evidence, { mode: 0o700 });
  for (const name of names) {
    await download(owner, panel.locator('[data-case-file="' + name + '"]'), path.join(evidence, name));
  }
  assert.equal(verifySet(evidence, documents, home), id);
}

async function makeExecutor(owner, contract) {
  await link(owner, "Automation").click();
  await owner.locator("#executor-name").fill("worker");
  await owner.locator("#executor-kinds").fill("settle_invoice");
  assert.equal(await owner.locator("#executor-contract").inputValue(), contract);
  await button(owner, "Add an executor").click();
  await sign(owner, 2, "Set up worker");
  const pass = randomBytes(32).toString("hex");
  await owner.locator("#machine-passphrase").fill(pass);
  const response = owner.waitForResponse("**/console/api/automation/setup");
  await button(owner, "Get its key and token").click();
  const { server, token } = await (await response).json();
  assert.equal(new URL(server).origin, new URL(owner.url()).origin);
  for (const file of ["worker.key", "worker.json"]) {
    await download(owner, button(owner, "Save " + file), path.join(work, file));
  }
  fs.writeFileSync(path.join(work, "worker.passphrase"), pass + "\n", { mode: 0o600 });
  fs.writeFileSync(path.join(work, "worker.token"), token + "\n", { mode: 0o600 });
  return { server, actor: JSON.parse(fs.readFileSync(path.join(work, "worker.json"), "utf8")).actor };
}

function runWorker(worker, request) {
  execute(kanhe, ["executor", "run", "--config", "worker.json", "--as", "worker.key",
                  "--passphrase-file", "worker.passphrase", "--state", "state", "--token-file",
                  "worker.token", "--server", worker.server, "--lease-ttl", "5", "--once", "--json"], external);
  return offline("executor", "journal", "show", request, "--state", "state");
}

function payments() {
  return JSON.parse(execute("python3", ["-c",
    "import json, sqlite3, sys\n" +
    "db = sqlite3.connect(sys.argv[1])\n" +
    "print(json.dumps(db.execute('SELECT request, receipt FROM instructions').fetchall()))",
    path.join(work, "receiver.sqlite")], external));
}

async function settle(worker, home, contract, request) {
  const python = execute("python3", ["-c", "import sys; print(sys.executable)"], external).trim();
  const db = path.join(work, "receiver.sqlite");
  const args = ["-B", path.join(example, "console_match.py"), "--kanhe", kanhe,
                "--ledger-id", home, "--contract", contract, "--evidence", evidence,
                "--book", path.join(work, "book.sqlite"), "--receiver", db, "--receipts", path.join(work, "receipts")];
  execute(kanhe, ["executor", "connector", "add", "simulator", "--type", "command",
                  "--config", "worker.json", "--kinds", "settle_invoice", "--contracts", contract,
                  "--concurrency", "1", "--program", python, ...args.map((arg) => "--arg=" + arg)], external);
  // The connector deliberately loses its first response after the commit.
  // Check the external effect before and after recovery, separately from
  // the worker's local journal and the signed reply on the ledger.
  let entry = runWorker(worker, request);
  assert.equal(entry.attempts, 1);
  assert.notEqual(entry.stage, "answered");
  const paid = payments();
  assert.equal(paid.length, 1);
  assert.equal(paid[0][0], request);
  assert.match(paid[0][1], /^SIM-[0-9a-f]{32}$/);
  const copy = path.join(work, "receipts", paid[0][1] + ".json");
  const report = JSON.parse(fs.readFileSync(copy, "utf8"));
  assert.deepEqual(report, { simulation: true, case: "AP-1", currency: "CNY", amount_fen: 50000000,
                             receipt: paid[0][1], request });
  // An exact retry must not depend on the private evidence or the copy.
  fs.unlinkSync(copy);
  fs.renameSync(evidence, evidence + ".archived");
  const end = Date.now() + 60000;
  while (entry.stage !== "answered") {
    assert.ok(Date.now() < end && entry.attempts < 3, "expected recovery after one retry");
    await delay(500);
    entry = runWorker(worker, request);
  }
  assert.equal(entry.attempts, 2);
  assert.equal(entry.digest_checked, "SHA-256");
  assert.equal(entry.result, paid[0][1]);
  assert.deepEqual(JSON.parse(fs.readFileSync(copy, "utf8")), report);
  assert.deepEqual(payments(), paid);
  const answer = read("request", "show", request);
  assert.equal(answer.status, "done");
  assert.equal(answer.answer.by.id, worker.actor);
  assert.equal(answer.answer.presence, false);
  return entry.result;
}

async function checkPhone(page) {
  const desktop = page.viewportSize();
  for (const language of ["zh-Hans-CN", "zh-Hant-HK", "en"]) {
    const old = await page.locator("#case-overview").elementHandle();
    await page.locator("#language").selectOption(language);
    await old.waitForElementState("hidden");
    await page.locator("#case-overview").filter({ hasText: "AP-1" }).waitFor();
    assert.equal(await page.locator("html").getAttribute("lang"), language);
    await page.setViewportSize({ width: 360, height: 780 });
    const text = await page.locator("#case-overview").innerText();
    if (language !== "en") assert.match(text, /\p{Script=Han}/u);
    assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth + 1),
              "case fits on a phone in " + language);
    await page.setViewportSize(desktop);
  }
}

async function verify(owner, viewer, home, id) {
  const proof = path.join(work, "reconciled.cbor");
  const deploy = path.join(work, "verified.boc");
  await download(owner, button(owner, "Share proof"), proof);
  const report = offline("contract", "verify", proof, "--ledger-id", home, "--deploy-out", deploy);
  assert.ok(report.verified && report.complete);
  assert.equal(report.instance.id, id);
  assert.equal(report.instance.status, "reconciled");
  assert.equal(report.instance.requests.length, 1);
  assert.deepEqual(report.instance.open_requests, []);
  assert.equal(report.calls[0].reference, "AP-1");
  const people = report.calls.filter((c) => c.presence).map((c) => [c.function, c.called_by.id]);
  assert.deepEqual(people, [
    ["create", actor("Owen")], ["receive_first", actor("Clara")], ["receive_balance", actor("Clara")],
    ["confirm_account", actor("Kim")], ["disburse", actor("Owen")], ["approve", actor("Ada")],
    ["approve", actor("Ben")], ["reconcile", actor("Owen")],
  ]);
  assert.match(execute(program("bo"), ["rebuild", deploy], external), /rebuilds/);
  await link(viewer, "Verify").click();
  await viewer.locator("#verify-proof").setInputFiles(proof);
  const expected = viewer.getByLabel("Expected ledger id (optional)");
  await expected.fill(home);
  await expected.dispatchEvent("change");
  await viewer.getByText("Verified", { exact: true }).waitFor();
}

// Repeat the same invoice as a new, fully approved instance. Even a
// complete second proof set cannot reserve the buyer's obligation twice.
async function repeatInvoice({ owner, clerk, checker, directors }, documents, worker, home, original) {
  const [order, invoice, first, balance, check, match] = documents;
  const paid = payments();
  await createForm(owner, order, invoice);
  await sign(owner);
  await openCase(owner);
  const id = new URL(owner.url()).hash.split("/").pop();
  assert.notEqual(id, original);
  for (const [page, action, fieldName, doc, status] of [
    [clerk, "receive_first", "delivery_record", first, "awaiting_balance"],
    [clerk, "receive_balance", "delivery_record", balance, "awaiting_check"],
    [checker, "confirm_account", "check_record", check, "ready_to_release"],
    [owner, "disburse", "match_record", match, "ready_to_release"],
  ]) {
    await fromQueue(page, id);
    const form = await next(page, action);
    await chooseDocument(form, fieldName, doc);
    if (page === clerk) await field(form, "units").locator("input").fill(String(doc.fields.quantity));
    await act(page, form, status);
  }
  for (const director of directors) {
    await fromQueue(director, id);
    await button(director.locator(".approvals"), "Approve disburse").click();
    await sign(director);
    await openCase(director);
  }
  const request = read("request", "list", "--kind", "settle_invoice").find((r) => r.id !== paid[0][0]).id;
  await fromQueue(owner, id);
  await exportCase(owner, documents, home, id);
  assert.equal(runWorker(worker, request).stage, "answered");
  assert.equal(read("request", "show", request).status, "failed");
  assert.deepEqual(payments(), paid);
  await fromQueue(owner, id);
  assert.equal(read("contract", "instance", id).status, "review");
  const report = await register(owner, "exception", "EX-1", {
    request, findings: "Repeated obligation. One earlier receipt confirmed with the receiver.",
  }, true);
  const review = await next(owner, "close_exception");
  await chooseDocument(review, "exception_record", report);
  await act(owner, review, "closed_as_exception");
  await owner.locator('#case-documents a[href="#/thing/' + report.id + '"]').waitFor();
  assert.equal(read("contract", "instance", original).status, "reconciled");
  const result = await api(owner, "search/instances?reference=AP-1");
  assert.equal(result.data.complete, true);
  assert.deepEqual(result.data.instances.map((i) => i.id).sort(), [original, id].sort());
  assert.ok(result.data.instances.every((i) => i.final && !i.open_requests));
  assert.deepEqual((await api(owner, "search/instances?work=1")).data.instances, []);
  assert.deepEqual(payments(), paid);
}

async function purchase(owner) {
  const home = read("status").ledger_id;
  for (const kind of kinds) cli("kind", "add", path.join(example, "kinds", kind + ".json"));
  await link(owner, "Rules").click();
  await link(owner, "Write rules").click();
  const loaded = owner.waitForResponse("**/console/api/rules/from");
  await owner.getByLabel("Open a file").setInputFiles(path.join(example, "console.bo"));
  await (await loaded).finished();
  await button(owner, "Deploy").click();
  await sign(owner);
  await button(owner, "Back to the rules").click();
  await link(owner, "Create a thing under PurchaseCase").waitFor();
  await link(owner, "People").click();
  const clerk = await invite(owner, "Clara", ["receive_first", "receive_balance"], ["delivery"]);
  const checker = await invite(owner, "Kim", ["confirm_account"], ["order", "invoice", "check"]);
  const firstDirector = await invite(owner, "Ada", ["approve"]);
  const secondDirector = await invite(owner, "Ben", ["approve"]);
  const viewer = await invite(owner, "Val");

  const terms = { item: "laptop", quantity: 100, unit_price: 500000, currency: "CNY" };
  const order = await register(owner, "order", "PO-1", { ...terms, supplier: "Supplier", beneficiary: "account-A" });
  const invoice = await register(owner, "invoice", "INV-1", { ...terms, order: "PO-1", beneficiary: "account-B" });

  // Substitute a consistent statement after the user selected the case,
  // documents and people. Also try masking the switch in the summary.
  for (const change of ["reference", "masked", "documents", "people"]) {
    await owner.route("**/console/api/prepare", async (route) => {
      const intent = route.request().postDataJSON();
      assert.equal(intent.reference, "AP-1");
      const v = intent.values;
      if (change === "documents") [v.order_record, v.invoice_record] = [v.invoice_record, v.order_record];
      else if (change === "people") [v.clerk, v.checker] = [v.checker, v.clerk];
      else intent.reference = "AP-2";
      const response = await route.fetch({ postData: intent });
      const json = await response.json();
      assert.equal(json.summary.reference, intent.reference);
      if (change === "masked") json.summary.reference = "AP-1";
      await route.fulfill({ response, json });
    }, { times: 1 });
    await createForm(owner, order, invoice);
    await owner.getByText("does not match what it asked you to sign").waitFor();
    assert.equal(await button(owner, "Confirm with your passkey").count(), 0);
    assert.deepEqual(read("contract", "instances"), []);
  }

  await createForm(owner, order, invoice);
  await sign(owner);
  await openCase(owner);
  const [created] = read("contract", "instances");
  const { id, contract } = created;
  assert.equal(created.calls[0].reference, "AP-1");
  assert.equal(await owner.locator(".call, #case-add").count(), 0, "only the assigned person is prompted");
  const worker = await makeExecutor(owner, contract);
  await fromQueue(viewer, id);
  assert.equal(await viewer.locator("[data-case-next]:enabled, .call button:enabled").count(), 0);
  const forbidden = await api(viewer, "prepare", { action: "contract.call", instance: id,
    function: "receive_first", values: { units: "90", delivery_record: invoice.id } });
  assert.equal(forbidden.status, 403);
  const disclosure = await api(viewer, "proof", { record: invoice.id, disclose: ["beneficiary"] });
  assert.equal(disclosure.status, 403);
  await checkPhone(viewer);
  const panel = viewer.locator("#case-evidence");
  await panel.locator("#case-review-files").click();
  const reviewed = panel.locator('[data-case-file="case.cbor"]');
  await reviewed.waitFor();
  assert.equal(await panel.getByRole("checkbox").count(), 0);

  const delivery = { order: "PO-1", item: "laptop" };
  const first = await register(clerk, "delivery", "GR-1", { ...delivery, quantity: 90 });
  await fromQueue(clerk, id);
  const partial = await next(clerk, "receive_first");
  await chooseDocument(partial, "delivery_record", first);
  await field(partial, "units").locator("input").fill("90");
  await act(clerk, partial, "awaiting_balance");
  assert.match(await clerk.locator("#case-overview").innerText(), /\b10\b/);
  const value = clerk.locator("#case-overview .case-facts > div").filter({ hasText: "received value" });
  assert.match((await value.innerText()).replace(/[^\d]/g, ""), /^450000(00)?$/);
  // This viewer reviewed two documents, before the first delivery.
  // A stale review must not silently export the changed case.
  await reviewed.click();
  await panel.getByRole("alert").waitFor();
  assert.equal(await panel.locator("[data-case-file]").count(), 0);
  const balance = await register(clerk, "delivery", "GR-2", { ...delivery, quantity: 10 }, true);
  const rest = await next(clerk, "receive_balance");
  await chooseDocument(rest, "delivery_record", balance);
  const units = field(rest, "units").locator("input");
  await units.fill("11");
  await button(rest, "Prepare").click();
  await rest.getByRole("alert").waitFor();
  assert.equal(read("contract", "instance", id).status, "awaiting_balance");
  await units.fill("10");
  await act(clerk, rest, "awaiting_check");
  assert.match((await value.innerText()).replace(/[^\d]/g, ""), /^500000(00)?$/);

  // The reviewer can compare both accounts. Approval rights alone do
  // not give directors access to either account.
  await fromQueue(checker, id);
  for (const doc of [order, invoice]) {
    const hidden = await api(firstDirector, "records/" + doc.id);
    assert.equal(hidden.data.private.allowed, false);
    assert.ok(!JSON.stringify(hidden.data).includes(doc.fields.beneficiary));
    await checker.locator('#case-documents a[href="#/thing/' + doc.id + '"]').click();
    await checker.getByText(doc.fields.beneficiary, { exact: true }).waitFor();
    await checker.goBack();
    await checker.locator("#case-overview").waitFor();
  }
  const check = await register(checker, "check", "ACC-1", { invoice: "INV-1", beneficiary: "account-B" }, true);
  const denied = await api(clerk, "prepare", { action: "contract.call", instance: id,
    function: "confirm_account", values: { check_record: check.id }, language: "en" });
  assert.equal(denied.status, 409);
  assert.match(denied.data.error.message, /no valid delegation/);
  await fromQueue(checker, id);
  const review = await next(checker, "confirm_account");
  await chooseDocument(review, "check_record", check);
  await act(checker, review, "ready_to_release");

  const match = await register(owner, "match", "MATCH-1", {
    order: "PO-1", invoice: "INV-1", verification: "ACC-1", first: "GR-1", balance: "GR-2",
    amount: 50000000, currency: "CNY",
  });
  await fromQueue(owner, id);
  const proposal = await next(owner, "disburse");
  await chooseDocument(proposal, "match_record", match);
  await act(owner, proposal, "ready_to_release");
  assert.deepEqual(read("request", "list"), []);

  const approve = (page) => button(page.locator(".approvals"), "Approve disburse");
  for (const director of [firstDirector, secondDirector]) {
    await fromQueue(director, id);
    assert.ok(await approve(director).isEnabled());
    assert.doesNotMatch(await director.locator("main").innerText(), /account-[AB]/);
  }
  await approve(firstDirector).click();
  await sign(firstDirector);
  await openCase(firstDirector);
  assert.ok(await approve(firstDirector).isDisabled());
  assert.deepEqual(read("request", "list"), []);

  // Ben's screen predates Ada's signature. It cannot prepare a different
  // head silently. Review the change and approve from the updated page.
  const stale = secondDirector.waitForResponse("**/console/api/prepare");
  await approve(secondDirector).click();
  const conflict = await stale;
  assert.equal(conflict.status(), 409);
  assert.match((await conflict.json()).error.message, /changed meanwhile/);
  await secondDirector.locator(".approvals .error").waitFor();
  await secondDirector.reload();
  await secondDirector.locator(".approvals").filter({ hasText: "Ada" }).waitFor();
  await approve(secondDirector).click();
  await sign(secondDirector);
  await openCase(secondDirector);
  const requests = read("request", "list", "--kind", "settle_invoice");
  assert.equal(requests.length, 1);
  assert.equal(read("contract", "instance", id).status, "processing");

  await fromQueue(owner, id);
  const documents = [order, invoice, first, balance, check, match];
  await exportCase(owner, documents, home, id, true);
  const receipt = await settle(worker, home, contract, requests[0].id);
  const wrong = await api(owner, "prepare", { action: "contract.call", instance: id,
    function: "reconcile", values: { reference_id: "wrong-receipt" }, language: "en" });
  assert.equal(wrong.status, 422);
  assert.equal(read("contract", "instance", id).status, "ready_to_reconcile");
  await fromQueue(owner, id);
  const reconciliation = await next(owner, "reconcile");
  assert.equal(await field(reconciliation, "reference_id").locator("input").inputValue(), receipt);
  await act(owner, reconciliation, "reconciled");
  await owner.locator("#case-timeline").filter({ hasText: "reconcile" }).waitFor();
  await verify(owner, viewer, home, id);
  await link(owner, "Home").click();
  await owner.locator(".work-refresh:enabled").waitFor();
  assert.equal(await owner.locator(".work-row").filter({ hasText: "AP-1" }).count(), 0);
  const closed = await api(owner, "search/instances?work=1&limit=100");
  assert.equal(closed.data.complete, true);
  assert.deepEqual(closed.data.instances, []);

  // An exact reference finds closed cases in Things, not partial matches.
  await link(owner, "Things").click();
  await owner.locator('button[aria-controls="instances"]').click();
  const lookup = owner.locator("#search-reference");
  const item = owner.locator('#instances a[href="#/instance/' + id + '"]');
  for (const reference of ["AP", "AP-1"]) {
    await lookup.fill(reference);
    const result = owner.waitForResponse((response) => {
      const url = new URL(response.url());
      return url.pathname.endsWith("/api/search/instances") && url.searchParams.get("reference") === reference;
    });
    await lookup.press("Enter");
    assert.equal((await result).status(), 200);
    await owner.locator('#instances [aria-busy="true"]').waitFor({ state: "hidden" });
    assert.equal(await item.count(), reference === "AP-1" ? 1 : 0);
  }
  await item.click();
  await owner.locator("#case-overview").filter({ hasText: "reconciled" }).waitFor();
  assert.equal(await owner.locator("#case-add, .call button:enabled").count(), 0);
  await repeatInvoice({ owner, clerk, checker, directors: [firstDirector, secondDirector] },
                      documents, worker, home, id);
}

(async () => {
  const port = await freePort();
  const server = spawn(program("kanhe-console"), ["run", "--port", String(port), "--quiet"],
                       { cwd: work, env: local, stdio: "ignore" });
  let browser;
  try {
    const setup = path.join(ledger, "console", "setup-link");
    for (let i = 0; i < 300 && !fs.existsSync(setup); i++) await delay(100);
    browser = await chromium.launch();
    const owner = await enroll(browser, fs.readFileSync(setup, "utf8").trim(), "Owen", true);
    await purchase(owner);
    assert.deepEqual(violations, []);
    console.log("console purchase case browser test: passed");
  } finally {
    await browser?.close();
    try { cli("stop"); } catch { server.kill(); }
    fs.rmSync(work, { recursive: true, force: true });
  }
})().catch((error) => { console.error(error); process.exitCode = 1; });
