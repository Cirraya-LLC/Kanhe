// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Cirraya

// Each participant has an isolated browser profile and their own passkey.
"use strict";
const net = require("node:net");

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

module.exports = { delay, violations, freePort, button, link, heading, enroll, api };
