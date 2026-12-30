// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Cirraya

// Approve, inspect, compare and withdraw script files.

import { api } from "./api.js";
import { canonical, loadChecker } from "./checker.js";
import {
    el, field, flash, problem, short, sizeText, status, table, timeText, yesNo,
} from "./elements.js";
import { t } from "./session.js";
import { goButton, navigation, show, showSections } from "./shell.js";
import { keysNotice } from "./sign-in.js";
import { approveScreen } from "./signing.js";

/// A file's digest under the ledger's hash (its COSE id), as hex: with the
/// browser's own SHA-256, or the console's checks for another hash. The
/// file never leaves this browser.
async function fileDigest(bytes, hash) {
    if (hash === -16 && globalThis.crypto?.subtle) {
        const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", bytes));
        return [...digest].map((b) => b.toString(16).padStart(2, "0")).join("");
    }
    const check = await loadChecker();
    const out = check ? check.digest(bytes, hash) : null;
    if (!out?.ok) {
        throw new Error(t("scripts.no_digest"));
    }
    return out.digest;
}

/// A script's file is named by its path in the script's folder: relative,
/// "/" between its parts, none empty, "." or "..".
const validScriptPath = (path) => path.length > 0 && new TextEncoder().encode(path).length <= 1024 &&
    path.split("/").every((part) => part !== "" && part !== "." && part !== "..");

/// The files chosen, each with its path, size, and digest: a folder's by
/// their paths below it, leaving out hidden ones (names starting with a
/// dot), as the command line does; files chosen one by one by their names.
async function scriptFiles(lists, hash) {
    const out = new Map();
    for (const list of lists) {
        for (const file of list) {
            const inFolder = Boolean(file.webkitRelativePath);
            const path = inFolder ? file.webkitRelativePath.split("/").slice(1).join("/") : file.name;
            if (inFolder && path.split("/").some((part) => part.startsWith("."))) {
                continue;
            }
            if (!validScriptPath(path)) {
                throw new Error(t("scripts.bad_path", { path }));
            }
            if (out.has(path)) {
                throw new Error(t("scripts.twice", { path }));
            }
            const bytes = new Uint8Array(await file.arrayBuffer());
            out.set(path, { path, size: file.size, digest: await fileDigest(bytes, hash) });
        }
    }
    return [...out.values()];
}

const byPath = (a, b) => (a.path < b.path ? -1 : a.path > b.path ? 1 : 0);
const sameFiles = (a, b) => canonical([...(a ?? [])].sort(byPath)) === canonical([...b].sort(byPath));

function scriptFileTable(caption, files) {
    return table(caption, [
        ["scripts.path", (f) => f.path],
        ["scripts.size", (f) => sizeText(f.size)],
        ["scripts.digest", (f) => ({ id: true, text: f.digest })],
    ], files);
}

/// A file input and a folder input for a script's files: `changed` runs
/// when either changes.
function scriptInputs(prefix, changed) {
    const files = el("input", { type: "file", id: `${prefix}-files`, multiple: true });
    const folder = el("input", { type: "file", id: `${prefix}-folder`, multiple: true, webkitdirectory: true });
    files.addEventListener("change", changed);
    folder.addEventListener("change", changed);
    return {
        lists: () => [folder.files, files.files],
        parts: [el("div", { class: "field" }, el("label", { for: `${prefix}-files`, text: t("scripts.choose_files") }),
                   files),
                el("div", { class: "field" }, el("label", { for: `${prefix}-folder`, text: t("scripts.choose_folder") }),
                   folder, el("span", { class: "hint", text: t("scripts.folder_hint") }))],
    };
}

const whenText = (ms) => (ms ? timeText(ms) : "");

/// Scripts: what the ledger approved, in person, by its files' digests,
/// and what was withdrawn; owners and admins approve one here.
export async function scriptsScreen() {
    const visit = navigation;
    const listed = await api("GET", "scripts");
    const parts = [flash(), keysNotice(), el("h1", { text: t("scripts.title") }),
                   el("p", { class: "hint", text: t("scripts.intro") })];
    parts.push(...table(t("scripts.list"), [
        ["column.name", (s) => el("a", { href: `#/script/${s.id}`, text: `${s.name} ${s.version}` })],
        ["scripts.files", (s) => String(s.files.length)],
        ["scripts.deterministic", (s) => yesNo(s.deterministic)],
        ["scripts.approved_by", (s) => t("scripts.approved_line", {
            name: s.approved_by.name ?? short(s.approved_by.id).text, time: whenText(s.approved_at) })],
        ["column.state", (s) => (s.status === "withdrawn"
            ? t("scripts.withdrawn_on", { time: whenText(s.withdrawn_at) }) : t("scripts.approved"))],
    ], listed.scripts));
    if (listed.may_approve) {
        parts.push(approveScriptForm(listed));
    }
    if (visit !== navigation) return;
    showSections(...parts);
}

/// Approving a script: its name, version, files (their digests computed
/// here; only paths, sizes, and digests are sent), whether deterministic,
/// what runs it, and a note; then one passkey tap.
function approveScriptForm(listed) {
    const [nameField, name] = field("script-name", t("scripts.name"), t("scripts.name_hint"),
                                    { maxlength: 128, spellcheck: "false" });
    const [versionField, version] = field("script-version", t("scripts.version"), t("scripts.version_hint"),
                                          { maxlength: 64, spellcheck: "false" });
    const [runtimeField, runtime] = field("script-runtime", t("scripts.runtime"), t("scripts.runtime_hint"),
                                          { maxlength: 128 });
    const [noteField, note] = field("script-note", t("scripts.note"), t("scripts.note_hint"), { maxlength: 1000 });
    const deterministic = el("input", { type: "checkbox", id: "script-deterministic" });
    const chosen = el("div", { "aria-live": "polite" });
    const notice = el("div", { role: "status" });
    let computed = [];
    let pending = Promise.resolve();
    const inputs = scriptInputs("script", () => {
        pending = (async () => {
            notice.replaceChildren();
            status(t("status.working"));
            try {
                computed = await scriptFiles(inputs.lists(), listed.hash.cose);
                chosen.replaceChildren(...(computed.length ? scriptFileTable(t("scripts.chosen"), computed) : []));
            } catch (error) {
                computed = [];
                chosen.replaceChildren();
                notice.replaceChildren(problem(error.message));
            } finally {
                status("");
            }
        })();
    });
    const prepare = el("button", { type: "submit", class: "primary", text: t("act.prepare") });
    const form = el("form", { novalidate: true }, nameField, versionField, ...inputs.parts,
                    el("p", { class: "hint", text: t("scripts.files_hint", { hash: listed.hash.name }) }),
                    chosen, el("label", { class: "check" }, deterministic, " ", t("scripts.deterministic_box")),
                    runtimeField, noteField, notice, prepare);
    form.addEventListener("submit", async (event) => {
        event.preventDefault();
        prepare.disabled = true;
        try {
            await pending;
            if (computed.length === 0) {
                notice.replaceChildren(problem(t("scripts.no_files")));
                return;
            }
            const prepared = await api("POST", "prepare", {
                action: "script.approve", name: name.value.trim(), version: version.value.trim(),
                runtime: runtime.value.trim(), deterministic: deterministic.checked, note: note.value.trim(),
                files: computed,
            });
            // The console's terms are the files this browser fingerprinted.
            if (!sameFiles(prepared.summary.script_approval?.files, computed)) {
                show(el("h1", { text: t("approve.title") }), problem(t("approve.mismatch")),
                     goButton(t("nav.scripts"), "#/scripts"));
                return;
            }
            await approveScreen(prepared);
        } catch (error) {
            notice.replaceChildren(problem(error.status === 423 ? t("keys.locked")
                                                                : t("error.server", { message: error.message })));
        } finally {
            prepare.disabled = false;
        }
    });
    return el("section", {}, el("h2", { text: t("scripts.approve_title") }),
              el("p", { class: "hint", text: t("scripts.approve_intro") }), form);
}

/// A script's page: its approval, its files, a check of files in this
/// browser against them, and its withdrawal.
export async function scriptScreen(id) {
    const visit = navigation;
    const s = await api("GET", `scripts/${id}`);
    const facts = el("dl", { class: "facts" });
    const fact = (key, value, attributes = {}) => {
        facts.append(el("dt", { text: t(key) }), el("dd", { text: String(value), ...attributes }));
    };
    fact("scripts.version", s.version);
    fact("scripts.deterministic", yesNo(s.deterministic));
    fact("scripts.runtime", s.runtime ?? t("value.none"));
    fact("scripts.approved_by", t(s.in_person === "hardware-key" ? "scripts.in_person_key" : "scripts.in_person_passkey",
                                  { name: s.approved_by.name ?? short(s.approved_by.id).text, time: whenText(s.approved_at) }));
    fact("column.state", s.status === "withdrawn" ? t("scripts.withdrawn_on", { time: whenText(s.withdrawn_at) })
                                                  : t("scripts.approved"));
    if (s.withdraw_reason) {
        fact("act.reason", s.withdraw_reason);
    }
    fact("thing.entry", s.index);
    fact("column.id", s.id, { class: "id" });
    const parts = [flash(), keysNotice(), el("h1", { text: `${s.name} ${s.version}` })];
    if (s.status === "withdrawn") {
        parts.push(el("div", { class: "notice replaced", role: "status" },
                      el("p", { text: t("scripts.withdrawn_notice", { time: whenText(s.withdrawn_at) }) })));
    }
    parts.push(facts, ...scriptFileTable(t("scripts.files_title"), s.files), checkFilesPart(s));
    if (s.may_withdraw) {
        parts.push(withdrawScriptForm(s));
    }
    parts.push(el("p", { class: "actions" },
                  el("a", { href: `#/thing/${s.id}`, class: "button", text: t("scripts.open_record") }), " ",
                  goButton(t("nav.scripts"), "#/scripts")));
    if (visit !== navigation) return;
    show(...parts);
}

/// Files someone has, compared with the approval in this browser: the
/// same, changed, missing, or not in it. Nothing is sent.
function checkFilesPart(s) {
    const result = el("div", { "aria-live": "polite" });
    const inputs = scriptInputs("check", async () => {
        try {
            const chosen = await scriptFiles(inputs.lists(), s.hash.cose);
            const atPath = new Map(chosen.map((f) => [f.path, f]));
            // A file chosen on its own is found by its name too, if no other
            // has that name.
            const byName = new Map();
            for (const f of chosen) {
                const name = f.path.split("/").pop();
                byName.set(name, byName.has(name) ? null : f);
            }
            const used = new Set();
            const lines = s.files.map((f) => {
                let mine = atPath.get(f.path);
                if (!mine) {
                    const named = byName.get(f.path.split("/").pop());
                    mine = named && !used.has(named.path) && !s.files.some((g) => g.path === named.path)
                        ? named : undefined;
                }
                if (mine) {
                    used.add(mine.path);
                }
                const verdict = !mine ? "missing" : mine.size === f.size && mine.digest === f.digest ? "same" : "changed";
                return { path: f.path, verdict };
            });
            const extra = chosen.filter((f) => !used.has(f.path));
            const differ = lines.filter((l) => l.verdict !== "same").length;
            result.replaceChildren(
                el("p", { class: differ ? "notice replaced" : "notice", role: "status",
                          text: differ ? t("scripts.check_differ", { n: differ, of: s.files.length })
                                       : t(s.status === "withdrawn" ? "scripts.check_same_withdrawn"
                                                                    : "scripts.check_same") }),
                el("ul", {}, lines.map((l) => el("li", { class: l.verdict === "same" ? null : "bad",
                                                        text: t(`scripts.check.${l.verdict}`, { path: l.path }) })),
                   extra.map((f) => el("li", { text: t("scripts.check.extra", { path: f.path }) }))));
        } catch (error) {
            result.replaceChildren(problem(error.message));
        }
    });
    return el("section", {}, el("h2", { text: t("scripts.check_title") }),
              el("p", { class: "hint", text: t("scripts.check_intro") }), ...inputs.parts, result);
}

/// Withdrawing a script: its record revoked, with a reason, with a tap.
function withdrawScriptForm(s) {
    const [reasonField, reason] = field("script-reason", t("act.reason"), t("scripts.reason_hint"), { maxlength: 1000 });
    const notice = el("div", { role: "status" });
    const button = el("button", { type: "submit", text: t("scripts.withdraw") });
    const form = el("form", { novalidate: true }, reasonField, notice, button);
    form.addEventListener("submit", async (event) => {
        event.preventDefault();
        button.disabled = true;
        try {
            const prepared = await api("POST", "prepare", { action: "script.withdraw", script: s.id,
                                                             reason: reason.value.trim() });
            await approveScreen(prepared, new Map(), async () => el("p", { class: "notice",
                text: t("scripts.withdrawn_done", { name: `${s.name} ${s.version}` }) }));
        } catch (error) {
            notice.replaceChildren(problem(error.status === 423 ? t("keys.locked")
                                                                : t("error.server", { message: error.message })));
        } finally {
            button.disabled = false;
        }
    });
    return el("section", {}, el("h2", { text: t("scripts.withdraw_title") }),
              el("p", { class: "hint", text: t("scripts.withdraw_intro") }), form);
}
