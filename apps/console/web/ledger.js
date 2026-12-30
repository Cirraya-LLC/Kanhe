// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Cirraya

// The ledger summary, identifiers and backup status shared by administration
// and the dashboard.

import { api } from "./api.js";
import { el, icon, timeText } from "./elements.js";
import { t } from "./session.js";

export function ledgerCover(ledger) {
    const full = el("code", { class: "id", text: ledger.id });
    const preview = el("summary", {}, t("home.ledger"),
                       el("code", { text: `${ledger.id.slice(0, 8)}…${ledger.id.slice(-6)}` }));
    const copy = el("button", { type: "button" }, icon("copy"), t("home.copy_id"));
    const result = el("span", { role: "status" });
    copy.addEventListener("click", async () => {
        try {
            await navigator.clipboard.writeText(ledger.id);
            result.textContent = t("home.copied");
        } catch {
            // The whole identifier is selectable even without clipboard access.
            window.getSelection().selectAllChildren(full);
            result.textContent = t("home.copy_manually");
        }
    });
    return el("section", { class: "cover" },
              el("dl", {}, el("dt", { text: t("home.organization") }),
                 el("dd", { text: ledger.organization })),
              el("details", {}, preview, full, copy, result));
}

// Bound the wait for one Home source. Only explicitly requested reads
// are retried. Never replay the action that led to this page.
export async function homeRead(path) {
    const controller = new AbortController();
    const timeout = setTimeout(() => controller.abort(), 20000);
    try {
        return await api("GET", path, undefined, controller.signal);
    } finally {
        clearTimeout(timeout);
    }
}

/// The last backup, in a line.
export function backupStatus(b) {
    if (!b.folder) {
        return el("p", { class: "hint", text: t("home.backup_no_folder") });
    }
    return el("p", { class: "hint", text: b.at ? t("home.backup_last", { time: timeText(b.at), file: b.file })
                                               : t("home.backup_none") });
}

export async function ledgerFacts() {
    const home = await api("GET", "home");
    return { id: home.ledger.id, name: home.ledger.organization };
}
