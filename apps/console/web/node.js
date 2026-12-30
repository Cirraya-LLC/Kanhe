// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Cirraya

// Node identity, trust and key readiness.

import { timedRead } from "./api.js";
import { el, icon, problem, timeText, yesNo } from "./elements.js";
import { ledgerCover } from "./ledger.js";
import { state, t } from "./session.js";
import { navigation, show } from "./shell.js";
import { expiredSession, keysNotice } from "./sign-in.js";

// Counts describe this ledger. The recipient chooses trusted keys locally
// when checking a file. Service availability says nothing about that choice.
function nodeSheet(report) {
    const { node, trust, readiness, backup, long_term: keys, last_restore_drill: drill } = report;
    const v = node?.validation;
    const text = (key, args) => t("node." + key, args);
    const unknown = text("unknown");
    const count = (n) => Number.isSafeInteger(n) && n >= 0 ? n.toLocaleString(state.language) : unknown;
    const when = (at) => Number.isFinite(at) && Math.abs(at) <= 8640000000000000 ? timeText(at) : unknown;
    const hint = (key) => el("p", { class: "hint", text: text(key) });
    const link = (to, label) => el("a", { href: "#/" + to }, label, icon("arrow"));
    const section = (key, rows, ...extra) =>
        el("section", { "aria-labelledby": "node-" + key },
           el("h2", { id: "node-" + key, text: text(key) }),
           el("dl", {}, rows.filter(Boolean).flatMap(([name, value]) => [
               el("dt", { text: text(name) }), el("dd", { "data-node": name }, value ?? unknown),
           ])), ...extra);
    const role = ["primary", "replica", "leader", "follower"].includes(node?.role)
        ? text(node.role) : unknown;
    const history = ["replayed", "checking", "verified", "unchecked", "failed"].includes(v?.state)
        ? text(v.state) : unknown;
    const service = node?.available === true ? text("available")
        : node?.available === false ? text("unavailable") : unknown;
    const progress = v?.state === "checking" && v.snapshot_size > 0
        ? el("progress", { "aria-label": text("replay"), max: v.snapshot_size, value: v.replayed_size })
        : null;
    const sheet = el("div", { class: "node-sheet", "data-validation": v?.state },
        section("service", [
            ["availability", service], ["role", role],
            node?.cluster_members != null && ["members", count(node.cluster_members)],
            ["writes", typeof node?.writable === "boolean" ? yesNo(node.writable) : unknown],
            ["version", node?.version || unknown],
        ], hint("provenance")),
        section("history", [
            ["entries", count(node?.size ?? report.entries)],
            ["validated", count(v?.validated_size)],
            ["validation", history],
            v?.snapshot_size != null && ["replay", text("of", { n: count(v.replayed_size), total: count(v.snapshot_size) })],
            trust && ["checkpoint", trust.checkpoint ? count(trust.checkpoint.size) : text("none")],
        ], progress, v?.state === "unchecked" ? hint("audit") : null));
    const panel = el("div", { id: "node-details" });
    if (node?.available === false || v?.state === "failed") {
        panel.append(problem(text(v?.state === "failed" ? "mismatch" : "stopped")), sheet);
        return panel;
    }
    if (typeof report.ledger_id === "string" && report.organization) {
        panel.append(ledgerCover({ id: report.ledger_id, organization: report.organization }));
    }
    const peers = trust?.peers;
    const peersText = peers ? text("peersCount", { all: count(peers.count), routed: count(peers.routed) }) : unknown;
    const stored = (algorithm) => {
        if (algorithm === "not-configured") return t("readiness.not_configured");
        return ["ML-KEM-768", "X25519"].includes(algorithm) ? algorithm : unknown;
    };
    const backupState = !backup ? unknown : backup.problem ? text("backupFailed")
        : !backup.folder ? t("readiness.not_configured") : backup.overdue ? text("overdue")
        : backup.at ? text("recorded") : text("pending");
    sheet.append(
        section("witnesses", [
            ["cosigned", trust?.checkpoint ? count(trust.checkpoint.cosignatures) : text("none")],
            ["witnessKeys", count(trust?.witness_keys)],
            ["timestamps", count(trust?.timestamps)],
            report.manages && ["peers", peersText],
            report.manages && ["public", count(trust?.public_witnesses)],
            report.manages && ["trustNodes", count(trust?.trust_nodes)],
        ], hint("trustHint"), el("div", { class: "node-links" },
            link("verify", text("verify")), link("parties", text("connections")))),
        section("keys", [
            ["rootKey", keys?.root_key?.algorithm], ["logKey", keys?.log_key?.algorithm],
            report.manages && ["vault", stored(readiness?.vault)],
            report.manages && ["console", stored(readiness?.console_keys)],
            ["expiring", count(keys?.certificates_expiring?.length)],
        ], el("div", { class: "node-links" }, report.manages
            ? link("settings/readiness", t("readiness.title")) : link("settings/long-term", t("long_term.title")))),
        section("backups", [
            ["daily", el("span", { class: backup?.problem || backup?.overdue ? "node-warning" : null,
                                   text: backupState })],
            ["last", !backup ? unknown : backup.at ? when(backup.at) : text("none")],
            ["backedUp", backup?.at ? count(backup.size) : unknown],
            ["drill", !backup ? unknown : !drill ? text("unrecorded") : when(drill.at)],
            drill && ["drillCreated", when(drill.created)],
            drill && ["drillHeight", count(drill.entries)],
        ], hint("backupHint"), el("div", { class: "node-links" },
            link("settings/backups", t(report.manages ? "home.manage_backup" : "settings.backups")))));
    panel.append(sheet);
    return panel;
}

export async function nodeScreen() {
    const visit = navigation;
    const seen = el("span", { class: "hint", role: "status" });
    const refresh = el("button", { type: "button", "aria-controls": "node-report" },
                       icon("refresh"), t("work.refresh"));
    const area = el("div", { id: "node-report" });
    const heading = el("div", { class: "page-head node-head" },
                       el("h1", { text: t("node.title") }), seen, refresh);
    let timer;
    function followReplay() {
        if (visit !== navigation) return;
        const selection = window.getSelection();
        if (document.hidden || area.contains(document.activeElement) ||
            (selection && !selection.isCollapsed && selection.containsNode(area, true))) {
            // Pause while someone reads, selects or copies the current report.
            timer = setTimeout(followReplay, 3000);
            return;
        }
        update();
    }
    async function update() {
        clearTimeout(timer);
        if (visit !== navigation) return;
        refresh.disabled = true;
        area.setAttribute("aria-busy", "true");
        seen.textContent = t("status.working");
        try {
            const report = await timedRead("node");
            if (visit !== navigation) return;
            if (!report.node?.validation || !Number.isSafeInteger(report.observed_at)) {
                throw new Error("Incomplete node status");
            }
            area.replaceChildren(nodeSheet(report));
            seen.textContent = t("node.observed", { time: timeText(report.observed_at) });
            if (report.node.available && report.node.validation.state === "checking") {
                timer = setTimeout(followReplay, 3000);
            }
        } catch (error) {
            if (visit !== navigation) return;
            if (error.status === 401) return expiredSession();
            seen.textContent = "";
            if (error.status === 423) {
                state.who.keys = "locked";
                show(keysNotice(), el("h1", { text: t("node.title") }),
                     el("p", { class: "hint", text: t("home.locked") }));
                return;
            }
            area.replaceChildren(problem(t(error.status === 403 ? "work.denied" : "node.readError")));
        } finally {
            refresh.disabled = false;
            area.removeAttribute("aria-busy");
        }
    }
    refresh.addEventListener("click", update);
    show(heading, area);
    await update();
}
