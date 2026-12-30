// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Cirraya

// Describe approval rules, who took part and what is still needed.

import { el, timeText } from "./elements.js";
import { t } from "./session.js";

/// A window in words: 7 days, 12 hours, 90 minutes.
export function windowText(ms) {
    const day = 86400000;
    const hour = 3600000;
    if (ms % day === 0) {
        return t("window.days", { n: ms / day });
    }
    if (ms % hour === 0) {
        return t("window.hours", { n: ms / hour });
    }
    return t("window.minutes", { n: Math.round(ms / 60000) });
}

/// An actor as a held statement or a proposal lists it: its name, or the
/// start of its id.
export const nameOf = (a) => a?.name ?? (a?.id ? `${a.id.slice(0, 12)}...` : "?");

/// A rule in words: "2 of Chan Tai Man, Lee Ka Yan, Ho Wing, within 7 days".
export function ruleText(rule) {
    return t(rule.without_presence ? "approvals.rule_any" : "approvals.rule", {
        k: rule.k, names: rule.approvers.map(nameOf).join(t("approvals.separator")),
        window: windowText(rule.within ?? rule.within_ms),
    });
}

/// Where a rule comes from, in words.
const ruleSource = (r) => t(r.source === "delegation" ? "approvals.source.delegation"
    : r.source === "new_guardians" ? "approvals.source.new_guardians" : "approvals.source.guardians");

/// How an approval was given, in words.
function approvalWords(a) {
    return t(a.presence === "hardware-key" ? "approvals.by_key"
        : a.presence === "passkey" ? "approvals.by_passkey" : "approvals.by_signature",
             { name: nameOf(a.approver), time: timeText(a.approved_at) });
}

/// A held statement's progress (spec v0.20): each rule with what it still
/// needs, the approvals given and how, declines (hints for whoever sent
/// it), approvals that stopped counting, and when it lapses or what became
/// of it.
export function heldProgress(h) {
    const facts = el("dl", { class: "facts" });
    const fact = (key, value) => facts.append(el("dt", { text: t(key) }), el("dd", { text: String(value) }));
    for (const r of h.rules ?? []) {
        fact("approvals.rule_label", `${ruleText(r)} (${ruleSource(r)})`);
        fact("approvals.missing", r.missing > 0 ? t("approvals.more", { n: r.missing }) : t("approvals.met"));
    }
    if (h.signer_verified && (h.rules ?? []).some((r) => r.signer_counts)) {
        fact("approvals.signer_counts", t("approvals.signer_counts_line", { name: nameOf(h.signer) }));
    }
    for (const a of h.approvals ?? []) {
        fact("approvals.approved_by", approvalWords(a));
    }
    for (const d of h.declines ?? []) {
        fact("approvals.declined_by", t("approvals.declined_line", { name: nameOf(d.approver), time: timeText(d.at) }));
    }
    for (const d of h.dropped ?? []) {
        fact("approvals.dropped", t("approvals.dropped_line", { name: nameOf(d.approver), reason: d.reason }));
    }
    if ((h.state ?? "open") === "open") {
        fact("approvals.lapses", timeText(h.lapses_at));
    } else {
        fact("column.state", t(`approvals.state.${h.state}`, { index: h.index ?? "" }));
    }
    if (h.note) {
        fact("approvals.note", h.note);
    }
    return facts;
}

export function heldTitle(h) {
    const key = `approve.type.${h.type}`;
    return t(key) === key ? h.summary : t(key);
}
