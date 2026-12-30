// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Cirraya

// Record state, sources and long-term proof labels used across screens.

import { el, icon } from "./elements.js";
import { state, t } from "./session.js";

export function registerLink() {
    return state.who.role === "viewer" ? null
        : el("a", { href: "#/new", class: "button" }, icon("plus"), t("register.button"));
}

export function recordStateText(value) {
    return ["registered", "confirmed", "revoked", "superseded"].includes(value) ? t(`value.${value}`) : value;
}

export function recordState(record) {
    const old = record.superseded_by || record.superseded;
    const label = recordStateText(record.revoked ? "revoked" : old ? "superseded" : record.state);
    return el("span", { class: `badge${record.revoked ? " bad" : old ? " old" : ""}`, text: label });
}

/// A source as the approval names it, in a line.
export function sourceText(s) {
    return s.local
        ? t("approve.source_local", { name: s.kind ?? s.type ?? s.record.slice(0, 12), id: s.record.slice(0, 12) })
        : t("approve.source_other", { id: s.record.slice(0, 12), ledger: s.party ?? s.ledger.slice(0, 12) });
}

/// A source's status, in the reader's words.
export const sourceStatus = (key) => t(`made.status.${key ?? "unknown"}`);

/// Whether an algorithm, as the console names it, is post-quantum (ML-DSA).
export const postQuantum = (algorithm) => /^ML-DSA/i.test(algorithm ?? "");

/// A proof's long-term status (spec v0.21), as a verifier reports it, in
/// words.
export function longTermWords(lt) {
    if (!lt) {
        return "";
    }
    if (!lt.post_quantum) {
        return t("long_term.proof_not_yet", { date: (lt.renew_before ?? "2030-01-01").slice(0, 10) });
    }
    const who = [...new Set((lt.attested_by ?? []).map((a) => t(`long_term.by.${a.kind}`)))]
        .join(t("approvals.separator"));
    return t("long_term.proof_safe", { who, size: lt.checkpoint?.tree_size ?? "" });
}
