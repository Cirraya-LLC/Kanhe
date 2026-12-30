// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Cirraya

// Build conditions and describe the values a range proof discloses.

import { el } from "./elements.js";
import { t } from "./session.js";

/// Confirming a condition on a document's fields without them (a claim,
/// v0.14): the conditions, checked by the console against the private
/// data, then approved with a tap as any registration.
/// Conditions to confirm or to ask about, one row each: a field (chosen
/// from `names`, or typed when the fields are another party's), a
/// comparison, and a value. `read()` gives them as the console takes them.
export function conditionRows(names) {
    const rows = el("div");
    let count = 0;
    const addRow = () => {
        count += 1;
        const n = count;
        const field = names
            ? el("select", { "aria-label": t("claim.field", { n }) },
                 names.map((name) => el("option", { value: name, text: name })))
            : el("input", { type: "text", "aria-label": t("claim.field", { n }), maxlength: 64,
                            spellcheck: "false" });
        const op = el("select", { "aria-label": t("claim.op", { n }) },
                      [">", ">=", "<", "<=", "=", "!=", "between", "in", "exists"].map((o) =>
                          el("option", { value: o, text: t(`claim.ops.${o}`) })));
        const value = el("input", { type: "text", "aria-label": t("claim.value", { n }), maxlength: 512 });
        op.addEventListener("change", () => { value.hidden = op.value === "exists"; });
        const row = el("fieldset", { class: "kind-field" },
                       el("legend", { text: t("claim.condition", { n }) }), field, op, value);
        row.read = () => ({ field: field.value.trim(), op: op.value, value: value.value.trim() });
        rows.append(row);
    };
    addRow();
    const more = el("button", { type: "button", text: t("claim.add") });
    more.addEventListener("click", addRow);
    return { rows, more, read: () => [...rows.children].map((r) => r.read()) };
}

/// How a provable value is read, in words: a date, a whole number, an
/// amount in HKD with 2 decimal places.
export function encodingText(e) {
    const places = e.scale === 0 ? "_0" : e.scale === 1 ? "_1" : "";
    if (e.type === "date") {
        return t("ranges.enc_date");
    }
    return t(`ranges.enc_${e.type === "money" ? "money" : "number"}${places}`,
             { currency: e.currency ?? "", scale: e.scale ?? 0 });
}

/// An encoding as a kind sheet writes it ("money:HKD:2"), as a report gives
/// it: {type, scale, currency}.
export function encodingOf(text) {
    const [type, a, b] = String(text ?? "").split(":");
    if (type === "date") {
        return { type, scale: null, currency: null };
    }
    if (type === "money") {
        return { type, scale: Number(b), currency: a };
    }
    return { type: "number", scale: Number(a ?? 0), currency: null };
}

/// Provable values in a line: "born (a date), salary (an amount in HKD
/// with 2 decimal places)".
export const provableList = (list) => list.map((p) => t("ranges.provable_item", {
    field: p.field, encoding: encodingText(p.encoding) })).join(t("approvals.separator"));

/// A range proof's statement in the reader's language (spec v0.22, section
/// 11.3): its bounds taken from the report's English words, which write
/// them as a claim does, and exactly.
function rangeText(proof) {
    const words = proof.text.startsWith(`${proof.field} `) ? proof.text.slice(proof.field.length) : null;
    let m;
    if (words && proof.low !== null && proof.high !== null && (m = /^ is between (.+) and (.+)$/.exec(words))) {
        return t("ranges.between", { field: proof.field, low: m[1], high: m[2] });
    }
    if (words && proof.high === null && (m = /^ is at least (.+)$/.exec(words))) {
        return t("ranges.at_least", { field: proof.field, low: m[1] });
    }
    if (words && proof.low === null && (m = /^ is at most (.+)$/.exec(words))) {
        return t("ranges.at_most", { field: proof.field, high: m[1] });
    }
    return proof.text;
}

/// A range proof in a line: its statement, the challenge it carries, and
/// whether it was checked.
export function rangeLine(proof, challenge = "") {
    const verified = proof.status === "verified";
    const carried = proof.context
        ? t(proof.context === challenge ? "ranges.challenge_yours" : "ranges.challenge", { code: proof.context })
        : t("ranges.no_challenge");
    return el("li", { class: verified ? null : "bad" }, el("strong", { text: rangeText(proof) }), " ",
              t(verified ? "ranges.verified" : "ranges.not_checked"), " ",
              el("span", { class: "hint", text: carried }));
}

/// What a verification report says of provable values and range proofs.
export function rangesView(report, challenge = "") {
    const provable = report.provable ?? [];
    const proofs = report.range_proofs ?? [];
    if (provable.length === 0 && proofs.length === 0) {
        return challenge ? [el("p", { class: "notice", text: t("ranges.none_for_challenge") })] : [];
    }
    const parts = [el("h2", { text: t("ranges.title") })];
    if (provable.length > 0) {
        parts.push(el("p", { text: t("ranges.provable_line", { list: provableList(provable) }) }),
                   el("p", { class: "hint", text: t("ranges.issuers_word") }));
    }
    if (proofs.length > 0) {
        parts.push(el("ul", { class: "ranges" }, proofs.map((p) => rangeLine(p, challenge))));
    } else {
        parts.push(el("p", { text: t(challenge ? "ranges.none_for_challenge" : "ranges.none") }));
    }
    return parts;
}
