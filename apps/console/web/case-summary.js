// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Cirraya

// Shared facts for the queue and the instance screen. Reading a summary
// does not need the document picker, action forms or evidence viewer.

export const words = (name) => name.replaceAll("_", " ");
export const idPattern = /^[a-f0-9]{64}$/;

// Only the contract's own refusal establishes a lapsed round. A browser
// clock cannot decide whether the previous approvals still count.
export const lapsed = (p) => p.code === `bo:lapsed ${p.function}`;

// Use the same ordering in the queue and on the live instance. A pending
// proposal or request takes precedence over a template's suggested action.
export function currentStep(row, { t, nameOf }) {
    const people = row.people ?? [];
    const owner = people.map(nameOf).join(t("approvals.separator")) ||
        (row.next_role ? words(row.next_role) : t("work.organization"));
    const step = row.next_action ? words(row.next_action) : "";
    if (row.final) return { kind: "closed", label: t("case.closed"), owner: t("value.none") };
    if (row.pending > 0) return { kind: "approval", label: t("case.approve"), owner: t("work.approvers") };
    if (row.open_requests > 0) return { kind: "request", label: t("work.awaitReply"), owner: t("work.executor") };
    return { kind: "action", label: step || t("work.instance"), owner, mine: people.some((p) => p.reader) };
}

export function caseWork(data, context) {
    const { t, who } = context;
    if (!Array.isArray(data.instances)) throw new Error("Missing case index");
    const items = [];
    let warning = data.scan === "lagging" ? t("case.behind") :
        data.complete !== true || data.next ? t("case.partial") : "";
    for (const row of data.instances) {
        if (!row.reference?.trim() || row.final || !idPattern.test(row.id)) {
            warning ||= t("work.invalid");
            continue;
        }
        const step = currentStep(row, context);
        const stage = row.status ? words(row.status) : t("case.current");
        const amount = row.remaining > 0 ? t("case.outstanding", { n: row.remaining }) : "";
        items.push({
            id: row.id, title: row.reference, stage, from: row.contract_name,
            owner: step.owner, note: [step.label, amount].filter(Boolean).join("\n"),
            group: step.mine && who.role !== "viewer" ? "mine" : step.kind === "request" ? "waiting" : "team",
            href: `#/instance/${row.id}`, action: t("case.open"),
        });
    }
    return { items, warning };
}

// Positions can shift as other people approve. Identify a proposal by
// what was actually proposed. This key stays in memory, never in the DOM.
export function proposalKey(p) {
    return JSON.stringify([p.instance, p.function, p.arguments_cbor, p.proposed_at]);
}
