// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Cirraya

// Delegation labels and controls shared by people and automation.

import { ruleText } from "./approval-text.js";
import { el, problem, timeText } from "./elements.js";
import { t } from "./session.js";

/// What a machine's delegation lets it do, in plain words.
export function machineWords(d, listed) {
    if (d.request_kinds) {
        const rules = (d.contracts ?? []).map((c) => c.name ?? `${c.id.slice(0, 12)}...`).join(", ");
        return t(d.revoked ? "automation.answers_withdrawn" : "automation.answers_under",
                 { kinds: d.request_kinds.join(", "), rules });
    }
    const words = mayWords({ ...d.may, in_person: false, revoked: d.revoked }, listed);
    return words;
}

/// What someone may do on the ledger, in plain words.
export function mayWords(d, listed) {
    // Automation supplies type identifiers only. People also supplies their display names.
    const kindName = (type) => listed.kinds?.find((k) => k.type === type)?.name ?? type;
    const ruleName = (id) => listed.contracts.find((c) => c.id === id)?.name ?? `${id.slice(0, 12)}...`;
    const parts = [];
    if (d.register) {
        parts.push(d.kinds ? t("people.may.register_kinds", { kinds: d.kinds.map(kindName).join(", ") })
                           : t("people.may.register"));
    }
    if (d.endorse) parts.push(t("people.may.endorse"));
    if (d.revoke) parts.push(t("people.may.revoke"));
    if (d.act) {
        parts.push(d.contracts ? t("people.may.act_rules", { rules: d.contracts.map(ruleName).join(", ") })
                               : t("people.may.act"));
        if (d.functions) parts.push(t("case.functions", { names: d.functions.join(", ") }));
    }
    if (d.rules) parts.push(t("people.may.rules"));
    if (d.people) parts.push(t("people.may.people"));
    parts.push(...(d.other ?? []));
    let text = parts.join("; ");
    if (d.in_person) text += `; ${t("people.may.in_person")}`;
    if (d.until) text += `; ${t("people.may.until", { time: timeText(d.until) })}`;
    if (d.approvals) {
        // Others approve what they sign under it (spec v0.20).
        const named = (id) => listed.actors?.find((a) => a.id === id) ??
            listed.people?.find((p) => p.actor === id) ?? { id };
        text += `; ${t("people.may.needs", { rule: ruleText({ ...d.approvals, approvers: d.approvals.approvers.map(named) }) })}`;
    }
    return d.revoked ? t("people.may.withdrawn", { what: text }) : text;
}

/// An agent can be held for people's approvals with verified presence.
/// Validate the rule before the first registration or delegation step.
export function approvalRuleEditor(actors, forAgent = false) {
    const needs = el("input", { type: "checkbox", id: "may-approvals" });
    const count = el("input", { type: "number", id: "approvals-k", min: 1, max: 16, value: 2, inputmode: "numeric" });
    const days = el("input", { type: "number", id: "approvals-days", min: 1, max: 30, value: 7, inputmode: "numeric" });
    const anyway = el("input", { type: "checkbox", id: "approvals-open" });
    const boxes = new Map();
    const pick = el("fieldset", {});
    const drawPeople = () => {
        pick.replaceChildren(el("legend", { text: t("people.approvers") }),
            ...actors.filter((a) => a.kind === 1 || (!forAgent && anyway.checked)).map((a) => {
                const box = boxes.get(a.id) ?? el("input", { type: "checkbox", value: a.id });
                boxes.set(a.id, box);
                return el("div", {}, el("label", {}, box, " ",
                    a.kind === 1 ? a.name : t(a.kind === 2 ? "people.approver_agent" : "people.approver_device", { name: a.name })));
            }));
    };
    drawPeople();
    anyway.addEventListener("change", drawPeople);
    const detail = el("div", { hidden: true },
        el("div", { class: "field" }, el("label", { for: "approvals-k", text: t("people.approvals_k") }), count),
        pick,
        el("div", { class: "field" }, el("label", { for: "approvals-days", text: t("people.approvals_days") }), days,
           el("span", { class: "hint", text: t("people.approvals_days_hint") })),
        forAgent ? null : el("div", {}, el("label", { for: "approvals-open" }, anyway, " ", t("people.approvals_open"))),
        forAgent ? null : el("p", { class: "hint", text: t("people.approvals_open_warning") }));
    needs.addEventListener("change", () => { detail.hidden = !needs.checked; });
    const view = el("fieldset", {}, el("legend", { text: t("people.approvals_title") }),
                    el("div", {}, el("label", { for: "may-approvals" }, needs, " ", t("people.approvals_needed"))),
                    el("p", { class: "hint", text: t(forAgent ? "approvals.agent_rule_hint" : "people.approvals_hint") }), detail);
    const addTo = (may, notice) => {
        if (!needs.checked) return true;
        const k = Number(count.value);
        const window = Number(days.value);
        const approvers = [...boxes.entries()].filter(([, box]) => box.checked && box.isConnected).map(([id]) => id);
        if (!Number.isInteger(k) || k < 1 || k > approvers.length || approvers.length > 16 ||
            !Number.isInteger(window) || window < 1 || window > 30) {
            notice.replaceChildren(problem(t("approvals.rule_invalid")));
            return false;
        }
        may.approvals = { k, approvers, within: window * 86400000, without_presence: !forAgent && anyway.checked };
        return true;
    };
    return { view, addTo };
}

// Never turn an accidentally emptied selection into a broader grant.
export function actionScope(listed, rules, act) {
    const all = el("input", { type: "checkbox", id: "may-all-functions", checked: true });
    const names = el("textarea", { id: "may-functions", spellcheck: "false", rows: 3,
        autocomplete: "off", "aria-describedby": "function-hint" });
    const list = el("div", { class: "case-checks" });
    const view = el("fieldset", {}, el("legend", { text: t("case.scope") }),
        el("label", { class: "check" }, all, " ", t("case.allActions")), list,
        el("div", { class: "field" }, el("label", { for: names.id, text: t("case.names") }), names,
            el("span", { class: "hint", id: "function-hint", text: t("case.scopeHint") })));
    const read = () => [...new Set(names.value.split("\n").map((s) => s.trim()).filter(Boolean))];
    const update = () => {
        view.hidden = !act.checked;
        if (view.hidden) return;
        const selected = new Set(read());
        const contracts = new Set(rules.each.filter(([input]) => input.checked).map(([input]) => input.value));
        const available = new Set(listed.contracts.filter((c) => rules.all.checked || contracts.has(c.id))
            .flatMap((c) => c.functions ?? []));
        list.replaceChildren(...[...available].sort().map((name) => {
            const box = el("input", { type: "checkbox", value: name, checked: selected.has(name) });
            box.addEventListener("change", () => {
                all.checked = false;
                const chosen = new Set(read());
                if (box.checked) chosen.add(name);
                else chosen.delete(name);
                names.value = [...chosen].join("\n");
            });
            return el("label", { class: "check" }, box, " ", name);
        }));
    };
    all.addEventListener("change", () => {
        if (all.checked) names.value = "";
        update();
    });
    names.addEventListener("input", () => { all.checked = false; update(); });
    act.addEventListener("change", update);
    rules.view.addEventListener("change", update);
    update();
    return { view, read: () => act.checked && !all.checked ? read() : null };
}
