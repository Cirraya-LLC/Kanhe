// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Cirraya

// People, delegations and the confirmation of changes to a person's access.

import { api } from "./api.js";
import { el, field, flash, problem, short, table, timeText } from "./elements.js";
import { actionScope, approvalRuleEditor, mayWords } from "./permissions.js";
import { state, t } from "./session.js";
import { backButton, navigation, route, show, showSections } from "./shell.js";
import { TAKEN, approveScreen } from "./signing.js";

export async function peopleScreen() {
    const visit = navigation;
    const listed = await api("GET", "people");
    const notice = el("div", { role: "status" });
    const parts = [flash(), el("h1", { text: t("people.title") }), el("p", { class: "hint", text: t("people.intro") })];
    const roles = ["owner", "admin", "member", "viewer"];
    parts.push(...table(t("people.users"), [
        ["column.name", (u) => u.name],
        ["people.role", (u) => t(`role.${u.role}`)],
        ["people.passkeys", (u) => String(u.passkeys.length)],
        ["column.state", (u) => t(`people.step.${u.step}`)],
        ["people.may", (u) => (u.delegations.length ? u.delegations.map((d) => mayWords(d, listed)).join(" | ")
                                                    : t("value.none"))],
        // Whose statements they approve: a delegation's, or the organization's
        // as a guardian.
        ["people.approves_for", (u) => {
            const lines = (u.approves_for ?? []).map((a) => t("people.approves_line", {
                name: a.grantee_name ?? short(a.grantee).text,
                rule: t("approvals.k_of_n", { k: a.rule.k, n: a.rule.approvers.length }),
            }));
            if (u.guardian) {
                lines.unshift(t("people.guardian"));
            }
            return lines.length ? lines.join("; ") : t("value.none");
        }],
        ["column.actions", (u) => {
            if (!listed.may_change) {
                return "";
            }
            const actions = el("span");
            if (u.step !== "active") {
                const approve = el("button", { type: "button", class: "primary", text: t("people.approve"),
                                               "aria-label": t("people.approve_label", { name: u.name }) });
                approve.addEventListener("click", () => approvePersonScreen(u, listed));
                actions.append(approve, " ");
            }
            const role = el("select", { "aria-label": t("people.role_of", { name: u.name }) },
                            roles.map((r) => el("option", { value: r, text: t(`role.${r}`) })));
            role.value = u.role;
            role.addEventListener("change", async () => {
                try {
                    await api("POST", "people", { role: u.name, to: role.value });
                    state.flash = t("people.role_changed", { name: u.name, role: t(`role.${role.value}`) });
                    route();
                } catch (error) {
                    role.value = u.role;
                    notice.replaceChildren(problem(t("error.server", { message: error.message })));
                }
            });
            actions.append(role);
            for (const d of u.delegations.filter((x) => !x.revoked)) {
                const withdraw = el("button", { type: "button", text: t("people.withdraw"),
                                                "aria-label": t("people.withdraw_label", { name: u.name }) });
                withdraw.addEventListener("click", async () => {
                    try {
                        const prepared = await api("POST", "prepare", { action: "delegation.revoke", delegation: d.id,
                                                                         reason: t("people.withdraw_reason") });
                        await approveScreen(prepared, new Map(), async () => el("p", { class: "notice",
                            text: t("people.withdrawn", { name: u.name }) }));
                    } catch (error) {
                        notice.replaceChildren(problem(t("error.server", { message: error.message })));
                    }
                });
                actions.append(" ", withdraw);
            }
            if (!u.me) {
                const remove = el("button", { type: "button", text: t("people.remove"),
                                              "aria-label": t("people.remove_label", { name: u.name }) });
                remove.addEventListener("click", async () => {
                    try {
                        await api("POST", "people", { remove: u.name });
                        state.flash = t("people.removed", { name: u.name });
                        route();
                    } catch (error) {
                        notice.replaceChildren(problem(t("error.server", { message: error.message })));
                    }
                });
                actions.append(" ", remove);
            }
            return actions;
        }],
    ], listed.users));
    if (listed.invitations.length) {
        parts.push(el("p", { class: "hint", text: t("people.invited", {
            names: listed.invitations.map((i) => `${i.user} (${t(`role.${i.role}`)})`).join(", ") }) }));
    }
    parts.push(notice);
    if (listed.may_change) {
        const [nameField, name] = field("invite-name", t("column.name"), t("people.name_hint"), { maxlength: 64 });
        const role = el("select", { id: "invite-role" },
                        roles.map((r) => el("option", { value: r, text: t(`role.${r}`) })));
        role.value = "member";
        const made = el("div", { role: "status" });
        const invite = el("button", { type: "submit", class: "primary", text: t("people.invite") });
        const form = el("form", { novalidate: true }, nameField,
                        el("div", { class: "field" }, el("label", { for: "invite-role", text: t("people.role") }), role),
                        invite, made);
        form.addEventListener("submit", async (event) => {
            event.preventDefault();
            try {
                const answer = await api("POST", "people", { invite: name.value.trim(), role: role.value });
                const box = el("textarea", { readonly: true, rows: 2, class: "id",
                                             "aria-label": t("people.link_for", { name: answer.user }) });
                box.value = answer.link;
                made.replaceChildren(el("p", { text: t("people.link_for", { name: answer.user }) }), box,
                                     el("p", { class: "hint", text: t("people.link_hint", {
                                         time: timeText(answer.expires) }) }));
            } catch (error) {
                made.replaceChildren(problem(t("error.server", { message: error.message })));
            }
        });
        parts.push(el("h2", { text: t("people.invite_title") }), form);
    }
    if (visit !== navigation) return;
    showSections(...parts);
}

/// What an enrolled person may do, chosen in plain words, then approved in
/// up to three taps: their actor, their passkeys, the delegation.
function approvePersonScreen(u, listed) {
    const defaults = listed.defaults[u.role === "owner" ? "admin" : u.role] ?? listed.defaults.member;
    const box = (key, label) => {
        const input = el("input", { type: "checkbox", id: `may-${key}`, checked: Boolean(defaults[key]) });
        return [input, el("div", {}, el("label", { for: `may-${key}` }, input, " ", label))];
    };
    const words = ["register", "endorse", "revoke", "act", "rules", "people"]
        .filter((k) => k !== "people" || u.role === "admin" || u.role === "owner")
        .map((k) => [k, ...box(k, t(`people.may.${k === "register" ? "register" : k}`))]);
    const choose = (items, allLabel, id) => {
        const all = el("input", { type: "checkbox", id: `${id}-all`, checked: true });
        const each = items.map((item) => {
            const input = el("input", { type: "checkbox", value: item.value, checked: true, disabled: true });
            return [input, el("div", {}, el("label", {}, input, " ", item.label))];
        });
        all.addEventListener("change", () => each.forEach(([input]) => { input.disabled = all.checked; }));
        return { all, each, view: el("fieldset", {}, el("legend", { text: allLabel }),
                                     el("div", {}, el("label", { for: `${id}-all` }, all, " ", t("people.all"))),
                                     each.map(([, v]) => v)) };
    };
    const kinds = choose(listed.kinds.map((k) => ({ value: k.type, label: k.name })), t("people.which_kinds"), "kinds");
    const rules = choose(listed.contracts.map((c) => ({ value: c.id, label: c.name ?? `${c.id.slice(0, 12)}...` })),
                         t("people.which_rules"), "rules");
    const scope = actionScope(listed, rules, words.find(([key]) => key === "act")[1]);
    const [untilField, until] = field("may-until", t("people.until"), t("people.until_hint"), { type: "date" });
    const approvals = approvalRuleEditor(listed.actors ?? []);
    const notice = el("div", { role: "status" });
    const go = el("button", { type: "submit", class: "primary", text: t("people.approve_steps", {
        n: { actor: 3, presence: 2, delegation: 1 }[u.step] ?? 1 }) });
    const form = el("form", { novalidate: true },
                    el("fieldset", {}, el("legend", { text: t("people.what_they_may") }), words.map(([, , v]) => v)),
                    kinds.view, rules.view, scope.view, untilField, approvals.view, notice, go, " ",
                    backButton(t("approve.cancel")));
    form.addEventListener("submit", async (event) => {
        event.preventDefault();
        const picked = (c) => (c.all.checked ? null : c.each.filter(([i]) => i.checked).map(([i]) => i.value));
        const may = Object.fromEntries(words.map(([k, input]) => [k, input.checked]));
        may.kinds = picked(kinds);
        may.contracts = picked(rules);
        const functions = scope.read();
        if (functions && !functions.length) {
            notice.replaceChildren(problem(t("case.noFunctions")));
            return;
        }
        if (functions) may.functions = functions;
        may.until = until.value ? Date.parse(`${until.value}T23:59:59Z`) : null;
        if (!approvals.addTo(may, notice)) return;
        const steps = [
            ...(u.step === "actor" ? [{ action: "person.register", user: u.name }] : []),
            ...(u.step === "actor" || u.step === "presence" ? [{ action: "person.presence", user: u.name }] : []),
            { action: "person.delegate", user: u.name, may },
        ];
        const run = async (index) => {
            const prepared = await api("POST", "prepare", steps[index]);
            prepared.progress = { index: index + 1, of: steps.length };
            await approveScreen(prepared, new Map(), async () => {
                if (index + 1 < steps.length) {
                    await run(index + 1);
                    return TAKEN;
                }
                return el("p", { class: "notice", text: t("people.approved", { name: u.name }) });
            });
        };
        try {
            await run(0);
        } catch (error) {
            notice.replaceChildren(problem(t("error.server", { message: error.message })));
        }
    });
    show(el("h1", { text: t("people.approve_title", { name: u.name }) }),
         el("p", { class: "hint", text: t("people.approve_intro") }), form);
}
