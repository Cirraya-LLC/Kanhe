// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Cirraya

// Create and inspect contract instances, including links to pending actions.

import { api } from "./api.js";
import { nameOf } from "./approval-text.js";
import { approveProposal, callForm, callProblem, reviewCall } from "./calls.js";
import { lapsed, proposalKey } from "./case-summary.js";
import { caseChoices, caseView } from "./cases.js";
import { el, field, problem, short, timeText, yesNo } from "./elements.js";
import { fetchBlob, proofBlob, saveBlob, saveDownload } from "./files.js";
import { ledgerFacts } from "./ledger.js";
import { state, t, workTarget } from "./session.js";
import { backButton, focusSection, navigation, route, show } from "./shell.js";
import { keysNotice } from "./sign-in.js";

/// Putting a new thing under deployed rules.
export async function createScreen(contractId) {
    const visit = navigation;
    const [page, ledger] = await Promise.all([
        api("GET", `rules/${contractId}?language=${encodeURIComponent(state.language)}`),
        ledgerFacts(),
    ]);
    const name = page.contract.name ?? short(page.contract.id).text;
    const creation = (page.calls ?? []).find((c) => c.kind === "create");
    if (!creation) {
        if (visit !== navigation) return;
        show(el("h1", { text: t("thing.create_title", { name }) }), el("p", { text: t("thing.no_calls") }));
        return;
    }
    if (visit !== navigation) return;
    show(el("h1", { text: t("thing.create_title", { name }) }),
         el("p", { class: "hint", text: t("thing.create_intro") }),
         creation.clauses.length ? el("details", {}, el("summary", { text: t("thing.what_it_does") }),
                                      el("ul", {}, creation.clauses.map((c) => el("li", { text: c }))))
                                 : null,
         callForm(creation, { action: "contract.create", contract: page.contract.id,
                              function: creation.function }, ledger, "create",
                  caseChoices({ api, t, el, current: () => visit === navigation })),
         backButton(t("approve.cancel")));
}

/// A thing with rules: what it is now, what may be done with it, what is
/// due, the requests waiting for an answer, and its history.
/// A link that opens one action of a thing for whoever signs in (it carries
/// no secret: the action is checked and approved as any other), with its
/// QR code for a phone to scan.
function actionLink(instance, call) {
    const area = el("div");
    const open = el("button", { type: "button", text: t("thing.action_link"),
                                "aria-label": t("thing.action_link_label", { action: call.label }) });
    open.addEventListener("click", async () => {
        const link = `${location.origin}${location.pathname}#/act/${instance}/${encodeURIComponent(call.function)}`;
        const box = el("input", { type: "text", readonly: true, class: "id",
                                  "aria-label": t("thing.action_link_for", { action: call.label }) });
        box.value = link;
        const parts = [box, el("p", { class: "hint", text: t("thing.action_link_hint") })];
        try {
            const blob = await fetchBlob(`qr?text=${encodeURIComponent(link)}`);
            parts.push(el("img", { class: "qr", src: URL.createObjectURL(blob),
                                   alt: t("thing.action_qr", { action: call.label }) }));
        } catch (error) {
            parts.push(problem(t("error.server", { message: error.message })));
        }
        area.replaceChildren(...parts);
        open.hidden = true;
    });
    return el("div", {}, open, area);
}

/// An action link: the thing's page, at that action's form.
export async function actionLinkScreen(instance, action) {
    const visit = navigation;
    await instanceScreen(instance);
    if (visit !== navigation) return;
    const section = [...document.querySelectorAll("section[data-function]")]
        .find((s) => s.dataset.function === action);
    if (!section) {
        document.getElementById("main").prepend(problem(t("thing.action_unavailable", { action })));
        return;
    }
    section.classList.add("focused");
    const group = section.closest("details");
    if (group) group.open = true;
    section.scrollIntoView({ block: "start" });
    section.querySelector("input:not([hidden]), select:not([hidden]), button")?.focus();
}

export async function instanceScreen(id) {
    const visit = navigation;
    const [view, ledger] = await Promise.all([
        api("GET", `instances/${id}?language=${encodeURIComponent(state.language)}`),
        ledgerFacts(),
    ]);
    const thing = view.instance;
    const facts = el("dl", { class: "facts" });
    const fact = (key, value, attributes = {}) => {
        facts.append(el("dt", { text: t(key) }), el("dd", { text: String(value), ...attributes }));
    };
    fact("column.contract", thing.contract_name ?? short(thing.contract).text);
    fact("column.state", view.state?.state || thing.status || t("value.none"));
    fact("column.final", yesNo(thing.final));
    fact("thing.entry", thing.created_by);
    fact("column.id", thing.id, { class: "id" });
    for (const p of thing.parties) {
        facts.append(el("dt", { text: t("thing.party", { role: p.role }) }),
                     el("dd", { class: p.ours ? null : "id",
                                text: p.ours ? t("thing.this_ledger", { name: p.label }) : p.ledger }));
    }
    const context = { api, t, el, timeText, nameOf, focusSection, workTarget, problem, proofBlob, saveBlob,
                      current: () => visit === navigation, refresh: () => route() };
    const page = view.case && thing.reference ? caseView(view, context) : null;
    const parts = [keysNotice(), page?.overview ?? el("h1", { text: thing.contract_name ?? t("thing.title") })];
    const about = [facts];
    if (view.state?.fields?.length) {
        about.push(el("h2", { text: t("thing.fields_title") }),
                   el("dl", { class: "facts" }, view.state.fields.map((f) => [
                       el("dt", { text: f.field }), el("dd", { text: f.value })]).flat()));
    }
    if (page) parts.push(page.documents, el("details", { class: "case-detail" },
        el("summary", { text: t("case.details") }), about));
    else parts.push(...about);
    const acting = view.may_act && !thing.final;
    // Proposals waiting for approvals (Bo, requirements of approvals): in
    // the contract's words, with Approve for those who may.
    if (view.proposals?.length) {
        const words = view.state?.proposals ?? [];
        parts.push(el("h2", { text: t("thing.proposals_title") }),
                   el("ul", { class: "approvals" }, view.proposals.map((p, n) => {
                       const notice = el("div");
                       const clauses = view.calls?.find((c) => c.function === p.function)?.clauses;
                       const approve = el("button", { type: "button", class: "primary", text: t("approvals.approve"),
                                                      "aria-label": t("approvals.approve_label", { function: p.function }) });
                       approve.disabled = !acting || !p.may_approve;
                       approve.addEventListener("click", () => approveProposal(p, notice));
                       return el("li", { class: "kind", "data-work-item": workTarget(`approvals/${proposalKey(p)}`) },
                                 el("h3", { text: t("approvals.proposal_title", { function: p.function,
                                                                                  rules: thing.contract_name ?? "" }) }),
                                 el("p", { text: words[n]?.text ?? (p.by ? t("approvals.proposed_by", {
                                     name: nameOf(p.by), time: timeText(p.proposed_at) }) : t("approvals.proposed_by_agent")) }),
                                 p.approvals.length ? el("p", { text: t("approvals.so_far", {
                                     names: p.approvals.map((a) => (a.in_person ? t("approvals.in_person_name", { name: nameOf(a) })
                                                                                : nameOf(a))).join(t("approvals.separator")) }) }) : null,
                                 el("p", { class: "hint", text: lapsed(p) ? t("case.lapsed") : p.may_approve
                                     ? t(p.completes ? "approvals.completes" : "approvals.records") : p.reason ?? "" }),
                                 page && clauses?.length ? el("details", {},
                                     el("summary", { text: t("thing.what_it_does") }),
                                     el("ul", {}, clauses.map((c) => el("li", { text: c })))) : null,
                                 notice, approve);
                   })));
    }
    const calls = view.calls ?? [];
    // The actions, each a form; a call the contract refuses says why.
    // A guided template explicitly names its next action and role. A
    // general grant alone must not prompt someone to take another role's
    // step. Unreferenced rules keep their usual general-purpose forms.
    const guided = page && typeof view.case.next_action === "string" && typeof view.case.next_role === "string";
    const actions = calls.filter((c) => c.kind === "action" && (!page || c.delegated) &&
        (!guided || (page.assigned && c.function === page.task)));
    if (acting && actions.length) {
        const choices = page ? caseChoices(context, thing.reference) : null;
        if (!guided) {
            parts.push(el("h2", { text: t("thing.actions_title") }),
                       el("p", { class: "hint", text: t("thing.actions_hint") }));
        }
        if (choices) parts.push(choices.tools);
        actions.forEach((call, n) => {
            const bound = new Set(thing.parties.map((p) => p.role));
            // A role already bound need not be named again (unless the
            // action binds it on every call).
            const shown = { ...call, inputs: call.inputs.filter((i) => !(i.place === "role" && bound.has(i.name) && !i.each_call)) };
            const section = el("section", { class: "kind", "aria-labelledby": `action-${n}`, "data-function": call.function },
                          el("h3", { id: `action-${n}`, text: call.label }),
                          call.clauses.length ? el("details", {},
                                                   el("summary", { text: t("thing.what_it_does") }),
                                                   el("ul", {}, call.clauses.map((c) => el("li", { text: c }))))
                                              : null,
                          callForm(shown, { action: "contract.call", instance: thing.id,
                                            function: call.function, expected_head: thing.head }, ledger, `action-${n}`,
                                   choices, guided ? page.receipt : null),
                          actionLink(thing.id, call));
            parts.push(section);
        });
    } else if (!view.calls) {
        parts.push(el("p", { class: "hint", text: t("thing.no_calls") }));
    }
    // Time rules whose time has come: the keeper would call them; the
    // person may call one now.
    if (view.due.length) {
        parts.push(el("h2", { text: t("thing.due_title") }));
        for (const rule of view.due) {
            const notice = el("div");
            const run = el("button", { type: "button", text: t("thing.run_now"),
                                       "aria-label": t("thing.run_now_label", { rule: rule.function }) });
            run.disabled = !acting;
            run.addEventListener("click", async () => {
                try {
                    await reviewCall({
                        action: "contract.call", instance: thing.id, function: rule.function,
                        expected_head: thing.head, values: {},
                    }, notice);
                } catch (error) {
                    callProblem(error, el("form"), notice);
                }
            });
            parts.push(el("div", { class: "kind", "data-work-item": workTarget(`automation/rule/${thing.id}/${rule.function}`) },
                          el("p", { text: t("thing.due_rule", { rule: rule.function }) }), notice, run));
        }
    }
    // Calls this ledger's registrar holds online, waiting for consents.
    if (view.held?.length) {
        parts.push(el("h2", { text: t("exchange.held_title") }),
                   el("ul", {}, view.held.map((h) => el("li", {
                       text: t("exchange.held", {
                           function: h.function, arguments: h.arguments,
                           missing: h.missing.map((l) => `${l.slice(0, 12)}...`).join(", ") ||
                                    t("value.none"),
                           until: timeText(h.until),
                       }),
                   }))));
    }
    // Requests waiting for an answer, answered by hand.
    if (view.requests.length) {
        parts.push(el("h2", { text: t("thing.requests_title") }));
        if (!page) parts.push(el("p", { class: "hint", text: t("thing.requests_hint") }));
        view.requests.forEach((r, n) => {
            const notice = el("div");
            const [reasonField, reason] = field(`answer-reason-${n}`, t("thing.answer_reason"),
                                                t("thing.answer_reason_hint"), { maxlength: 64 });
            const answer = (status) => async () => {
                try {
                    await reviewCall({
                        action: "request.answer", request: r.id, status, expected_head: thing.head,
                        reason: status === "done" ? "" : reason.value.trim(),
                    }, notice, { instance: thing.id });
                } catch (error) {
                    callProblem(error, el("form"), notice);
                }
            };
            const buttons = ["done", "failed", ...(r.overdue ? ["expired"] : [])].map((s) => {
                const b = el("button", { type: "button", text: t(`thing.answer.${s}`),
                                         "aria-label": t(`thing.answer_label.${s}`, { kind: r.kind }) });
                b.disabled = !acting;
                b.addEventListener("click", answer(s));
                return b;
            });
            const manual = [reasonField, notice, el("div", { class: "toolbar" }, buttons)];
            parts.push(el("section", { class: "kind", "data-work-item": workTarget(`automation/${r.id}`) },
                          el("h3", { text: t("thing.request", { kind: r.kind }) }),
                          el("p", { text: t(r.overdue ? "thing.request_overdue" : "thing.request_due",
                                            { time: timeText(r.deadline) }) }),
                          el("p", { class: "id", text: r.params }),
                          !page ? manual : acting && r.delegated ? el("details", {},
                              el("summary", { text: t("case.manual") }),
                              el("p", { class: "hint", text: t("case.manualHint") }), manual) : null));
        });
    }
    if (page) parts.push(page.timeline, page.evidence);
    else parts.push(el("h2", { text: t("thing.history_title") }),
               el("ol", { class: "events" }, view.history.map((h) => el("li", {
                   text: t(h.in_person ? "thing.history_person" : "thing.history_machine", {
                       function: h.function ?? "?", who: h.by ?? "?", time: timeText(h.time),
                       index: h.index,
                   }),
               }))));
    const share = el("button", { type: "button", text: t("share.button") });
    const shared = el("div", { role: "status" });
    share.addEventListener("click", async () => {
        share.disabled = true;
        try {
            const name = await saveDownload("proof", {
                method: "POST", headers: { "Content-Type": "application/json" },
                body: JSON.stringify({ instance: thing.id }),
            }, `proof-${thing.id.slice(0, 12)}.cbor`);
            shared.replaceChildren(el("p", { text: t("share.made", { name }) }),
                                   el("p", { class: "hint", text: t("share.send") }));
        } catch (error) {
            shared.replaceChildren(problem(t("error.server", { message: error.message })));
        } finally {
            share.disabled = false;
        }
    });
    parts.push(el("h2", { text: t("share.title") }), el("p", { text: t("thing.share_intro") }), share,
               shared);
    if (visit !== navigation) return;
    show(...parts);
}
