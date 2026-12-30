// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Cirraya

// Document access between parties, from the request through delivery.

import { ApiError, api } from "./api.js";
import { el, field, problem, short, sizeText, status, table, timeText } from "./elements.js";
import { saveDownload } from "./files.js";
import { conditionRows } from "./ranges.js";
import { state, t } from "./session.js";
import { goButton, navigation, route, show } from "./shell.js";
import { approveScreen } from "./signing.js";

const accessStatus = (s) => t(`access.status.${s}`);

/// The Parties screen's documents: asking a party for one, and what was
/// asked and shared either way.
export function documentsView(access, online) {
    const parts = [];
    const action = (text, label, run) => {
        const button = el("button", { type: "button", text, "aria-label": label });
        button.disabled = !access.may_act;
        button.addEventListener("click", async () => {
            button.disabled = true;
            status(t("status.working"));
            try {
                await run();
            } catch (error) {
                button.after(problem(t("error.server", { message: error.message })));
                button.disabled = false;
            } finally {
                status("");
            }
        });
        return button;
    };
    const asking = (r) => (r.condition ? `${r.purpose} (${t("access.whether", { condition: r.condition })})` : r.purpose);
    parts.push(...table(t("access.asked_of_them"), [
        ["access.party", (r) => r.peer || short(r.ledger).text],
        ["access.purpose", asking],
        ["access.document", (r) => short(r.record)],
        ["column.status", (r) => accessStatus(r.status)],
        ["column.actions", (r) => (r.status === "delivered" || r.status === "accepted"
            ? r.may_open && access.may_act
                ? el("a", { href: `#/access/delivery/${r.request}`, text: t("access.open"),
                            "aria-label": t("access.open_label", { peer: r.peer }) })
                : t("work.sealed")
            : r.status === "waiting" && r.online
                ? action(t("access.send_again"), t("access.send_again_label", { peer: r.peer }), async () => {
                    await api("POST", "access/send", { record: r.request });
                    state.flash = t("access.sent", { peer: r.peer });
                    route();
                })
                : "")],
    ], access.asked_by_us, (r) => `access/${r.request}`));
    parts.push(...table(t("access.asked_of_you"), [
        ["access.party", (r) => r.peer ?? ""],
        ["access.purpose", (r) => r.problem ?? asking(r)],
        ["access.document", (r) => (r.record ? short(r.record) : "")],
        ["column.status", (r) => (r.problem ? t("access.status.unreadable")
            : accessStatus(r.granted ? (r.condition ? "answered" : "granted") : "waiting"))],
        ["column.actions", (r) => (r.problem ? "" : el("a", {
            href: `#/access/request/${r.request}`, text: t("access.look"),
            "aria-label": t("access.look_label", { peer: r.peer }) }))],
    ], access.asked_of_us));
    parts.push(...table(t("access.shared"), [
        ["access.party", (g) => g.peer],
        ["access.document", (g) => short(g.record)],
        ["access.fields", (g) => (g.fields.length ? g.fields.join(", ") : t("value.none"))],
        ["access.files", (g) => (g.files.length ? g.files.join(", ") : t("value.none"))],
        ["column.status", (g) => accessStatus(g.status)],
        ["column.actions", (g) => (g.status === "withdrawn" || g.status === "expired" ? "" : el("span", {},
            g.status === "not_delivered" ? action(t("access.deliver"), t("access.deliver_label", { peer: g.peer }), async () => {
                await api("POST", "access/deliver", { grant: g.grant });
                state.flash = t("access.delivered_ok", { peer: g.peer });
                route();
            }) : null, " ",
            action(t("access.withdraw"), t("access.withdraw_label", { peer: g.peer }), async () => {
                const prepared = await api("POST", "prepare", { action: "record.revoke", record: g.grant,
                                                                 reason: t("access.withdraw_reason") });
                await approveScreen(prepared);
            })))],
    ], access.granted, (r) => `access/${r.grant}`));
    parts.push(...table(t("access.answered"), [
        ["access.party", (c) => c.peer],
        ["access.document", (c) => short(c.record)],
        ["access.answer", (c) => (c.holds ? c.text : t("access.not_holding", { condition: c.text }))],
        ["column.status", (c) => accessStatus(c.status)],
        ["column.actions", (c) => (c.status === "withdrawn" ? "" : el("span", {},
            c.status === "not_delivered" ? action(t("access.deliver"), t("access.deliver_label", { peer: c.peer }), async () => {
                await api("POST", "access/deliver", { claim: c.claim });
                state.flash = t("access.answered_ok", { peer: c.peer });
                route();
            }) : null, " ",
            action(t("access.withdraw"), t("access.withdraw_label", { peer: c.peer }), async () => {
                const prepared = await api("POST", "prepare", { action: "record.revoke", record: c.claim,
                                                                 reason: t("access.withdraw_reason") });
                await approveScreen(prepared);
            })))],
    ], access.answered ?? [], (r) => `access/${r.claim}`));
    // Answering by itself: an owner lets the console's machine answer the
    // questions each kind allows, when they hold.
    if (access.answers_by_console) {
        parts.push(el("p", { class: "hint", text: t("access.by_console") }));
    } else if (access.may_allow_answers) {
        const allow = el("button", { type: "button", text: t("access.allow_console") });
        allow.addEventListener("click", async () => {
            try {
                await approveScreen(await api("POST", "prepare", { action: "machine.answer" }));
            } catch (error) {
                allow.after(problem(t("error.server", { message: error.message })));
            }
        });
        parts.push(el("p", { class: "hint", text: t("access.allow_console_hint") }), el("p", {}, allow));
    }
    if (!access.may_act || online.length === 0) {
        return parts;
    }
    // Asking: a party reached online, the document's id, and why.
    const party = el("select", { id: "access-party" }, online.map((p) => el("option", { value: p.name, text: p.name })));
    const [recordField, record] = field("access-record", t("access.document"), t("access.document_hint"),
                                        { spellcheck: "false", class: "id", maxlength: 64 });
    const [purposeField, purpose] = field("access-purpose", t("access.purpose"), t("access.purpose_hint"), { maxlength: 500 });
    const [fieldsField, fields] = field("access-fields", t("access.fields"), t("access.fields_hint"));
    const files = el("input", { id: "access-files", type: "checkbox", checked: true });
    const [daysField, days] = field("access-days", t("access.days"), t("access.days_hint"),
                                    { type: "number", min: 1, max: 366, value: 30 });
    const notice = el("div", { role: "status" });
    const ask = el("button", { type: "submit", class: "primary", text: t("access.ask") });
    const form = el("form", { novalidate: true },
                    el("div", { class: "field" }, el("label", { for: "access-party", text: t("access.party") }), party),
                    recordField, purposeField, fieldsField,
                    el("div", { class: "field" }, el("label", {}, files, " ", t("access.files_too"))),
                    daysField, notice, ask);
    form.addEventListener("submit", async (event) => {
        event.preventDefault();
        const names = fields.value.split(",").map((n) => n.trim()).filter((n) => n);
        try {
            const prepared = await api("POST", "prepare", {
                action: "access.request", peer: party.value, record: record.value.trim().toLowerCase(),
                purpose: purpose.value.trim(), fields: names.length ? names : null,
                files: files.checked ? null : [], days: Number(days.value) || 30,
            });
            const peer = party.value;
            await approveScreen(prepared, new Map(), async (done) => {
                await api("POST", "access/send", { record: done.statement_id });
                return el("p", { class: "notice", text: t("access.sent", { peer }) });
            });
        } catch (error) {
            notice.replaceChildren(problem(t("error.server", { message: error.message })));
        }
    });
    parts.push(el("h2", { text: t("access.ask_title") }), el("p", { class: "hint", text: t("access.ask_intro") }), form);
    parts.push(...questionForm(online));
    return parts;
}

/// Asking a party whether conditions hold in one of its documents (spec
/// v0.15): it answers with a claim, never with the fields.
function questionForm(online) {
    const party = el("select", { id: "question-party" }, online.map((p) => el("option", { value: p.name, text: p.name })));
    const [recordField, record] = field("question-record", t("access.document"), t("access.document_hint"),
                                        { spellcheck: "false", class: "id", maxlength: 64 });
    const [purposeField, purpose] = field("question-purpose", t("access.purpose"), t("access.purpose_hint"), { maxlength: 500 });
    const { rows, more, read } = conditionRows(null);
    const [daysField, days] = field("question-days", t("access.days"), t("access.question_days_hint"),
                                    { type: "number", min: 1, max: 366, value: 30 });
    const notice = el("div", { role: "status" });
    const ask = el("button", { type: "submit", class: "primary", text: t("access.ask") });
    const form = el("form", { novalidate: true },
                    el("div", { class: "field" }, el("label", { for: "question-party", text: t("access.party") }), party),
                    recordField, purposeField, rows, more,
                    el("p", { class: "hint", text: t("claim.value_hint") }), daysField, notice, ask);
    form.addEventListener("submit", async (event) => {
        event.preventDefault();
        try {
            const prepared = await api("POST", "prepare", {
                action: "access.request", peer: party.value, record: record.value.trim().toLowerCase(),
                purpose: purpose.value.trim(), conditions: read(), days: Number(days.value) || 30,
            });
            const peer = party.value;
            await approveScreen(prepared, new Map(), async (done) => {
                await api("POST", "access/send", { record: done.statement_id });
                return el("p", { class: "notice", text: t("access.question_sent", { peer }) });
            });
        } catch (error) {
            notice.replaceChildren(problem(t("error.server", { message: error.message })));
        }
    });
    return [el("h2", { text: t("access.question_title") }), el("p", { class: "hint", text: t("access.question_intro") }), form];
}

/// A request a party sent: what it asks, and what to share, granted with a tap.
export async function accessRequestScreen(id) {
    const visit = navigation;
    const r = await api("GET", `access/requests/${id}`);
    const parts = [el("h1", { text: t(r.condition ? "access.question_from" : "access.request_title", { peer: r.peer ?? "" }) })];
    if (r.problem) {
        if (visit !== navigation) return;
        show(...parts, problem(t("access.unreadable", { message: r.problem })), goButton(t("nav.parties"), "#/parties"));
        return;
    }
    const facts = el("dl", { class: "facts" });
    const fact = (key, value, attributes = {}) => {
        facts.append(el("dt", { text: t(key) }), el("dd", { text: String(value), ...attributes }));
    };
    const names = (list) => (list === null ? t("access.all") : list.length ? list.join(", ") : t("value.none"));
    fact("access.from", r.from);
    fact("access.purpose", r.purpose);
    fact("exchange.until", timeText(r.until));
    fact("access.document", r.record, { class: "id" });
    if (r.kind || r.record_type) {
        fact("column.type", r.kind ?? r.record_type);
    }
    if (r.condition) {
        fact("access.asks_if", r.condition);
    } else {
        fact("access.asked_fields", names(r.asked_fields));
        fact("access.asked_files", names(r.asked_files));
    }
    parts.push(facts);
    if (!r.missing) {
        parts.push(el("p", {}, el("a", { href: `#/thing/${r.record}`, text: t("access.see_document") })));
    }
    const notice = el("div", { role: "status" });
    const dismiss = el("button", { type: "button", text: t("access.dismiss") });
    dismiss.disabled = state.who.role === "viewer";
    dismiss.addEventListener("click", async () => {
        try {
            await api("POST", "access/dismiss", { request: r.request });
            state.flash = t("access.dismissed");
            location.hash = "#/parties";
        } catch (error) {
            notice.replaceChildren(problem(t("error.server", { message: error.message })));
        }
    });
    if (r.granted) {
        parts.push(el("p", { class: "notice", text: t(r.condition ? "access.answered_already" : "access.granted_already") }));
    }
    if (r.condition) {
        answerForm(r, parts, notice, dismiss);
        return;
    }
    if (r.missing || !r.may_grant) {
        parts.push(el("p", { class: "hint", text: t(r.missing ? "access.missing"
            : r.locked ? "home.locked" : "access.cannot_grant") }), notice, dismiss);
        if (visit !== navigation) return;
        show(...parts);
        return;
    }
    // What to share: what was asked, of what this ledger has (files only
    // where a copy is kept).
    const choice = (name, asked, available, why) => {
        const box = el("input", { type: "checkbox", value: name, checked: asked && available });
        box.disabled = !asked || !available;
        return [box, el("label", {}, box, " ", name, why ? el("span", { class: "hint", text: ` (${why})` }) : null)];
    };
    const fieldBoxes = r.fields.map((f) => choice(f.name, f.asked, true, f.asked ? "" : t("access.not_asked")));
    const fileBoxes = r.files.map((f) => choice(f.name, f.asked, f.kept,
        !f.asked ? t("access.not_asked") : !f.kept ? t("access.not_kept") : sizeText(f.size)));
    const group = (legend, boxes) => el("fieldset", {}, el("legend", { text: legend }),
        boxes.length ? boxes.map(([, label]) => el("div", {}, label)) : el("p", { text: t("value.none") }));
    const [daysField, days] = field("grant-days", t("access.days"), t("access.grant_days_hint"),
                                    { type: "number", min: 1, max: 366, value: 30 });
    const grant = el("button", { type: "submit", class: "primary", text: t("access.grant") });
    const form = el("form", { novalidate: true }, group(t("access.share_fields"), fieldBoxes),
                    group(t("access.share_files"), fileBoxes), daysField, notice, grant, " ", dismiss);
    form.addEventListener("submit", async (event) => {
        event.preventDefault();
        const chosen = (boxes) => boxes.filter(([box]) => box.checked).map(([box]) => box.value);
        try {
            const prepared = await api("POST", "prepare", {
                action: "access.grant", request: r.request, fields: chosen(fieldBoxes),
                files: chosen(fileBoxes), days: Number(days.value) || 30,
            });
            await approveScreen(prepared, new Map(), async (done) => {
                await api("POST", "access/deliver", { grant: done.statement_id });
                return el("p", { class: "notice", text: t("access.delivered_ok", { peer: r.peer }) });
            });
        } catch (error) {
            notice.replaceChildren(problem(t("error.server", { message: error.message })));
        }
    });
    parts.push(el("h2", { text: t("access.share_title") }), form);
    if (visit !== navigation) return;
    show(...parts);
}

/// The answer to a party's question: whether it holds in the document as it
/// stands, then a claim approved with a tap and kept for the party to fetch.
/// A condition that does not hold is answered only if the person asks.
function answerForm(r, parts, notice, dismiss) {
    if (r.missing || !r.may_answer) {
        parts.push(el("p", { class: "hint", text: t(r.missing ? "access.missing"
            : r.replaced ? "access.replaced" : r.locked ? "home.locked" : "access.cannot_answer") }), notice, dismiss);
        show(...parts);
        return;
    }
    parts.push(el("p", { class: "notice", role: "status",
                         text: t(r.holds ? "access.holds_now" : "access.does_not_hold_now") }));
    const [subjectField, subject] = field("answer-subject", t("claim.subject"), t("claim.subject_hint"),
                                          { maxlength: 256 });
    const [untilField, until] = field("answer-until", t("claim.until"), t("claim.until_hint"), { type: "date" });
    const allowNo = el("input", { type: "checkbox", id: "answer-allow-no" });
    const answer = el("button", { type: "submit", class: "primary", text: t("access.answer_it") });
    const form = el("form", { novalidate: true }, subjectField, untilField,
                    r.holds ? null : el("label", { class: "check" }, allowNo, " ", t("access.answer_no")),
                    notice, answer, " ", dismiss);
    form.addEventListener("submit", async (event) => {
        event.preventDefault();
        try {
            const prepared = await api("POST", "prepare", {
                action: "access.answer", request: r.request, subject: subject.value.trim(),
                until: until.value ? Date.parse(`${until.value}T23:59:59Z`) : null,
                allow_no: allowNo.checked,
            });
            await approveScreen(prepared, new Map(), async (done) => {
                await api("POST", "access/deliver", { claim: done.statement_id });
                return el("p", { class: "notice", text: t("access.answered_ok", { peer: r.peer }) });
            });
        } catch (error) {
            notice.replaceChildren(problem(t("error.server", { message: error.message })));
        }
    });
    parts.push(el("h2", { text: t("access.answer_title") }), el("p", { class: "hint", text: t("access.answer_intro") }), form);
    show(...parts);
}

/// What a party shared for one of this ledger's requests: opened and
/// verified here, and accepted with a tap (the receipt goes back).
export async function accessDeliveryScreen(request) {
    const visit = navigation;
    let d;
    try {
        d = await api("GET", `access/deliveries/${request}`);
    } catch (error) {
        if (error instanceof ApiError && error.status === 422) {
            if (visit !== navigation) return;
            show(el("h1", { text: t("access.delivery_title", { peer: "" }) }),
                 problem(t("access.not_verified", { message: error.message })),
                 goButton(t("nav.parties"), "#/parties"));
            return;
        }
        throw error;
    }
    const facts = el("dl", { class: "facts" });
    const fact = (key, value, attributes = {}) => {
        if (value !== undefined && value !== null) {
            facts.append(el("dt", { text: t(key) }), el("dd", { text: String(value), ...attributes }));
        }
    };
    if (d.kind === "claim") {
        // The answer to a question: what the claim says, never the fields.
        fact("access.organization", d.organization);
        fact("access.answered_by", d.answered_by);
        fact("column.type", d.record_type);
        fact("access.document", d.record, { class: "id" });
        fact("claim.subject", d.subject);
        fact("claim.as_of", timeText(d.as_of));
        fact("claim.until", d.until ? timeText(d.until) : null);
        const parts = [el("h1", { text: t("access.answer_from", { peer: d.peer }) }),
                       el("p", { class: "notice", role: "status", text: t(d.holds ? "access.confirms" : "access.says_not", {
                           organization: d.organization, condition: d.text }) }), facts];
        acceptPart(d, request, parts);
        return;
    }
    fact("access.organization", d.organization);
    fact("column.type", d.record_type);
    fact("column.state", d.state);
    fact("access.document", d.record, { class: "id" });
    fact("exchange.until", timeText(d.until));
    const parts = [el("h1", { text: t("access.delivery_title", { peer: d.peer }) }),
                   el("p", { class: "notice", role: "status", text: t("access.verified", {
                       by: d.granted_by, organization: d.organization }) }), facts];
    parts.push(el("h2", { text: t("thing.fields_title") }),
               d.fields.length ? el("dl", { class: "facts" }, d.fields.map((f) => [
                   el("dt", { text: f.name }), el("dd", { text: f.value })]).flat())
                               : el("p", { text: t("value.none") }));
    const notice = el("div", { role: "status" });
    parts.push(el("h2", { text: t("access.files") }),
               d.files.length ? el("ul", {}, d.files.map((f) => {
                   const save = el("button", { type: "button", text: t("access.save"),
                                               "aria-label": t("access.save_label", { name: f.name }) });
                   save.addEventListener("click", async () => {
                       try {
                           await saveDownload(`access/deliveries/${request}/files/${f.index}`, { method: "GET" }, f.name);
                       } catch (error) {
                           notice.replaceChildren(problem(t("error.server", { message: error.message })));
                       }
                   });
                   return el("li", {}, `${f.name} (${sizeText(f.size)}) `, save);
               })) : el("p", { text: t("value.none") }));
    acceptPart(d, request, parts, notice);
}

/// Accepting what came with a tap: a receipt on this ledger, sent back.
function acceptPart(d, request, parts, notice = el("div", { role: "status" })) {
    if (d.accepted) {
        parts.push(el("p", { class: "notice", text: t("access.accepted_already", { receipt: d.receipt.slice(0, 12) }) }), notice);
        show(...parts);
        return;
    }
    const accept = el("button", { type: "button", class: "primary", text: t("access.accept") });
    accept.disabled = state.who.role === "viewer";
    accept.addEventListener("click", async () => {
        try {
            const prepared = await api("POST", "prepare", { action: "access.receipt", request });
            await approveScreen(prepared, new Map(), async (done) => {
                await api("POST", "access/send", { record: done.statement_id });
                return el("p", { class: "notice", text: t("access.accepted", { peer: d.peer }) });
            });
        } catch (error) {
            notice.replaceChildren(problem(t("error.server", { message: error.message })));
        }
    });
    parts.push(el("p", { class: "hint", text: t("access.accept_hint") }), notice, accept);
    show(...parts);
}
