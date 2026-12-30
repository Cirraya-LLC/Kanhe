// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Cirraya

// The approval queue and review of an individual held statement.

import { api, fromBase64url, toBase64url } from "./api.js";
import { heldProgress, heldTitle, nameOf } from "./approval-text.js";
import { approveProposal } from "./calls.js";
import { heldAgrees, loadChecker } from "./checker.js";
import { el, flash, problem, short, sizeText, status, table, timeText } from "./elements.js";
import { state, t } from "./session.js";
import { goButton, navigation, route, show, showSections } from "./shell.js";
import { passkeyProblem } from "./sign-in.js";
import { statementFacts } from "./signing.js";

/// A held statement in a list: what it is, who sent it and when, its rules,
/// who approved it, what is missing, and its time left.
function heldItem(h, time) {
    const what = heldTitle(h);
    const left = h.state === "open" && h.lapses_at > time
        ? t("approvals.time_left", { time: timeText(h.lapses_at) }) : null;
    return el("li", { class: "kind", "data-statement": h.id },
              el("h3", {}, el("a", { href: `#/approval/${h.id}`, text: what })),
              el("p", { text: t("approvals.asked_by", { name: nameOf(h.signer), time: timeText(h.held_at) }) }),
              left ? el("p", { class: "hint", text: left }) : null,
              heldProgress(h));
}

/// A contract's proposal in a list: the action, who proposed it and when,
/// who approved it so far, and Approve.
function proposalItem(p) {
    const notice = el("div");
    const approve = el("button", { type: "button", class: "primary", text: t("approvals.approve"),
                                   "aria-label": t("approvals.approve_label", { function: p.function }) });
    approve.disabled = !p.may_approve || state.who.role === "viewer";
    approve.addEventListener("click", () => approveProposal(p, notice));
    return el("li", { class: "kind", "data-instance": p.instance },
              el("h3", {}, el("a", { href: `#/instance/${p.instance}`,
                                     text: t("approvals.proposal_title", { function: p.function,
                                                                           rules: p.contract_name ?? short(p.contract).text }) })),
              el("p", { text: p.by ? t("approvals.proposed_by", { name: nameOf(p.by), time: timeText(p.proposed_at) })
                                   : t("approvals.proposed_by_agent") }),
              el("p", { class: "id", text: p.arguments }),
              p.approvals.length ? el("p", { text: t("approvals.so_far", {
                  names: p.approvals.map((a) => (a.in_person ? t("approvals.in_person_name", { name: nameOf(a) }) : nameOf(a)))
                      .join(t("approvals.separator")) }) }) : null,
              p.may_approve ? el("p", { class: "hint", text: t(p.completes ? "approvals.completes" : "approvals.records") })
                            : el("p", { class: "hint", text: p.reason ?? "" }),
              notice, approve);
}

/// Waiting for your approval, and what you sent for approval.
export async function approvalsScreen() {
    const visit = navigation;
    const listed = await api("GET", `approvals?language=${encodeURIComponent(state.language)}`);
    const parts = [flash(), el("h1", { text: t("approvals.title") }), el("p", { class: "hint", text: t("approvals.intro") })];
    parts.push(el("h2", { text: t("approvals.waiting_title") }));
    if (!listed.actor) {
        parts.push(el("p", { class: "hint", text: t("approvals.no_actor") }));
    } else if (listed.waiting.length === 0 && listed.proposals.length === 0) {
        parts.push(el("p", { text: t("approvals.none_waiting") }));
    } else {
        parts.push(el("ul", { class: "approvals" }, listed.waiting.map((h) => heldItem(h, listed.time)),
                      listed.proposals.map(proposalItem)));
    }
    parts.push(el("h2", { text: t("approvals.sent_title") }));
    const sent = [...listed.sent].sort((a, b) => b.held_at - a.held_at);
    if (sent.length === 0) {
        parts.push(el("p", { text: t("approvals.none_sent") }));
    } else {
        const notice = el("div", { role: "status" });
        parts.push(notice, el("ul", { class: "approvals" }, sent.map((h) => {
            const item = heldItem(h, listed.time);
            if (h.state === "open" && state.who.role !== "viewer") {
                const withdraw = el("button", { type: "button", text: t("approvals.withdraw"),
                                                "aria-label": t("approvals.withdraw_label", { what: t(`approve.type.${h.type}`) }) });
                withdraw.addEventListener("click", async () => {
                    withdraw.disabled = true;
                    try {
                        await api("DELETE", `approvals/${h.id}`);
                        state.flash = t("approvals.withdrawn");
                        route();
                    } catch (error) {
                        withdraw.disabled = false;
                        notice.replaceChildren(problem(t("error.server", { message: error.message })));
                    }
                });
                item.append(el("p", { class: "hint", text: t("approvals.withdraw_hint") }), withdraw);
            }
            return item;
        })));
    }
    if (visit !== navigation) return;
    showSections(...parts);
}

/// Compare the two registrations the browser has decoded. A withheld set
/// of fields is unknown, never a list of deletions. Compare typed values,
/// not their salts or the display names of the documents.
function approvalChanges(current, previous) {
    const changes = [];
    const parts = [];
    const compare = (scope, before, after) => {
        const old = new Map(before.map((f) => [f.name, f]));
        const next = new Map(after.map((f) => [f.name, f]));
        for (const key of new Set([...old.keys(), ...next.keys()])) {
            const a = old.get(key);
            const b = next.get(key);
            if (a && b && a.value === b.value && a.text === b.text) continue;
            changes.push({ name: t(scope, { name: key }), before: a, after: b });
        }
    };
    const named = (metadata) => Object.entries(metadata).map(([name, value]) => ({ name, value, text: true }));
    if (previous?.fields && current.fields) {
        compare("register.private_field", previous.fields, current.fields);
    } else {
        parts.push(el("p", { class: "notice", text: t("approvals.private_unknown") }));
    }
    if (previous?.statement.metadata && current.statement.metadata) {
        compare("register.public_field", named(previous.statement.metadata), named(current.statement.metadata));
    } else {
        parts.push(el("p", { class: "notice", text: t("approvals.public_unknown") }));
    }
    const cell = (f) => f ? el("code", { text: f.text ? JSON.stringify(f.value) : f.value })
        : el("em", { text: t("approvals.absent") });
    if (changes.length) {
        parts.unshift(...table(t("approvals.changes"), [
            ["column.name", (f) => f.name],
            ["approvals.before", (f) => cell(f.before)],
            ["approvals.after", (f) => cell(f.after)],
        ], changes));
    } else if (!parts.length) {
        parts.push(el("p", { text: t("approvals.no_changes") }));
    }
    return parts;
}

/// Someone else's statement, waiting for approvals: decoded here from its
/// bytes (its id recomputed, its shown fields checked against its field
/// root), compared with what the console says of it, then approved with a
/// passkey tap, declined, or withdrawn.
export async function approvalScreen(id) {
    const visit = navigation;
    const [view, check] = await Promise.all([api("GET", `approvals/${id}`), loadChecker()]);
    const held = view.held;
    const summary = view.summary;
    if (!summary) {
        if (visit !== navigation) return;
        show(el("h1", { text: t("approvals.review_title") }), problem(t("approvals.not_yours", { why: view.why_not ?? "" })),
             goButton(t("approvals.open_list"), "#/approvals"));
        return;
    }
    let read = null;
    let previous = null;
    if (check) {
        const decode = (source) => check.statementId(new Uint8Array(fromBase64url(source.statement)),
            source.fields ? new Uint8Array(fromBase64url(source.fields)) : new Uint8Array(0), view.hash);
        try {
            read = decode(view);
            previous = view.previous ? decode(view.previous) : null;
            const decoded = read.statement;
            if (!read.ok || read.id !== id || held.id !== id ||
                !heldAgrees(check, decoded, summary, read.fields) ||
                (decoded.actor ?? null) !== (held.signer?.id ?? null) ||
                (decoded.delegation ?? null) !== (held.delegation ?? null) || decoded.issued_at !== held.issued_at ||
                (previous && (!previous.ok || previous.id !== decoded.supersedes ||
                              previous.statement.type !== "record-register" ||
                              previous.statement.ledger !== decoded.ledger))) {
                throw new Error("approval mismatch");
            }
        } catch {
            if (visit !== navigation) return;
            show(el("h1", { text: t("approvals.review_title") }), problem(t("approvals.mismatch")),
                 goButton(t("approvals.open_list"), "#/approvals"));
            return;
        }
    }
    const decoded = read?.statement;
    const fields = read?.fields;
    const facts = statementFacts(summary);
    const fact = (key, value) => facts.append(el("dt", { text: t(key) }), el("dd", { text: String(value) }));
    const signer = held.signer;
    const by = signer?.kind === "agent" || signer?.kind === "device"
        ? t(`verify.actor.${signer.kind}`, { name: nameOf(signer) }) : nameOf(signer);
    fact(summary.by_organization ? "approvals.signed_by_org" : "approvals.signed_by", by);
    fact("approvals.attribution", t(held.signer_verified ? "approvals.human" : "approvals.machine"));
    if (held.signer_responsible) fact("approvals.responsible", nameOf(held.signer_responsible));
    fact("approvals.issued", timeText(held.issued_at));
    fact("approvals.sent", timeText(held.held_at));
    for (const f of fields ?? []) {
        facts.append(el("dt", { text: t("register.private_field", { name: f.name }) }), el("dd", { text: f.value }));
    }
    for (const [name, value] of Object.entries(summary.metadata ?? {})) {
        facts.append(el("dt", { text: t("register.public_field", { name }) }), el("dd", { text: value }));
    }
    for (const f of summary.files ?? []) {
        facts.append(el("dt", { text: t("register.file") }), el("dd", { text: `${f.name}, ${sizeText(f.size)}` }));
    }
    const parts = [el("h1", { text: t("approvals.review_title") }), el("p", { text: t("approvals.review_intro") })];
    if (read && decoded.supersedes && view.may_approve) parts.push(...approvalChanges(read, previous));
    parts.push(facts, el("p", { class: "hint", text: t(read ? "approvals.checked_here" : "approve.checked_by_console") }));
    if (read) {
        const ids = el("dl", { class: "facts" });
        const add = (key, value) => {
            if (value) ids.append(el("dt", { text: t(key) }), el("dd", { class: "id", text: value }));
        };
        add("approvals.ledger_id", decoded.ledger);
        add("approvals.signer_id", decoded.actor);
        add("approvals.key_id", read.kid);
        add("approvals.delegation_id", decoded.delegation);
        add("approvals.field_root", decoded.field_root);
        parts.push(el("details", {}, el("summary", { text: t("approvals.identifiers") }), ids,
                      el("p", { class: "hint", text: t("approvals.identity_source") })));
    }
    parts.push(el("p", {}, t("approvals.statement_id"), " ", el("code", { id: "approval-statement-id", text: id })));
    if (read && summary.type === "record-register" && summary.field_count > 0) {
        parts.push(el("p", { class: "hint", text: t(fields ? "approvals.fields_shown" : "approvals.fields_sealed") }));
    }
    // The checker uses null for non-text metadata. Protocol-specific
    // records have their own decoded terms, ordinary records may not.
    const opaque = decoded?.type === "record-register" && decoded.metadata === null &&
        !decoded.access && !decoded.consent && !decoded.claim && !decoded.script_approval;
    if (opaque) parts.push(el("p", { class: "notice", text: t("approvals.metadata_hidden") }));
    if (summary.files?.length) parts.push(el("p", { class: "notice", text: t("approvals.unchecked_files") }));
    parts.push(el("h2", { text: t("approvals.progress_title") }), heldProgress(held));
    const notice = el("div", { role: "status" });
    const buttons = [];
    let accept = null;
    const current = () => visit === navigation && location.hash === `#/approval/${id}`;
    // One decision at a time. Preserve any controls already disabled.
    const pauseActions = () => {
        const enabled = buttons.filter((button) => !button.disabled);
        if (accept) enabled.push(accept);
        for (const control of enabled) control.disabled = true;
        return (keepDisabled = null) => {
            for (const control of enabled) control.disabled = control === keepDisabled;
        };
    };
    if (view.may_approve) {
        const approve = el("button", { type: "button", class: "primary", text: t("approvals.button") });
        const sealed = summary.type === "record-register" && summary.field_count > 0 && !fields;
        if (!read || sealed || opaque) {
            accept = el("input", { type: "checkbox" });
            approve.disabled = true;
            accept.addEventListener("change", () => { approve.disabled = !accept.checked; });
            parts.push(el("label", { class: "check" }, accept, " ", t("approvals.acknowledge_unchecked")));
        }
        approve.addEventListener("click", async () => {
            const resume = pauseActions();
            status(t("status.working"));
            try {
                const prepared = await api("POST", `approvals/${id}/prepare`, {});
                // Leaving this review cancels the tap, even if we return to the same ID.
                if (!current()) return;
                let challenge = prepared.public_key.challenge;
                if (check) {
                    // The approval's own challenge, from the payload the
                    // console prepared: for this statement, by this person.
                    const own = check.approvalChallenge(new Uint8Array(fromBase64url(prepared.payload)),
                                                        new Uint8Array(fromBase64url(prepared.kid)), prepared.hash);
                    if (!own.ok || own.challenge !== challenge || own.statement !== id ||
                        own.approver !== view.approver || own.ledger !== decoded.ledger) {
                        notice.replaceChildren(problem(t("approvals.mismatch")));
                        return;
                    }
                    challenge = own.challenge;
                }
                const options = prepared.public_key;
                const credential = await navigator.credentials.get({
                    publicKey: {
                        challenge: fromBase64url(challenge),
                        rpId: options.rpId,
                        allowCredentials: options.allowCredentials.map((c) => ({ type: c.type, id: fromBase64url(c.id) })),
                        userVerification: options.userVerification,
                        timeout: options.timeout,
                    },
                });
                if (!current()) return;
                const done = await api("POST", `approvals/${id}/approve`, {
                    prepared: prepared.prepared,
                    credential_id: toBase64url(credential.rawId),
                    authenticator_data: toBase64url(credential.response.authenticatorData),
                    client_data_json: toBase64url(credential.response.clientDataJSON),
                    signature: toBase64url(credential.response.signature),
                });
                if (!current()) return;
                show(el("h1", { text: t("approvals.done_title") }),
                     el("p", { role: "status", text: done.statement_id ? t("approvals.registered", { index: done.index })
                                                                       : t("approvals.kept") }),
                     el("p", { class: "id", text: id }),
                     done.statement_id ? null : heldProgress(done),
                     goButton(t("approvals.open_list"), "#/approvals"));
            } catch (error) {
                notice.replaceChildren(problem(passkeyProblem(error)));
            } finally {
                resume();
                status("");
            }
        });
        const decline = el("button", { type: "button", text: t("approvals.decline") });
        decline.addEventListener("click", async () => {
            const resume = pauseActions();
            try {
                await api("POST", `approvals/${id}/decline`, {});
                resume(decline);
                notice.replaceChildren(el("p", { text: t("approvals.declined") }));
            } catch (error) {
                resume();
                notice.replaceChildren(problem(t("error.server", { message: error.message })));
            }
        });
        buttons.push(approve, decline);
        parts.push(el("p", { class: "hint", text: t("approvals.decline_hint") }));
    } else if (view.why_not) {
        parts.push(el("p", { class: "hint", text: t("approvals.not_yours", { why: view.why_not }) }));
    }
    if (view.may_withdraw) {
        const withdraw = el("button", { type: "button", text: t("approvals.withdraw") });
        withdraw.addEventListener("click", async () => {
            const resume = pauseActions();
            try {
                await api("DELETE", `approvals/${id}`);
                if (!current()) return;
                state.flash = t("approvals.withdrawn");
                location.hash = "#/approvals";
            } catch (error) {
                resume();
                notice.replaceChildren(problem(t("error.server", { message: error.message })));
            }
        });
        buttons.push(withdraw);
    }
    if (!current()) return;
    show(...parts, notice, ...buttons.flatMap((button) => [button, " "]), goButton(t("approvals.open_list"), "#/approvals"));
}
