// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Cirraya

// Present a prepared statement and request a passkey only after checking
// that its signed bytes agree with the facts on screen.

import { ApiError, api, fromBase64url, toBase64url } from "./api.js";
import { heldProgress, ruleText, windowText } from "./approval-text.js";
import {
    HELD_KEYS, PEOPLE_KEYS, agrees, callAgrees, canonical, deployAgrees, loadChecker, peopleAgrees,
    registrationAgrees,
} from "./checker.js";
import { el, field, problem, sizeText, status, timeText, yesNo } from "./elements.js";
import { mayWords } from "./permissions.js";
import { provableList } from "./ranges.js";
import { postQuantum, sourceText } from "./record-text.js";
import { t } from "./session.js";
import { backButton, goButton, navigation, show } from "./shell.js";
import { passkeyProblem } from "./sign-in.js";

/// What to do with a record: the person chooses, the console prepares it.
export function actScreen(record) {
    const endorse = el("input", { type: "radio", name: "act", id: "act-endorse", value: "endorse",
                                  checked: true });
    const revoke = el("input", { type: "radio", name: "act", id: "act-revoke", value: "revoke" });
    const [roleField, role] = field("act-role", t("act.role"), t("act.role_hint"),
                                    { maxlength: 64 });
    const [reasonField, reason] = field("act-reason", t("act.reason"), t("act.reason_hint"),
                                        { maxlength: 200 });
    const notice = el("div");
    const form = el("form", { novalidate: true },
                    el("fieldset", {}, el("legend", { text: t("act.what") }),
                       el("label", {}, endorse, " ", t("act.endorse")),
                       el("label", {}, revoke, " ", t("act.revoke"))),
                    roleField, reasonField, notice,
                    el("button", { type: "submit", class: "primary", text: t("act.prepare") }),
                    " ", backButton(t("approve.cancel")));
    form.addEventListener("submit", async (event) => {
        event.preventDefault();
        const intent = endorse.checked
            ? { action: "record.endorse", record: record.id, role: role.value.trim() }
            : { action: "record.revoke", record: record.id, reason: reason.value.trim() };
        try {
            await approveScreen(await api("POST", "prepare", intent));
        } catch (error) {
            notice.replaceChildren(problem(error.status === 423 ? t("keys.locked")
                                                                : passkeyProblem(error)));
        }
    });
    show(el("h1", { text: t("act.title") }),
         el("p", { class: "id", text: `${record.type} ${record.id}` }), form);
}

/// What a statement says, for the person about to confirm it or to approve
/// it: its action and the fields of its body, in the reader's words.
export function statementFacts(summary) {
    const deploying = summary.type === "contract-deploy";
    const calling = summary.type === "contract-call";
    const facts = el("dl", { class: "facts" });
    const fact = (key, value) => {
        if (value !== undefined && value !== null) {
            facts.append(el("dt", { text: t(key) }), el("dd", { text: String(value) }));
        }
    };
    const consenting = summary.record_type === "kanhe.contract-consent/1";
    const access = summary.access;
    const machine = summary.type === "actor-register" && summary.kind !== 1;
    fact("approve.action", t(summary.script_approval ? "approve.type.script-approve"
        : summary.withdraws ? "approve.type.script-withdraw"
        : consenting ? "approve.type.consent"
        : summary.claim ? (summary.claim.answers ? "approve.type.access_answer" : "approve.type.claim")
        : access ? (access.condition ? "approve.type.access_question" : `approve.type.access_${access.kind}`)
        : calling && summary.function === "approve" ? "approve.type.proposal-approve"
        : machine ? "approve.type.machine-register" : `approve.type.${summary.type}`));
    if (access) {
        const names = (list) => (list === null ? t("access.all")
            : list.length ? list.join(", ") : t("value.none"));
        fact("access.document", access.record);
        fact("access.purpose", access.purpose);
        if (access.condition) {
            fact("access.asks_if", access.condition);
            fact("exchange.until", timeText(access.until));
        } else if (access.kind !== "receipt") {
            fact("access.fields", names(access.fields));
            fact("access.files", names(access.attachments));
            fact("exchange.until", timeText(access.until));
        } else {
            fact("access.grant_id", access.grant);
        }
    }
    if (summary.claim) {
        fact("claim.confirms", summary.claim.text);
        fact("claim.answer", t(summary.claim.holds ? "claim.holds" : "claim.does_not_hold"));
        fact("claim.subject", summary.claim.subject);
        fact("claim.until", summary.claim.until ? timeText(summary.claim.until) : null);
        fact("claim.source", summary.claim.source);
        fact("claim.answers", summary.claim.answers);
    }
    if (consenting && summary.consent) {
        fact("approve.function", summary.consent.function);
        fact("column.id", summary.consent.instance);
        fact("exchange.until", timeText(summary.consent.until));
    }
    fact("column.type", summary.record_type);
    // Values it lets be proven later without showing them (v0.22).
    if (summary.provable?.length) {
        fact("ranges.provable_fact", provableList(summary.provable));
    }
    fact("register.replaces", summary.supersedes);
    fact("approve.name", summary.name);
    fact("column.id", summary.record ?? summary.contract ?? summary.instance);
    if (calling) {
        const run = summary.dry_run ?? {};
        fact("case.reference", summary.reference);
        fact("case.head", summary.head);
        fact("case.request", summary.request);
        fact("approve.function", summary.function);
        fact("approve.arguments", summary.arguments);
        if (summary.request) {
            fact("approve.answer", t(`thing.answer.${["", "done", "failed", "expired"][summary.status]}`));
        }
        // What the rules decide, when the console ran the call (not for
        // someone else's call, waiting for approvals).
        if (summary.dry_run) {
            fact("approve.after", run.status ?? t("value.none"));
        }
        if (run.events?.length) {
            fact("approve.events", run.events.join(", "));
        }
        if (summary.dry_run) {
            fact("column.final", yesNo(run.final));
        }
        if (run.requests) {
            fact("approve.requests", run.requests);
        }
        if (summary.consents) {
            fact("approve.consents", summary.consents);
        }
    }
    if (deploying) {
        fact("approve.language", summary.language);
        fact("approve.code_size", sizeText(summary.code_size));
        fact("approve.functions", summary.functions.join(", "));
        fact("approve.code_sha256", summary.code_sha256);
    }
    if (summary.by_organization) {
        fact("approve.signer", t(summary.long_term ? "long_term.signer" : "approve.by_organization"));
    }
    fact("act.role", summary.role);
    fact("act.reason", summary.reason);
    if (summary.type === "actor-register") {
        fact(summary.kind === 1 ? "people.person" : summary.kind === 2 ? "automation.agent"
                                                                       : "automation.device",
             summary.display_name);
        fact("automation.responsible", summary.responsible_name ?? summary.responsible);
        fact("automation.model", summary.model);
        fact(summary.kind === 1 ? "people.new_key" : "automation.new_key", `${summary.key.slice(0, 16)}...`);
    } else if (summary.type === "actor-set-presence") {
        fact("people.person", summary.subject_name ?? summary.subject);
        fact("people.passkeys", summary.credentials.map((c) => c.label ?? c.rp_id).join(", "));
    } else if (summary.type === "delegation-grant") {
        fact("people.person", summary.grantee_name ?? summary.grantee);
        if (summary.scope.request_kinds) {
            fact("automation.answers", summary.scope.request_kinds.join(", "));
            fact("column.contract", (summary.scope.contracts ?? []).join(", "));
            fact("automation.functions", summary.scope.functions?.join(", ") ?? t("access.all"));
        } else {
            fact("people.may", mayWords(summary.may, { kinds: [], contracts: [], actors: summary.approvers ?? [] }));
        }
        fact("automation.in_person", yesNo(summary.scope.require_presence));
    } else if (summary.type === "delegation-revoke") {
        fact("people.delegation", summary.delegation);
    }
    if (summary.script_approval) {
        // A script's approval: what will be on the ledger, file by file.
        const a = summary.script_approval;
        fact("scripts.name", a.name);
        fact("scripts.version", a.version);
        fact("scripts.deterministic", yesNo(a.deterministic));
        fact("scripts.runtime", a.runtime);
        for (const f of a.files) {
            facts.append(el("dt", { text: t("scripts.file") }),
                         el("dd", {}, `${f.path}, ${sizeText(f.size)} `, el("span", { class: "id", text: f.digest })));
        }
    }
    if (summary.withdraws) {
        fact("scripts.script", `${summary.withdraws.name} ${summary.withdraws.version}`);
    }
    // Where it comes from (v0.18).
    if (summary.script) {
        fact("approve.made_by", summary.script_name ?? summary.script);
    }
    for (const s of summary.sources ?? []) {
        fact("approve.made_from", sourceText(s));
    }
    if (summary.type === "ledger-set-guardians") {
        // The organization's guardians (spec v0.20).
        if (summary.guardians) {
            fact("guardians.who", summary.guardian_names.join(t("approvals.separator")));
            fact("guardians.k", t("guardians.k_of", { k: summary.guardians.k, n: summary.guardians.approvers.length }));
            fact("guardians.within", windowText(summary.guardians.within));
            fact("guardians.guard", summary.guarded
                ? summary.guarded.map((type) => t(`approve.type.${type}`)).join(t("approvals.separator"))
                : t("guardians.everything"));
        } else {
            fact("guardians.who", t("guardians.none_after"));
        }
    } else if (summary.type === "actor-rotate-key" || summary.type === "actor-revoke") {
        fact("approvals.whose", summary.subject_name ?? summary.subject);
        if (summary.key) {
            fact("approvals.new_key", newKeyText(summary));
        }
    } else if (summary.type === "ledger-rotate-log-key") {
        fact("approvals.new_key", newKeyText(summary));
    } else if (summary.type === "record-transition") {
        fact("approvals.moves", t("approvals.moves_line", { from: summary.from_state, to: summary.to_state }));
    }
    // One of the steps that prepare the ledger for the long term.
    if (summary.long_term) {
        fact("long_term.fact", t(`long_term.step.${summary.long_term}`));
    }
    return facts;
}

/// A rotation's new key: its algorithm (long-term or not) and its start.
function newKeyText(summary) {
    const kind = summary.algorithm
        ? t(postQuantum(summary.algorithm) ? "long_term.key_long" : "long_term.key_today",
            { algorithm: summary.algorithm })
        : "";
    return `${kind}${kind ? " " : ""}${summary.key.slice(0, 16)}...`;
}

/// What the person confirms, as the console prepared it and this page
/// decoded it, then the tap.
/// What an approval's `after` answers when it has gone on to another
/// screen (the next of several taps): the Done screen is not shown.
export const TAKEN = Symbol("taken");

export async function approveScreen(prepared, files = new Map(), after = null, selections) {
    const visit = navigation;
    const summary = prepared.summary;
    const registering = summary.type === "record-register";
    const deploying = summary.type === "contract-deploy";
    const rules = deploying || summary.type === "contract-retire";
    const calling = summary.type === "contract-call";
    const check = await loadChecker();
    if (visit !== navigation) return;
    let challenge = prepared.public_key.challenge;
    let checkedHere = false;
    if (check) {
        const payload = new Uint8Array(fromBase64url(prepared.payload));
        const decoded = check.describe(payload);
        const own = check.challenge(payload, new Uint8Array(fromBase64url(prepared.kid)),
                                    prepared.hash);
        const matches = (registering ? registrationAgrees(check, decoded, prepared, files)
            : deploying ? deployAgrees(decoded, summary)
            : calling ? callAgrees(decoded, summary, selections)
            : PEOPLE_KEYS[summary.type] ? peopleAgrees(decoded, summary)
            // The organization's guardians, and other statements (spec v0.20).
            : HELD_KEYS[summary.type] ? decoded.ok && decoded.type === summary.type &&
                HELD_KEYS[summary.type].every((k) => canonical(decoded[k]) === canonical(summary[k]))
            : agrees(decoded, summary)) &&
            // The script its provenance names, if any (v0.18).
            (decoded.script ?? null) === (summary.script ?? null);
        if (!matches || !own.ok || own.challenge !== challenge) {
            show(el("h1", { text: t("approve.title") }), problem(t("approve.mismatch")),
                 backButton(t("nav.things")));
            return;
        }
        challenge = own.challenge;
        checkedHere = true;
    }
    const facts = statementFacts(summary);
    const consenting = summary.record_type === "kanhe.contract-consent/1";
    const access = summary.access;
    if (registering) {
        for (const f of summary.fields) {
            facts.append(el("dt", { text: t("register.private_field", { name: f.name }) }),
                         el("dd", { text: f.value }));
        }
        for (const [name, value] of Object.entries(summary.metadata)) {
            facts.append(el("dt", { text: t("register.public_field", { name }) }),
                         el("dd", { text: value }));
        }
        for (const f of summary.files) {
            facts.append(el("dt", { text: t("register.file") }),
                         el("dd", { text: t(summary.keep_files ? "register.file_kept"
                                                               : "register.file_not_kept",
                                            { name: f.name, size: sizeText(f.size) }) }));
        }
    }
    // Others must approve it too (spec v0.20): said before the tap, and it
    // is held until they do instead of registered.
    const needs = summary.approvals ?? { needed: false, rules: [] };
    const sending = Boolean(needs.needed);
    const note = sending ? el("textarea", { id: "approval-note", rows: 2, maxlength: 1000 }) : null;
    const shown = sending && registering && summary.fields.length
        ? el("input", { type: "checkbox", id: "approval-show-fields", checked: true }) : null;
    const sendPart = sending ? el("section", { class: "notice", "aria-labelledby": "approval-needs" },
        el("p", { id: "approval-needs", text: t("approve.needs", {
            rules: needs.rules.filter((r) => r.missing > 0)
                .map((r) => `${ruleText(r)}${r.signer_counts ? t("approvals.you_count") : ""}`)
                .join(t("approvals.rule_separator")),
        }) }),
        el("p", { class: "hint", text: t("approve.needs_hint", { time: timeText(needs.lapses_at) }) }),
        el("div", { class: "field" }, el("label", { for: "approval-note", text: t("approve.note") }), note,
           el("span", { class: "hint", text: t("approve.note_hint") })),
        shown ? el("div", {}, el("label", { for: "approval-show-fields" }, shown, " ", t("approve.show_fields")),
                   el("p", { class: "hint", text: t("approve.show_fields_hint") })) : null) : null;
    // A call the contract keeps as a proposal, waiting for approvals (Bo).
    const proposing = calling && (summary.dry_run?.events ?? []).includes("propose");
    const button = el("button", { type: "button", class: "primary",
                                  text: t(sending ? "approve.button_send" : "approve.button") });
    const notice = el("div");
    button.addEventListener("click", async () => {
        button.disabled = true;
        status(t("status.working"));
        try {
            const options = prepared.public_key;
            const credential = await navigator.credentials.get({
                publicKey: {
                    challenge: fromBase64url(challenge),
                    rpId: options.rpId,
                    allowCredentials: options.allowCredentials.map((c) => ({
                        type: c.type, id: fromBase64url(c.id),
                    })),
                    userVerification: options.userVerification,
                    timeout: options.timeout,
                },
            });
            const done = await api("POST", "approve", {
                prepared: prepared.prepared,
                credential_id: toBase64url(credential.rawId),
                authenticator_data: toBase64url(credential.response.authenticatorData),
                client_data_json: toBase64url(credential.response.clientDataJSON),
                signature: toBase64url(credential.response.signature),
                ...(sending ? { note: note.value.trim(), show_fields: Boolean(shown?.checked) } : {}),
            });
            if (done.status === "waiting") {
                // Held until enough of them approve: what follows waits too.
                const machineSteps = summary.type === "actor-register" && summary.kind !== 1;
                const continues = prepared.continues
                    ?? (machineSteps ? "approvals.machine_continues" : prepared.progress ? "approvals.steps_wait" : null);
                show(el("h1", { text: t("approvals.sent_title_done") }),
                     el("p", { role: "status", text: t("approvals.sent_done", { time: timeText(done.lapses_at) }) }),
                     continues ? el("p", { class: "hint", text: t(continues) }) : null,
                     el("p", { class: "id", text: done.id }), heldProgress(done),
                     goButton(t("approvals.open_list"), "#/approvals"));
                return;
            }
            const followed = after ? await after(done).catch((e) => problem(
                t("error.server", { message: e.message }))) : null;
            if (followed === TAKEN) {
                return;
            }
            show(el("h1", { text: t("approve.done_title") }),
                 el("p", { role: "status", text: t("approve.done", { index: done.index }) }),
                 el("p", { class: "id", text: done.statement_id }), followed,
                 proposing ? el("p", { class: "notice", text: t("approve.proposed") }) : null,
                 summary.script_approval ? el("p", {}, el("a", { href: `#/script/${done.statement_id}`,
                                                                 text: t("scripts.open") }))
                 : registering && !consenting && !access ? el("p", {}, el("a", { href: `#/thing/${done.statement_id}`,
                                                     text: t("register.open") }))
                             : null,
                 rules ? goButton(t("rules.done"), "#/rules")
                 : summary.script_approval || summary.withdraws ? goButton(t("nav.scripts"), "#/scripts")
                 : access ? goButton(t("nav.parties"), "#/parties")
                 : PEOPLE_KEYS[summary.type] ? goButton(t("nav.people"), "#/people")
                 : summary.long_term ? goButton(t("nav.settings"), "#/settings")
                 : calling ? goButton(t("thing.open"),
                                      `#/instance/${summary.instance ?? done.statement_id}`)
                 : backButton(t("nav.things")));
        } catch (error) {
            // An answer from the console ends this approval: the console
            // takes what it prepared once, refused or not, so the same tap
            // cannot work again. A passkey not used, or no answer at all,
            // may be tried again.
            const answered = error instanceof ApiError;
            notice.replaceChildren(problem(passkeyProblem(error)),
                                   ...(answered ? [el("p", { class: "hint", text: t("approve.prepare_again") })] : []));
            button.disabled = answered;
        } finally {
            status("");
        }
    });
    show(el("h1", { text: t("approve.title") }),
         prepared.progress ? el("p", { class: "notice", text: t("approve.progress", prepared.progress) }) : null,
         el("p", { text: t("approve.intro") }), facts,
         el("p", { class: "hint", text: t(checkedHere ? "approve.checked_here"
                                                      : "approve.checked_by_console") }),
         proposing ? el("p", { class: "notice", text: t("approve.will_propose") }) : null,
         sendPart, notice, button, " ", backButton(t("approve.cancel")));
}
