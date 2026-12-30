// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Cirraya

// Inspect evidence in this browser, including policy checks and source reports.

import { loadChecker } from "./checker.js";
import { el, field, icon, isoText, problem, sizeText, yesNo } from "./elements.js";
import { saveText } from "./files.js";
import { rangesView } from "./ranges.js";
import { longTermWords, recordStateText, sourceStatus } from "./record-text.js";
import { state, t } from "./session.js";
import { show } from "./shell.js";

/// Decisions are made in the same verifier as the CLI. Never infer
/// permission to act from a passing proof or a local witness quorum.
function preflightView(report) {
    const check = report.preflight;
    if (!check) return [];
    const p = check.policy;
    const summary = el("dl", { class: "facts" });
    const row = (label, text, cls = "") =>
        summary.append(el("dt", { text: t("preflight." + label) }), el("dd", { class: cls, text }));
    row("evidence", t("preflight." + check.evidence.status));
    if (p.sha256) {
        row("profile", p.name);
        row("digest", p.sha256, "id");
    }
    row("policy", t("preflight." + (p.status === "met" && !p.sha256 ? "direct" : p.status)));
    if (p.status !== "not_evaluated") {
        const count = (found, minimum) => t("preflight.count", { found, minimum });
        row("witnesses", count(p.trusted_witnesses, p.min_witnesses));
        row("timestamps", count(p.trusted_timestamps, p.min_timestamps));
        if (p.require_membership) row("membership", yesNo(p.verified_member_at_record));
    }
    const save = el("button", { type: "button", text: t("preflight.save") });
    save.addEventListener("click", () =>
        saveText(JSON.stringify(report, null, 2) + "\n", "kanhe-check.json", "application/json"));
    return [summary, ...p.reasons.map((reason) => el("p", { text: t("preflight." + reason) })),
            el("p", { class: "hint", text: t("preflight.authority") }), save,
            el("small", { class: "hint", text: t("preflight.save_hint") })];
}

/// A localized verification report, from the verifier's JSON; with the
/// challenge its range proofs were required to carry, if any.
function reportView(given, challenge = "") {
    const parts = [];
    if (given.error && !given.ledger) {
        parts.push(el("div", { class: "error", role: "alert" },
                      el("strong", { text: t("verify.failed") }),
                      el("p", { text: t("verify.reason", { reason: given.error }) })));
        parts.push(...preflightView(given));
        return parts;
    }
    // A thing with rules: its instance's evidence report, with the contract's
    // facts beside it.
    const contract = given.kind === "contract" ? given : null;
    const report = contract ? { ...contract.report, kind: "contract" } : given;
    const mismatch = (report.attachments ?? []).some((a) => a.status === "mismatch");
    const unconfirmed = !report.ledger.id_checked;
    const unmet = report.preflight?.policy.status === "unmet";
    const title = mismatch ? "verify.mismatch_title" : unmet ? "preflight.waiting"
        : unconfirmed ? "verify.unconfirmed_title" : "verify.verified_title";
    parts.push(el("div", { class: mismatch ? "error" : "notice", role: "status" },
                  el("strong", { text: t(title) }),
                  el("p", { text: t(mismatch ? "verify.mismatch" : unconfirmed ? "verify.unconfirmed"
                                                                             : "verify.verified") })));
    parts.push(...preflightView(report));
    const facts = el("dl", { class: "facts" });
    const fact = (key, value, attributes = {}) => {
        facts.append(el("dt", { text: t(key) }), el("dd", { text: String(value), ...attributes }));
    };
    fact("verify.organization", report.ledger.organization);
    fact("home.ledger", report.ledger.id, { class: "id" });
    fact("verify.checkpoint", t("verify.checkpoint_value", { size: report.checkpoint.tree_size ??
                                                                    report.checkpoint.size,
                                                             time: report.checkpoint.timestamp ?? "" }));
    if (report.long_term) {
        fact("long_term.status", longTermWords(report.long_term));
    }
    if (contract) {
        const i = contract.instance;
        fact("column.contract", i.contract.name ?? i.contract.id);
        fact("column.state", i.status ?? t("value.none"));
        fact("column.final", yesNo(i.final));
        fact("column.id", i.id, { class: "id" });
    }
    if (report.kind === "record") {
        fact("column.type", report.record.type);
        fact("column.state", recordStateText(report.record.revoked ? "revoked" : report.record.state));
        fact("column.id", report.record.id, { class: "id" });
        if (report.record.superseded_by) {
            fact("verify.superseded", t("verify.superseded_value", { id: report.record.superseded_by }));
        }
        if (report.record.supersedes) {
            fact("verify.replaces", report.record.supersedes, { class: "id" });
        }
    }
    parts.push(facts);
    if (report.events) {
        parts.push(el("h2", { text: t("verify.history") }));
        parts.push(el("ol", { class: "events" }, report.events.map((e) => {
            const who = e.actor.kind === "person"
                ? t(e.presence ? (e.presence.user_verified ? "verify.person_present"
                                                           : "verify.person_passkey")
                               : "verify.person_not_present", { name: e.actor.name })
                : t(`verify.actor.${e.actor.kind}`, { name: e.actor.name });
            const what = e.new_version ? t("verify.event.superseded", { detail: e.detail ?? "" })
                : t(`verify.event.${e.type}`, { detail: e.detail ?? "" });
            return el("li", {}, el("span", { class: "id", text: `#${e.index} ` }),
                      `${what} ${t("verify.by", { who })} `,
                      el("span", { class: "hint", text: e.registered_at }));
        })));
    }
    parts.push(...reportMadeFrom(report));
    parts.push(...rangesView(report, challenge));
    const disclosed = Object.entries(report.disclosed_fields ?? {});
    if (disclosed.length > 0) {
        parts.push(el("h2", { text: t("verify.disclosed") }));
        const fields = el("dl", { class: "facts" });
        for (const [name, value] of disclosed) {
            fields.append(el("dt", { text: name }),
                          el("dd", { text: typeof value === "string" ? value : JSON.stringify(value) }));
        }
        parts.push(fields);
    }
    if ((report.attachments ?? []).length > 0) {
        parts.push(el("h2", { text: t("verify.files") }));
        parts.push(el("ul", {}, report.attachments.map((a) => el("li", {
            class: a.status === "mismatch" ? "bad" : null,
            text: t(`verify.file.${a.status}`, { name: a.name, size: sizeText(a.size) }),
        }))));
    }
    parts.push(el("p", { class: "hint", text: t(report.complete ? "verify.complete"
                                                                : "verify.incomplete") }));
    return parts;
}

/// Where the proof's record came from, as the verifier reports it (v0.18):
/// the scripts its events name, with their approvals, and its sources, each
/// as it stood when the record was made and at the checkpoint.
function reportMadeFrom(report) {
    const scripts = report.scripts ?? [];
    const sources = report.sources ?? [];
    if (scripts.length === 0 && sources.length === 0) {
        return [];
    }
    const facts = el("dl", { class: "facts" });
    for (const s of scripts) {
        facts.append(el("dt", { text: t("made.by_script") }), el("dd", {
            class: s.withdrawn_at ? "bad" : null,
            text: t("verify.script_line", { name: s.name, version: s.version, files: s.files.length,
                                            person: s.approved_by.name, time: isoText(s.approved_at) }) +
                (s.deterministic ? t("verify.script_deterministic") : "") +
                (s.withdrawn_at ? t("made.script_withdrawn", { time: isoText(s.withdrawn_at) })
                                : t("made.script_still")),
        }));
    }
    let stale = false;
    for (const s of sources) {
        const changed = s.at_checkpoint === "revoked" || s.at_checkpoint === "replaced";
        stale = stale || changed;
        const now = sourceStatus(s.at_checkpoint) + (s.changed_at ? t("made.on", { time: isoText(s.changed_at) }) : "");
        const text = !s.provided
            ? t("verify.source_missing", { id: s.record.slice(0, 12), ledger: s.ledger.slice(0, 12) })
            : t(s.local ? "verify.source_local" : "verify.source_remote", {
                type: s.type, ledger: s.organization ?? s.ledger.slice(0, 12), then: sourceStatus(s.at_record),
                now, time: isoText(s.checkpoint_time) }) +
                (s.trust_node ? t("verify.source_trust_node", { name: s.trust_node }) : "");
        facts.append(el("dt", { text: t("made.source") }), el("dd", { class: changed ? "bad" : null, text }));
    }
    const parts = [el("h2", { text: t("made.title") })];
    if (stale) {
        parts.push(el("p", { class: "notice replaced", role: "status", text: t("made.stale") }));
    }
    parts.push(facts);
    return parts;
}

/// Checking a proof, in this browser: the proof file, the files it may
/// check, and the ledger it should come from.
export function verifyScreen() {
    const proofInput = el("input", { id: "verify-proof", type: "file", accept: ".cbor,application/cbor" });
    const filesInput = el("input", { id: "verify-files", type: "file", multiple: true });
    const policyInput = el("input", { id: "verify-policy", type: "file", accept: ".kanhepolicy",
                                      "aria-describedby": "verify-policy-help" });
    const clearPolicy = el("button", { type: "button", text: t("preflight.clear"), hidden: true });
    const [ledgerField, ledgerInput] = field("verify-ledger", t("verify.ledger"), t("verify.ledger_hint"),
                                             { spellcheck: "false", maxlength: 64 });
    // A challenge for range proofs (v0.22): made here and given to whoever
    // proves, so that a proof carrying it was made after it was asked for.
    const [challengeField, challengeInput] = field("verify-challenge", t("verify.challenge"),
                                                   t("verify.challenge_hint"),
                                                   { spellcheck: "false", maxlength: 128, autocomplete: "off" });
    const fresh = el("button", { type: "button", text: t("verify.challenge_new") });
    challengeField.append(fresh);
    // The heading only exists for a completed check. Keep the live region
    // named while it is empty or showing a validation error as well.
    const result = el("section", { "aria-live": "polite", "aria-label": t("verify.result") });
    // A File is immutable. Reuse its read while changing the recipient's
    // rules, and let the browser release replaced files.
    const reads = new WeakMap();
    const bytes = (file) => {
        if (!reads.has(file)) reads.set(file, file.arrayBuffer().then((b) => new Uint8Array(b)));
        return reads.get(file);
    };
    let revision = 0;
    const invalidate = () => {
        ++revision;
        result.replaceChildren();
    };
    const check = async () => {
        invalidate();
        const source = proofInput.files[0];
        if (!source) return;
        const version = revision;
        const file = policyInput.files[0];
        if (file && (!file.size || file.size > 1048576)) {
            result.replaceChildren(problem(t("preflight.invalid_size")));
            return;
        }
        const files = new Map();
        let proof, policy;
        try {
            if (file) policy = await bytes(file);
            if (version !== revision) return;
            proof = await bytes(source);
            for (const attachment of filesInput.files) {
                if (version !== revision) return;
                if (files.has(attachment.name)) {
                    result.replaceChildren(problem(t("preflight.duplicate")));
                    return;
                }
                files.set(attachment.name, await bytes(attachment));
            }
        } catch {
            if (version === revision) result.replaceChildren(problem(t("preflight.read_error")));
            return;
        }
        const checker = await loadChecker();
        if (version !== revision) return;
        if (!checker) {
            result.replaceChildren(problem(t("verify.unavailable")));
            return;
        }
        const ledger = ledgerInput.value.trim().toLowerCase();
        const challenge = challengeInput.value.trim().toLowerCase();
        if (challenge && !/^([0-9a-f]{2}){1,64}$/.test(challenge)) {
            result.replaceChildren(problem(t("verify.challenge_bad")));
            return;
        }
        const report = checker.verify(proof, files, ledger, challenge, policy);
        if (policy && report.verified && !report.preflight?.policy.sha256) {
            result.replaceChildren(problem(t("preflight.unreadable")));
            return;
        }
        if (report.preflight) report.preflight.evaluated_at = new Date().toISOString();
        // Not verified with the challenge, but verified without it: a range
        // proof was made before it was asked for, or for someone else.
        const without = report.ledger || !challenge ? null : checker.verify(proof, files, ledger, "", policy);
        result.replaceChildren(el("h2", { id: "verify-result", text: t("verify.result") }),
                               ...(without?.ledger
                                   ? [el("div", { class: "error", role: "alert" },
                                         el("strong", { text: t("verify.challenge_failed") }),
                                         el("p", { text: t("verify.challenge_failed_detail") }))]
                                   : reportView(report, challenge)));
    };
    fresh.addEventListener("click", async () => {
        const bytes = crypto.getRandomValues(new Uint8Array(16));
        challengeInput.value = [...bytes].map((b) => b.toString(16).padStart(2, "0")).join("");
        await check();
    });
    proofInput.addEventListener("change", check);
    filesInput.addEventListener("change", check);
    policyInput.addEventListener("change", () => {
        clearPolicy.hidden = !policyInput.files.length;
        check();
    });
    clearPolicy.addEventListener("click", () => {
        policyInput.value = "";
        clearPolicy.hidden = true;
        policyInput.focus();
        check();
    });
    ledgerInput.addEventListener("input", invalidate);
    challengeInput.addEventListener("input", invalidate);
    ledgerInput.addEventListener("change", check);
    challengeInput.addEventListener("change", check);
    const drop = el("section", { class: "drop", "aria-label": t("verify.drop") },
                    icon("upload"), el("p", { text: t("verify.drop") }));
    drop.addEventListener("dragover", (event) => {
        event.preventDefault();
        drop.classList.add("over");
    });
    drop.addEventListener("dragleave", () => drop.classList.remove("over"));
    drop.addEventListener("drop", (event) => {
        event.preventDefault();
        drop.classList.remove("over");
        // The file controls show exactly what will be checked, including
        // after a drop. Another drop replaces each selection it supplies.
        const proof = new DataTransfer();
        const attachments = new DataTransfer();
        for (const file of event.dataTransfer.files) {
            if (file.name.endsWith(".cbor") && !proof.files.length) proof.items.add(file);
            else attachments.items.add(file);
        }
        if (proof.files.length) proofInput.files = proof.files;
        if (attachments.files.length) filesInput.files = attachments.files;
        check();
    });
    show(el("div", { class: "page-head" }, el("h1", { text: t("verify.title") }),
            state.who ? null : el("a", { href: "#/", text: t("sign_in.title") })),
         el("p", { class: "hint", text: t("verify.intro") }),
         el("div", { class: "panel proof" }, drop,
            el("div", { class: "field" }, el("label", { for: "verify-proof", text: t("verify.proof") }),
               proofInput),
            el("div", { class: "field" }, el("label", { for: "verify-files", text: t("verify.with_files") }),
               filesInput),
            ledgerField, el("div", { class: "field" },
                el("label", { for: "verify-policy", text: t("preflight.choose") }),
                policyInput, clearPolicy,
                el("small", { class: "hint", id: "verify-policy-help", text: t("preflight.hint") })),
            challengeField), result);
}
