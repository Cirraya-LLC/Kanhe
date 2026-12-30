// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Cirraya

// Long-term key readiness, preparation and evidence renewal.

import { api, fromBase64url } from "./api.js";
import { el, isoText, problem, status } from "./elements.js";
import { saveBytes, uploadFile } from "./files.js";
import { rangeLine } from "./ranges.js";
import { longTermWords } from "./record-text.js";
import { t } from "./session.js";
import { backButton, show } from "./shell.js";
import { TAKEN, approveScreen } from "./signing.js";

// Keep evidence, identities and confidentiality separate. A witness seen by
// this node need not be one the person checking a particular file trusts.
function readinessView(r, s) {
    const list = el("dl", { class: "facts readiness", id: "readiness-facts" });
    const row = (key, value) => list.append(el("dt", { text: t("readiness." + key) }),
                                            el("dd", { "data-check": key, text: value }));
    const storageKey = (value) => {
        if (value === "X25519" || value === "ML-KEM-768") return value;
        if (value === "not-configured") return t("readiness.not_configured");
        if (value === "not-checked") return t("readiness.unchecked");
        return t("readiness.unknown");
    };
    const history = s.keys_post_quantum ? "all_epochs"
        : s.genesis_post_quantum ? "later_classical" : "old_genesis";
    row("history", t("readiness." + history));
    row("vault", storageKey(r.vault));
    row("console_keys", storageKey(r.console_keys));
    row("new_backups", storageKey(r.new_console_backups));
    for (const group of ["people", "machines", "presence"]) {
        const counts = r[group];
        row(group, counts ? t("readiness.counts", counts) : t("readiness.unknown"));
    }
    row("delivery", r.delivery === r.relay ? storageKey(r.delivery)
        : [storageKey(r.delivery), storageKey(r.relay)].join(" / "));
    row("executor_secrets", storageKey(r.executor_secrets));
    row("unchecked_items", t("readiness.unchecked_list"));
    const view = [el("h2", { id: "readiness-title", text: t("readiness.title") }),
            list, el("p", { class: "hint" }, t("readiness.trust"), " ",
                     el("a", { href: "#/verify", text: t("nav.verify") }))];
    if (r.console_keys === "X25519" || r.vault === "X25519") {
        view.push(el("details", { id: "storage-upgrade" },
                     el("summary", { text: t("readiness.upgrade") }),
                     el("p", {}, t("readiness.backup_first"), " ",
                        el("a", { href: "#/settings/backups", text: t("settings.backups") })),
                     el("code", { text: "kanhe-console restore FILE --ledger NEW_DIR --post-quantum" }),
                     el("p", { text: t("readiness.upgrade_after") })));
    }
    return view;
}

/// Settings, "Keep records verifiable for decades": the ledger's long-term
/// status in words and, while its keys are today's, preparing it for the
/// long term (two passkey taps, then a checkpoint the console makes).
export async function longTermView() {
    const lt = await api("GET", "long-term").catch(() => null);
    if (!lt || !lt.status) {
        return [el("h2", { id: "long-term-title", text: t("long_term.title") }),
                problem(t("readiness.unavailable"))];
    }
    const s = lt.status;
    const parts = [el("h2", { id: "long-term-title", text: t("long_term.title") }),
                   el("p", { class: "hint", text: t("long_term.intro") })];
    const said = s.keys_post_quantum ? t("long_term.born")
        : s.post_quantum ? t(s.genesis_post_quantum ? "readiness.later_classical" : "long_term.converted")
        : t("long_term.classical", { root: s.root_key.algorithm, log: s.log_key.algorithm });
    parts.push(el("p", { id: "long-term-status", role: "status", text: said }));
    const facts = el("dl", { class: "facts" },
                     el("dt", { text: t("long_term.top_key") }),
                     el("dd", { text: t(s.root_key.post_quantum ? "long_term.key_long" : "long_term.key_today",
                                        { algorithm: s.root_key.algorithm }) }),
                     el("dt", { text: t("long_term.log_key") }),
                     el("dd", { text: t(s.log_key.post_quantum ? "long_term.key_long" : "long_term.key_today",
                                        { algorithm: s.log_key.algorithm }) }));
    const w = s.last_post_quantum_cosignature;
    if (w || !s.keys_post_quantum) {
        facts.append(el("dt", { text: t("long_term.witness") }),
                     el("dd", { text: w ? t("long_term.witness_last", { size: w.tree_size,
                                                                        time: isoText(w.time ?? w.checkpoint_time) })
                                        : t("long_term.witness_none") }));
    }
    parts.push(facts);
    for (const c of s.certificates_expiring ?? []) {
        parts.push(el("p", { class: "notice", text: t(c.days_left < 0 ? "long_term.certificate_expired"
                                                                      : "long_term.certificate", {
            authority: c.authority, date: isoText(c.not_after), days: c.days_left }) }));
    }
    // Even an ML-DSA genesis can be followed by a classical rotation.
    if (!s.genesis_post_quantum || lt.next) {
        const held = new Map((lt.held ?? []).map((h) => [h.step, h.id]));
        parts.push(el("h3", { text: t("long_term.steps") }),
                   el("ol", { class: "steps" }, lt.steps.map((step) => {
                       const progress = held.has(step.step) ? "waiting"
                           : step.status === "planned" ? "planned" : "done";
                       const now = step.step !== "checkpoint" && progress !== "done" && step.from
                           ? t("long_term.now", { algorithm: step.from.algorithm }) : "";
                       return el("li", { "data-step": step.step }, `${t(`long_term.step.${step.step}`)}${now}`,
                                 t("long_term.step_separator"),
                                 el("span", { class: "hint", text: t(`long_term.state.${progress}`) }));
                   })));
    }
    const notice = el("div", { role: "status" });
    if (lt.next) {
        if (lt.may_convert) {
            const button = el("button", { type: "button", class: "primary", id: "long-term-prepare",
                                          text: t("long_term.prepare") });
            button.addEventListener("click", () => prepareLongTerm(lt, notice, button));
            parts.push(el("p", { class: "hint", text: t("long_term.prepare_hint") }),
                       lt.guardians ? el("p", { class: "hint", text: t("long_term.guardians_hint") }) : null,
                       notice, button);
        } else if (lt.why_not) {
            const held = lt.held?.[0];
            parts.push(el("p", { class: "notice" }, t(`long_term.why_not.${lt.why_not}`),
                          held ? " " : null,
                          held ? el("a", { href: `#/approval/${held.id}`, text: t("guardians.open_waiting") }) : null));
        }
    } else if (s.post_quantum && !s.keys_post_quantum) {
        parts.push(el("p", { class: "hint" }, t("long_term.renew_old"), " ",
                      el("a", { href: "#/renew", text: t("renew.link") })));
    }
    if (lt.readiness) parts.push(...readinessView(lt.readiness, s));
    return parts.filter((p) => p !== null);
}

/// Prepares the ledger for the long term: each new key confirmed with the
/// passkey (signed by the organization), then the checkpoint, which the
/// console makes. A new key that waits for the guardians is taken further
/// by the console itself once they have approved it.
async function prepareLongTerm(lt, notice, button) {
    const rotations = lt.remaining.filter((step) => step !== "checkpoint").length;
    const finish = async () => {
        const after = await api("POST", "long-term/checkpoint", {});
        return el("p", { class: "notice", id: "long-term-done",
                         text: t(after.status?.post_quantum ? "long_term.done" : "long_term.checkpoint_made") });
    };
    const step = async (index) => {
        const prepared = await api("POST", "prepare", { action: "long-term.convert" });
        if (rotations > 1) {
            prepared.progress = { index, of: rotations };
        }
        prepared.continues = "long_term.continues";
        await approveScreen(prepared, new Map(), async () => {
            const now = await api("GET", "long-term");
            if (now.next === "rotate-log-key" || now.next === "rotate-root-key") {
                await step(index + 1);
                return TAKEN;
            }
            // Both keys are long-term keys: the checkpoint with the new log
            // key (made unless the latest covers everything already).
            return finish();
        });
    };
    button.disabled = true;
    try {
        if (lt.next === "checkpoint") {
            notice.replaceChildren(await finish());
            return;
        }
        await step(1);
    } catch (error) {
        notice.replaceChildren(problem(error.status === 423 ? t("keys.locked")
                                                            : t("error.server", { message: error.message })));
    } finally {
        button.disabled = false;
    }
}

/// A proof file someone brings back, renewed with this ledger's newest
/// attested checkpoint (spec v0.21): nothing in it changes.
const RENEW_REFUSALS = ["other_ledger", "not_attested", "not_a_proof", "nothing_new"];

export function renewScreen() {
    const input = el("input", { type: "file", id: "renew-file", accept: ".cbor,application/cbor" });
    const notice = el("div", { role: "status", "aria-live": "polite" });
    const button = el("button", { type: "submit", class: "primary", text: t("renew.button") });
    const form = el("form", { novalidate: true },
                    el("div", { class: "field" }, el("label", { for: "renew-file", text: t("renew.file") }), input),
                    notice, button, " ", backButton(t("nav.things")));
    form.addEventListener("submit", async (event) => {
        event.preventDefault();
        const file = input.files?.[0];
        if (!file) {
            notice.replaceChildren(problem(t("renew.no_file")));
            return;
        }
        button.disabled = true;
        status(t("status.working"));
        try {
            const upload = await uploadFile(file);
            const renewed = await api("POST", "long-term/renew", { upload });
            saveBytes(fromBase64url(renewed.file), renewed.name);
            notice.replaceChildren(
                el("p", { class: "notice", id: "renew-done", text: t("renew.done", {
                    name: renewed.name, size: renewed.tree_size, time: isoText(renewed.timestamp) }) }),
                el("p", { id: "renew-long-term", text: longTermWords(renewed.long_term) }),
                // Its range proofs (v0.22), kept by the renewal and checked.
                ...(renewed.range_proofs?.length
                    ? [el("p", { text: t("renew.range_proofs") }),
                       el("ul", { class: "ranges" }, renewed.range_proofs.map((p) => rangeLine(p)))]
                    : []),
                el("p", { class: "hint", text: t("renew.send") }));
        } catch (error) {
            const code = error.answer?.error?.code;
            notice.replaceChildren(problem(RENEW_REFUSALS.includes(code) ? t(`renew.${code}`)
                                                                         : t("error.server", { message: error.message })));
        } finally {
            button.disabled = false;
            status("");
        }
    });
    show(el("h1", { text: t("renew.title") }), el("p", { text: t("renew.intro") }), form);
}
