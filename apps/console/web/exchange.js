// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Cirraya

// Open exchange files and review proposals and consents.

import { api } from "./api.js";
import { el, problem, status, timeText, yesNo } from "./elements.js";
import { saveDownload, uploadFile } from "./files.js";
import { state, t } from "./session.js";
import { show } from "./shell.js";
import { approveScreen } from "./signing.js";

/// A code to send to one party: shown once, to copy.
export function codeView(code, label, fingerprint) {
    const box = el("textarea", { readonly: true, rows: 3, class: "id", "aria-label": label });
    box.value = code;
    return el("div", { class: "kind" }, el("p", { text: label }), box,
              el("p", { class: "hint", text: t("parties.code_secret", { fingerprint }) }));
}

/// Proposals and consents that came as files: read here, verified, then
/// consented to or recorded with a tap. `opened` names one opened on this
/// computer (console open FILE, as a double-click runs it), read at once.
export function exchangeScreen(opened) {
    const input = el("input", { id: "exchange-file", type: "file", accept: ".kanhe,application/cbor" });
    const result = el("section", { "aria-live": "polite" });
    const read = async (from) => {
        status(t("status.working"));
        try {
            const body = { ...(await from()), language: state.language };
            const shown = await api("POST", "exchange/read", body);
            result.replaceChildren(...(shown.kind === "proposal" ? proposalView(shown, shown.upload)
                                                                  : consentView(shown, shown.upload)));
        } catch (error) {
            result.replaceChildren(problem(t("exchange.unreadable", { message: error.message })));
        } finally {
            status("");
        }
    };
    input.addEventListener("change", async () => {
        const file = input.files[0];
        if (file) {
            await read(async () => ({ upload: await uploadFile(file) }));
        }
    });
    show(el("h1", { text: t("exchange.title") }), el("p", { class: "hint", text: t("exchange.intro") }),
         el("div", { class: "field" }, el("label", { for: "exchange-file", text: t("exchange.file") }),
            input),
         result);
    if (opened) {
        // Taken once: a reload shows the plain screen.
        history.replaceState(null, "", `${location.pathname}#/exchange`);
        read(async () => ({ opened }));
    }
}

const ledgerText = (id, name) => (name ? `${name} (${id.slice(0, 12)}...)` : `${id.slice(0, 12)}...`);

export function proposalView(read, upload) {
    const facts = el("dl", { class: "facts" });
    const fact = (key, value, attributes = {}) => {
        facts.append(el("dt", { text: t(key) }), el("dd", { text: String(value), ...attributes }));
    };
    fact("exchange.from", ledgerText(read.home, read.home_name || read.home_organization));
    fact("column.contract", read.contract ?? t("value.none"));
    fact("column.state", read.state?.state || read.status || t("value.none"));
    fact("column.id", read.instance, { class: "id" });
    fact("approve.function", read.call?.label ?? read.function);
    fact("approve.arguments", read.arguments, { class: "id" });
    if (read.note) {
        fact("exchange.note", read.note);
    }
    const parts = [el("h2", { text: t("exchange.proposal_title", { name: read.home_organization }) }),
                   el("p", { class: "notice", role: "status", text: t("exchange.verified") }), facts];
    if (read.state?.fields?.length) {
        parts.push(el("h3", { text: t("thing.fields_title") }),
                   el("dl", { class: "facts" }, read.state.fields.map((f) => [
                       el("dt", { text: f.field }), el("dd", { text: f.value })]).flat()));
    }
    if (read.call?.clauses?.length) {
        parts.push(el("h3", { text: t("thing.what_it_does") }),
                   el("ul", {}, read.call.clauses.map((c) => el("li", { text: c }))));
    }
    if (!read.asks_us) {
        parts.push(el("p", { class: "hint", text: t("exchange.not_asked") }));
        return parts;
    }
    const notice = el("div");
    const consent = el("button", { type: "button", class: "primary", text: t("exchange.consent") });
    consent.disabled = state.who.role === "viewer";
    consent.addEventListener("click", async () => {
        try {
            const prepared = await api("POST", "prepare", { action: "contract.consent", upload });
            await approveScreen(prepared, new Map(), async (done) => {
                // Online, the consent goes to the home's registrar; from a
                // file, a consent file is saved to send back.
                if (read.online) {
                    const sent = await api("POST", "exchange/send", { record: done.statement_id, upload });
                    const recorded = sent.home?.status !== "waiting";
                    return el("p", { class: "notice", text: t(recorded ? "parties.sent_recorded"
                                                                       : "parties.sent_waiting",
                                                              { name: read.home_organization }) });
                }
                const name = await saveDownload("exchange/consent", {
                    method: "POST", headers: { "Content-Type": "application/json" },
                    body: JSON.stringify({ record: done.statement_id, upload }),
                }, "consent.kanhe");
                return el("p", { class: "notice", text: t("exchange.consent_made", { name }) });
            });
        } catch (error) {
            notice.replaceChildren(problem(error.status === 423 ? t("keys.locked")
                                                                : t("error.server", { message: error.message })));
        }
    });
    parts.push(el("p", { text: t("exchange.consent_intro") }), notice, consent);
    return parts;
}

function consentView(read, upload) {
    const facts = el("dl", { class: "facts" });
    const fact = (key, value, attributes = {}) => {
        facts.append(el("dt", { text: t(key) }), el("dd", { text: String(value), ...attributes }));
    };
    fact("exchange.from", ledgerText(read.from, read.from_name || read.from_organization));
    fact("approve.function", read.function);
    fact("approve.arguments", read.arguments, { class: "id" });
    fact("column.id", read.instance, { class: "id" });
    fact("exchange.until", timeText(read.until));
    fact("exchange.in_person", yesNo(read.in_person));
    const parts = [el("h2", { text: t("exchange.consent_title", { name: read.from_organization }) }),
                   el("p", { class: "notice", role: "status", text: t("exchange.consent_verified") }),
                   facts];
    if (!read.for_us) {
        parts.push(problem(t("exchange.not_ours")));
        return parts;
    }
    if (!read.current || read.lapsed) {
        parts.push(problem(t(read.lapsed ? "exchange.lapsed" : "exchange.moved_on")));
        return parts;
    }
    const notice = el("div");
    const record = el("button", { type: "button", class: "primary", text: t("exchange.record") });
    record.disabled = state.who.role === "viewer";
    record.addEventListener("click", async () => {
        try {
            await approveScreen(await api("POST", "prepare", {
                action: "contract.call", consents: [upload], language: state.language,
            }));
        } catch (error) {
            notice.replaceChildren(problem(error.answer?.dry_run?.reason
                ? t("thing.refused", { reason: error.answer.dry_run.reason })
                : t("error.server", { message: error.message })));
        }
    });
    parts.push(el("p", { text: t("exchange.record_intro") }), notice, record);
    return parts;
}
