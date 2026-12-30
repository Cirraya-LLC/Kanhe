// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Cirraya

// Certificate issuance, batch review and portable credentials.

import { ApiError, api, fromBase64url, toBase64url } from "./api.js";
import { el, flash, problem, table } from "./elements.js";
import { fetchBlob, saveText } from "./files.js";
import { SESSION, state, stored, t } from "./session.js";
import { navigation, route, show, showSections } from "./shell.js";
import { passkeyProblem } from "./sign-in.js";
import { TAKEN, approveScreen } from "./signing.js";

/// Certificates: the kinds that print fields, the certificates published
/// (each with its QR code, its page to print, and Withdraw), and a table
/// issued by the console's machine once a passkey approves the batch.
export async function certificatesScreen() {
    const visit = navigation;
    const listed = await api("GET", "certificates");
    const notice = el("div", { role: "status" });
    const parts = [flash(), el("h1", { text: t("certificates.title") }),
                   el("p", { class: "hint", text: t("certificates.intro") })];
    if (!listed.reachable) {
        parts.push(el("p", { class: "notice", text: t("certificates.unreachable", { address: listed.address || "-" }) }));
    }
    if (listed.kinds.length === 0) {
        parts.push(el("p", { text: t("certificates.no_kinds") }),
                   el("p", {}, el("a", { href: "#/kinds", text: t("certificates.to_kinds") })));
        if (visit !== navigation) return;
        show(...parts);
        return;
    }
    parts.push(...table(t("certificates.kinds"), [
        ["column.name", (k) => k.name],
        ["certificates.printed", (k) => k.printed.join(", ")],
        ["certificates.by_console", (k) => (k.granted ? t("certificates.allowed_yes")
            : listed.may_grant ? allowButton(k, notice) : t("certificates.allowed_not_yet"))],
    ], listed.kinds));
    parts.push(credentialsSection(listed, notice));
    parts.push(...table(t("certificates.list"), [
        ["certificates.printed", (c) => c.fields.map((f) => f.value).join(" · ")],
        ["certificates.kind", (c) => c.kind],
        ["certificates.issued", (c) => c.issued],
        ["certificates.status", (c) => t(`certificates.status.${c.status}`)],
        ["column.actions", (c) => certificateActions(c, listed, notice)],
    ], listed.certificates));
    parts.push(notice);
    if (listed.may_issue) {
        parts.push(issueForm(listed));
    }
    if (visit !== navigation) return;
    showSections(...parts);
}

/// Certificates as W3C credentials, for digital wallets: on once an owner
/// gives the console a credential key (two taps: the device, then what it
/// may do), each certificate then downloads as one.
function credentialsSection(listed, notice) {
    const c = listed.credentials || { state: "off" };
    const section = el("section", {}, el("h2", { text: t("credentials.title") }));
    if (c.state === "on") {
        section.append(el("p", { class: "hint", text: t("credentials.on_intro", { issuer: c.issuer ?? "-" }) }));
        if (c.problem) {
            section.append(el("p", { class: "notice", text: t("credentials.no_issuer", { problem: c.problem }) }));
        }
        return section;
    }
    section.append(el("p", { class: "hint", text: t("credentials.off_intro") }));
    if (!listed.may_grant) {
        section.append(el("p", { text: t("credentials.owner_turns_on") }));
        return section;
    }
    const button = el("button", { type: "button", text: t(c.state === "registered" ? "credentials.finish" : "credentials.turn_on") });
    button.addEventListener("click", () => turnCredentialsOn(notice));
    section.append(button);
    return section;
}

/// Each tap approves what is still missing, until the server says they are on.
async function turnCredentialsOn(notice) {
    let prepared;
    try {
        prepared = await api("POST", "prepare", { action: "machine.credentials" });
    } catch (error) {
        if (error.status === 409) {
            state.flash = t("credentials.turned_on");
            route();
            return;
        }
        notice.replaceChildren(problem(t("error.server", { message: error.message })));
        return;
    }
    await approveScreen(prepared, new Map(), async () => {
        await turnCredentialsOn(notice);
        return TAKEN;
    });
}

/// A certificate as a W3C credential (a compact JWS), saved as TOKEN.jwt.
async function downloadCredential(c, notice) {
    const headers = {};
    const token = stored(sessionStorage, SESSION);
    if (token) {
        headers.Authorization = `Bearer ${token}`;
    }
    try {
        const response = await fetch(`api/certificates/${c.token}/credential`,
                                     { method: "POST", headers, credentials: "omit", cache: "no-store" });
        if (!response.ok) {
            const answer = await response.json().catch(() => ({}));
            throw new ApiError(response.status, answer?.error?.message ?? String(response.status));
        }
        saveText(await response.text(), `${c.token}.jwt`, "application/vc+jwt");
    } catch (error) {
        notice.replaceChildren(problem(t("error.server", { message: error.message })));
    }
}

/// The organization lets the console's machine issue certificates of a
/// kind: one tap of an owner's passkey.
function allowButton(kind, notice) {
    const button = el("button", { type: "button", text: t("certificates.allow"),
                                  "aria-label": t("certificates.allow_label", { name: kind.name }) });
    button.addEventListener("click", async () => {
        try {
            const prepared = await api("POST", "prepare", { action: "machine.certify", type: kind.type });
            await approveScreen(prepared, new Map(), async () => {
                state.flash = t("certificates.allowed", { name: kind.name });
                // The approval was shown at this address: show the screen again.
                route();
                return TAKEN;
            });
        } catch (error) {
            notice.replaceChildren(problem(t("error.server", { message: error.message })));
        }
    });
    return button;
}

/// A certificate's QR code and link, its page to print, and Withdraw.
function certificateActions(c, listed, notice) {
    const what = c.fields.map((f) => f.value).join(" ") || c.kind;
    const area = el("div");
    const language = encodeURIComponent(state.language);
    const qr = el("button", { type: "button", text: t("certificates.qr"),
                              "aria-label": t("certificates.qr_label", { what }) });
    qr.addEventListener("click", async () => {
        const box = el("input", { type: "text", readonly: true, class: "id",
                                  "aria-label": t("certificates.link_label", { what }) });
        box.value = c.verify_url;
        const shown = [box];
        try {
            const blob = await fetchBlob(`certificates/${c.token}/qr?language=${language}`);
            shown.push(el("img", { class: "qr", src: URL.createObjectURL(blob), alt: t("certificates.qr_alt", { what }) }));
        } catch (error) {
            shown.push(problem(t("error.server", { message: error.message })));
        }
        area.replaceChildren(...shown);
    });
    const page = el("button", { type: "button", text: t("certificates.page"),
                                "aria-label": t("certificates.page_label", { what }) });
    page.addEventListener("click", async () => {
        try {
            const blob = await fetchBlob(`certificates/${c.token}/page?language=${language}`);
            saveText(await blob.text(), `${c.token}.html`, "text/html");
        } catch (error) {
            notice.replaceChildren(problem(t("error.server", { message: error.message })));
        }
    });
    const buttons = [qr, " ", c.status === "valid" ? page : null];
    if (listed.may_issue && listed.credentials?.state === "on" && c.status === "valid") {
        const credential = el("button", { type: "button", text: t("certificates.credential"),
                                          "aria-label": t("certificates.credential_label", { what }) });
        credential.addEventListener("click", () => downloadCredential(c, notice));
        buttons.push(" ", credential);
    }
    if (listed.may_issue) {
        const withdraw = el("button", { type: "button", text: t("certificates.withdraw"),
                                        "aria-label": t("certificates.withdraw_label", { what }) });
        withdraw.addEventListener("click", async () => {
            try {
                await api("DELETE", `certificates/${c.token}`);
                state.flash = t("certificates.withdrawn", { what });
                route();
            } catch (error) {
                notice.replaceChildren(problem(t("error.server", { message: error.message })));
            }
        });
        buttons.push(" ", withdraw);
    }
    return el("div", {}, el("div", {}, buttons), area);
}

/// A table (CSV) checked, then issued: the passkey approves the batch, the
/// console's machine signs each certificate, and the page follows it.
function issueForm(listed) {
    const allowed = listed.kinds.filter((k) => k.granted);
    const section = el("section", {}, el("h2", { text: t("certificates.issue_title") }),
                       el("p", { class: "hint", text: t("certificates.issue_intro") }));
    if (allowed.length === 0) {
        section.append(el("p", { text: t("certificates.none_allowed") }));
        return section;
    }
    const kind = el("select", { id: "certificate-kind" },
                    allowed.map((k) => el("option", { value: k.type, text: k.name })));
    const file = el("input", { type: "file", id: "certificate-table", accept: ".csv,text/csv" });
    const result = el("div", { role: "status" });
    const check = el("button", { type: "submit", text: t("certificates.check") });
    const form = el("form", { novalidate: true },
                    el("div", { class: "field" }, el("label", { for: "certificate-kind", text: t("certificates.kind") }), kind),
                    el("div", { class: "field" }, el("label", { for: "certificate-table", text: t("certificates.table") }), file),
                    check, result);
    form.addEventListener("submit", async (event) => {
        event.preventDefault();
        result.replaceChildren();
        if (!file.files.length) {
            result.append(problem(t("certificates.choose_table")));
            return;
        }
        const table = await file.files[0].text();
        try {
            const checked = await api("POST", "certificates/check", { type: kind.value, table });
            result.append(el("p", { text: t("certificates.checked", checked) }));
            if (checked.to_issue === 0) {
                return;
            }
            const go = el("button", { type: "button", class: "primary",
                                      text: t("certificates.issue", { count: checked.to_issue }) });
            go.addEventListener("click", () => issueBatch(kind.value, table, go, result));
            result.append(go);
        } catch (error) {
            result.append(problem(t("error.server", { message: error.message })));
        }
    });
    section.append(form);
    return section;
}

async function issueBatch(type, table, button, result) {
    button.disabled = true;
    try {
        const batch = await api("POST", "certificates/batch", { type, table });
        const options = batch.public_key;
        const credential = await navigator.credentials.get({
            publicKey: {
                challenge: fromBase64url(options.challenge),
                rpId: options.rpId,
                allowCredentials: options.allowCredentials.map((c) => ({ type: c.type, id: fromBase64url(c.id) })),
                userVerification: options.userVerification,
                timeout: options.timeout,
            },
        });
        await api("POST", "certificates/start", {
            batch: batch.batch,
            credential_id: toBase64url(credential.rawId),
            authenticator_data: toBase64url(credential.response.authenticatorData),
            client_data_json: toBase64url(credential.response.clientDataJSON),
            signature: toBase64url(credential.response.signature),
        });
        const progress = el("p", { role: "status" });
        result.replaceChildren(progress);
        for (;;) {
            const now = await api("GET", `certificates/batch/${batch.batch}`);
            progress.textContent = t("certificates.issuing", { issued: now.issued, total: now.total - now.already });
            if (now.state === "done") {
                state.flash = t("certificates.done", { issued: now.issued });
                route();
                return;
            }
            if (now.state === "failed") {
                result.replaceChildren(problem(t("certificates.failed", { problem: now.problem ?? "" })));
                return;
            }
            await new Promise((resolve) => setTimeout(resolve, 500));
        }
    } catch (error) {
        result.append(problem(passkeyProblem(error)));
        button.disabled = false;
    }
}
