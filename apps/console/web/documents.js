// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Cirraya

// Register a document or a new version, including its script and sources.

import { ApiError, api } from "./api.js";
import { loadChecker } from "./checker.js";
import { el, field, problem, status } from "./elements.js";
import { uploadFile } from "./files.js";
import { kindForm } from "./kinds.js";
import { encodingOf, encodingText } from "./ranges.js";
import { registerLink } from "./record-text.js";
import { t } from "./session.js";
import { navigation, show } from "./shell.js";
import { approveScreen } from "./signing.js";

/// Registering a document: a kind, its fields, its files, then the tap.
export async function newDocumentScreen(supersedes = null) {
    const visit = navigation;
    const params = new URLSearchParams(location.hash.split("?")[1]);
    const caseId = !supersedes && params.get("case");
    const [listed, old, related] = await Promise.all([
        api("GET", "kinds"), supersedes ? api("GET", `records/${supersedes}`) : null,
        caseId && /^[0-9a-f]{64}$/.test(caseId) ? api("GET", `instances/${caseId}`) : null,
    ]);
    if (visit !== navigation) return;
    const selected = old?.type ?? params.get("kind");
    const reference = related?.instance?.reference;
    const back = caseId ? `#/instance/${caseId}` : "#/things";
    if (caseId) {
        // Resolve the label from the instance. A link never supplies a
        // value to write into a private field or opens an unrelated kind.
        listed.kinds = listed.kinds.filter((kind) =>
            kind.fields.some((field) => field.name === "case_ref" && !field.private));
        if (!reference || !listed.kinds.length || related.instance.final || related.instance.id !== caseId) {
            show(el("h1", { text: t("register.title") }), problem(t("case.cannotAdd")), registerLink());
            return;
        }
    }
    // A saved shortcut can outlive the kind. Do not silently open another form.
    if (!old && selected !== null && !listed.kinds.some((k) => k.type === selected)) {
        show(el("h1", { text: t("register.title") }),
             el("p", { class: "notice", text: t("register.kind_missing") }), registerLink());
        return;
    }
    if (listed.kinds.length === 0) {
        // Saving the first kind reloads this same screen with its form ready.
        show(el("h1", { text: t("register.title") }),
             el("p", { class: "hint", text: t("register.no_kinds") }),
             el("p", { text: t(listed.may_change ? "register.first_kind" : "register.ask_kind") }),
             listed.may_change ? kindForm() : null);
        return;
    }
    const chooser = el("select", { id: "register-kind" },
                       listed.kinds.map((k) => el("option", { value: k.type, text: k.name })));
    if (listed.kinds.some((k) => k.type === selected)) chooser.value = selected;
    const area = el("div");
    const notice = el("div");
    const inputs = new Map();
    let fileInput;
    const render = () => {
        const kind = listed.kinds.find((k) => k.type === chooser.value);
        inputs.clear();
        const parts = kind.fields.map((f, i) => {
            const id = `register-field-${i}`;
            let input;
            if (f.type === "yes-no") {
                input = el("select", { id }, el("option", { value: "", text: "" }),
                           el("option", { value: "yes", text: t("value.yes") }),
                           el("option", { value: "no", text: t("value.no") }));
            } else {
                input = el("input", { id, type: f.type === "date" ? "date" : "text",
                                      inputmode: f.type === "number" ? "decimal" : null,
                                      required: f.required, maxlength: 4096 });
            }
            if (reference && f.name === "case_ref" && !f.private) {
                input.value = reference;
                input.readOnly = true;
            }
            inputs.set(f.name, input);
            return el("div", { class: "field" },
                      el("label", { for: id, text: (f.label || f.name) +
                                                   (f.required ? t("register.required_mark") : "") }),
                      input,
                      el("span", { class: "hint", text: t(f.private ? "register.private_hint"
                                                                    : "register.public_hint") }),
                      // Provable later without being shown (v0.22).
                      f.provable ? el("span", { class: "hint", text: t("register.provable_hint", {
                          encoding: encodingText(encodingOf(f.provable)) }) }) : null);
        });
        if (kind.files !== "none") {
            fileInput = el("input", { id: "register-files", type: "file", multiple: true,
                                      required: kind.files === "required" });
            parts.push(el("div", { class: "field" },
                          el("label", { for: "register-files", text: t("register.files") }),
                          fileInput,
                          el("span", { class: "hint", text: t(kind.keep_files ? "register.files_kept"
                                                                              : "register.files_not_kept") })));
        } else {
            fileInput = null;
        }
        area.replaceChildren(...parts);
    };
    chooser.addEventListener("change", render);
    render();
    const madeFrom = await madeFromPart();
    const prepare = el("button", { type: "submit", class: "primary", text: t("act.prepare") });
    const form = el("form", { novalidate: true, class: "registration" },
                    old ? el("p", { class: "notice", text: t("register.replaces_hint", {
                        name: old.kind ?? old.type, id: old.id }) }) : null,
                    el("div", { class: "field" },
                       el("label", { for: "register-kind", text: t("register.kind") }), chooser),
                    area, madeFrom.part, notice,
                    el("div", { class: "actions" }, prepare,
                       el("a", { href: back, class: "secondary", text: t("approve.cancel") })));
    form.addEventListener("submit", async (event) => {
        event.preventDefault();
        prepare.disabled = true;
        status(t("status.working"));
        try {
            const fields = {};
            for (const [name, input] of inputs) {
                if (input.value.trim()) {
                    fields[name] = input.value.trim();
                }
            }
            // Each file uploaded, and kept here too: the page checks its
            // commitment before the tap.
            const files = new Map();
            const uploads = [];
            for (const file of fileInput?.files ?? []) {
                if (file.size > 16 * 1024 * 1024) {
                    throw new ApiError(413, t("register.too_large", { name: file.name }));
                }
                const id = await uploadFile(file);
                uploads.push(id);
                files.set(id, new Uint8Array(await file.arrayBuffer()));
            }
            // Where it came from: the sources' proofs uploaded, checked and
            // kept by the console with the record.
            const { sources, proofs, script } = madeFrom.read();
            const sourceProofs = [];
            for (const proof of proofs) {
                sourceProofs.push(await uploadFile(proof));
            }
            const prepared = await api("POST", "prepare", {
                action: "record.register", kind: chooser.value, fields, files: uploads,
                supersedes: old ? old.id : null, sources, source_proofs: sourceProofs, script,
            });
            if (visit !== navigation || !form.isConnected) return;
            if (reference && prepared.summary?.metadata?.case_ref !== reference) {
                notice.replaceChildren(problem(t("approve.mismatch")));
                return;
            }
            await approveScreen(prepared, files, reference ?
                async () => el("a", { class: "button", href: back, text: t("case.return", { reference }) }) : null);
        } catch (error) {
            notice.replaceChildren(problem(error.status === 423 ? t("keys.locked")
                                                                : t("error.server", { message: error.message })));
        } finally {
            prepare.disabled = false;
            status("");
        }
    });
    if (visit !== navigation) return;
    show(el("h1", { text: t(old ? "register.new_version_title" : "register.title") }),
         reference ? el("p", { class: "notice", text: t("case.addHint", { reference }) }) : null, form);
}

/// What a new document was made from (v0.18), all optional: records of
/// this ledger, chosen from its live ones; another ledger's, by its id and
/// the record's, with its proof (that ledger's evidence of it) if there is
/// one, which the console checks and keeps with the record; and the
/// approved script that made it.
async function madeFromPart() {
    const made = await api("GET", "sources").catch(() => ({ records: [], scripts: [] }));
    const chosen = [];
    const list = el("ul", { "aria-live": "polite" });
    const render = () => {
        list.replaceChildren(...chosen.map((c, i) => {
            const remove = el("button", { type: "button", text: t("register.source_remove"),
                                          "aria-label": t("register.source_remove_label", { name: c.label }) });
            remove.addEventListener("click", () => {
                chosen.splice(i, 1);
                render();
            });
            return el("li", {}, `${c.label} `, remove);
        }));
    };
    const sourceNotice = el("div", { role: "status" });
    const local = el("select", { id: "register-source" }, el("option", { value: "", text: "" }),
                     made.records.map((r) => el("option", {
                         value: r.id, text: t("register.source_option", {
                             name: r.kind ?? r.type, id: r.id.slice(0, 12), index: r.index }) })));
    const addLocal = el("button", { type: "button", text: t("register.source_add") });
    addLocal.addEventListener("click", () => {
        const r = made.records.find((x) => x.id === local.value);
        if (r && !chosen.some((c) => c.record === r.id)) {
            chosen.push({ ledger: null, record: r.id, proof: null,
                          label: t("approve.source_local", { name: r.kind ?? r.type, id: r.id.slice(0, 12) }) });
            render();
        }
    });
    const [ledgerField, ledgerInput] = field("register-source-ledger", t("register.source_ledger"),
                                             t("register.source_ids_hint"), { maxlength: 64, spellcheck: "false" });
    const [recordField, recordInput] = field("register-source-record", t("register.source_record"),
                                             t("register.source_ids_hint"), { maxlength: 64, spellcheck: "false" });
    const proofInput = el("input", { id: "register-source-proof", type: "file", accept: ".cbor,application/cbor" });
    const addOther = el("button", { type: "button", text: t("register.source_add_other") });
    addOther.addEventListener("click", async () => {
        sourceNotice.replaceChildren();
        let ledger = ledgerInput.value.trim().toLowerCase();
        let record = recordInput.value.trim().toLowerCase();
        const proof = proofInput.files[0] ?? null;
        let label = null;
        if (proof) {
            // What the proof is of, checked in this browser where it can be.
            const check = await loadChecker();
            const report = check ? check.verify(new Uint8Array(await proof.arrayBuffer()), new Map(), "") : null;
            if (report?.record?.id && report?.ledger?.id && !report.error) {
                ledger ||= report.ledger.id;
                record ||= report.record.id;
                label = t("register.source_other_named", { type: report.record.type,
                                                           ledger: report.ledger.organization,
                                                           id: report.record.id.slice(0, 12) });
            }
        }
        if (!/^[0-9a-f]{64}$/.test(ledger) || !/^[0-9a-f]{64}$/.test(record)) {
            sourceNotice.replaceChildren(problem(t("register.source_ids")));
            return;
        }
        if (chosen.some((c) => c.record === record && c.ledger === ledger)) {
            return;
        }
        chosen.push({ ledger, record, proof,
                      label: (label ?? t("approve.source_other", { id: record.slice(0, 12), ledger: ledger.slice(0, 12) })) +
                          (proof ? t("register.source_with_proof") : "") });
        ledgerInput.value = "";
        recordInput.value = "";
        proofInput.value = "";
        render();
    });
    const script = el("select", { id: "register-script" },
                      el("option", { value: "", text: t("register.script_none") }),
                      made.scripts.map((s) => el("option", { value: s.id, text: `${s.name} ${s.version}` })));
    const part = el("details", { class: "sources" }, el("summary", { text: t("register.made_from") }),
                    el("p", { class: "hint", text: t("register.made_from_hint") }), list,
                    made.records.length
                        ? el("div", { class: "field" },
                             el("label", { for: "register-source", text: t("register.source_local") }),
                             local, " ", addLocal)
                        : null,
                    el("details", {}, el("summary", { text: t("register.source_other") }),
                       ledgerField, recordField,
                       el("div", { class: "field" },
                          el("label", { for: "register-source-proof", text: t("register.source_proof") }),
                          proofInput,
                          el("span", { class: "hint", text: t("register.source_proof_hint") })),
                       addOther),
                    sourceNotice,
                    el("div", { class: "field" },
                       el("label", { for: "register-script", text: t("register.script") }), script,
                       el("span", { class: "hint", text: t("register.script_hint") })));
    return {
        part,
        read: () => ({
            sources: chosen.map((c) => (c.ledger ? { ledger: c.ledger, record: c.record } : { record: c.record })),
            proofs: chosen.filter((c) => c.proof).map((c) => c.proof),
            script: script.value || null,
        }),
    };
}
