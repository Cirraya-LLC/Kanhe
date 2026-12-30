// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Cirraya

// Evidence remains a set of ordinary independently verifiable proofs.
// Never infer disclosure from a link, a field convention or a prior export.
export function caseEvidence(view, { api, el, t, current, proofBlob, saveBlob, problem, refresh }) {
    const { instance, case: detail } = view;
    const review = el("button", { type: "button", id: "case-review-files", text: t("case.reviewFiles") });
    const area = el("div", { class: "case-files" });
    const status = el("div", { role: "status" });
    const panel = el("section", { id: "case-evidence", "aria-labelledby": "case-proof-title" },
        el("h2", { id: "case-proof-title", text: t("case.evidence") }),
        el("p", { class: "hint", text: t("case.evidenceHint") }), review, area, status);
    const connected = () => current() && panel.isConnected;
    const stale = new Error(t("case.changed"));
    // Obtain the instance proof first so the latest call is covered even
    // when the user chooses an individual document before the case file.
    let instanceProof;
    const check = async () => {
        if (!connected()) throw stale;
        const live = await api("GET", `instances/${instance.id}`);
        if (!connected() || live.instance.head !== instance.head || live.case?.statement_count !== detail.statement_count) {
            throw stale;
        }
    };
    function failed(error) {
        if (!connected()) return;
        if (error === stale || error.status === 409) {
            area.replaceChildren();
            review.hidden = true;
            const again = el("button", { type: "button", text: t("work.refresh") });
            again.addEventListener("click", refresh);
            status.replaceChildren(problem(t(error === stale ? "case.changed" : "case.checkpoint")), again);
        } else if (error.name === "AbortError") {
            status.replaceChildren();
        } else {
            status.replaceChildren(problem(error.status === 423 ? t("keys.locked") :
                t("error.server", { message: error.message })));
        }
    }
    if (detail.more_records || !Number.isSafeInteger(detail.statement_count)) {
        review.hidden = true;
        status.append(problem(t("case.incomplete")));
        return panel;
    }

    function showFiles(files) {
        const all = el("button", { type: "button", id: "case-select-fields", text: t("case.includeAll") });
        const boxes = [];
        const controls = el("fieldset", {}, el("legend", { text: t("share.disclose") }));
        const bulk = typeof window.showDirectoryPicker === "function" ?
            el("button", { type: "button", text: t("case.folder") }) : null;
        const actions = el("div", { class: "toolbar" }, all, bulk);
        controls.append(actions);
        async function download(selected, folder) {
            controls.disabled = true;
            status.textContent = t("status.working");
            try {
                // The picker needs a user gesture, before any network round trip.
                const dir = folder ? await window.showDirectoryPicker({ mode: "readwrite" }) : null;
                if (dir) {
                    const { done: empty } = await dir.keys().next();
                    if (!empty) throw new Error(t("case.nonEmpty"));
                }
                await check();
                instanceProof ??= await proofBlob({ instance: instance.id, expected_statements: detail.statement_count });
                for (const file of selected) {
                    if (!connected()) return;
                    const blob = file.id ? await proofBlob({ record: file.id, expected_statements: detail.statement_count, files: false,
                        disclose: file.boxes.filter((b) => b.checked).map((b) => b.value) }) : instanceProof;
                    // A single export is tied to the tree shown at review time.
                    // Save the case proof last, so partial folders cannot signal completion.
                    if (!dir || !file.id) await check();
                    if (!connected()) return;
                    if (dir) {
                        const handle = await dir.getFileHandle(file.name, { create: true });
                        if ((await handle.getFile()).size) throw new Error(t("case.nonEmpty"));
                        const output = await handle.createWritable();
                        try {
                            await output.write(blob);
                            if (!connected()) throw stale;
                            await output.close();
                        } catch (error) {
                            await output.abort().catch(() => {});
                            throw error;
                        }
                    } else {
                        saveBlob(blob, file.name);
                    }
                }
                status.textContent = dir ? t("case.exported", { n: selected.length }) :
                    t("share.made", { name: selected[0].name });
            } catch (error) {
                failed(error);
            } finally {
                controls.disabled = false;
            }
        }

        files.push({ name: "case.cbor", label: `${instance.reference} · case.cbor`, fields: [] });
        for (const file of files) {
            const save = el("button", { type: "button", "data-case-file": file.name,
                text: t("case.download", { name: file.label }), title: file.name });
            save.addEventListener("click", () => download([file], false));
            file.boxes = file.fields.map((value) => el("input", { type: "checkbox", value }));
            boxes.push(...file.boxes);
            const row = el("div", { class: "case-file", role: "group", "aria-label": file.label }, save,
                el("div", { class: "case-checks" },
                    file.boxes.map((b) => el("label", { class: "check" }, b, " ", b.value)),
                    file.warning ? el("small", { class: "bad", text: file.warning }) :
                        file.id && !file.fields.length ? el("small", { text: t("share.nothing_private") }) : null));
            controls.append(row);
        }
        all.hidden = !boxes.length;
        const toggle = () => {
            all.textContent = t(boxes.every((b) => b.checked) ? "case.clearAll" : "case.includeAll");
        };
        all.addEventListener("click", () => {
            const include = !boxes.every((b) => b.checked);
            for (const b of boxes) b.checked = include;
            toggle();
        });
        controls.addEventListener("change", toggle);
        bulk?.addEventListener("click", () => download(files, true));
        area.replaceChildren(controls);
        review.hidden = true;
        status.textContent = t("case.samePoint", { n: detail.statement_count });
        controls.querySelector("button:not([hidden])")?.focus();
    }

    review.addEventListener("click", async () => {
        review.disabled = true;
        status.textContent = t("status.working");
        try {
            const files = [];
            for (const record of detail.records) {
                if (!connected()) return;
                if (!/^[a-f0-9]{64}$/.test(record.id)) throw stale;
                const doc = await api("GET", `records/${record.id}`);
                if (doc.id !== record.id) throw stale;
                // Keep questionable links visible in the history. Never
                // include their private data via a bulk selection.
                const foreign = doc.metadata?.case_ref !== instance.reference;
                const warning = foreign ? t("case.foreign") : record.revoked || doc.revoked ? t("case.revoked") :
                    record.superseded || doc.superseded_by ? t("case.replaced") :
                        doc.private?.locked ? t("keys.locked") : "";
                const readable = !warning && doc.private?.allowed && Array.isArray(doc.private.fields);
                files.push({ id: doc.id, name: `record-${doc.id}.cbor`,
                    label: [doc.metadata?.reference, record.type, `#${record.index}`].filter(Boolean).join(" · "), warning,
                    fields: readable ? doc.private.fields.map((f) => f.name) : [] });
            }
            await check();
            showFiles(files);
        } catch (error) {
            failed(error);
        } finally {
            review.disabled = false;
        }
    });
    return panel;
}
