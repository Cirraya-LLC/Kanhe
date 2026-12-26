// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Cirraya

// A reference is a human label on a signed creation. Never join records,
// approvals or answers by that label. Links and calls use the full IDs.
import { caseEvidence } from "./case-evidence.js";

const words = (name) => name.replaceAll("_", " ");
const key = /^[a-f0-9]{64}$/;

// Only the contract's own refusal establishes a lapsed round. A browser
// clock cannot decide whether the previous approvals still count.
export const lapsed = (p) => p.code === `bo:lapsed ${p.function}`;

// Use the same ordering in the queue and on the live instance. A pending
// proposal or request takes precedence over a template's suggested action.
function currentStep(row, { t, nameOf }) {
    const people = row.people ?? [];
    const owner = people.map(nameOf).join(t("approvals.separator")) ||
        (row.next_role ? words(row.next_role) : t("work.organization"));
    const step = row.next_action ? words(row.next_action) : "";
    if (row.final) return { kind: "closed", label: t("case.closed"), owner: t("value.none") };
    if (row.pending > 0) return { kind: "approval", label: t("case.approve"), owner: t("work.approvers") };
    if (row.open_requests > 0) return { kind: "request", label: t("work.awaitReply"), owner: t("work.executor") };
    return { kind: "action", label: step || t("work.instance"), owner, mine: people.some((p) => p.reader) };
}

export function caseWork(data, context) {
    const { t, who } = context;
    if (!Array.isArray(data.instances)) throw new Error("Missing case index");
    const items = [];
    let warning = data.scan === "lagging" ? t("case.behind") :
        data.complete !== true || data.next ? t("case.partial") : "";
    for (const row of data.instances) {
        if (!row.reference?.trim() || row.final || !key.test(row.id)) {
            warning ||= t("work.invalid");
            continue;
        }
        const step = currentStep(row, context);
        const stage = row.status ? words(row.status) : t("case.current");
        const amount = row.remaining > 0 ? t("case.outstanding", { n: row.remaining }) : "";
        items.push({
            id: row.id, title: row.reference, stage, from: row.contract_name,
            owner: step.owner, note: [step.label, amount].filter(Boolean).join("\n"),
            group: step.mine && who.role !== "viewer" ? "mine" : step.kind === "request" ? "waiting" : "team",
            href: `#/instance/${row.id}`, action: t("case.open"),
        });
    }
    return { items, warning };
}

function optionLabel(record) {
    const label = record.metadata?.reference ?? record.reference;
    return [label, record.type, `#${record.registered_index ?? record.index}`].filter(Boolean).join(" · ");
}

// Share one paged read between the forms on this visit. Only the public
// index is used for suggestions. Never preselect a person or a document.
export function caseChoices({ api, t, el, current }, reference = "") {
    const selectors = [];
    let search, people, kinds, timer, serial = 0;
    let records = [], more, busy = false, failed = false;
    const feedback = el("div", { class: "case-choices", role: "status" });
    const next = el("button", { type: "button", text: t("case.more") });
    const filter = el("input", { type: "search", autocomplete: "off", maxlength: 200,
        placeholder: t("case.filter"), "aria-label": t("case.filter") });
    const tools = el("div", { class: "case-finder", hidden: true }, filter, next, feedback);
    const repaint = () => {
        for (const { select, hint, kind } of selectors) {
            const saved = select.value;
            const selected = select.selectedOptions[0];
            const choices = records.filter((r) => (!reference || r.metadata?.case_ref === reference) &&
                (!kinds?.has(kind) || kinds.get(kind).includes(r.type)));
            const options = choices.map((r) => el("option", { value: r.id, text: optionLabel(r) }));
            // A text search may hide an earlier selection in a different field.
            // A changed case number explicitly clears every selection.
            if (selected && saved && !options.some((o) => o.value === saved)) options.unshift(selected);
            select.replaceChildren(el("option", { value: "", text: t("case.pickRecord") }), ...options);
            select.value = saved;
            hint.textContent = failed ? t("case.readFailed") : !busy && !choices.length ? t("case.none") : "";
        }
        feedback.textContent = busy ? t("status.working") : failed ? t("case.readFailed") : more ? t("case.limited") : "";
        next.hidden = !more && !failed;
        next.disabled = busy;
        next.textContent = t(failed ? "work.retry" : "case.more");
    };
    const load = async (append = false) => {
        if (!selectors.length || !current()) return;
        const turn = ++serial;
        busy = true;
        failed = false;
        if (!append) {
            more = null;
            records = [];
        }
        repaint();
        const params = new URLSearchParams({ current: "1", revoked: "no", limit: "100" });
        if (reference) params.set("meta.case_ref", reference);
        if (filter.value.trim()) params.set("q", filter.value.trim());
        if (append && more) params.set("cursor", more);
        try {
            const page = await api("GET", `search/records?${params}`);
            if (!current() || turn !== serial) return;
            const unique = new Map(records.map((r) => [r.id, r]));
            for (const r of page.records) {
                if (key.test(r.id) && !r.revoked && !r.superseded_by) unique.set(r.id, r);
            }
            records = [...unique.values()];
            more = page.next;
        } catch {
            if (!current() || turn !== serial) return;
            failed = true;
        }
        busy = false;
        repaint();
    };
    const schedule = () => {
        ++serial;
        clearTimeout(timer);
        timer = setTimeout(() => load(), 240);
    };
    filter.addEventListener("input", schedule);
    filter.addEventListener("keydown", (event) => {
        if (event.key === "Enter") {
            event.preventDefault();
            clearTimeout(timer);
            load();
        }
    });
    next.addEventListener("click", () => load(!!more));

    const bind = (input, control, field, read) => {
        const record = input.type === "text" && input.name.endsWith("_record") && !input.optional;
        const many = input.type.startsWith("list ") && input.type.split(" ").includes("person");
        if (!record && !many && input.type !== "person") return read;
        const hint = el("small");
        const select = el("select", { id: control.id, class: record ? "case-record" : "case-person",
            "aria-describedby": control.getAttribute("aria-describedby"), multiple: many, size: many ? 5 : null });
        control.id += "-manual";
        control.hidden = true;
        const label = field.querySelector("label");
        const manual = el("button", { type: "button", class: "case-toggle", text: t("case.enterId") });
        manual.addEventListener("click", () => {
            control.hidden = !control.hidden;
            select.hidden = !control.hidden;
            const active = control.hidden ? select : control;
            label.htmlFor = active.id;
            manual.textContent = t(control.hidden ? "case.enterId" : "case.choose");
            active.focus();
        });
        field.insertBefore(select, control);
        field.append(el("div", { class: "case-options" }, hint, manual));
        if (record) {
            selectors.push({ select, control, hint, kind: input.name.slice(0, -"_record".length) });
            tools.hidden = false;
            select.append(el("option", { value: "", text: t("case.pickRecord") }));
            // Match a required X_record to public case forms named *.X/version.
            // Other templates can still supply an identifier directly.
            search ??= api("GET", "kinds").then((result) => {
                kinds = new Map();
                for (const kind of result.kinds) {
                    if (!kind.fields.some((f) => f.name === "case_ref" && !f.private)) continue;
                    const name = kind.type.split("/")[0].split(".").at(-1);
                    if (!kinds.has(name)) kinds.set(name, []);
                    kinds.get(name).push(kind.type);
                }
            }).catch(() => {}).then(() => load());
        } else {
            if (!many) select.append(el("option", { value: "", text: t("case.pickPerson") }));
            people ??= api("GET", "people");
            people.then((listing) => {
                if (!current()) return;
                const actors = listing.actors.filter((p) => p.kind === 1 && !p.revoked && key.test(p.id));
                for (const person of actors.sort((a, b) => a.name.localeCompare(b.name))) {
                    select.append(el("option", { value: person.id, text: `${person.name} · ${person.id.slice(0, 10)}` }));
                }
                hint.textContent = t(!actors.length ? "case.noPeople" : many ? "case.pickMany" : "case.personId");
            }).catch(() => { if (current()) hint.textContent = t("case.readFailed"); });
        }
        return () => {
            if (!control.hidden) return control.value.trim() ? read() : undefined;
            const picked = [...select.selectedOptions].map((o) => o.value).filter(Boolean);
            if (!picked.length) return undefined;
            return many ? picked : picked[0];
        };
    };
    const change = (value) => {
        if (reference === value) return;
        reference = value;
        for (const { select, control } of selectors) {
            select.value = "";
            control.value = "";
        }
        filter.value = "";
        failed = false;
        records = [];
        more = null;
        busy = true;
        repaint();
        schedule();
    };
    return { bind, tools, change };
}

// A summary of the signed instance. Suggested steps, names and reference
// numbers are navigation aids. The prepared call still needs a signature.
export function caseView(view, context) {
    const { el, t, timeText, focusSection, workTarget, refresh } = context;
    const { instance, case: detail } = view;
    const row = { ...instance, ...detail, open_requests: view.requests.length };
    const expired = (view.proposals ?? []).filter(lapsed);
    row.pending = Math.max(0, row.pending - expired.length);
    const step = currentStep(row, context);
    const confirmed = view.history.some((event) => event.answer?.status === 1);
    const receipt = confirmed && detail.receipt_id ? detail.receipt_id : "";
    const task = step.kind === "action" ? detail.next_action : null;
    const canAct = view.may_act && !instance.final && (!row.next_role || step.mine);
    const form = task && view.calls?.find((c) => c.kind === "action" && c.function === task);
    const assigned = form && canAct && form.delegated;
    const proposal = step.kind === "approval" && view.may_act && view.proposals?.some((p) => p.may_approve);
    const summary = el("dl", { class: "case-facts" });
    function fact(label, value, caption = t(label)) {
        if (value == null || value === "") return;
        summary.append(el("div", {}, el("dt", { text: caption }), el("dd", { text: String(value) })));
    }
    fact("column.state", words(instance.status || view.state?.state || t("value.none")));
    if (!row.final) {
        fact("work.owner", step.owner);
        fact("case.next", step.label);
    }
    if (row.remaining > 0) fact("case.remaining", row.remaining);
    if (receipt) fact("case.receipt", receipt);
    for (const f of view.state?.fields ?? []) {
        if (detail.quantities?.includes(f.field)) fact(f.field, f.value, words(f.field));
    }

    const next = el("button", { type: "button", class: "primary", "data-case-next": true,
        text: proposal ? t("case.approve") : t("case.go", { step: step.label }) });
    next.addEventListener("click", () => {
        const target = proposal ? document.querySelector("#main .approvals button:enabled") :
            [...document.querySelectorAll("#main .kind[data-function]")].find((e) => e.dataset.function === task);
        if (proposal) target?.focus();
        else focusSection(target);
    });
    const update = el("button", { type: "button", text: t("work.refresh") });
    update.addEventListener("click", refresh);
    const jumps = el("div", { class: "toolbar case-jumps" }, assigned || proposal ? next : null);
    if (assigned && form.inputs.some((input) => input.name.endsWith("_record") && !input.optional)) {
        jumps.append(el("a", { id: "case-add", class: "button", href: `#/new?case=${instance.id}`,
            text: t("register.button") }));
    }
    let hint = "";
    if (row.final) hint = t("case.closed");
    else if (step.kind === "request") hint = t("case.wait");
    else if (expired.length) hint = t("case.lapsed");
    else if (!view.may_act) hint = t("work.readOnly");
    else if (!assigned && !proposal) hint = t(!task && !row.pending ? "case.inspect" : "case.noAction");
    else if (receipt) hint = t("case.compare");
    const overview = el("section", { id: "case-overview", "aria-labelledby": "case-heading",
        "data-work-item": workTarget(`cases/${instance.id}`) },
        el("div", { class: "case-title" }, el("h1", { id: "case-heading", text: instance.reference }),
            el("span", { text: instance.contract_name || t("thing.title") })),
        summary, hint ? el("p", { class: "hint", text: hint }) : null, jumps);
    const records = new Map(detail.records.map((r) => [r.id, r]));
    const link = (r) => el("a", { href: `#/thing/${r.id}`, text: optionLabel(r), title: r.id });
    const documents = el("section", { id: "case-documents", "aria-labelledby": "case-docs-title" },
        el("h2", { id: "case-docs-title", text: t("case.documents", { n: records.size }) }),
        records.size ? el("ul", { class: "case-docs" }, [...records.values()].map((r) =>
            el("li", {}, link(r), el("small", { text: words(r.field) }),
                r.revoked || r.superseded ? el("strong", { class: "bad",
                    text: t(r.revoked ? "case.revoked" : "case.replaced") }) : null))) :
            el("p", { class: "hint", text: t("case.noRecords") }),
        detail.more_records ? el("p", { class: "bad", text: t("case.incomplete") }) : null);
    const timeline = el("section", { id: "case-timeline", "aria-labelledby": "case-history-title" },
        el("h2", { id: "case-history-title", text: t("case.timeline") }),
        el("ol", { class: "case-events" }, view.history.map((event) => {
            const outcome = ["", "done", "failed", "expired"][event.answer?.status];
            const line = t(event.in_person ? "thing.history_person" : "thing.history_machine", {
                index: event.index, function: words(event.function || "?"),
                who: event.by || event.actor?.slice(0, 12) || "?", time: timeText(event.time),
            });
            return el("li", {}, el("div", { text: line, title: event.actor }),
                outcome ? el("strong", { class: outcome === "done" ? null : "bad", title: event.answer.request,
                    text: [event.answer.kind, t(`thing.answer.${outcome}`)].filter(Boolean).join(" · ") }) : null,
                (event.records ?? []).map((id) => records.has(id) ? link(records.get(id)) : null));
        })));
    const evidence = caseEvidence(view, context);
    for (const [section, title] of [[documents, "case.files"], [timeline, "case.timeline"], [evidence, "case.evidence"]]) {
        const jump = el("button", { type: "button", text: t(title) });
        jump.addEventListener("click", () => focusSection(section));
        jumps.append(jump);
    }
    jumps.append(update);
    return { overview, documents, timeline, evidence, receipt, task, assigned };
}
