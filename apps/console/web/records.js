// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Cirraya

// The record and instance indexes, saved filters, and reports.

import { ApiError, api } from "./api.js";
import { el, icon, isoText, problem, short, table, utcOffset, yesNo } from "./elements.js";
import { saveDownload } from "./files.js";
import { recordState, recordStateText, registerLink } from "./record-text.js";
import { saveFilters, state, t } from "./session.js";
import { navigation, show } from "./shell.js";
import { actScreen } from "./signing.js";

/// The query string of a search or report: only the values given.
function queryOf(values) {
    const query = new URLSearchParams();
    for (const [name, value] of Object.entries(values)) {
        if (value !== undefined && value !== null && value !== "") {
            query.set(name, value);
        }
    }
    const text = query.toString();
    return text ? `?${text}` : "";
}

/// Things: records and things under rules, found through the node's search
/// index (by kind, state, text, and time, a page at a time), or the newest
/// of each where the node keeps no index.
export async function thingsScreen() {
    const visit = navigation;
    const [listed, rules] = await Promise.all([
        api("GET", "kinds").catch(() => ({ kinds: [] })),
        api("GET", "rules").catch(() => ({ contracts: [] })),
    ]);
    const names = new Map(listed.kinds.map((k) => [k.type, k.name]));
    const recordsArea = el("div");
    const instancesArea = el("div");
    const kind = el("select", { id: "search-kind" }, el("option", { value: "", text: t("search.any_kind") }),
                    listed.kinds.map((k) => el("option", { value: k.type, text: k.name })));
    const text = el("input", { id: "search-text", type: "search", maxlength: 200 });
    const since = el("input", { id: "search-since", type: "date" });
    const until = el("input", { id: "search-until", type: "date" });
    const old = el("input", { id: "search-old", type: "checkbox" });
    const contract = el("select", { id: "search-rules" }, el("option", { value: "", text: t("search.any_rules") }),
                        rules.contracts.filter((c) => c.name)
                            .map((c) => el("option", { value: c.name, text: c.name })));
    const status = el("input", { id: "search-status", type: "text", maxlength: 200 });
    const reference = el("input", { id: "search-reference", type: "search", maxlength: 1024, autocomplete: "off" });
    if (visit !== navigation) return;
    const saved = state.filters;
    const recordFields = { kind, text, since, until, old };
    const instanceFields = { contract, status, reference };
    for (const [key, field] of Object.entries({ ...recordFields, ...instanceFields })) {
        if (saved[key] === undefined) continue;
        if (field === old) field.checked = saved[key];
        else field.value = saved[key];
        if (field.selectedIndex === -1) field.selectedIndex = 0;
    }
    // Include the whole final day, even across a local clock change.
    const dayStart = (date, plus = 0) => {
        if (!date) return "";
        const local = new Date(`${date}T00:00:00`);
        return String(local.setDate(local.getDate() + plus));
    };
    const recordQuery = () => ({
        type: kind.value, q: text.value.trim(), current: old.checked ? "" : "1",
        since: dayStart(since.value), until: dayStart(until.value, 1),
    });
    const recordColumns = [
        ["column.type", (r) => el("a", { href: `#/thing/${r.id}`, class: "record-name" },
                                  names.get(r.type) ? el("strong", { text: names.get(r.type) }) : null,
                                  el("code", { text: r.type }))],
        ["column.state", recordState],
        ["search.public", (r) => Object.entries(r.metadata).map(([k, v]) => `${k}: ${v}`).join(", ")],
        ["search.registered", (r) => isoText(r.registered_at)],
        ["column.id", (r) => short(r.id)],
        ...(state.who.role === "viewer" ? [] : [["column.actions", (r) => {
            const button = el("button", { type: "button", text: t("act.button"),
                                          "aria-label": t("act.label", { type: r.type }) });
            button.addEventListener("click", () => actScreen(r));
            return button;
        }]]),
    ];
    const instanceColumns = [
        ["column.contract", (i) => el("a", { href: `#/instance/${i.id}`, class: "record-name" },
            i.reference ? el("strong", { text: i.reference }) : null,
            i.contract_name ?? short(i.contract).text)],
        ["column.status", (i) => i.status ?? t("value.none")],
        ["search.fields", (i) => Object.entries(i.fields).map(([k, v]) => `${k}: ${v}`).join(", ")],
        ["column.final", (i) => yesNo(i.final)],
        ["column.open_requests", (i) => String(i.open_requests)],
        ["column.id", (i) => short(i.id)],
    ];
    // Keep the two searches independent. A previous response must not
    // overwrite a newer query, even when the user clears a slow search.
    const paged = async (area, caption, path, query, columns, key) => {
        const initial = !area.isConnected;
        const results = el("div", { "aria-busy": "true" }, el("p", { class: "hint", text: t("status.working") }));
        area.replaceChildren(results);
        const rows = [];
        const more = async (cursor) => {
            const page = await api("GET", `${path}${queryOf({ ...query, limit: "50", cursor })}`);
            rows.push(...page[key]);
            const next = page.next ? el("button", { type: "button", text: t("search.more") }) : null;
            next?.addEventListener("click", async () => {
                next.disabled = true;
                try {
                    await more(page.next);
                } catch (error) {
                    next.disabled = false;
                    results.append(problem(t("error.server", { message: error.message })));
                }
            });
            results.replaceChildren(page.scan === "lagging" ? problem(t("case.behind")) : "",
                                    ...table(caption, columns, rows), next ?? "");
        };
        try {
            await more(undefined);
        } catch (error) {
            if (initial) throw error; // Check for a node without an index.
            results.replaceChildren(problem(t("error.server", { message: error.message })));
        } finally {
            results.removeAttribute("aria-busy");
        }
    };
    const searchRecords = () => paged(recordsArea, t("things.records"), "search/records", recordQuery(),
                                      recordColumns, "records");
    const searchInstances = () => paged(instancesArea, t("things.instances"), "search/instances",
                                        { contract_name: contract.value, status: status.value.trim(),
                                          reference: reference.value.trim() },
                                        instanceColumns, "instances");
    const filter = (control, label) => el("div", { class: "field" },
        el("label", { for: control.id, text: t(label) }), control);
    const filters = (fields, label, search, ...inputs) => {
        const clear = el("button", { type: "button", text: t("search.clear") });
        const form = el("form", { class: "search", role: "search", "aria-label": t(label) }, inputs,
            el("div", { class: "actions" }, el("button", { type: "submit", class: "primary" },
                icon("search"), t("search.button")), clear));
        form.addEventListener("submit", (event) => {
            event.preventDefault();
            for (const [key, field] of Object.entries(fields)) saved[key] = field === old ? field.checked : field.value;
            saveFilters();
            search();
        });
        clear.addEventListener("click", () => {
            form.reset();
            form.requestSubmit();
        });
        return form;
    };
    // Keep results within reach on a phone. Applied filters are expanded
    // when returning to the list and remain visible in the button's count.
    const extra = el("div", { id: "extra-filters" }, filter(kind, "register.kind"),
        filter(since, "search.since"), filter(until, "search.until"),
        el("label", { class: "check" }, old, " ", t("search.old_versions")));
    const filterCount = el("span");
    const toggle = el("button", { type: "button", "aria-controls": extra.id },
                      icon("settings"), t("search.filters"), filterCount);
    const update = (open) => {
        const count = [kind.value, since.value, until.value, old.checked].filter(Boolean).length;
        toggle.setAttribute("aria-expanded", String(open ?? count > 0));
        filterCount.textContent = count ? String(count) : "";
    };
    update();
    toggle.addEventListener("click", () => update(toggle.getAttribute("aria-expanded") !== "true"));
    extra.addEventListener("input", () => update(true));
    const recordForm = filters(recordFields, "things.records", searchRecords,
        filter(text, "search.text"), toggle, extra);
    recordForm.addEventListener("reset", () => queueMicrotask(() => update(false)));
    const instanceForm = filters(instanceFields, "things.instances", searchInstances,
        filter(reference, "case.reference"), filter(contract, "search.rules"), filter(status, "column.status"));

    let indexed = true;
    let more = false;
    try {
        await Promise.all([searchRecords(), searchInstances()]);
    } catch (error) {
        if (!(error instanceof ApiError) || error.status !== 503) throw error;
        // No index on this node: the newest of each, as before.
        const things = await api("GET", "things");
        indexed = false;
        more = things.more;
        recordsArea.replaceChildren(...table(t("things.records"),
            recordColumns.filter(([k]) => k !== "search.public" && k !== "search.registered"), things.records));
        instancesArea.replaceChildren(...table(t("things.instances"),
            instanceColumns.filter(([k]) => k !== "search.fields"), things.instances));
    }
    const records = el("section", { id: "records" }, indexed ? recordForm : null, recordsArea);
    const instances = el("section", { id: "instances" }, indexed ? instanceForm : null, instancesArea);
    const views = el("div", { class: "views", role: "group", "aria-label": t("things.title") });
    const choose = (selected) => {
        for (const button of views.children) {
            const active = button.getAttribute("aria-controls") === selected.id;
            button.setAttribute("aria-pressed", String(active));
        }
        records.hidden = selected !== records;
        instances.hidden = selected !== instances;
    };
    for (const section of [records, instances]) {
        const button = el("button", { type: "button", "aria-controls": section.id },
                          icon(section === records ? "file" : "instances"), t(`things.${section.id}`));
        button.addEventListener("click", () => {
            choose(section);
            history.replaceState(null, "", section === records ? "#/things" : "#/things/instances");
        });
        views.append(button);
    }
    choose(location.hash === "#/things/instances" ? instances : records);
    if (visit !== navigation) return;
    show(el("div", { class: "page-head" },
            el("h1", { text: t("things.title") }),
            state.who.role === "viewer" ? null : el("div", { class: "actions" },
               el("a", { class: "secondary", href: "#/renew", text: t("renew.link") }), registerLink())),
         el("p", { class: "hint", text: t("things.hint") }),
         el("div", { class: "panel listing" }, views, records, instances),
         indexed || more ? el("p", { class: "hint", text: t(indexed ? "search.hint" : "things.more") }) : null);
    if (indexed && location.hash === "#/things/search") text.focus();
}

/// Reports: counts by kind and state, by day, and things by rules and
/// state with a number field's totals; each also as a CSV file.
export async function reportsScreen() {
    const visit = navigation;
    const offset = utcOffset();
    const area = el("div");
    const rules = await api("GET", "rules").catch(() => ({ contracts: [] }));
    const names = new Map(rules.contracts.map((c) => [c.id, c.name ?? short(c.id).text]));
    const group = (labels, path, query) => {
        const keyText = (key, value) => {
            if (key === "contract") return names.get(value) ?? short(value).text;
            if (path === "reports/records" && key === "state") return recordStateText(value);
            return value;
        };
        const box = el("section", { class: "panel report" });
        const load = async () => {
            const params = { ...query(), utc_offset: offset };
            const report = await api("GET", `${path}${queryOf(params)}`);
            const highest = report.groups.reduce((n, g) => Math.max(n, g.count), 0);
            const compare = report.groups.some((g) => g.count < highest);
            const summed = report.groups.some((g) => g.sum !== undefined);
            const columns = [
                ...report.by.map((b) => [`report.by.${b}`, (g) => keyText(b, g.key[b] ?? "")]),
                ["report.count", (g) => compare
                    ? el("span", { class: "comparison" },
                         el("meter", { min: 0, max: highest, value: g.count, "aria-hidden": "true" }), String(g.count))
                    : String(g.count)],
                ...(summed ? [["report.sum", (g) => String(g.sum ?? "")],
                              ["report.min", (g) => String(g.min ?? "")],
                              ["report.max", (g) => String(g.max ?? "")]] : []),
            ];
            const csv = el("button", { type: "button", text: t("report.csv") });
            csv.addEventListener("click", () =>
                saveDownload(`${path}${queryOf({ ...params, format: "csv" })}`, {},
                             "report.csv").catch((error) =>
                    box.append(problem(t("error.server", { message: error.message })))));
            const rows = table(labels, columns, report.groups);
            const title = rows[0].caption ? el("h2", { text: labels }) : rows.shift();
            box.replaceChildren(el("div", { class: "panel-head" }, title, csv), ...rows,
                                report.truncated ? el("p", { class: "hint", text: t("report.truncated") }) : "");
        };
        return { box, load };
    };
    const byKind = group(t("report.records_by_kind"), "reports/records", () => ({ by: "type,state" }));
    const byDay = group(t("report.records_by_day"), "reports/records", () => ({ by: "day" }));
    const sum = el("input", { id: "report-sum", type: "text", maxlength: 100 });
    const byRules = group(t("report.things_by_rules"), "reports/instances",
                          () => ({ by: "contract,state", sum: sum.value.trim() }));
    const sumForm = el("form", { class: "search sum" },
        el("div", { class: "field" }, el("label", { for: "report-sum", text: t("report.sum_field") }), sum,
           el("span", { class: "hint", text: t("report.sum_hint") })),
        el("button", { type: "submit", text: t("report.update") }));
    sumForm.addEventListener("submit", (event) => {
        event.preventDefault();
        byRules.load().catch((error) => byRules.box.replaceChildren(problem(t("error.server", { message: error.message }))));
    });
    try {
        await Promise.all([byKind.load(), byDay.load(), byRules.load()]);
    } catch (error) {
        if (error instanceof ApiError && error.status === 503) {
            if (visit !== navigation) return;
            show(el("h1", { text: t("report.title") }), el("p", { text: t("report.unavailable") }));
            return;
        }
        throw error;
    }
    area.replaceChildren(byKind.box, byDay.box, el("div", { class: "report-query" }, sumForm, byRules.box));
    if (visit !== navigation) return;
    show(el("h1", { text: t("report.title") }),
         el("p", { class: "hint", text: t("report.hint", { offset }) }), area);
}
