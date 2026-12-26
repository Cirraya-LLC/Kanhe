// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Cirraya

// Home is a view of the existing queues, never an authority for an action.
// Keep the fields needed for the list and its preview. Evidence and forms
// are opened on their normal screens, after another access check.

import { caseWork, lapsed } from "./cases.js";

const sources = ["approvals", "inbox", "access", "automation", "cases", "projects"];
const views = ["all", "mine", "team", "waiting", "attention"];
const day = 24 * 60 * 60 * 1000;

// Positions can shift as other people approve. Identify a proposal by
// what was actually proposed. This key stays in memory, never in the DOM.
export function proposalKey(p) {
    return JSON.stringify([p.instance, p.function, p.arguments_cbor, p.proposed_at]);
}

function approvalWork(data, { t, who, nameOf, timeText, heldTitle }) {
    const items = [];
    const viewer = who.role === "viewer";
    const add = (h, sent) => {
        const need = (h.rules ?? []).filter((r) => r.missing > 0).map((r) => {
            const remaining = r.approvers.filter((a) => !r.counted?.includes(a.id));
            return t("work.threshold", { n: r.missing, names: remaining.map(nameOf).join(t("approvals.separator")) });
        });
        items.push({
            id: h.id, title: heldTitle(h), due: h.lapses_at, from: nameOf(h.signer),
            group: sent ? "waiting" : viewer ? "team" : "mine",
            owner: sent || viewer ? t("work.approvers") : who.user,
            stage: t(sent ? "approvals.sent_title" : viewer ? "work.review" : "approvals.waiting_title"),
            note: [t("approvals.asked_by", { name: nameOf(h.signer), time: timeText(h.held_at) }), ...need].join("\n"),
            href: `#/approval/${h.id}`, action: t(sent || viewer ? "work.progress" : "work.inspect"),
        });
    };
    const waiting = new Set();
    for (const h of data.waiting) {
        waiting.add(h.id);
        add(h, false);
    }
    for (const p of data.proposals) {
        const mine = !viewer && p.may_approve;
        items.push({
            id: p.instance, caseId: p.instance, key: proposalKey(p), from: p.by ? nameOf(p.by) : null,
            title: t("approvals.proposal_title", { function: p.function, rules: p.contract_name ?? p.contract.slice(0, 12) }),
            group: mine ? "mine" : "team", owner: mine ? who.user : t("work.approvers"),
            blocked: lapsed(p), stage: t(lapsed(p) ? "case.expired" : mine ? "approvals.waiting_title" : "work.review"),
            note: p.by ? t("approvals.proposed_by", { name: nameOf(p.by), time: timeText(p.proposed_at) })
                       : t("approvals.proposed_by_agent"),
            href: `#/instance/${p.instance}`, action: t("work.proposal"),
        });
    }
    for (const h of data.sent) {
        if (h.state === "open" && !waiting.has(h.id)) add(h, true);
    }
    return { items };
}

function consentWork(data, { t, who }) {
    const items = [];
    for (const c of data.inbox) {
        if (!c.asks_us) continue;
        const viewer = who.role === "viewer";
        items.push({
            id: c.call, key: `${c.peer}/${c.call}`, title: `${c.function} · ${c.peer}`,
            group: "team", owner: t("work.organization"), due: c.until ? Date.parse(c.until) : null,
            stage: t(viewer ? "work.consent" : "parties.inbox_title"),
            note: t("parties.waiting", { function: c.function, peer: c.peer, arguments: c.arguments }),
            consent: viewer ? null : { peer: c.peer, call: c.call },
            action: t("parties.open"), label: t("parties.open_label", { function: c.function, peer: c.peer }),
        });
    }
    const warnings = data.problems.map((p) => p.peer);
    return { items, warning: warnings.length ? t("work.unreachable", { names: warnings.join(t("approvals.separator")) }) : "" };
}

function documentWork(data, { t, who }) {
    const items = [];
    let unreadable = 0;
    const organization = t("work.organization");
    const readOnly = who.role === "viewer" || !data.may_act;
    for (const r of data.asked_of_us) {
        if (r.problem) {
            ++unreadable;
            continue;
        }
        if (r.granted) continue;
        items.push({
            id: r.request, title: r.purpose || r.record_type || r.peer, from: r.peer,
            group: "team", owner: organization, due: r.until, blocked: r.record_type === null,
            stage: t("access.asked_of_you"), note: t(r.condition ? "access.asks_whether" : "access.asks", r),
            href: `#/access/request/${r.request}`, action: t("work.viewRequest"),
            label: t("access.look_label", { peer: r.peer }), readOnly,
        });
    }
    for (const r of data.asked_by_us) {
        if (r.status !== "waiting" && r.status !== "delivered") continue;
        const delivered = r.status === "delivered";
        const sealed = delivered && (readOnly || !r.may_open);
        const peer = r.peer || r.ledger.slice(0, 12);
        items.push({
            id: r.request, title: r.purpose || peer, from: delivered ? peer : null, group: delivered ? "team" : "waiting",
            owner: delivered ? organization : peer, due: delivered ? null : r.until,
            stage: t(delivered ? "access.delivered" : "work.awaitParty"),
            note: delivered ? t(r.condition ? "access.came_answer" : "access.came", { ...r, peer })
                            : t("work.requested", { peer, purpose: r.purpose }),
            href: sealed ? null : delivered ? `#/access/delivery/${r.request}` : "#/parties",
            sealed,
            action: t(delivered ? "work.viewDelivery" : "work.viewRequests"),
            label: delivered ? t("access.open_label", { peer }) : null, readOnly,
        });
    }
    for (const g of [...data.granted, ...data.answered]) {
        if (g.status !== "not_delivered") continue;
        items.push({
            id: g.grant ?? g.claim, title: g.peer || g.record.slice(0, 12),
            group: "team", owner: organization, due: g.until, blocked: true,
            stage: t("access.status.not_delivered"), note: t("work.deliveryBlocked"),
            href: "#/parties", action: t("work.viewRequests"), readOnly,
        });
    }
    return { items, warning: unreadable ? t("work.unreadable", { n: unreadable }) : "" };
}

function automationWork(data, { t }) {
    const items = [];
    // A request and its pending expiry are the same piece of work.
    const expiries = new Set(data.due.filter((d) => d.kind === "expiry").map((d) => d.request));
    const refused = new Map(data.refused.filter((d) => d.request).map((d) => [d.request, d]));
    for (const r of data.requests) {
        const refusal = refused.get(r.id);
        const expiry = expiries.has(r.id);
        const keeper = expiry || !!refusal;
        items.push({
            id: r.id, caseId: r.instance, title: r.kind, group: keeper || r.overdue ? "team" : "waiting",
            owner: t(keeper ? "work.keeper" : "work.executor"), due: r.deadline,
            blocked: !!refusal || (expiry && data.locked),
            stage: t(refusal ? "work.refused" : expiry ? "work.expiring" : "work.awaitReply"),
            note: refusal?.reason || t(keeper ? (data.locked ? "automation.keeper_locked" : "work.checkRule")
                                              : r.overdue ? "work.checkReply" : "work.pendingReply"),
            href: `#/instance/${r.instance}`, action: t("work.instance"),
        });
    }
    for (const d of [...data.due, ...data.refused]) {
        if (d.request) continue;
        const rejected = !d.kind;
        items.push({
            id: d.instance, key: `rule/${d.instance}/${d.function}`, title: d.function,
            group: "team", owner: t("work.keeper"), due: d.time, dueNow: true, blocked: rejected || data.locked,
            stage: t(rejected ? "work.refused" : "work.ruleDue"),
            note: d.reason || t(data.locked ? "automation.keeper_locked" : "work.checkRule"),
            href: `#/instance/${d.instance}`, action: t("work.instance"),
        });
    }
    return { items, warning: data.scan === "complete" ? "" : t("work.scanIncomplete") };
}

// A task may point at a case. Moving the task is distinct from signing
// the case, so keep both actions in the queue.
function projectWork(data, { t, who }) {
    if (typeof data.complete !== "boolean" || !Number.isSafeInteger(data.unread) || data.unread < 0) {
        throw new Error("Incomplete project summary");
    }
    const items = data.items.map((r) => {
        if (!/^[0-9a-f]{64}$/.test(r.project) || !r.name || !r.title ||
            typeof r.due !== "string" || (r.due && !/^\d{4}-\d{2}-\d{2}$/.test(r.due))) {
            throw new Error("Invalid task");
        }
        // Scheduling uses the participant's calendar day, including its last millisecond.
        const due = r.due ? Date.parse(`${r.due}T23:59:59.999`) : null;
        const handoff = r.incoming && who.role !== "viewer";
        const urgent = r.priority === "urgent";
        const priority = t(`project.priority.${r.priority}`);
        const step = handoff ? "work.takeOver" : r.former ? "work.needsOwner"
            : r.handoff ? "work.offered" : r.waiting ? "work.prerequisites" : `project.status.${r.status}`;
        return {
            id: r.id, title: `${r.name} · ${r.title}`, group: handoff || r.mine ? "mine" : "team",
            owner: r.former ? t("work.needsOwner") : r.owner || t("project.unassigned"),
            stage: t(step), note: [priority, t(`project.status.${r.status}`)].join(" · "),
            // A handover or an urgent priority needs attention without
            // bringing a future deadline forward or inventing one.
            due, day: r.due, flagged: handoff || urgent, badge: urgent ? priority : "",
            blocked: r.former || r.waiting || r.status === "blocked",
            href: `#/projects/${r.project}/${r.id}`, action: t("project.openTask"),
        };
    });
    if (data.unread) {
        // Keep the inbox reachable even with a full project backlog.
        items.unshift({
            id: data.latest, key: "notifications", title: t("work.unread", { n: data.unread }),
            group: "mine", owner: who.user, stage: t("project.notifications"), note: t("work.inApp"),
            href: "#/projects", action: t("project.notifications"),
        });
    }
    return { items, warning: data.complete ? "" : t("work.moreTasks") };
}

const readers = { approvals: approvalWork, inbox: consentWork, access: documentWork,
                  automation: automationWork, cases: caseWork, projects: projectWork };

// A proposal or request is itself the next step. In the combined list
// keep its action, urgency and return key, and show the reference once.
function relatedWork(checks, source) {
    const cases = new Map(checks.get("cases").items.map((c) => [c.id, c]));
    const linked = new Map();
    const rows = [];
    for (const check of checks.values()) {
        if (check.name === "cases") continue;
        for (const item of check.items) {
            const record = cases.get(item.caseId);
            if (record && (!linked.has(record.id) || item.group === "mine")) linked.set(record.id, item);
            if (!source || source === check.name) {
                rows.push(record ? { ...item, title: `${record.title} · ${item.title}` } : item);
            }
        }
    }
    if (!source || source === "cases") {
        for (const record of cases.values()) {
            const item = linked.get(record.id);
            if (!item) rows.push(record);
            else if (source) {
                rows.push({ ...record, group: item.group, owner: item.owner, urgency: item.urgency, due: item.due });
            }
        }
    }
    return rows;
}

function readWork(source, data, context) {
    if (!Number.isSafeInteger(data.time)) throw new Error("Missing source time");
    const result = readers[source](data, context);
    const items = [];
    let warning = result.warning;
    for (const item of result.items) {
        if (!/^[0-9a-f]{64}$/.test(item.id) || typeof item.title !== "string" || !item.title ||
            typeof item.note !== "string" || typeof item.owner !== "string" ||
            (item.due != null && (!Number.isSafeInteger(item.due) || !Number.isFinite(new Date(item.due).getTime())))) {
            warning ||= context.t("work.invalid");
            continue;
        }
        item.source = source;
        item.key = `${source}/${item.key ?? item.id}`;
        item.urgency = item.blocked ? "blocked" : item.dueNow ? "now" : item.due == null ? null
            : item.due <= data.time ? "late" : item.due <= data.time + day ? "soon" : null;
        items.push(item);
    }
    return { items, warning };
}

function compareWork(a, b) {
    const rank = (item) => ({ blocked: 0, late: 1, now: 2, soon: 3 })[item.urgency] ??
        (item.flagged ? 4 : 5 + views.indexOf(item.group));
    return rank(a) - rank(b) || (a.due ?? Infinity) - (b.due ?? Infinity) || a.key.localeCompare(b.key);
}

// A refresh changes only the source it reads. A failed source loses its
// rows but keeps its last complete check time for this login.
export function workQueue(area, context) {
    const { t, el, icon, timeText, language, filters, memory, who, saveFilters, current, expired } = context;
    const paths = {
        approvals: `approvals?open=1&language=${encodeURIComponent(language)}`,
        inbox: "inbox?refresh=1", access: "access", automation: "automation?work=1",
        cases: "search/instances?work=1&limit=100", projects: "projects/work",
    };
    const checks = new Map(sources.map((name) => [name, { name, items: [], loading: true }]));
    const last = memory.last ??= {};
    const active = () => area.isConnected && current();
    const clock = new Intl.DateTimeFormat(language, { timeStyle: "medium" });
    const title = el("h2", { id: "work-title", tabindex: -1 }, icon("inbox"), t("work.title"));
    const refresh = el("button", { type: "button", class: "work-refresh" }, icon("refresh"), t("work.refresh"));
    const summary = el("summary");
    const results = el("ul");
    const checksBox = el("details", { class: "work-checks" }, summary, results);
    const notices = el("div", { class: "work-notices", "aria-live": "polite" });
    const empty = el("p", { class: "work-empty", role: "status" });
    const rowList = el("div", { class: "work-list", role: "listbox", "aria-label": t("work.title"),
                                "aria-describedby": "work-keys" });
    const position = el("span", { class: "work-position" });
    const keys = el("span", { id: "work-keys", text: t("work.keys") });
    const pane = el("section", { class: "work-preview", "aria-labelledby": "work-stage" });
    const split = el("div", { class: "work-split" },
        el("div", { class: "work-table" }, rowList, el("div", { class: "work-foot" }, keys, position)), pane);
    const view = el("div", { class: "work-views", role: "group", "aria-label": t("work.view") });
    const compact = el("select", { class: "work-compact", "aria-label": t("work.view") });
    const source = el("select", { "aria-label": t("work.source") },
                      el("option", { value: "", text: t("work.any") }),
                      sources.map((name) => el("option", { value: name, text: t(`work.${name}`) })));
    const query = el("input", { type: "search", autocomplete: "off", maxlength: 120,
                                placeholder: t("work.search"), "aria-label": t("work.search") });
    const reset = el("button", { type: "button", text: t("search.clear") });
    const controls = el("div", { class: "work-filters" }, view, compact, source, query, reset);
    const viewsByName = new Map();
    let selectedView = views.includes(filters.work) ? filters.work : "all";
    source.value = sources.includes(filters.source) ? filters.source : "";
    query.value = memory.query ?? "";
    const returning = memory.target ? memory.selected : null;
    let restoring = !!returning || location.hash === "#/work";
    memory.target = null;
    let chosen = memory.selected;
    let visible = [];
    let selected;
    let opening = false;

    for (const name of views) {
        const button = el("button", { type: "button" });
        button.addEventListener("click", () => {
            selectedView = name;
            filter();
        });
        view.append(button);
        compact.append(el("option", { value: name }));
        viewsByName.set(name, button);
    }
    compact.addEventListener("change", () => {
        selectedView = compact.value;
        filter();
    });
    source.addEventListener("change", () => filter());
    query.addEventListener("input", () => {
        memory.query = query.value;
        filter(false);
    });
    reset.addEventListener("click", () => {
        selectedView = "all";
        source.value = "";
        query.value = memory.query = "";
        filter();
        (compact.offsetWidth ? compact : viewsByName.get("all")).focus();
    });
    function filter(persist = true) {
        if (persist) {
            filters.work = selectedView;
            filters.source = source.value;
            saveFilters();
        }
        chosen = memory.selected = null;
        restoring = false;
        render();
    }

    function itemTime(item) {
        const date = item.day || (item.due == null ? "" : timeText(item.due));
        const flag = item.urgency ? t(`work.${item.urgency}`) : "";
        return [flag, date].filter(Boolean).join(" · ") || t("work.undated");
    }

    function preview(item) {
        const ref = el("details", { class: "work-ref" },
                       el("summary", {}, t("work.reference"), " ", el("code", { text: item.id.slice(0, 12) + "…" })),
                       el("code", { class: "id", text: item.id }));
        const notice = el("div", { role: "status" });
        const info = el("dl", {},
                        el("dt", { text: t("work.owner") }), el("dd", { text: item.owner }),
                        el("dt", { text: t("automation.deadline") }), el("dd", { text: itemTime(item) }));
        let action = null;
        if (item.href) {
            action = el("a", { href: item.href, class: "button", "aria-label": item.label }, item.action, icon("arrow"));
            action.addEventListener("click", (event) => {
                if (event.metaKey || event.ctrlKey || event.shiftKey || event.altKey) return;
                memory.selected = item.key;
                memory.target = item.href;
            });
        } else if (item.consent) {
            action = el("button", { type: "button", class: "primary", "aria-label": item.label }, item.action, icon("arrow"));
            action.addEventListener("click", async () => {
                if (opening) return;
                memory.selected = item.key;
                opening = action.disabled = true;
                notice.textContent = t("status.working");
                try {
                    await context.openConsent(item.consent, () => active() && action.isConnected);
                } catch (error) {
                    if (!active()) return;
                    if (error.status === 401) return expired();
                    if (error.status === 403) action.hidden = true;
                    notice.replaceChildren(el("span", { class: "bad", role: "alert",
                        text: error.status === 403 ? t("work.denied") : t("error.server", { message: error.message }) }));
                } finally {
                    opening = action.disabled = false;
                }
            });
        }
        pane.replaceChildren(el("h3", { id: "work-stage", text: item.stage }),
            el("strong", { text: item.title }), el("p", { class: "work-note", text: item.note }),
            info, ref, notice);
        if (item.sealed || who.role === "viewer" || item.readOnly) {
            pane.append(el("p", { class: "hint", text: t(item.sealed ? "work.sealed" : "work.readOnly") }));
        }
        if (action) pane.append(action);
    }

    function select(index, focus) {
        const item = visible[index];
        if (!item) return;
        position.textContent = `${index + 1} / ${visible.length}`;
        if (selected !== item || !pane.firstChild) {
            selected = item;
            preview(item);
        }
        const row = rowList.children[index];
        const previous = rowList.querySelector('[aria-selected="true"]');
        if (previous) {
            previous.tabIndex = -1;
            previous.setAttribute("aria-selected", "false");
        }
        row.tabIndex = 0;
        row.setAttribute("aria-selected", "true");
        if (focus) {
            chosen = memory.selected = item.key;
            restoring = false;
            row.focus();
        }
    }

    pane.addEventListener("focusin", () => {
        if (selected) chosen = memory.selected = selected.key;
        restoring = false;
    });
    rowList.addEventListener("click", (event) => {
        const row = event.target.closest('[role="option"]');
        if (row) {
            select(Number(row.dataset.index), true);
            if (compact.offsetWidth) pane.scrollIntoView({ block: "nearest" });
        }
    });
    rowList.addEventListener("keydown", (event) => {
        const index = Number(event.target.dataset.index);
        if (event.key === "Enter") {
            event.preventDefault();
            pane.querySelector("a.button, button.primary")?.click();
            return;
        }
        const next = { ArrowDown: index + 1, ArrowUp: index - 1, Home: 0, End: visible.length - 1,
                       " ": index }[event.key];
        if (next === undefined) return;
        event.preventDefault();
        select(Math.max(0, Math.min(visible.length - 1, next)), true);
    });

    function render() {
        const entries = [...checks.values()];
        const loading = entries.some((s) => s.loading);
        const incomplete = entries.some((s) => s.warning);
        const all = entries.flatMap((s) => s.items);
        const matches = (name, item) => name === "all" || item.group === name ||
            (name === "attention" && (item.urgency || item.flagged));
        const word = query.value.trim().toLocaleLowerCase();
        // Each count is the number that choosing that view would show.
        const candidates = relatedWork(checks, source.value).filter((item) => !word ||
            [item.title, item.id, item.caseId ?? "", item.owner, item.stage, item.note, item.from ?? ""]
                .some((text) => text.toLocaleLowerCase().includes(word)));
        const filtered = selectedView !== "all" || source.value || word;
        controls.hidden = !all.length && !filtered;
        reset.hidden = !filtered;
        for (const [name, button] of viewsByName) {
            const count = candidates.filter((item) => matches(name, item)).length;
            button.textContent = t(`work.${name}`, { n: count });
            button.setAttribute("aria-pressed", String(name === selectedView));
            compact.options[views.indexOf(name)].textContent = button.textContent;
        }
        compact.value = selectedView;
        visible = candidates.filter((item) => matches(selectedView, item));
        // The project source already ranks incoming handovers and urgent
        // tasks before taking the first 200. Preserve that order on its own.
        if (source.value !== "projects") visible.sort(compareWork);
        empty.hidden = !!visible.length;
        split.hidden = !visible.length;
        const hadFocus = rowList.contains(document.activeElement);
        if (hadFocus && selected) chosen = selected.key;
        const scroll = rowList.scrollTop;
        rowList.replaceChildren(...visible.map((item, index) =>
            el("div", { role: "option", tabindex: -1, "aria-selected": "false", "data-index": index,
                        "data-urgency": item.urgency, class: "work-row" },
                icon(({ inbox: "parties", access: "file", cases: "instances" })[item.source] ?? item.source),
                el("span", { class: "work-description" },
                   el("strong", {}, item.title, item.from ? el("small", { text: ` · ${item.from}` }) : null),
                   el("span", { text: [item.badge, item.stage, item.owner].filter(Boolean).join(" · ") })),
                el("span", { class: "work-when", text: itemTime(item) }))));
        rowList.scrollTop = scroll;
        let index = visible.findIndex((item) => item.key === chosen);
        if (index < 0 && chosen?.startsWith("cases/")) {
            index = visible.findIndex((item) => item.caseId === chosen.slice(6));
        }
        if (!loading && returning && memory.selected === returning && !all.some((i) => i.key === returning)) {
            const origin = checks.get(returning.split("/")[0]);
            if (origin && !origin.warning) {
                memory.selected = chosen = null;
                notices.append(el("p", { class: "work-resolved", role: "status", text: t("work.gone") }));
            }
        }
        const restore = restoring && (index >= 0 || !loading) && document.activeElement === document.getElementById("main");
        if (visible.length) {
            select(index < 0 ? 0 : index, restore || hadFocus);
        } else {
            selected = null;
            pane.replaceChildren();
            empty.textContent = t(loading ? "work.loading" : incomplete ? "work.incomplete"
                : filtered ? "work.noMatch" : "work.empty");
            if (restore || hadFocus) title.focus();
        }
        if (!loading || restore) restoring = false;
    }

    function report() {
        const entries = [...checks.values()];
        const pending = entries.filter((s) => s.loading);
        const complete = entries.filter((s) => !s.loading && !s.warning);
        refresh.disabled = !!pending.length;
        summary.textContent = pending.length
            ? t("work.checking", { names: pending.map((s) => t(`work.${s.name}`)).join(t("approvals.separator")) })
            : complete.length === entries.length
                ? t("work.checked", { n: entries.length, time: clock.format(Math.max(...Object.values(last))) })
                : t("work.coverage", { n: complete.length, total: entries.length });
        results.replaceChildren(...entries.map((s) => el("li", {},
            el("strong", { text: t(`work.${s.name}`) }),
            el("span", { text: t(s.loading ? "work.loading" : s.warning ? "work.partial"
                : s.items.length ? "work.count" : "work.none", { n: s.items.length }) }),
            el("span", { text: last[s.name] ? t("work.last", { time: clock.format(last[s.name]) }) : "—" }))));
        // Keep unrelated retry controls intact as other responses arrive.
        for (const s of entries) {
            if (!s.warning) {
                s.notice?.remove();
                s.notice = null;
            } else if (!s.notice) {
                const label = t(`work.${s.name}`);
                const retry = el("button", { type: "button", text: t("work.retry"),
                                             "aria-label": t("work.retrySource", { name: label }) });
                retry.addEventListener("click", () => {
                    if (s.loading) return;
                    retry.disabled = true;
                    retry.textContent = t("work.loading");
                    read(s, true);
                });
                s.notice = el("div", { class: "work-warning", "data-source": s.name },
                    el("div", {}, el("strong", { text: label }), " · ", s.warning,
                       last[s.name] ? el("small", { text: t("work.last", { time: clock.format(last[s.name]) }) }) : null),
                    s.denied ? null : retry);
                notices.append(s.notice);
            }
        }
        render();
    }

    async function read(s, retry = false) {
        s.loading = true;
        if (retry) report();
        try {
            const data = await context.read(paths[s.name]);
            if (!active()) return;
            // Re-read Home to update all role-dependent controls together.
            if (data.role && data.role !== who.role) return context.roleChanged();
            const result = readWork(s.name, data, context);
            s.denied = false;
            s.items = result.items;
            s.warning = result.warning;
            if (!s.warning) last[s.name] = Date.now();
        } catch (error) {
            if (!active()) return;
            if (error.status === 401) return expired();
            s.items = [];
            s.denied = error.status === 403;
            s.warning = t(s.denied ? "work.denied" :
                s.name === "cases" && error.code === "index_unavailable" ? "case.noIndex" : "work.failed");
        }
        const focus = retry && (!document.activeElement || document.activeElement === document.body ||
            s.notice?.contains(document.activeElement));
        s.loading = false;
        s.notice?.remove();
        s.notice = null;
        if (s.name === "approvals") context.approvalSummary(s.warning ? null : s.items);
        report();
        if (focus) (s.notice?.querySelector("button") ?? title).focus();
    }

    function refreshAll() {
        notices.querySelector(".work-resolved")?.remove();
        // Remember the row, not a stale action, across an explicit refresh.
        if (selected) chosen = selected.key;
        for (const s of checks.values()) {
            s.loading = true;
            s.warning = "";
            s.denied = false;
            s.items = [];
            read(s);
        }
        report();
    }

    area.replaceChildren(el("div", { class: "work-head" }, title, checksBox, refresh),
                         notices, controls, empty, split);
    refresh.addEventListener("click", refreshAll);
    refreshAll();
}
