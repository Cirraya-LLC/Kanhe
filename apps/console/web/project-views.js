// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Cirraya

// Every view uses the same task list, filters and links. Schedule dates are
// calendar days. Never turn a date into a midnight in the reader's time zone.
export const states = ["todo", "doing", "blocked", "done", "cancelled"];
export const priorities = ["low", "normal", "high", "urgent"];
export const finished = (task) => task.status === "done" || task.status === "cancelled";

// A full edit may change the prerequisites too. A quick move must use the
// ones already saved, whether it comes from a status button or a drop.
export function moveRestriction(task, status, blocked) {
    if (task.handoff && (status === "done" || status === "cancelled")) return "pending";
    if ((status === "doing" || status === "done") && blocked?.(task)) return "finishFirst";
    return "";
}

const overdue = (task, today) => !finished(task) && task.due && task.due < today;
const iso = (date) => date.toISOString().slice(0, 10);
const day = (value) => new Date(`${value}T00:00:00Z`);
const anchor = (task) => task.due || task.start;

export function progress({ el, p }, tasks) {
    const active = tasks.filter((task) => task.status !== "cancelled");
    const n = active.filter((task) => task.status === "done").length;
    const label = p("progress", { n, total: active.length });
    return el("span", { class: "project-progress" },
        active.length ? el("progress", { value: n, max: active.length, "aria-label": label }) : null, label);
}

export function taskFlags({ el, p, today, t, blocked }, task) {
    const flags = [
        task.milestone ? p("milestone") : "",
        task.priority === "urgent" || task.priority === "high" ? p(`priority.${task.priority}`) : "",
        overdue(task, today) ? t("work.late") : "",
        task.handoff ? p("handoff") : "",
        blocked(task) ? p("waiting") : "",
    ].filter(Boolean);
    return flags.length ? el("small", { class: "project-flags", text: flags.join(" · ") }) : null;
}

function list(ctx, tasks) {
    const { el, p, person, link, schedule, canEdit, move, minutes } = ctx;
    const columns = [
        ["task", (task) => el("div", {}, link(task), taskFlags(ctx, task))],
        ["owner", (task) => person(task.owner)],
        ["status", (task) => canEdit(task) ? move(task) : p(`status.${task.status}`)],
        ["dates", schedule],
        ["recorded", (task) => `${minutes(task.spent)} / ${task.estimate ? minutes(task.estimate) : "—"}`],
    ];
    return el("table", { class: "project-list", "aria-label": p("tasks") },
        el("thead", {}, el("tr", {}, columns.map(([name]) => el("th", { scope: "col", text: p(name) })))),
        el("tbody", {}, tasks.map((task) => el("tr", { "data-task": task.id },
            columns.map(([name, render]) => el("td", { "data-label": p(name) }, render(task)))))));
}

function board(ctx, tasks) {
    const { el, p, person, link, schedule, canEdit, move, editor, blocked } = ctx;
    const notice = el("p", { class: "notice", role: "alert", tabindex: -1 });
    let moving;
    const clear = () => {
        moving = null;
        for (const lane of lanes) lane.removeAttribute("data-over");
    };
    const card = (task) => {
        const writable = canEdit(task);
        const row = el("li", { "data-task": task.id }, link(task), taskFlags(ctx, task),
            el("span", { text: person(task.owner) }),
            anchor(task) ? el("small", { text: schedule(task) }) : null,
            writable ? move(task) : null);
        // The Move button opens this same review from a keyboard or phone.
        if (writable) {
            row.draggable = true;
            row.addEventListener("dragstart", (event) => {
                notice.remove();
                moving = task;
                event.dataTransfer.effectAllowed = "move";
                event.dataTransfer.setData("application/x-kanhe-task", "move");
            });
            row.addEventListener("dragend", clear);
        }
        return row;
    };
    const lanes = states.map((status) => {
        const items = tasks.filter((task) => task.status === status);
        const lane = el("section", { "data-status": status },
            el("h3", {}, p(`status.${status}`), el("span", { text: items.length })),
            el("ul", {}, items.map(card)));
        lane.addEventListener("dragover", (event) => {
            if (!moving || moving.status === status) return;
            event.preventDefault();
            if (!moveRestriction(moving, status, blocked)) lane.setAttribute("data-over", "");
        });
        lane.addEventListener("dragleave", (event) => {
            if (!lane.contains(event.relatedTarget)) lane.removeAttribute("data-over");
        });
        lane.addEventListener("drop", (event) => {
            event.preventDefault();
            const task = moving;
            clear();
            if (!task || task.status === status) return;
            const reason = moveRestriction(task, status, blocked);
            if (reason) {
                notice.textContent = `${ctx.title(task)} · ${p(reason)}`;
                lane.querySelector("h3").after(notice);
                notice.focus();
                return;
            }
            editor("edit_task", { task, moveTo: status });
        });
        return lane;
    });
    return el("div", { class: "project-board" }, lanes);
}

function calendar(ctx, tasks) {
    const { el, p, button, link, language, today, filters } = ctx;
    const current = today.slice(0, 7);
    const dates = new Map();
    const other = [];
    for (const task of tasks) {
        const date = anchor(task);
        if (!date) other.push(task);
        else {
            if (!dates.has(date)) dates.set(date, []);
            dates.get(date).push(task);
        }
    }
    const keys = [...dates.keys()].sort();
    // Show a relevant month at first use, even for an older project.
    filters.month ||= (keys.find((key) => key.startsWith(current)) ??
        keys.find((key) => key >= today) ?? keys.at(-1) ?? today).slice(0, 7);
    const monthName = new Intl.DateTimeFormat(language, { month: "long", year: "numeric", timeZone: "UTC" });
    const weekday = new Intl.DateTimeFormat(language, { weekday: "short", timeZone: "UTC" });
    const heading = el("h3", { "aria-live": "polite" });
    const week = Array.from({ length: 7 }, (_, index) =>
        el("span", { class: "project-weekday", text: weekday.format(Date.UTC(2024, 0, 1 + index)) }));
    const grid = el("div", { class: "project-calendar" });
    const empty = el("p", { class: "hint", role: "status", text: p("monthEmpty") });
    const row = (task) => el("div", { "data-task": task.id }, link(task),
        !task.due && task.start ? el("small", { text: p("start") }) : null);
    const month = el("input", { type: "month", "aria-label": p("month"),
        min: "0001-01", max: "9999-12", pattern: "[0-9]{4}-(0[1-9]|1[0-2])" });
    const previous = button(p("previous"), () => turn(-1));
    const next = button(p("next"), () => turn(1));
    const turn = (step) => {
        const first = day(`${filters.month}-01`);
        first.setUTCMonth(first.getUTCMonth() + step);
        paint(iso(first).slice(0, 7));
    };
    function paint(value) {
        filters.month = month.value = value;
        previous.disabled = value === "0001-01";
        next.disabled = value === "9999-12";
        const cursor = day(`${value}-01`);
        heading.textContent = monthName.format(cursor);
        empty.hidden = keys.some((key) => key.startsWith(value));
        const gap = (cursor.getUTCDay() + 6) % 7;
        grid.replaceChildren(...week, ...Array.from({ length: gap }, () => el("div", { "aria-hidden": "true" })));
        do {
            const date = iso(cursor);
            const tasks = dates.get(date) ?? [];
            grid.append(el("div", { "data-date": date, "aria-current": date === today ? "date" : null },
                el("time", { datetime: date }, String(cursor.getUTCDate()), el("span", { text: weekday.format(cursor) })),
                tasks.map(row)));
            cursor.setUTCDate(cursor.getUTCDate() + 1);
        } while (cursor.getUTCDate() !== 1);
    }
    month.addEventListener("change", () => {
        if (month.validity.valid && month.value && !month.value.startsWith("0000-")) paint(month.value);
        else month.value = filters.month;
    });
    paint(filters.month);
    return el("div", {}, el("div", { class: "project-tools" }, heading, previous, month, next,
        button(p("today"), () => paint(current))), el("p", { class: "hint", text: p("calendarHint") }), empty, grid,
        other.length ? el("div", { class: "project-undated" }, el("h3", { text: p("undated") }), other.map(row)) : null);
}

function workload(ctx, tasks) {
    const { p, el, person, minutes, link, blocked } = ctx;
    const groups = new Map();
    for (const task of tasks) {
        if (!groups.has(task.owner)) groups.set(task.owner, []);
        groups.get(task.owner).push(task);
    }
    const rows = [...groups].map(([id, batch]) => {
        const open = batch.filter((task) => !finished(task));
        const waiting = open.filter((task) => blocked(task) || task.status === "blocked");
        const estimate = open.reduce((sum, task) => sum + task.estimate, 0);
        const recorded = batch.reduce((sum, task) => sum + task.spent, 0);
        return el("section", {},
            el("h3", {}, person(id), el("small", { text: p("open", { n: open.length }) })),
            el("p", { text: p("load", {
                estimate: minutes(estimate), spent: minutes(recorded), blocked: waiting.length,
            }) }),
            el("ul", {}, batch.map((task) => el("li", { "data-task": task.id }, link(task),
                el("small", { text: p(`status.${task.status}`) })))));
    });
    return el("div", { class: "project-workload" }, rows);
}

// Align every bar to the same interval. A lone start or due date is a point,
// not an inferred duration. The task name and dates remain visible as text.
function timeline(ctx, tasks) {
    const { el, p, link, schedule, date } = ctx;
    const dates = tasks.flatMap((task) => [task.start, task.due]).filter(Boolean).sort();
    if (!dates.length) return el("p", { class: "hint", text: p("emptySchedule") });
    const first = day(dates[0]);
    const span = day(dates.at(-1)) - first;
    const position = (str) => span === 0 ? 500 : Math.round((day(str) - first) * 986 / span);
    const bar = (task) => {
        const svg = document.createElementNS("http://www.w3.org/2000/svg", "svg");
        svg.setAttribute("viewBox", "0 0 1000 12");
        svg.setAttribute("preserveAspectRatio", "none");
        svg.setAttribute("aria-hidden", "true");
        if (anchor(task)) {
            const rect = document.createElementNS(svg.namespaceURI, "rect");
            const x = position(task.start || task.due);
            rect.setAttribute("x", x);
            rect.setAttribute("width", 14 + position(anchor(task)) - x);
            rect.setAttribute("height", "12");
            svg.append(rect);
        }
        return svg;
    };
    return el("div", { class: "project-timeline" },
        el("div", {}, el("strong", { text: p("task") }),
            el("span", {}, date(dates[0]), el("span", { text: date(dates.at(-1)) }))),
        tasks.map((task) => el("div", { "data-task": task.id, "data-status": task.status },
            el("span", {}, link(task), el("small", { text: schedule(task) })), bar(task))));
}

const views = { list, board, calendar, timeline, workload };

export function taskViews(ctx) {
    const { t, p, el, data, project, person, filters, button, blocked, today } = ctx;
    const tasks = project.tasks;
    if (!tasks.length) return el("p", { class: "hint", text: p("noTasks") });
    const owners = new Set(tasks.map((task) => task.owner).filter(Boolean));
    const option = (value, text) => el("option", { value, text });
    const choices = (key, entries) => {
        const select = el("select", { id: `project-filter-${key}`, "aria-label": p(key) },
            entries.map(([value, text]) => option(value, text)));
        select.value = entries.some(([val]) => val === filters[key]) ? filters[key] : "";
        select.addEventListener("change", render);
        return select;
    };
    const owner = choices("owner", [["", p("anyOwner")], ["me", p("mine")], ["free", p("unassigned")],
        ...[...owners].filter((id) => id !== data.me).map((id) => [id, person(id)])]);
    const status = choices("status", [["", p("anyStatus")], ["open", p("openOnly")],
        ...states.map((key) => [key, p(`status.${key}`)])]);
    const focus = choices("focus", [["", p("anyTask")], ["late", t("work.late")], ["waiting", p("waiting")],
        ["milestone", p("milestone")], ["handoff", p("handoff")], ["urgent", p("priority.urgent")]]);
    const query = el("input", { id: "project-search", type: "search", autocomplete: "off",
        value: filters.query, placeholder: p("search"), "aria-label": p("search") });
    const reset = button(t("search.clear"), () => {
        owner.value = status.value = query.value = focus.value = "";
        render();
        query.focus();
    });
    const counter = el("small", { role: "status" });
    const results = el("div", { id: "project-results" });
    const tabs = el("div", { class: "project-switch", role: "group", "aria-label": p("view") });
    for (const view of Object.keys(views)) {
        tabs.append(button(p(view), () => {
            filters.view = view;
            render();
        }, { id: `project-view-${view}`, "aria-controls": results.id, "data-view": view }));
    }
    function render() {
        const mode = filters.view ?? "list";
        for (const tab of tabs.children) tab.setAttribute("aria-pressed", String(tab.dataset.view === mode));
        const word = query.value.trim().toLocaleLowerCase();
        Object.assign(filters, { query: query.value, owner: owner.value, status: status.value, focus: focus.value });
        const assignee = owner.value === "free" ? "" : owner.value === "me" ? data.me : owner.value;
        const matches = (task) => {
            if (owner.value && task.owner !== assignee) return false;
            if (status.value === "open" ? finished(task) : status.value && task.status !== status.value) return false;
            if (word && ![task.title, task.description, task.id, task.case_id, task.record_id, person(task.owner)]
                    .some((str) => str.toLocaleLowerCase().includes(word))) return false;
            switch (focus.value) {
                case "late": return overdue(task, today);
                case "waiting": return blocked(task);
                case "urgent": return task.priority === "urgent";
                case "milestone": return task.milestone;
                case "handoff": return !!task.handoff;
                default: return true;
            }
        };
        const shown = tasks.filter(matches).sort((a, b) =>
            Number(finished(a)) - Number(finished(b)) || (anchor(a) || "9999-99-99").localeCompare(anchor(b) || "9999-99-99") ||
            priorities.indexOf(b.priority) - priorities.indexOf(a.priority) || a.title.localeCompare(b.title));
        reset.hidden = !word && !owner.value && !status.value && !focus.value;
        counter.textContent = p("shown", { n: shown.length, total: tasks.length });
        results.replaceChildren(shown.length ? views[mode](ctx, shown)
            : el("p", { class: "hint", text: t("work.noMatch") }));
    }
    query.addEventListener("input", render);
    render();
    return el("section", { class: "project-views", "aria-label": p("tasks") },
        el("div", { class: "project-tools" }, tabs, counter),
        el("div", { class: "project-tools" }, query, owner, status, focus, reset), results);
}
