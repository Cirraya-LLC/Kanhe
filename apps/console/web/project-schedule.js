// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Cirraya

// The project list and its team schedule share one set of filters.
import { notifications } from "./project-discussion.js";
import { href, progress } from "./projects.js";

export function render(ctx) {
    const { t, el, p, data, action, button, refresh, filters, schedule } = ctx;
    const query = el("input", { id: "project-search", type: "search", autocomplete: "off",
        value: filters.query, placeholder: p("findProject"), "aria-label": p("findProject") });
    const list = el("ul", { class: "project-index" });
    const none = el("p", { class: "hint", role: "status" });
    const group = el("div", { class: "project-switch", role: "group", "aria-label": p("collection") });
    const plan = el("div");
    const tabs = ["active", "schedule", "archived"].map((key) => {
        const tab = button(p(key), () => {
            filters.collection = key;
            renderList();
        }, { id: `project-${key}`, "data-collection": key });
        group.append(tab);
        return tab;
    });
    function renderList() {
        const selected = filters.collection ?? "active";
        const archived = selected === "archived";
        tabs.forEach((tab) => tab.setAttribute("aria-pressed", String(tab.dataset.collection === selected)));
        query.hidden = selected === "schedule";
        if (query.hidden) {
            list.hidden = none.hidden = true;
            plan.replaceChildren(teamSchedule(ctx));
            return;
        }
        plan.replaceChildren();
        filters.query = query.value;
        const word = query.value.trim().toLocaleLowerCase();
        const rows = data.projects.filter((row) => row.archived === archived &&
            [row.title, row.description, row.id].some((value) => value.toLocaleLowerCase().includes(word)));
        list.replaceChildren(...rows.sort((a, b) => b.updated - a.updated).map((row) =>
            el("li", { "data-project": row.id },
                el("div", {}, el("a", { href: href(row.id), text: ctx.title(row) }),
                    el("small", { text: schedule(row) })),
                progress(ctx, row.tasks))));
        list.hidden = !rows.length;
        none.hidden = !!rows.length;
        none.textContent = word ? t("work.noMatch") : archived ? p("noArchive") : p("noProjects");
    }
    query.addEventListener("input", renderList);
    renderList();
    return [
        el("div", { class: "page-head" }, el("h1", { text: t("nav.projects") }),
            el("div", { class: "actions" }, refresh(), data.manage ? action("create_project", true) : null)),
        el("p", { class: "hint", text: p("shared") }),
        data.write ? notifications(ctx) : null,
        el("section", { class: "project-box", "aria-label": t("nav.projects") },
            el("div", { class: "project-tools" }, group, query), list, none, plan),
    ];
}

// Calendar arithmetic uses UTC so a daylight saving change cannot move
// a column. The console calculates all allocations, including remainders.
function shift(start, days) {
    const date = new Date(`${start}T00:00:00Z`);
    date.setUTCDate(date.getUTCDate() + days);
    return date.toISOString().slice(0, 10);
}

function total(values) {
    if (values.length !== 7 || !values.every((n) => Number.isSafeInteger(n) && n >= 0)) {
        throw new Error("Invalid daily allocation");
    }
    return values.reduce((sum, n) => sum + n, 0);
}

function report(ctx, { days, capacity, people }) {
    const { el, t, p, language, date, minutes, today, href } = ctx;
    const format = new Intl.DateTimeFormat(language, {
        timeZone: "UTC", weekday: "short", month: "short", day: "numeric",
    });
    const number = new Intl.NumberFormat(language);
    const labels = days.map((day) => format.format(new Date(`${day}T00:00:00Z`)));
    const allocation = (task) => {
        if (task.reason !== "planned") return p(`schedule.${task.reason}`);
        const sum = total(task.minutes);
        const dates = labels.filter((_, i) => task.minutes[i] > 0);
        const span = dates.length > 1 ? `${dates[0]} – ${dates.at(-1)}` : dates[0];
        return [span, minutes(sum)].filter(Boolean).join(" · ");
    };
    const header = el("tr", {}, el("th", { scope: "col", text: p("owner") }),
        days.map((day, i) => el("th", { scope: "col" },
            el("time", { datetime: day, title: date(day), text: labels[i] }))),
        el("th", { scope: "col", text: p("scheduleTotal") }));
    const body = el("tbody");
    const tasks = el("div", { class: "schedule-tasks" });
    let overloaded = 0;
    for (const person of people) {
        const assigned = person.id && !person.former;
        const name = !person.id ? p("unassigned") : person.former ? p("former", person) : person.name;
        const sum = total(person.minutes);
        if (assigned && person.minutes.some((n) => n > capacity)) ++overloaded;
        const cells = person.minutes.map((n, i) => {
            const over = assigned && n > capacity ? n - capacity : 0;
            return el("td", { "data-label": labels[i], "data-date": days[i], "data-minutes": n,
                "data-over": over || null, "aria-current": days[i] === today ? "date" : null },
                el("span", { text: number.format(n) }),
                over ? el("small", { text: p("scheduleOver", { n: number.format(over) }) }) : null);
        });
        body.append(el("tr", { "data-person": person.id, "data-former": person.former || null },
            el("th", { scope: "row" }, name,
                !assigned ? el("small", { text: t("work.needsOwner") }) :
                    !sum ? el("small", { text: p("scheduleIdle") }) : null),
            cells, el("td", { "data-label": p("scheduleTotal") }, el("strong", { text: number.format(sum) }))));
        if (!person.tasks.length) continue;
        const entries = person.tasks.map((task) => el("li", { "data-task": task.id, "data-reason": task.reason },
            el("a", { href: href(task.project, task.id), text: `${task.name} · ${task.title}` }),
            el("span", { text: allocation(task) })));
        tasks.append(el("section", {}, el("h3", { text: name }), el("ul", {}, entries)));
    }
    return [
        el("table", { class: "schedule-grid", "aria-label": p("schedule") }, el("thead", {}, header), body),
        tasks.childElementCount ? tasks : el("p", { class: "hint", text: p("scheduleEmpty") }),
        p("scheduleRange", { from: date(days[0]), to: date(days[6]), n: overloaded }),
    ];
}

function teamSchedule(ctx) {
    const { el, p, t, filters, data, button } = ctx;
    const start = el("input", { id: "project-schedule-start", type: "date", required: true,
        min: "0001-01-01", max: "9999-12-25", value: filters.scheduleStart ?? ctx.today });
    const limit = el("input", { id: "project-schedule-capacity", type: "number", required: true,
        min: 1, max: 1440, step: 1, value: filters.scheduleCapacity ?? 480 });
    const previous = button(p("schedulePrev"), () => turn(-7), { id: "project-schedule-prev" });
    const next = button(p("scheduleNext"), () => turn(7), { id: "project-schedule-next" });
    const form = el("form", { class: "project-tools schedule-controls", autocomplete: "off" },
        el("label", {}, p("scheduleStart"), start), el("label", {}, p("scheduleCapacity"), limit),
        el("button", { id: "project-schedule-apply", type: "submit", class: "primary", text: p("scheduleApply") }),
        el("div", { class: "actions" }, previous,
            button(p("today"), () => turn(0), { id: "project-schedule-today" }), next));
    const status = el("p", { class: "schedule-status", role: "status" });
    const results = el("div", { id: "project-schedule-results" });
    const panel = el("section", { id: "project-schedule-panel", "aria-label": p("schedule") },
        form, el("p", { class: "hint", text: p("scheduleHint") }),
        el("details", {}, el("summary", { text: p("scheduleHow") }), el("p", { text: p("scheduleMath") })),
        status, results);
    let request;
    function invalidate() {
        request?.abort();
        previous.disabled = !start.validity.valid || start.value < "0001-01-08";
        next.disabled = !start.validity.valid || start.value > "9999-12-18";
        results.removeAttribute("aria-busy");
        results.replaceChildren();
        status.textContent = p("scheduleChanged");
    }
    function turn(days) {
        if (days && !start.reportValidity()) return;
        start.value = days ? shift(start.value, days) : ctx.today;
        invalidate();
        form.requestSubmit();
    }
    async function load() {
        if (!ctx.current() || !panel.isConnected) return;
        invalidate();
        request = new AbortController();
        const { signal } = request;
        const active = () => !signal.aborted && ctx.current() && panel.isConnected && !panel.closest("#projects")?.inert;
        const first = start.value;
        const capacity = limit.valueAsNumber;
        status.textContent = t("work.loading");
        results.setAttribute("aria-busy", "true");
        try {
            const query = new URLSearchParams({ start: first, capacity });
            const view = await ctx.api("GET", `projects/schedule?${query}`, undefined, signal);
            if (!active()) return;
            if (!view.me || !view.role || view.capacity !== capacity || view.days.length !== 7 ||
                !view.days.every((day, i) => day === shift(first, i))) throw new Error("Invalid schedule");
            if (view.me !== data.me) return ctx.expired();
            if (view.role !== data.role) return ctx.roleChanged();
            const [table, tasks, summary] = report(ctx, view);
            filters.scheduleStart = first;
            filters.scheduleCapacity = capacity;
            status.textContent = summary;
            results.replaceChildren(table, tasks);
        } catch (error) {
            if (!active()) return;
            if (error.status === 401) return ctx.expired();
            status.textContent = "";
            results.replaceChildren(el("div", { class: "error", role: "alert" },
                t(error.status === 403 ? "work.denied" : "work.failed"), " ", button(t("work.retry"), load)));
        } finally {
            if (active()) results.removeAttribute("aria-busy");
        }
    }
    form.addEventListener("input", invalidate);
    form.addEventListener("submit", (event) => { event.preventDefault(); load(); });
    queueMicrotask(load);
    return panel;
}
