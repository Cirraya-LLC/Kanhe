// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Cirraya

// Shared state and actions for the project list, a project and a task.
// Keep each visit tied to the authenticated user and latest workspace.

export const maxMinutes = 10000000;
export const href = (project, task) => "#/projects" + (project ? `/${project}` : "") + (task ? `/${task}` : "");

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

export function progress({ el, p }, tasks) {
    let total = 0;
    let n = 0;
    for (const { status } of tasks) {
        if (status === "cancelled") continue;
        ++total;
        if (status === "done") ++n;
    }
    const label = p("progress", { n, total });
    return el("span", { class: "project-progress" },
        total ? el("progress", { value: n, max: total, "aria-label": label }) : null, label);
}

// Titles are editable and may repeat. Distinguish matching rows when
// choosing a dependency without asking people to enter an identifier.
function titles(rows) {
    const seen = new Set();
    const duplicates = new Set();
    for (const { title } of rows) {
        if (seen.has(title)) duplicates.add(title);
        seen.add(title);
    }
    return ({ title, id }) => duplicates.has(title) ? `${title} · ${id.slice(0, 12)}` : title;
}

// Keep the working view while visiting a task. A new login has a new who
// object. Nothing is written to browser storage, URLs or the shared index.
const preferences = new WeakMap();

export async function projectsPage(context, projectId, taskId, firstRead) {
    const { api, current, expired, show, who, el, t, language } = context;
    const p = (name, values) => t(`project.${name}`, values);
    const button = (label, run, attrs = {}) => {
        const control = el("button", { type: "button", text: label, ...attrs });
        control.addEventListener("click", run);
        return control;
    };
    const refresh = () => button(t("work.refresh"), () => load(), { id: "project-refresh" });
    const home = () => el("a", { class: "return", href: href(), text: t("nav.projects") });
    const format = new Intl.DateTimeFormat(language, { timeZone: "UTC", dateStyle: "medium" });
    const date = (str) => format.format(new Date(`${str}T00:00:00Z`));
    const schedule = (row) => row.start && row.due ? `${date(row.start)} – ${date(row.due)}`
        : row.due ? p("dueOn", { date: date(row.due) }) : row.start ? p("starts", { date: date(row.start) }) : "—";
    const minutes = (n) => p("duration", { n: n.toLocaleString(language) });
    let screen;

    async function load(comment, pending) {
        if (!current()) return;
        if (screen) screen.inert = true;
        try {
            const data = await (pending ?? api("GET", "projects"));
            if (!current()) return;
            const saved = preferences.get(who);
            if (data.me.slice(data.me.indexOf(":") + 1) !== who.user || (saved && saved.me !== data.me)) {
                return expired();
            }
            if (data.role !== who.role) {
                preferences.delete(who);
                return context.roleChanged();
            }
            const project = data.projects.find((row) => row.id === projectId);
            const byId = new Map((project?.tasks ?? []).map((row) => [row.id, row]));
            const task = byId.get(taskId);
            if ((projectId && !project) || (taskId && !task)) {
                show(home(), el("p", { class: "error", role: "alert", text: t("work.unavailable") }));
                return;
            }
            const members = new Map(data.people.map((u) => [u.id, u.name]));
            const person = (id) => {
                if (!id) return p("unassigned");
                if (id === "@cli") return p("cli");
                return members.get(id) ?? p("former", { name: id.slice(id.indexOf(":") + 1) });
            };
            const writable = data.write && !project?.archived;
            const canEdit = (row) => writable && (data.manage || row.author === data.me || row.owner === data.me);
            const blocked = (row) => !finished(row) && row.depends.some((id) => byId.get(id)?.status !== "done");
            const title = titles(project?.tasks ?? data.projects);
            const link = (row) => el("a", { href: href(project.id, row.id), text: title(row) });
            const now = new Date(data.time);
            const today = new Date(now.getTime() - now.getTimezoneOffset() * 60000).toISOString().slice(0, 10);
            const settings = saved?.settings ?? new Map();
            preferences.set(who, { me: data.me, settings });
            const filters = settings.get(projectId) ?? {};
            settings.set(projectId, filters);
            const editor = (name, options) => context.edit(ctx, name, options);
            const action = (name, primary) => button(p(name), () => editor(name), {
                id: `project-${name}`, class: primary ? "primary" : null,
            });
            const move = (row) => button(p(`status.${row.status}`), () =>
                editor("edit_task", { task: row, moveTo: row.status }),
                { class: "project-move", "aria-label":
                    p(`status.${row.status}`) + " · " + p("moveTask", { title: title(row) }) });
            const read = async (notification) => {
                const panel = screen.querySelector("#project-notifications");
                if (!current() || !panel?.isConnected || screen.inert) return;
                screen.inert = true;
                try {
                    const seen = notification === "all" ? { through: data.notifications[0].id } : {};
                    await api("POST", "projects", { action: "read", notification, ...seen });
                    await load();
                } catch (error) {
                    if (!current() || !panel.isConnected) return;
                    if (error.status === 401) return expired();
                    if (error.status === 403) return load();
                    screen.inert = false;
                    panel.querySelector('[role="alert"]')?.remove();
                    panel.append(el("p", { class: "problem", role: "alert", text: p("readFailed") }));
                }
            };
            const ctx = { ...context, p, button, refresh, home, date, schedule, minutes, href, load, data, project,
                task, byId, person, writable, canEdit, blocked, link, title, today, filters, editor, action, move, read };
            screen = el("div", { id: "projects" }, context.render(ctx));
            context.watchInbox(ctx, screen);
            show(screen);
            if (comment) document.getElementById(`project-comment-${comment}`)?.focus();
        } catch (error) {
            if (!current()) return;
            if (error.status === 401) return expired();
            screen = el("div", { id: "projects" }, projectId ? home() : el("h1", { text: t("nav.projects") }),
                el("p", { class: "error", role: "alert", text: error.status === 403 ? t("work.denied") : t("work.failed") }),
                refresh());
            show(screen);
        }
    }
    await load(undefined, firstRead);
}
