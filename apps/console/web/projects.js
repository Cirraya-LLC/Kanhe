// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Cirraya

// Shared planning is editable. Links open the existing screens where the
// console checks authority and the user can review a separate signed action.
import { activity, discussion, notifications, transfer, watchInbox } from "./project-discussion.js";
import { teamSchedule } from "./project-schedule.js";
import { finished, moveRestriction, priorities, progress, states, taskFlags, taskViews } from "./project-views.js";

const key = /^[0-9a-f]{64}$/;
const maxMinutes = 10000000;
const href = (project, task) => "#/projects" + (project ? `/${project}` : "") + (task ? `/${task}` : "");
const limits = { title: 256, description: 8192, text: 4096, note: 2048 };
const same = (a, b) => JSON.stringify(a) === JSON.stringify(b);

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
            const editor = (name, options) => edit(ctx, name, options);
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
            screen = el("div", { id: "projects" }, project ? details(ctx) : index(ctx));
            watchInbox(ctx, screen);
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

function index(ctx) {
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
            render();
        }, { id: `project-${key}`, "data-collection": key });
        group.append(tab);
        return tab;
    });
    function render() {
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
    query.addEventListener("input", render);
    render();
    return [
        el("div", { class: "page-head" }, el("h1", { text: t("nav.projects") }),
            el("div", { class: "actions" }, refresh(), data.manage ? action("create_project", true) : null)),
        el("p", { class: "hint", text: p("shared") }),
        data.write ? notifications(ctx) : null,
        el("section", { class: "project-box", "aria-label": t("nav.projects") },
            el("div", { class: "project-tools" }, group, query), list, none, plan),
    ];
}

function details(ctx) {
    const { el, p, t, task, project, action, home, refresh, data, editor, button, writable,
        canEdit, byId, schedule, minutes, link, person } = ctx;
    const current = task ?? project;
    const controls = el("div", { class: "actions" }, refresh());
    if (!task) {
        if (data.manage) {
            if (!project.archived) controls.append(action("edit_project"));
            controls.append(action(project.archived ? "restore_project" : "archive_project"));
        }
        if (writable) controls.append(action("create_task", true));
    } else {
        if (canEdit(task)) {
            if (task.spent < maxMinutes) controls.append(action("log_time"));
            controls.append(action("edit_task", true));
        }
        if (writable && !task.handoff && !finished(task)) {
            if (!task.owner) controls.append(button(p("claim"), () => editor("edit_task", { claim: true }),
                { id: "project-claim" }));
            if (task.owner && (data.manage || data.me === task.owner)) controls.append(action("offer"));
        }
    }
    const related = (name, rows) => rows.length ? el("div", { class: "project-links" },
        el("strong", { text: p(name) }), rows.map(link)) : null;
    const facts = task ? el("div", { class: "project-box project-facts" },
        el("div", { class: "project-tools" },
            canEdit(task) ? ctx.move(task) : el("strong", { text: p(`status.${task.status}`) }),
            person(task.owner), taskFlags(ctx, task)),
        el("dl", {}, [["dates", schedule(task)], ["priority", p(`priority.${task.priority}`)],
            ["estimate", task.estimate ? minutes(task.estimate) : "—"], ["spent", minutes(task.spent)]].map(([name, text]) =>
            el("div", {}, el("dt", { text: p(name) }), el("dd", { text })))),
        related("depends", task.depends.map((id) => byId.get(id)).filter(Boolean)),
        related("following", project.tasks.filter((row) => row.depends.includes(task.id))),
        task.case_id || task.record_id ? el("div", { class: "project-links" },
            task.case_id ? el("a", { href: `#/instance/${task.case_id}`, text: t("case.open") }) : null,
            task.record_id ? el("a", { href: `#/thing/${task.record_id}`, text: p("openRecord") }) : null,
            el("small", { text: p("separate") })) : null)
        : el("div", { class: "project-summary" }, progress(ctx, project.tasks),
            el("span", { text: schedule(project) }));
    return [
        el("div", { class: "project-links" }, home(), task ? el("a", { class: "return", href: href(project.id),
            text: project.title, id: "project-back" }) : null),
        el("div", { class: "page-head" }, el("h1", { text: current.title }), controls),
        project.archived ? el("p", { class: "notice", text: p("archivedHint") }) : null,
        current.description ? el("p", { class: "project-text", text: current.description }) : null,
        facts, task ? transfer(ctx) : taskViews(ctx), discussion(ctx), activity(ctx),
        el("details", { class: "project-ids" }, el("summary", { text: t("work.reference") }),
            el("code", { text: current.id })),
    ];
}

// An empty or unavailable index never prevents manual entry. Selecting a
// suggestion copies its complete ID. An asynchronous read cannot change it.
function recordLinks({ el, p, api, current, expired, t }, task) {
    function picker(name, source, query) {
        const field = el("input", { name, id: `project-${name}`, placeholder: p("fullId"), value: task[name] ?? "",
            pattern: "[0-9a-f]{64}", autocomplete: "off", spellcheck: "false" });
        const select = el("select", { id: `project-recent-${source}`, disabled: true, "aria-label": p(`recent.${source}`) },
            el("option", { value: "", text: p(`recent.${source}`) }));
        const hint = el("small", { role: "status" });
        const sync = () => { select.value = [...select.options].some((o) => o.value === field.value) ? field.value : ""; };
        field.addEventListener("input", sync);
        select.addEventListener("change", () => { field.value = select.value; });
        api("GET", `search/${source}?${query}`).then((result) => {
            if (!current() || !select.isConnected) return;
            for (const row of result[source]) {
                if (!key.test(row.id) || row.revoked || row.superseded_by) continue;
                const label = [row.reference ?? row.metadata?.reference, row.contract_name ?? row.type,
                    row.status, row.id.slice(0, 12)].filter(Boolean).join(" · ");
                select.append(el("option", { value: row.id, text: label }));
            }
            select.disabled = select.options.length === 1;
            if (result.scan === "lagging") hint.textContent = t("case.behind");
            sync();
        }).catch((error) => {
            if (!current() || !select.isConnected) return;
            if (error.status === 401) return expired();
            hint.textContent = p("manualId");
        });
        return el("div", { class: "field" }, el("label", { for: field.id, text: p(name) }), select, field, hint);
    }
    return el("fieldset", {}, el("legend", { text: p("links") }), el("small", { text: p("separate") }),
        el("div", { class: "project-columns" }, picker("case_id", "instances", "limit=50"),
            picker("record_id", "records", "current=1&limit=50")));
}

function fields(ctx, action, { task, comment, reply, moveTo, claim }) {
    const { el, p, data, project, person, blocked } = ctx;
    const item = task ?? project ?? {};
    const label = (name, control) => {
        control.name = name;
        control.id = `project-field-${name}`;
        return el("div", { class: "field" }, el("label", { for: control.id, text: p(name) }), control);
    };
    const input = (name, attrs) => label(name, el("input", { ...attrs, maxlength: limits[name] }));
    const text = (name, value, rows, required) =>
        label(name, el("textarea", { maxlength: limits[name], rows, required, text: value ?? "" }));
    const columns = (...children) => el("div", { class: "project-columns" }, children);
    const option = (value, text) => el("option", { value, text });
    const choose = (name, value, options, attrs = {}) => {
        const select = el("select", attrs, options);
        select.value = value;
        return label(name, select);
    };
    const people = (users) => users.map((u) => option(u.id, u.name));
    const boxes = (name, entries, selected) => el("fieldset", { "data-array": name },
        el("legend", { text: p(name) }),
        el("div", { class: "project-checks" }, entries.map(([id, title]) => el("label", { class: "check" },
            el("input", { type: "checkbox", name, value: id, checked: selected.includes(id) }), title))));
    const status = (value, quick) => choose("status", value, states.map((state) => {
        const choice = option(state, p(`status.${state}`));
        choice.disabled = !!task && !!moveRestriction(task, state, quick ? blocked : null);
        return choice;
    }), { required: true });
    const summary = (str) => el("p", { class: "project-text", text: str });
    if (claim) return [summary(p("claimHint"))];
    if (moveTo) return [status(moveTo, true), blocked(task) ? summary(p("finishFirst")) : null,
        task.handoff ? summary(p("pending")) : null];
    if (action === "log_time") {
        return [input("minutes", { type: "number", min: 1, max: maxMinutes - item.spent, required: true })];
    }
    if (action === "offer") {
        const choices = data.people.filter((u) => u.id !== item.owner && u.id !== data.me);
        return [choose("to", "", [option("", p("choose")), ...people(choices)], { required: true }),
            text("note", "", 4), summary(choices.length ? p("untilAccepted", { name: person(item.owner) }) : p("noRecipient"))];
    }
    if (action === "comment" || action === "edit_comment") {
        const others = data.people.filter((u) => u.id !== data.me).map((u) => [u.id, u.name]);
        return [
            reply ? el("blockquote", { class: "project-text" }, person(reply.author), " · ", reply.text) : null,
            text("text", comment?.text, 5, true),
            others.length ? boxes("mentions", others, comment?.mentions ?? []) : null,
        ];
    }
    if (action === "remove_comment") return [summary(comment.text), summary(p("removeHint"))];
    if (item.handoff && ["accept", "decline", "cancel_offer"].includes(action)) {
        const { from, to, note } = item.handoff;
        return [summary(p("offered", { from: person(from), to: person(to) })), note ? summary(note) : null];
    }
    if (action === "archive_project") return [summary(p("archiveHint"))];
    if (action === "restore_project") return [summary(p("restoreHint"))];

    const source = action.startsWith("create_") ? {} : item;
    const calendar = (name) => input(name, { type: "date", min: "0001-01-01", max: "9999-12-31", value: source[name] });
    const shared = [input("title", { value: source.title, required: true }), text("description", source.description, 3),
        columns(calendar("start"), calendar("due"))];
    if (action.endsWith("_project")) return shared;

    const assigned = source.owner ?? "";
    const fixed = !!source.handoff || (!data.manage && (!!assigned || finished(source)));
    const owners = !task || data.manage ? data.people : data.people.filter((u) => u.id === data.me);
    const choices = [option("", p("unassigned")), ...people(owners)];
    if (assigned && !owners.some((u) => u.id === assigned)) choices.push(option(assigned, person(assigned)));
    const deps = project.tasks.filter((row) => row.id !== source.id).map((row) =>
        [row.id, `${ctx.title(row)} · ${p(`status.${row.status}`)}`]);
    return [
        ...shared, columns(choose("owner", assigned, choices, { disabled: fixed }), status(source.status ?? "todo", false)),
        columns(choose("priority", source.priority ?? "normal", priorities.map((id) => option(id, p(`priority.${id}`)))),
            input("estimate", { type: "number", value: source.estimate ?? 0, min: 0, max: maxMinutes })),
        el("label", { class: "check" }, el("input", { type: "checkbox", name: "milestone", checked: source.milestone }),
            p("milestone")),
        deps.length ? boxes("depends", deps, source.depends ?? []) : null,
        deps.length ? el("small", { text: p("finishFirst") }) : null,
        source.handoff ? el("small", { text: p("pending") }) : null, recordLinks(ctx, source),
    ];
}

// Keep only edits the person made, including deliberate clears. A new
// revision may have changed other fields while the editor was open.
function values(form) {
    const fields = new FormData(form);
    const result = Object.fromEntries(fields);
    if (form.elements.namedItem("milestone")) result.milestone = fields.has("milestone");
    for (const { dataset } of form.querySelectorAll("fieldset[data-array]")) {
        result[dataset.array] = fields.getAll(dataset.array);
    }
    for (const name of ["estimate", "minutes"]) {
        if (name in result) result[name] = Number(result[name]);
    }
    return result;
}

function validate(form, p) {
    const encoder = new TextEncoder();
    for (const control of form.elements) {
        const limit = limits[control.name];
        if (limit) {
            const empty = control.required && !control.value.trim();
            control.setCustomValidity(empty ? p("empty") :
                encoder.encode(control.value).length > limit ? p("maxBytes", { n: limit }) : "");
        }
    }
    const { start, due } = form.elements;
    if (due) due.setCustomValidity(start.value && due.value && due.value < start.value ? p("badDates") : "");
    for (const group of form.querySelectorAll("fieldset[data-array]")) {
        const over = group.querySelectorAll("input:checked").length > 64;
        group.querySelector("input").setCustomValidity(over ? p("tooMany") : "");
    }
    return form.reportValidity();
}

// Keep a stale draft on screen. Compare the latest version before allowing
// another explicit submit. Decisions about a particular offer, membership or
// withdrawal must always start again against the refreshed page.
function compare(ctx, previous, latest, project) {
    const { el, p, person } = ctx;
    const names = new Map(project.tasks.map((row) => [row.id, row.title]));
    const display = (field, value) => {
        if (field === "owner") return person(value);
        if (field === "depends") return value.map((id) => names.get(id)).join(", ");
        if (field === "mentions") return value.map(person).join(", ");
        if (field === "milestone") return ctx.t(value ? "value.yes" : "value.no");
        if (field === "priority" || field === "status") return p(`${field}.${value}`);
        return String(value);
    };
    const rows = [];
    for (const name of ["title", "description", "start", "due", "owner", "status", "priority", "milestone",
        "depends", "estimate", "spent", "case_id", "record_id", "text", "mentions"]) {
        if (name in latest && !same(previous[name], latest[name])) {
            rows.push(el("dt", { text: p(name) }), el("dd", { class: "project-text", text: display(name, latest[name]) || "—" }));
        }
    }
    return el("div", { class: "notice", id: "project-latest", role: "status", tabindex: -1 },
        el("strong", { text: p("latest", { n: project.revision }) }),
        rows.length ? el("dl", { class: "facts" }, rows) : el("p", { text: p("elsewhere") }),
        el("p", { text: p("checkDraft") }));
}

function edit(ctx, action, options = {}) {
    const { el, t, p, button, project, data, api, current, expired, load } = ctx;
    if (!current()) return;
    const { task = ctx.task, comment, reply, claim, moveTo } = options;
    const title = claim ? p("claim") : moveTo ? p("move") : reply ? p("reply") : p(action);
    const heading = el("h2", { id: "project-dialog-title", text: title });
    const notice = el("div");
    const save = el("button", { type: "submit", class: "primary",
        text: action.startsWith("edit_") || action.startsWith("create_") ? t("settings.save") : title });
    const cancel = button(t("approve.cancel"), dismiss);
    const subtitle = task?.title ?? (action === "create_project" ? "" : project.title);
    const form = el("form", { id: "project-editor", autocomplete: "off", novalidate: true },
        heading, subtitle ? el("strong", { text: subtitle }) : null,
        el("p", { class: "hint", text: p("shared") }),
        fields(ctx, action, { ...options, task }), notice, el("div", { class: "actions" }, save, cancel));
    const dialog = el("dialog", { id: "project-dialog", "aria-labelledby": heading.id }, form);
    const initial = values(form);
    const edited = comment ?? task ?? project;
    let revision = project?.revision;
    let reviewed = edited;
    let reloadOnClose = false;
    let busy = false;
    const active = () => current() && dialog.open && dialog.isConnected;
    function dismiss() {
        // Native close events run on a later frame. Release the field IDs
        // now so a fast second edit cannot address the previous form.
        dialog.close();
        dialog.remove();
        if (reloadOnClose && current()) load();
    }
    const refresh = () => {
        reloadOnClose = true;
        dismiss();
    };
    const failed = (text, control) => {
        const alert = el("div", { class: "error", role: "alert", tabindex: -1 }, el("p", { text }), control);
        notice.replaceChildren(alert);
        alert.focus();
    };
    const review = async () => {
        if (!active() || busy) return;
        busy = true;
        notice.replaceChildren(el("p", { role: "status", text: t("status.working") }));
        try {
            const updated = await api("GET", "projects");
            if (!active()) return;
            if (updated.me !== data.me) return expired();
            const newer = updated.projects.find((row) => row.id === project.id);
            const latest = comment ? newer?.comments.find((row) => row.id === comment.id)
                : task ? newer?.tasks.find((row) => row.id === task.id) : newer;
            const contextChanged = task && !comment && action !== "comment" &&
                (task.owner !== latest?.owner || !same(task.handoff, latest?.handoff));
            const parent = reply && newer?.comments.find((row) => row.id === reply.id);
            if (!updated.write || updated.role !== data.role || !latest || latest.removed || newer.archived ||
                (reply && (!parent || parent.removed || parent.text !== reply.text)) ||
                (action === "edit_project" && !updated.manage) || contextChanged) {
                reloadOnClose = true;
                failed(p("changed"), button(t("work.refresh"), refresh));
                return;
            }
            const panel = compare(ctx, edited, latest, newer);
            revision = newer.revision;
            reviewed = latest;
            notice.replaceChildren(panel);
            panel.focus();
            save.textContent = p("resubmit");
            save.disabled = false;
        } catch (error) {
            if (!active()) return;
            if (error.status === 401) return expired();
            failed(t("work.failed"), button(t("work.retry"), review));
        } finally {
            busy = false;
        }
    };
    form.addEventListener("submit", async (event) => {
        event.preventDefault();
        if (busy || save.disabled || !active() || !validate(form, p)) return;
        const patch = values(form);
        if (action.startsWith("edit_")) {
            for (const field of Object.keys(patch)) {
                const old = moveTo && field === "status" ? task.status : initial[field];
                if (same(old, patch[field])) delete patch[field];
                else if (Array.isArray(old)) {
                    // Replay only the checkboxes the editor actually changed.
                    // Others may have added or removed items since this draft.
                    const selected = new Set(reviewed[field]);
                    for (const id of old) if (!patch[field].includes(id)) selected.delete(id);
                    for (const id of patch[field]) if (!old.includes(id)) selected.add(id);
                    patch[field] = [...selected];
                }
            }
            if (claim) patch.owner = data.me;
            if (!Object.keys(patch).length) return dismiss();
            // A mentions-only change still needs the text from this revision.
            if (action === "edit_comment") patch.text ??= reviewed.text;
        }
        if (project) Object.assign(patch, { project: project.id, revision });
        if (task) patch.task = task.id;
        if (comment) patch.comment = comment.id;
        if (reply) patch.reply = reply.id;
        busy = form.inert = save.disabled = cancel.disabled = true;
        notice.replaceChildren(el("p", { role: "status", text: t("status.working") }));
        try {
            const result = await api("POST", "projects", { action, ...patch });
            if (!active()) return;
            if (!key.test(result?.project) || (project && result.project !== project.id) ||
                result.revision !== (revision ?? 0) + 1 ||
                (action === "create_task" ? !key.test(result.task) : result.task !== (task?.id ?? "")) ||
                (action === "comment" ? !key.test(result.comment) : result.comment !== (comment?.id ?? ""))) {
                throw new Error("Incomplete project confirmation");
            }
            reloadOnClose = false;
            dismiss();
            if (action === "create_project" || action === "create_task") {
                if (action === "create_project") ctx.filters.collection = "active";
                location.hash = href(result.project, result.task);
            } else {
                await load(result.comment);
            }
        } catch (error) {
            if (!active()) return;
            form.inert = false;
            if (error.status === 401) return expired();
            if (error.status === 409 && error.code === "stale") {
                reloadOnClose = true;
                const keep = !moveTo && !claim && ["create_task", "edit_task", "edit_project", "comment", "edit_comment",
                    "offer", "log_time"].includes(action);
                const control = keep ? button(p("review"), review, { id: "project-review" }) : button(t("work.refresh"), refresh);
                failed(keep ? p("stale") : p("detailsChanged"), control);
                notice.firstChild.id = "project-conflict";
            } else if (error.status === 403 || error.status === 404) {
                reloadOnClose = true;
                failed(p("changed"), button(t("work.refresh"), refresh));
            } else if (error.status === 400 || error.status === 409) {
                save.disabled = false;
                failed(error.message || p("invalid"));
            } else {
                // The server may have committed this change. Never retry a write automatically.
                reloadOnClose = true;
                failed(p("uncertain"), button(t("work.refresh"), refresh));
            }
        } finally {
            busy = form.inert = cancel.disabled = false;
        }
    });
    dialog.addEventListener("keydown", (event) => {
        if (event.ctrlKey || event.metaKey) {
            if (event.key.toLowerCase() === "k") event.preventDefault();
            if (event.key === "Enter" && !event.isComposing) {
                event.preventDefault();
                form.requestSubmit();
            }
        }
    });
    dialog.addEventListener("cancel", (event) => {
        event.preventDefault();
        if (!busy) dismiss();
    });
    document.getElementById("projects").append(dialog);
    dialog.showModal();
}
