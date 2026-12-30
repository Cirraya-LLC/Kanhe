// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Cirraya

// Forms, linked record pickers and conflict resolution for the project
// workspace. Linked records still require a separate review and signed action.
import { finished, href, maxMinutes, moveRestriction, priorities, states } from "./projects.js";

const key = /^[0-9a-f]{64}$/;
const limits = { title: 256, description: 8192, text: 4096, note: 2048 };
const same = (a, b) => JSON.stringify(a) === JSON.stringify(b);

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

export function edit(ctx, action, options = {}) {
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
