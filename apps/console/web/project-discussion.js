// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Cirraya

// Activity and messages belong to the console. Only the signed case or
// record, opened separately, can show the state of the underlying work.
function eventText({ p, person }, item) {
    return p(`event.${item.action}`, { name: person(item.actor) });
}

// Returning to a shared workspace can reveal new messages. Avoid a timer:
// background reads would continually extend the session's idle deadline.
const inboxChecks = new WeakMap();
window.addEventListener("focus", () => inboxChecks.get(document.getElementById("projects"))?.());

export function watchInbox(ctx, screen) {
    const { data, el, api, current, expired, t, button, load } = ctx;
    if (!data.write) return;
    const latest = data.notifications.find((item) => !item.read)?.id ?? "";
    const notice = el("div", { id: "project-updates", class: "notice", role: "status", hidden: true });
    screen.prepend(notice);
    let pending = false;
    const active = () => current() && screen.isConnected && !screen.inert;
    inboxChecks.set(screen, async () => {
        if (!active() || pending || document.hidden) return;
        pending = true;
        try {
            const next = await api("GET", "projects/work");
            if (!active()) return;
            if (next.role !== data.role) return ctx.roleChanged();
            notice.hidden = !next.unread || next.latest === latest;
            if (!notice.hidden) {
                notice.replaceChildren(el("span", { text: t("work.unread", { n: next.unread }) }), " ",
                    button(t("work.refresh"), () => load()));
                if (ctx.project) notice.append(" ", ctx.home());
            }
        } catch (error) {
            if (active() && error.status === 401) expired();
            // A temporary outage must leave the current page and editor intact.
        } finally {
            pending = false;
        }
    });
}

export function notifications(ctx) {
    const { el, p, button, data, timeText, read, href, filters } = ctx;
    const projects = new Map(data.projects.map((project) => [project.id, project]));
    const unread = data.notifications.filter((item) => !item.read).length;
    const items = data.notifications.map((item) => {
        const project = projects.get(item.project);
        const task = item.task && project?.tasks.find((task) => task.id === item.task);
        const label = task ? `${project.title} · ${task.title}` : project?.title;
        return el("li", { "data-notification": item.id, "data-read": String(item.read) },
            el("div", {}, el("span", { text: eventText(ctx, item) }),
                label && (!item.task || task) ? el("a", { href: href(item.project, item.task), text: label }) : null),
            el("small", { text: timeText(item.at) }),
            !item.read && data.write ? button(p("read"), () => read(item.id)) : null);
    });
    const panel = el("details", { id: "project-notifications", class: "project-box",
        "data-work-item": ctx.inboxTarget, open: ctx.inboxTarget || (filters.notifications ?? unread > 0) },
        el("summary", {}, p("notifications"), el("span", { text: p("unread", { n: unread }) })),
        unread && data.write ? button(p("readAll"), () => read("all"), { id: "project-read-all" }) : null,
        items.length ? el("ul", { class: "project-feed" }, items)
            : el("p", { class: "hint", text: p("noNotifications") }));
    panel.addEventListener("toggle", () => { filters.notifications = panel.open; });
    return panel;
}

export function discussion(ctx) {
    const { el, p, project, task, data, person, button, timeText, editor, action, writable } = ctx;
    const rows = project.comments.filter((comment) => comment.task === (task?.id ?? ""));
    const byId = new Map(rows.map((comment) => [comment.id, comment]));
    const item = (comment) => {
        const parent = byId.get(comment.reply);
        const mine = data.me === comment.author;
        const command = (name) => button(p(name), () => {
            if (name === "reply") editor("comment", { reply: comment });
            else editor(name, { comment });
        }, { "data-action": name });
        const quote = parent ? button(p("inReplyTo", { name: person(parent.author) }), () => {
            const target = document.getElementById(`project-comment-${parent.id}`);
            target?.focus();
        }, { class: "link" }) : null;
        return el("li", { "data-comment": comment.id, id: `project-comment-${comment.id}`, tabindex: -1 },
            el("div", { class: "project-byline" }, el("strong", { text: person(comment.author) }),
                el("small", { text: timeText(comment.created) }),
                comment.edited && !comment.removed ? el("small", { text: p("edited") }) : null),
            comment.removed ? el("p", { class: "hint", text: p("removed") })
                : el("div", {}, quote,
                    comment.mentions.length ? el("small", { text: comment.mentions.map((id) => `@${person(id)}`).join(" · ") }) : null,
                    el("p", { class: "project-text", text: comment.text }),
                    writable ? el("div", { class: "actions" }, command("reply"),
                        mine ? command("edit_comment") : null,
                        mine || data.manage ? command("remove_comment") : null) : null));
    };
    return el("section", { class: "project-box", id: "project-discussion", "aria-labelledby": "project-discussion-title" },
        el("div", { class: "project-tools" },
            el("h2", { id: "project-discussion-title", text: p("discussion", { n: rows.length }) }),
            writable ? action("comment") : null),
        rows.length ? el("ol", { class: "project-thread" }, rows.map(item))
            : el("p", { class: "hint", text: p("noComments") }));
}

export function activity(ctx) {
    const { el, p, project, task, byId, timeText, link, minutes } = ctx;
    const events = project.events.filter((ev) => !task || ev.task === task.id).sort((a, b) => b.at - a.at);
    const rows = events.map((ev) => el("li", {},
        el("div", {}, eventText(ctx, ev),
            ev.minutes ? ` · ${minutes(ev.minutes)}` : null,
            !task && byId.has(ev.task) ? link(byId.get(ev.task)) : null),
        el("small", { text: timeText(ev.at) })));
    return el("details", { class: "project-box", id: "project-activity" },
        el("summary", { text: p("activity") }),
        rows.length ? el("ul", { class: "project-feed" }, rows) : el("p", { class: "hint", text: p("noActivity") }));
}

export function transfer(ctx) {
    const { el, p, person, data, task, action, timeText, writable } = ctx;
    const offer = task.handoff;
    if (!offer) return null;
    const recipient = offer.to === data.me;
    const originator = data.manage || offer.from === data.me;
    return el("section", { class: "notice project-transfer", id: "project-handoff" },
        el("h2", { text: p("handoff") }),
        el("p", {}, p("offered", { from: person(offer.from), to: person(offer.to) }),
            el("small", { text: timeText(offer.at) })),
        offer.note ? el("p", { class: "project-text", text: offer.note }) : null,
        el("p", { class: "hint", text: p("untilAccepted", { name: person(task.owner) }) }),
        writable && (recipient || originator) ? el("div", { class: "actions" },
            recipient ? action("accept", true) : null, recipient ? action("decline") : null,
            originator ? action("cancel_offer") : null) : null);
}
