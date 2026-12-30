// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Cirraya

// The dashboard combines the ledger overview with independently fetched
// work and recent records. Opening a consent is a separate user action.

import { ApiError, api, timedRead } from "./api.js";
import { heldTitle, nameOf } from "./approval-text.js";
import { el, flash, icon, isoText, problem, readProblem, short, timeText } from "./elements.js";
import { backupStatus, ledgerCover } from "./ledger.js";
import { recordState, registerLink } from "./record-text.js";
import { restoreFilters, saveFilters, state, t } from "./session.js";
import { chrome, navigation, openScreen, route, show } from "./shell.js";
import { expiredSession, keysNotice, slotNotice } from "./sign-in.js";
import { workQueue } from "./work.js";

function totals(counts) {
    const number = new Intl.NumberFormat(state.language);
    const targets = [["actors", "#/people"], ["records", "#/things"], ["instances", "#/things/instances"],
                     ["contracts", "#/rules"], ["open_requests", "#/automation"]];
    return el("section", { class: "totals", "aria-label": t("home.counts") },
              targets.map(([key, href]) => el("a", { href },
                  el("span", { text: t(key === "instances" ? "things.instances" : `count.${key}`) }),
                  el("span", { class: "metric", text: number.format(counts[key]) }))));
}

// Read just the newest page on indexed nodes. A list is a shortcut to a
// record, never a verification result. Opening the record checks its proof.
async function recentInto(area, count) {
    const visit = navigation;
    const retry = () => recentInto(area, count);
    if (!count) {
        area.replaceChildren(el("div", { class: "empty" }, icon("things"),
                                el("strong", { text: t("home.no_records") }),
                                el("p", { text: t("home.first_record") })));
        return;
    }
    area.replaceChildren(el("p", { class: "hint", text: t("work.loading") }));
    try {
        const newest = timedRead("search/records?limit=5").catch((error) => {
            if (error.status === 503 && visit === navigation) return timedRead("things");
            throw error;
        });
        const [page, listed] = await Promise.all([newest, timedRead("kinds").catch((error) => {
            if (error.status === 401) throw error;
            return { kinds: [] };
        })]);
        if (visit !== navigation || !area.isConnected) return;
        const names = new Map(listed.kinds.map((k) => [k.type, k.name]));
        if (!page.records.length) {
            area.replaceChildren(readProblem(null, t("home.recent_unavailable"), retry));
            return;
        }
        const columns = ["column.type", "column.id", "column.state", "search.registered"];
        const head = el("tr", {}, columns.map((key) => el("th", { scope: "col", text: t(key) })));
        const entries = page.records.slice(0, 5).map((record) =>
            el("tr", {},
               el("td", {}, el("a", { href: `#/thing/${record.id}` },
                              icon("file"), el("span", { text: names.get(record.type) ?? record.type }))),
               el("td", {}, el("code", { text: short(record.id).text })),
               el("td", {}, recordState(record)),
               el("td", {}, record.registered_at
                   ? el("time", { datetime: record.registered_at, text: isoText(record.registered_at) }) : "—")));
        area.replaceChildren(el("table", { class: "recent", "aria-label": t("home.recent") },
                                el("thead", {}, head), el("tbody", {}, entries)));
    } catch (error) {
        if (visit !== navigation || !area.isConnected) return;
        if (error.status === 401) return expiredSession();
        area.replaceChildren(readProblem(error, t("home.recent_unavailable"), retry));
    }
}

export async function homeScreen(firstRead) {
    const visit = navigation;
    let home;
    try {
        home = await firstRead;
        if (!home.you || !home.ledger?.id || !home.counts || !home.approvals) throw new Error("Incomplete home");
    } catch (error) {
        // Locked: Home waits for the unlock, and says how.
        if (error instanceof ApiError && error.status === 423) {
            if (visit !== navigation) return;
            state.who.keys = "locked";
            show(flash(), keysNotice(), el("h1", { text: t("home.title") }),
                 el("p", { class: "hint", text: t("home.locked") }));
            return;
        }
        if (visit !== navigation) return;
        if (error.status === 401) return expiredSession();
        show(el("h1", { text: t("home.title") }), readProblem(error, t("work.homeFailed"), route));
        return;
    }
    if (visit !== navigation) return;
    if (home.you.role !== state.who.role || home.you.user !== state.who.user) {
        state.who = { ...state.who, user: home.you.user, role: home.you.role };
        state.work = null;
        restoreFilters();
        chrome();
    }
    const work = el("section", { id: "work", "aria-labelledby": "work-title" });
    const recent = el("div", { "aria-live": "polite" });
    const backup = home.backup ?? {};
    const waitingPart = el("a", { href: "#/approvals" });
    function summary(waiting, sent) {
        waitingPart.replaceChildren(icon(waiting ? "approvals" : "check"),
            el("span", {}, waiting === null ? t("work.review")
                : waiting ? t("home.approvals_waiting", { n: waiting }) : t("approvals.none_waiting"),
               sent ? el("small", { text: t("home.approvals_sent", { n: sent }) }) : null),
            icon("next"));
    }
    summary(state.who.role === "viewer" ? null : home.approvals.waiting, home.approvals.sent);
    // Reminders for the long term, for those who look after the console:
    // today's log key, and time-stamp certificates that expire soon.
    const looksAfter = state.who.role === "owner" || state.who.role === "admin";
    const longTerm = looksAfter ? home.long_term ?? null : null;
    const longTermParts = [];
    if (longTerm?.log_key_classical) {
        longTermParts.push(el("p", { class: "hint", id: "home-long-term" },
                              el("a", { href: "#/settings/long-term", text: t("home.long_term") })));
    }
    if (longTerm?.certificates_expiring?.length) {
        const c = longTerm.certificates_expiring[0];
        longTermParts.push(el("p", { class: "hint", id: "home-certificates" },
                              el("a", { href: "#/settings/long-term", text: t(c.days_left < 0 ? "home.certificate_expired"
                                                                                    : "home.certificate_expiring", {
                                  authority: c.authority, date: isoText(c.not_after), days: c.days_left }) })));
    }
    if (visit !== navigation) return;
    show(flash(), keysNotice(), slotNotice(),
         el("div", { class: "page-head" },
            el("h1", { text: t("home.title") }),
            el("div", { class: "actions" },
               el("a", { class: "secondary", href: "#/things/search" }, icon("search"), t("home.find")),
               registerLink())),
         backup.overdue || backup.problem ? problem(t("home.backup_overdue", { problem: backup.problem ?? "" })) : null,
         work, ...longTermParts,
         el("div", { class: "overview" }, ledgerCover(home.ledger), totals(home.counts)),
         el("div", { class: "dashboard" },
            el("section", { class: "panel records" },
               el("div", { class: "panel-head" },
                  el("h2", { text: t("home.recent") }), el("a", { href: "#/things" }, t("home.all"), icon("arrow"))),
               recent),
            el("div", { class: "aside" },
               el("section", { class: "shortcuts" }, el("h2", { text: t("home.actions") }),
                  waitingPart,
                  el("a", { href: "#/verify" }, icon("verify"), t("verify.link"), icon("next")),
                  el("a", { href: "#/exchange" }, icon("inbox"), t("exchange.link"), icon("next"))),
               el("section", { class: "backup" },
                  el("h2", { text: t("settings.backups") }), backupStatus(backup),
                  looksAfter ? el("a", { href: "#/settings/backups" }, t("home.manage_backup"), icon("arrow")) : null))));
    recentInto(recent, home.counts.records);
    workQueue(work, {
        t, el, icon, timeText, nameOf, heldTitle, saveFilters, openConsent, read: timedRead,
        language: state.language, who: state.who, filters: state.filters, memory: state.work ??= {},
        current: () => visit === navigation, expired: expiredSession, roleChanged: route,
        approvalSummary(items) {
            const waiting = items && state.who.role !== "viewer" ? items.filter((i) => i.group === "mine").length : null;
            summary(waiting, items?.filter((i) => i.group === "waiting").length);
        },
    });
}

// Opening a consent fetches its evidence. Never repeat this POST when
// refreshing a source, and ignore the result after leaving this item.
function openConsent(consent, current) {
    return openScreen(import("./exchange.js"), current, async ({ proposalView }) => {
        const read = await api("POST", "inbox/open", { ...consent, language: state.language });
        if (!current()) return;
        state.work.target = location.hash || "#/";
        show(el("h1", { text: t("exchange.title") }),
             el("section", {}, ...proposalView(read, read.upload)));
    });
}
