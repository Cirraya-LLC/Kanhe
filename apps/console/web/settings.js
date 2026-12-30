// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Cirraya

// Administration sections, guardians, API tokens and the activity log.

import { api } from "./api.js";
import { nameOf, windowText } from "./approval-text.js";
import { archivesView } from "./archives.js";
import { el, field, flash, problem, status, table, timeText } from "./elements.js";
import { backupStatus } from "./ledger.js";
import { longTermView } from "./retention.js";
import { state, t } from "./session.js";
import { focusSection, navigation, route, showSections } from "./shell.js";
import { keysNotice } from "./sign-in.js";
import { approveScreen } from "./signing.js";

export async function settingsScreen() {
    const visit = navigation;
    const settings = await api("GET", "settings");
    const parts = [el("h1", { text: t("settings.title") })];
    const ledger = settings.ledger;
    parts.push(el("h2", { text: t("settings.ledger") }));
    if (ledger) {
        parts.push(el("dl", { class: "facts" },
                      el("dt", { text: t("home.organization") }),
                      el("dd", { text: ledger.organization }),
                      el("dt", { text: t("home.ledger") }), el("dd", { class: "id", text: ledger.id }),
                      el("dt", { text: t("settings.entries") }),
                      el("dd", { text: String(ledger.entries) }),
                      el("dt", { text: t("settings.hash") }), el("dd", { text: ledger.hash }),
                      el("dt", { text: t("settings.directory") }),
                      el("dd", { class: "id", text: settings.directory })));
    } else {
        parts.push(el("p", { class: "hint", text: t("home.locked") }));
    }

    parts.push(el("h2", { text: t("settings.language") }),
               el("p", { class: "hint", text: t("settings.language_here") }));
    const notice = el("div", { role: "status" });
    const changeable = settings.may_change;
    const language = el("select", { id: "default-language", disabled: !changeable },
                        el("option", { value: "", text: t("settings.browser_language") }),
                        settings.languages.map((l) => el("option", {
                            value: l, lang: l,
                            text: document.querySelector(`#language option[value="${l}"]`)
                                ?.textContent ?? l,
                        })));
    language.value = settings.language ?? "";
    parts.push(el("div", { class: "field" },
                  el("label", { for: "default-language", text: t("settings.default_language") }),
                  language));

    parts.push(el("h2", { id: "backups-title", text: t("settings.backups") }));
    const [folderField, folder] = field("settings-backup", t("backup.folder"),
                                        t("backup.folder_hint"),
                                        { value: settings.backup_folder ?? "",
                                          placeholder: settings.suggested_backup_folder,
                                          disabled: !changeable });
    parts.push(folderField, el("p", { class: "hint", text: t("settings.backup_note") }),
               backupStatus(settings.backup ?? {}));
    if (settings.may_change) {
        const now = el("button", { type: "button", text: t("settings.back_up_now") });
        const said = el("div", { role: "status" });
        now.addEventListener("click", async () => {
            now.disabled = true;
            status(t("status.working"));
            try {
                said.replaceChildren(backupStatus(await api("POST", "backup", {})));
            } catch (error) {
                said.replaceChildren(problem(t("settings.backup_problem", { problem: error.message })));
            } finally {
                now.disabled = false;
                status("");
            }
        });
        parts.push(now, said);
    }
    if (changeable) {
        const save = el("button", { type: "button", class: "primary", text: t("settings.save") });
        save.addEventListener("click", async () => {
            save.disabled = true;
            try {
                const typed = folder.value.trim();
                const saved = await api("POST", "settings", {
                    language: language.value === "" ? null : language.value,
                    backup_folder: typed === "" ? null : typed,
                });
                state.defaultLanguage = saved.language;
                notice.replaceChildren(el("p", { text: t("settings.saved") }));
            } catch (error) {
                notice.replaceChildren(problem(t("error.server", { message: error.message })));
            } finally {
                save.disabled = false;
            }
        });
        parts.push(notice, save);
    } else {
        parts.push(el("p", { class: "hint", text: t("settings.read_only") }));
    }

    parts.push(el("h2", { text: t("settings.keys") }),
               el("p", { id: "keys-state", text: t(`settings.keys_state.${settings.keys}`) }));
    if (changeable && settings.keys === "unlocked") {
        const lock = el("button", { type: "button", text: t("settings.lock") });
        lock.addEventListener("click", async () => {
            const result = await api("POST", "unlock", { lock: true });
            state.who.keys = result.keys;
            route();
        });
        parts.push(lock);
    }
    parts.push(...await longTermView());
    parts.push(...await guardiansView());
    if (changeable) {
        parts.push(archivesView(), ...await tokensView(), ...await activityView());
    }
    if (visit !== navigation) return;
    showSections(flash(), keysNotice(), ...parts);
    if (location.hash === "#/settings/backups") focusSection(document.getElementById("backups-title"));
    if (location.hash === "#/settings/long-term") focusSection(document.getElementById("long-term-title"));
    if (location.hash === "#/settings/readiness") focusSection(document.getElementById("readiness-title"));
}

/// The organization's guardians (spec v0.20): who must approve what the
/// organization signs with its top key, and, for an owner, setting them:
/// prepared here, confirmed by the owner, then approved by the new
/// guardians (and by the current ones, when changing them) before it takes
/// effect.
async function guardiansView() {
    const g = await api("GET", "guardians").catch(() => null);
    if (!g) {
        return [];
    }
    const parts = [el("h2", { text: t("guardians.title") }), el("p", { class: "hint", text: t("guardians.intro") })];
    const guardText = (guarded) => (guarded
        ? guarded.map((type) => t(`approve.type.${type}`)).join(t("approvals.separator"))
        : t("guardians.everything"));
    if (g.in_effect) {
        const e = g.in_effect;
        parts.push(el("p", { role: "status", text: t("guardians.in_effect", {
            k: e.k, n: e.guardians.length, names: e.guardians.map(nameOf).join(t("approvals.separator")),
            index: e.since }) }),
                   el("dl", { class: "facts" },
                      el("dt", { text: t("guardians.guard") }), el("dd", { text: guardText(e.guarded) }),
                      el("dt", { text: t("guardians.within") }), el("dd", { text: windowText(e.within) })));
        const few = e.guardians.filter((x) => x.passkeys < 2);
        if (few.length) {
            parts.push(el("p", { class: "notice", text: t("guardians.second_passkey", {
                names: few.map(nameOf).join(t("approvals.separator")) }) }));
        }
    } else {
        parts.push(el("p", { text: t("guardians.none") }));
    }
    for (const w of g.waiting) {
        parts.push(el("p", { class: "notice" }, t("guardians.waiting"), " ",
                      el("a", { href: `#/approval/${w.id}`, text: t("guardians.open_waiting") })));
    }
    if (!g.may_change) {
        return parts;
    }
    // Setting them: who, how many, within how long, what they guard.
    const notice = el("div", { role: "status" });
    const boxes = g.people.map((person) => {
        const box = el("input", { type: "checkbox", value: person.id,
                                  checked: Boolean(g.in_effect?.guardians.some((x) => x.id === person.id)) });
        return [box, el("div", {}, el("label", {}, box, " ", t(person.passkeys < 2 ? "guardians.person_one_passkey"
                                                                                  : "guardians.person", {
            name: person.name, n: person.passkeys })))];
    });
    const count = el("input", { type: "number", id: "guardians-k", min: 1, max: 16, inputmode: "numeric",
                                value: g.in_effect?.k ?? 2 });
    const days = el("input", { type: "number", id: "guardians-days", min: 1, max: 30, inputmode: "numeric",
                               value: g.in_effect ? Math.max(1, Math.round(g.in_effect.within / 86400000)) : 7 });
    const everything = el("input", { type: "radio", name: "guardians-guard", id: "guardians-everything",
                                     checked: !g.in_effect?.guarded });
    const some = el("input", { type: "radio", name: "guardians-guard", id: "guardians-some",
                               checked: Boolean(g.in_effect?.guarded) });
    const types = g.types.map((type) => {
        const box = el("input", { type: "checkbox", value: type,
                                  checked: Boolean(g.in_effect?.guarded?.includes(type)) });
        return [box, el("div", {}, el("label", {}, box, " ", t(`approve.type.${type}`)))];
    });
    const typesPart = el("div", { hidden: !some.checked }, types.map(([, v]) => v));
    for (const radio of [everything, some]) {
        radio.addEventListener("change", () => { typesPart.hidden = !some.checked; });
    }
    const spare = el("input", { type: "checkbox", id: "guardians-no-spare" });
    const prepare = el("button", { type: "submit", class: "primary", text: t("guardians.prepare") });
    const form = el("form", { novalidate: true },
        el("fieldset", {}, el("legend", { text: t("guardians.who") }), boxes.map(([, v]) => v)),
        el("div", { class: "field" }, el("label", { for: "guardians-k", text: t("guardians.k") }), count,
           el("span", { class: "hint", text: t("guardians.k_hint") })),
        el("div", { class: "field" }, el("label", { for: "guardians-days", text: t("guardians.within") }), days,
           el("span", { class: "hint", text: t("guardians.within_hint") })),
        el("fieldset", {}, el("legend", { text: t("guardians.guard") }),
           el("div", {}, el("label", { for: "guardians-everything" }, everything, " ", t("guardians.guard_everything"))),
           el("div", {}, el("label", { for: "guardians-some" }, some, " ", t("guardians.guard_some"))), typesPart),
        el("div", { class: "notice" },
           el("p", { text: t("guardians.warning_lockout") }),
           el("p", { text: t("guardians.warning_spare") }),
           el("p", { text: t("guardians.warning_passkeys") }),
           el("p", { text: t("guardians.warning_work", { work: g.organization_work.map((w) => t(`guardians.work.${w}`))
               .join(t("approvals.separator")) }) })),
        el("div", {}, el("label", { for: "guardians-no-spare" }, spare, " ", t("guardians.no_spare"))),
        notice, prepare);
    form.addEventListener("submit", async (event) => {
        event.preventDefault();
        const chosen = boxes.filter(([box]) => box.checked).map(([box]) => box.value);
        try {
            await approveScreen(await api("POST", "prepare", {
                action: "guardians.set", k: Number(count.value), guardians: chosen,
                within_days: Number(days.value), no_spare: spare.checked,
                guarded: some.checked ? types.filter(([box]) => box.checked).map(([box]) => box.value) : null,
            }));
        } catch (error) {
            notice.replaceChildren(problem(error.status === 423 ? t("keys.locked")
                                                                : t("error.server", { message: error.message })));
        }
    });
    parts.push(el("h3", { text: t(g.in_effect ? "guardians.change_title" : "guardians.set_title") }), form);
    if (g.in_effect) {
        const removed = el("div", { role: "status" });
        const remove = el("button", { type: "button", text: t("guardians.remove") });
        remove.addEventListener("click", async () => {
            try {
                await approveScreen(await api("POST", "prepare", { action: "guardians.remove" }));
            } catch (error) {
                removed.replaceChildren(problem(t("error.server", { message: error.message })));
            }
        });
        parts.push(el("p", { class: "hint", text: t("guardians.remove_hint") }), remove, removed);
    }
    return parts;
}

/// API tokens for programs (as `token create|list|revoke`).
async function tokensView() {
    const listed = await api("GET", "tokens");
    const shown = el("div", { role: "status" });
    const parts = [el("h2", { text: t("tokens.title") }), el("p", { class: "hint", text: t("tokens.intro") })];
    parts.push(...table(t("tokens.list"), [
        ["column.name", (k) => k.name],
        ["tokens.scopes", (k) => k.scopes.map((x) => t(`tokens.scope.${x}`)).join(", ")],
        ["tokens.created", (k) => timeText(k.created)],
        ["column.actions", (k) => {
            const revoke = el("button", { type: "button", text: t("tokens.revoke"),
                                          "aria-label": t("tokens.revoke_label", { name: k.name }) });
            revoke.addEventListener("click", async () => {
                try {
                    await api("POST", "tokens", { revoke: k.name });
                    route();
                } catch (error) {
                    shown.replaceChildren(problem(t("error.server", { message: error.message })));
                }
            });
            return revoke;
        }],
    ], listed.tokens));
    const [nameField, name] = field("token-name", t("column.name"), t("tokens.name_hint"), { maxlength: 64 });
    const boxes = ["read", "submit", "executor", "archive", "admin"].map((x) => {
        const box = el("input", { type: "checkbox", value: x, checked: x === "read" });
        return [box, el("label", {}, box, " ", t(`tokens.scope.${x}`))];
    });
    const create = el("button", { type: "submit", text: t("tokens.create") });
    const form = el("form", { novalidate: true }, nameField,
                    el("fieldset", {}, el("legend", { text: t("tokens.scopes") }),
                       boxes.map(([, label]) => el("div", {}, label))), create, shown);
    form.addEventListener("submit", async (event) => {
        event.preventDefault();
        try {
            const made = await api("POST", "tokens", {
                create: name.value.trim(),
                scopes: boxes.filter(([b]) => b.checked).map(([b]) => b.value),
            });
            const box = el("textarea", { readonly: true, rows: 2, class: "id",
                                         "aria-label": t("tokens.made", { name: made.name }) });
            box.value = made.token;
            shown.replaceChildren(el("p", { text: t("tokens.made", { name: made.name }) }), box,
                                  el("p", { class: "hint", text: t("tokens.once") }));
        } catch (error) {
            shown.replaceChildren(problem(t("error.server", { message: error.message })));
        }
    });
    parts.push(form);
    return parts;
}

/// What people changed in the console, newest first.
async function activityView() {
    const listed = await api("GET", "activity");
    const detail = (a) => Object.entries(a.detail ?? {})
        .filter(([k]) => k !== "statement")
        .map(([k, v]) => `${k}: ${Array.isArray(v) ? v.join(", ") : v ?? ""}`).join("; ");
    return table(t("activity.title"), [
        ["activity.at", (a) => timeText(a.at)],
        ["activity.who", (a) => a.user],
        ["activity.what", (a) => t(`activity.${a.action}`)],
        ["activity.detail", (a) => detail(a)],
    ], listed.activity.slice(0, 50));
}
