// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Cirraya

// The console's page. Everything the ledger or a person wrote is shown with
// textContent, never as markup. The session is a bearer token in
// sessionStorage (no cookies). The page talks only to its own console.

import { ApiError, api, timedRead } from "./api.js";
import { el, icon, problem, readProblem, timeText } from "./elements.js";
import {
    SESSION, loadPreferences, restoreFilters, state, stored, t, workTarget,
} from "./session.js";
import { chrome, home, mountShell, navigation, openScreen, route, show } from "./shell.js";
import { expiredSession, forgetSession, signInScreen } from "./sign-in.js";

// Each branch requests only its own screen. The browser caches modules for
// the lifetime of this document, including helpers shared by several screens.
function signedInRoute(hash, current, open) {
    // Start the first read only after selecting an authenticated route.
    // A failed import or superseded visit may never consume it. The screen
    // still awaits the original promise and handles any error as usual.
    function openWithRead(source, path, display) {
        const firstRead = timedRead(path);
        firstRead.catch(() => {});
        return open(source, (page) => display(page, firstRead));
    }

    const project = hash.match(/^#\/projects(?:\/([0-9a-f]{64})(?:\/([0-9a-f]{64}))?)?$/);
    if (project) {
        const token = stored(sessionStorage, SESSION);
        const active = () => current() && token === stored(sessionStorage, SESSION);
        // Fetch just the selected view. Load the editor alongside it so
        // closing one dialog and opening another stays synchronous.
        const modules = Promise.all([
            import("./projects.js"),
            import("./project-discussion.js"),
            import("./project-editor.js"),
            project[1] ? import("./project-views.js") : import("./project-schedule.js"),
        ]);
        return openWithRead(modules, "projects", ([controller, inbox, editor, view], firstRead) => {
            if (!active()) return;
            return controller.projectsPage({
                api, t, el, icon, timeText, show, language: state.language, who: state.who,
                render: view.render, watchInbox: inbox.watchInbox, edit: editor.edit,
                inboxTarget: workTarget("projects/notifications"),
                current: active, expired: expiredSession,
                roleChanged() {
                    if (!active()) return;
                    state.work = state.who = null;
                    return route();
                },
            }, project[1] ?? "", project[2] ?? "", firstRead);
        });
    }

    const thing = hash.match(/^#\/thing\/([0-9a-f]{64})$/);
    if (thing) return open(import("./record.js"), (page) => page.thingScreen(thing[1]));
    const act = hash.match(/^#\/act\/([0-9a-f]{64})\/([^/]+)$/);
    if (act) return open(import("./instances.js"), (page) => page.actionLinkScreen(act[1], decodeURIComponent(act[2])));
    const instance = hash.match(/^#\/instance\/([0-9a-f]{64})$/);
    if (instance) return open(import("./instances.js"), (page) => page.instanceScreen(instance[1]));
    const create = hash.match(/^#\/create\/([0-9a-f]{64})$/);
    if (create) return open(import("./instances.js"), (page) => page.createScreen(create[1]));

    const asked = hash.match(/^#\/access\/request\/([0-9a-f]{64})$/);
    if (asked) return open(import("./access.js"), (page) => page.accessRequestScreen(asked[1]));
    const delivered = hash.match(/^#\/access\/delivery\/([0-9a-f]{64})$/);
    if (delivered) return open(import("./access.js"), (page) => page.accessDeliveryScreen(delivered[1]));
    if (hash.startsWith("#/exchange")) {
        const opened = hash.match(/^#\/exchange\/opened\/([0-9a-f]{24})$/);
        return open(import("./exchange.js"), (page) => page.exchangeScreen(opened?.[1]));
    }

    const script = hash.match(/^#\/script\/([0-9a-f]{64})$/);
    if (script) return open(import("./scripts.js"), (page) => page.scriptScreen(script[1]));
    const approval = hash.match(/^#\/approval\/([0-9a-f]{64})$/);
    if (approval) return open(import("./approvals.js"), (page) => page.approvalScreen(approval[1]));
    if (hash.startsWith("#/approvals")) return open(import("./approvals.js"), (page) => page.approvalsScreen());
    if (hash.startsWith("#/scripts")) return open(import("./scripts.js"), (page) => page.scriptsScreen());
    if (hash.startsWith("#/parties")) return open(import("./parties.js"), (page) => page.partiesScreen());
    if (hash.startsWith("#/people")) return open(import("./people.js"), (page) => page.peopleScreen());
    if (hash.startsWith("#/automation")) return open(import("./automation.js"), (page) => page.automationScreen());
    if (hash.startsWith("#/things")) return open(import("./records.js"), (page) => page.thingsScreen());
    if (hash.startsWith("#/renew")) return open(import("./retention.js"), (page) => page.renewScreen());
    if (hash.startsWith("#/reports")) return open(import("./records.js"), (page) => page.reportsScreen());
    if (hash.startsWith("#/new")) {
        const version = hash.match(/^#\/new\/([0-9a-f]{64})$/);
        return open(import("./documents.js"), (page) => page.newDocumentScreen(version?.[1]));
    }
    if (hash.startsWith("#/kinds")) return open(import("./kinds.js"), (page) => page.kindsScreen());
    if (hash.startsWith("#/certificates")) {
        return open(import("./certificates.js"), (page) => page.certificatesScreen());
    }
    if (hash.startsWith("#/rules/new")) return open(import("./rules.js"), (page) => page.rulesEditor());
    if (hash.startsWith("#/rules")) return open(import("./rules.js"), (page) => page.rulesScreen());
    if (hash === "#/node") return open(import("./node.js"), (page) => page.nodeScreen());
    if (hash.startsWith("#/settings")) return open(import("./settings.js"), (page) => page.settingsScreen());
    return openWithRead(import("./home.js"), "home", (page, firstRead) => page.homeScreen(firstRead));
}

// An invitation can arrive at startup or while this console is open. Keep the
// code in memory only, removing it from the address before any asynchronous work.
function takeInvitation() {
    const enroll = location.hash.match(/^#\/enroll\/(khi_[A-Za-z0-9_-]{43})$/);
    if (enroll) {
        history.replaceState(null, "", `${location.pathname}#/enroll`);
        state.pendingCode = enroll[1];
    }
}

async function renderRoute(visit) {
    const main = document.getElementById("main");
    main.setAttribute("aria-busy", "true");
    main.inert = true;
    takeInvitation();
    const hash = location.hash;

    // The hash can change before its hashchange handler runs. Check both it
    // and the visit so a late import cannot reopen a superseded screen.
    const current = () => visit === navigation && hash === location.hash;
    const open = (source, display) => openScreen(source, current, display);

    try {
        if (hash.startsWith("#/enroll") && state.pendingCode) {
            // A used or invalid invitation must not discard a valid session.
            state.who = null;
            chrome();
            await open(import("./onboarding.js"), (page) => page.enrollScreen(state.pendingCode));
            return;
        }
        if (state.who === null && stored(sessionStorage, SESSION)) {
            try {
                const me = await api("GET", "session");
                if (!current()) return;
                state.who = { user: me.user, role: me.role, keys: me.keys ?? "none" };
                restoreFilters();
            } catch (error) {
                if (!current()) return;
                if (error.status !== 401 && error.status !== 403) {
                    chrome();
                    show(readProblem(error, t("work.sessionFailed"), route));
                    return;
                }
                forgetSession();
            }
        }
        chrome();
        if (hash.startsWith("#/verify")) {
            await open(import("./verify.js"), (page) => page.verifyScreen());
        } else if (state.who !== null) {
            await signedInRoute(hash, current, open);
        } else if (hash.startsWith("#/recover")) {
            await open(import("./onboarding.js"), (page) => page.recoverScreen());
        } else {
            signInScreen();
        }
    } catch (error) {
        if (!current()) return;
        if (error instanceof ApiError && error.status === 401) {
            expiredSession();
            return;
        }
        if (state.work?.target === hash) {
            if (error.status === 404) show(problem(t("work.unavailable")));
            else show(readProblem(error, t("work.openFailed"), route));
            return;
        }
        show(problem(t("error.server", { message: error.message })));
    }
}

async function signOut() {
    try {
        await api("DELETE", "session");
    } catch {
        // Signed out anyway: the token is forgotten here.
    }
    forgetSession();
    home();
}

async function start() {
    takeInvitation();
    // Older consoles may have no start endpoint.
    if (!await loadPreferences(api("GET", "start").catch(() => null))) {
        // No translations are available yet. An in-place retry keeps a setup
        // invitation in memory without putting the code back in the address.
        const retry = el("button", { type: "button", text: "Retry" });
        retry.addEventListener("click", start, { once: true });
        show(el("p", { role: "alert", text: "Could not load the console." }), retry);
        return;
    }
    mountShell(renderRoute, signOut);
}

start();
