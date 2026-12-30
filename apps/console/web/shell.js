// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Cirraya

// The persistent frame owns focus, the directory, and the current visit.
// Screens can request a refresh without importing the route table.

import { el, folder, icon, problem, readProblem, short, status } from "./elements.js";
import { setLanguage, state, t } from "./session.js";

// A second navigation can finish while a slower screen is fetching its
// data. Only the current visit may replace the visible page.
export let navigation = 0;

let renderRoute;

export function route() {
    return renderRoute(++navigation);
}

// Expiration replaces the page immediately, outside the normal hash route.
export function cancelNavigation() {
    ++navigation;
}

// A browser can remember a failed module load for this document. Retry by
// reloading the page, never by replaying the action that opened the screen.
export async function openScreen(source, current, display) {
    let page;
    try {
        page = await source;
    } catch {
        if (!current()) return;
        // Reloading would lose the one-time code already removed from the URL.
        if (state.pendingCode && location.hash.startsWith("#/enroll")) {
            show(problem(t("enroll.loadFailed")));
        } else {
            show(readProblem(null, t("app.loadFailed"), () => location.reload()));
        }
        return;
    }
    if (current()) return display(page);
}

function focusMain() {
    const main = document.getElementById("main");
    main.focus({ preventScroll: true });
    main.scrollTop = 0;
    window.scrollTo(0, 0);
}

export function show(...children) {
    const main = document.getElementById("main");
    main.replaceChildren(...children.filter((c) => c !== null));
    if (state.work?.target === (location.hash || "#/") && !main.querySelector("#work")) {
        const back = el("a", { class: "return", href: "#/", text: t("work.back") });
        back.addEventListener("click", followDestination);
        main.prepend(back);
    }
    // Forms and confirmation steps can occupy the same URL as their
    // starting screen. Re-selecting an unchanged page preserves edits.
    main.toggleAttribute("data-step", !main.hasAttribute("aria-busy"));
    main.removeAttribute("aria-busy");
    main.inert = document.querySelector(".bar").classList.contains("open");
    const current = document.querySelector("#nav a[aria-current] span");
    document.title = state.who && current ? `${current.textContent} · ${t("app.name")}` : t("app.name");
    // Switching languages reloads the route. Keep the one-time recovery
    // sheet in place until the owner has saved it.
    document.getElementById("language").disabled = !!main.querySelector("#recovery-code");
    // A new screen starts at the top, the bar (a phone's menu button) in
    // view; the focus moves to it all the same, for screen readers.
    focusMain();
    const item = main.querySelector("[data-work-item]");
    if (item) focusSection(item);
}

/// To Home: through the hash when it changes, else at once.
export function home() {
    if (location.hash !== "#/") {
        location.hash = "#/";
    } else {
        route();
    }
}

export function focusSection(section) {
    if (!section) return;
    section.tabIndex = -1;
    section.focus({ preventScroll: true });
    section.scrollIntoView({ block: "start" });
}

// Group long administration pages by their existing headings. Jumping
// moves focus in place, without reloading a form or losing unsaved edits.
export function showSections(...parts) {
    const page = [];
    const sections = [];
    const picker = el("select", { "aria-label": t("jump.section") },
                      el("option", { value: "", text: t("jump.section") }));
    let current;
    for (const part of parts) {
        if (!part) continue;
        const heading = part.matches("h2") ? part : part.querySelector(":scope > h2, :scope > caption");
        if (heading) {
            current = el("div", { class: "panel block" });
            page.push(current);
            picker.append(el("option", { value: sections.length, text: heading.textContent }));
            sections.push(current);
        }
        if (current) current.append(part);
        else page.push(part);
    }
    const title = page.findIndex((element) => element.matches("h1"));
    if (title !== -1 && sections.length > 2) {
        picker.addEventListener("change", () => {
            if (picker.value !== "") focusSection(sections[picker.value]);
            picker.value = "";
        });
        page[title] = el("div", { class: "page-head sections" }, page[title], picker);
    }
    show(...page);
}

/// Back to the list (the address is still #/things, so a link would not move).
export function backButton(text) {
    const button = el("button", { type: "button", text });
    button.addEventListener("click", () => route());
    return button;
}

/// To a screen, even the one the address already names.
export function goButton(text, hash) {
    const button = el("button", { type: "button", text });
    button.addEventListener("click", () => {
        if (location.hash === hash) {
            route();
        } else {
            location.hash = hash;
        }
    });
    return button;
}

const compact = matchMedia("(max-width: 56rem)");

function setMenu(open) {
    const menu = document.getElementById("menu");
    const drawer = document.getElementById("drawer");
    const bar = document.querySelector("header.bar");
    if (!open && bar.classList.contains("open") && compact.matches) menu.focus();
    bar.classList.toggle("open", open);
    menu.setAttribute("aria-expanded", String(open));
    menu.setAttribute("aria-label", t(open ? "jump.close" : "nav.menu"));
    const main = document.getElementById("main");
    main.inert = open || main.hasAttribute("aria-busy");
    document.getElementById("jump").inert = open;
    if (open) {
        drawer.scrollTop = 0;
        const target = drawer.querySelector("details[open] a[aria-current]") ?? drawer.querySelector("summary");
        target.focus({ preventScroll: true });
        target.scrollIntoView({ block: "nearest" });
    }
}

// An in-place step (such as Done after registration) shares the address
// of its starting screen. Choosing that screen again must still open it.
function followDestination(event) {
    const link = event.target.closest("a");
    if (!link || event.defaultPrevented || event.metaKey || event.ctrlKey || event.shiftKey || event.altKey) return;
    setMenu(false);
    document.getElementById("switcher").close();
    if (link.hash === location.hash) {
        event.preventDefault();
        const main = document.getElementById("main");
        if (main.hasAttribute("data-step")) route();
        else if (link.hash === "#/work" && main.querySelector("#work-title")) {
            (main.querySelector('.work-list [aria-selected="true"]') ?? main.querySelector("#work-title")).focus();
        }
        else if (link.hash === "#/settings/backups") focusSection(document.getElementById("backups-title"));
        else if (link.hash === "#/things/search" && main.querySelector("#search-text")) {
            main.querySelector("#search-text").focus();
        } else focusMain();
    }
}

// A searchable list of destinations, built from the same translated links
// as the sidebar. Typing never reads a document or submits an action.
function setupSwitcher() {
    const dialog = document.getElementById("switcher");
    const query = document.getElementById("jump-query");
    const list = document.getElementById("destinations");
    const trigger = document.getElementById("jump");
    const menu = document.getElementById("menu");
    const kbd = trigger.querySelector("kbd");
    kbd.textContent = /Mac|iPhone|iPad/.test(navigator.platform) ? "⌘ K" : "Ctrl K";
    const filter = () => {
        const input = query.value.trim();
        const words = input.toLocaleLowerCase().split(/\s+/);
        list.querySelector("[data-record]")?.remove();
        let any = false;
        for (const link of list.children) {
            const match = words.every((word) => link.textContent.toLocaleLowerCase().includes(word));
            link.hidden = !match;
            any ||= match;
        }
        if (/^[0-9a-f]{64}$/i.test(input)) {
            const id = input.toLowerCase();
            list.prepend(el("a", { href: `#/thing/${id}`, "data-record": true },
                            icon("file"), t("jump.record", { id: short(id).text }), icon("arrow")));
            any = true;
        }
        document.getElementById("no-destinations").hidden = any;
        list.scrollTop = 0;
    };
    const open = () => {
        if (trigger.hidden || dialog.open) return;
        setMenu(false);
        const links = Array.from(document.querySelectorAll("#nav a"), (a) =>
            [a.hash, a.dataset.route, a.textContent]);
        links.push(["#/work", "inbox", t("work.title")]);
        if (state.who.role !== "viewer") links.unshift(["#/new", "plus", t("register.button")]);
        links.push(["#/things/search", "search", t("home.find")]);
        if (["owner", "admin"].includes(state.who.role)) {
            links.push(["#/settings/backups", "backup", t("home.manage_backup")]);
        }
        links.push(["#/exchange", "inbox", t("exchange.link")]);
        if (state.who.role !== "viewer") links.push(["#/renew", "backup", t("renew.link")]);
        list.replaceChildren(...links.map(([href, name, label]) =>
            el("a", { href }, icon(name), label, icon("arrow"))));
        query.value = "";
        filter();
        dialog.showModal();
        query.focus();
    };
    trigger.addEventListener("click", open);
    query.addEventListener("input", filter);
    dialog.querySelector("button").addEventListener("click", () => dialog.close());
    dialog.addEventListener("close", () => {
        if (!dialog.open) {
            list.replaceChildren();
            query.value = "";
        }
    });
    dialog.addEventListener("click", (event) => {
        if (event.target === dialog) dialog.close();
    });
    list.addEventListener("click", followDestination);
    dialog.addEventListener("keydown", (event) => {
        if (event.isComposing) return;
        const links = [...list.querySelectorAll("a:not([hidden])")];
        if (event.key === "Enter" && event.target === query) {
            event.preventDefault();
            links[0]?.click();
        } else if (event.key === "ArrowDown" || event.key === "ArrowUp") {
            event.preventDefault();
            const items = [query, ...links];
            const step = event.key === "ArrowDown" ? 1 : -1;
            items[(items.indexOf(event.target) + step + items.length) % items.length].focus();
        }
    });
    document.addEventListener("keydown", (event) => {
        if (event.defaultPrevented || event.isComposing) return;
        if (!trigger.hidden && (event.metaKey || event.ctrlKey) && !event.altKey && !event.shiftKey &&
            event.key.toLowerCase() === "k") {
            event.preventDefault();
            if (dialog.open) dialog.close();
            else open();
        } else if (event.key === "Escape" && menu.getAttribute("aria-expanded") === "true") {
            setMenu(false);
        }
    });
}

// Keep each summary and link in the normal tab order. Arrow keys also let
// someone work down the visible branches without opening the closed ones.
function navigateDirectory(event) {
    if (event.defaultPrevented || event.isComposing || event.altKey || event.ctrlKey ||
        event.metaKey || event.shiftKey) return;
    const item = event.target.closest("summary, a");
    if (!item) return;
    const group = item.closest("details");
    const header = group.querySelector("summary");
    const visible = [...event.currentTarget.querySelectorAll("summary, details[open] a")];
    const i = visible.indexOf(item);
    switch (event.key) {
        case "ArrowRight":
            if (item !== header) return;
            if (group.open) group.querySelector("a").focus();
            else group.open = true;
            break;
        case "ArrowLeft":
            if (item === header) group.open = false;
            else header.focus();
            break;
        case "ArrowUp": visible[i - 1]?.focus(); break;
        case "ArrowDown": visible[i + 1]?.focus(); break;
        case "Home": visible[0].focus(); break;
        case "End": visible.at(-1).focus(); break;
        default: return;
    }
    event.preventDefault();
}

// A compact layout keeps the phone menu independent of the two desktop controls.
function windowControls() {
    const pane = document.getElementById("pane");
    const expand = document.getElementById("expand");
    const visible = !document.body.classList.contains("hide-nav");
    const full = document.body.classList.contains("maximized");
    pane.setAttribute("aria-expanded", String(visible));
    expand.setAttribute("aria-pressed", String(full));
    pane.title = t(visible ? "window.hide" : "window.show");
    expand.title = t(full ? "window.restore" : "window.expand");
    pane.setAttribute("aria-label", pane.title);
    expand.setAttribute("aria-label", expand.title);
    expand.replaceChildren(icon(full ? "restore" : "expand"));
}

export function chrome() {
    setMenu(false);
    document.getElementById("switcher").close();
    const signedIn = state.who !== null;
    document.body.classList.toggle("signed-in", signedIn);
    if (!signedIn) {
        document.body.classList.remove("hide-nav", "maximized");
        for (const branch of document.querySelectorAll("#nav details")) branch.open = true;
    }
    document.getElementById("nav").hidden = !signedIn;
    document.getElementById("jump").hidden = !signedIn;
    document.getElementById("sign-out").hidden = !signedIn;
    const who = document.getElementById("who");
    document.getElementById("pane").hidden = !signedIn;
    document.getElementById("expand").hidden = !signedIn;
    windowControls();
    who.hidden = !signedIn;
    who.title = signedIn
        ? t("session.signed_in_as", { user: state.who.user, role: t(`role.${state.who.role}`) })
        : "";
    who.replaceChildren(icon("people"), el("span", { text: who.title }));
    const hash = location.hash;
    const current = hash.startsWith("#/things") || hash.startsWith("#/new") || hash.startsWith("#/renew") ||
                    hash.startsWith("#/thing/") || hash.startsWith("#/instance/") ||
                    hash.startsWith("#/act/") ? "things"
        : hash.startsWith("#/create/") ? "rules"
        : hash.startsWith("#/projects") ? "projects"
        : hash.startsWith("#/exchange") ? "home"
        : hash.startsWith("#/parties") || hash.startsWith("#/access/") ? "parties"
        : hash.startsWith("#/people") ? "people"
        : hash.startsWith("#/automation") ? "automation"
        : hash.startsWith("#/scripts") || hash.startsWith("#/script/") ? "scripts"
        : hash.startsWith("#/approval") ? "approvals"
        : hash.startsWith("#/reports") ? "reports"
        : hash.startsWith("#/certificates") ? "certificates"
        : hash.startsWith("#/kinds") ? "kinds"
        : hash.startsWith("#/rules") ? "rules"
        : hash.startsWith("#/verify") ? "verify"
        : hash === "#/node" ? "node"
        : hash.startsWith("#/settings") ? "settings" : "home";
    for (const link of document.querySelectorAll("#nav a")) {
        if (link.dataset.route === current) {
            link.setAttribute("aria-current", "page");
            link.closest("details").open = true;
            if (!compact.matches) link.scrollIntoView({ block: "nearest" });
        } else {
            link.removeAttribute("aria-current");
        }
    }
}

export function mountShell(render, signOut) {
    renderRoute = render;
    document.getElementById("language").addEventListener("change", async (event) => {
        if (await setLanguage(event.target.value)) {
            status("");
            route();
        }
    });
    for (const element of document.querySelectorAll("[data-icon]")) {
        element.prepend(icon(element.dataset.icon));
    }
    document.getElementById("menu").append(icon("close"));
    for (const heading of document.querySelectorAll("#nav summary")) heading.prepend(folder());
    document.getElementById("pane").addEventListener("click", () => {
        document.body.classList.toggle("hide-nav");
        windowControls();
    });
    document.getElementById("expand").addEventListener("click", () => {
        document.body.classList.toggle("maximized");
        windowControls();
    });
    setupSwitcher();
    document.querySelector(".skip").addEventListener("click", (event) => {
        event.preventDefault();
        setMenu(false);
        focusMain();
    });
    compact.addEventListener("change", () => setMenu(false));
    document.getElementById("shade").addEventListener("click", () => setMenu(false));
    document.getElementById("sign-out").addEventListener("click", signOut);
    document.getElementById("menu").addEventListener("click", () => {
        setMenu(!document.querySelector("header.bar").classList.contains("open"));
    });
    const nav = document.getElementById("nav");
    nav.addEventListener("click", followDestination);
    nav.addEventListener("keydown", navigateDirectory);
    window.addEventListener("hashchange", route);
    route();
}
