// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Cirraya

// Small DOM and display helpers. Children are nodes or plain text, including
// values read from the ledger and text supplied by the user.

import { state, t, workTarget } from "./session.js";

/// An element with attributes and children (strings become text nodes).
export function el(tag, attributes = {}, ...children) {
    const element = document.createElement(tag);
    for (const [name, value] of Object.entries(attributes)) {
        if (name === "text") {
            element.textContent = value;
        } else if (value !== undefined && value !== null && value !== false) {
            element.setAttribute(name, value === true ? "" : String(value));
        }
    }
    for (const child of children.flat()) {
        if (child !== null && child !== undefined) {
            element.append(typeof child === "string" ? document.createTextNode(child) : child);
        }
    }
    return element;
}

// Small line drawings stay local, including in a console with no network.
// Only the paths in this table are drawn. Labels always come from the catalog.
const paths = {
    projects: "M3 4h18v16H3zM3 9h18M9 9v11m6-11v11M5 12h2m4 3h2m4-3h2",
    home: "M3 10 12 3l9 7v10a1 1 0 0 1-1 1h-5v-7H9v7H4a1 1 0 0 1-1-1z",
    approvals: "M9 5H6a2 2 0 0 0-2 2v12a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V7a2 2 0 0 0-2-2h-3M9 3h6v4H9zM8 14l3 3 5-6",
    things: "M3 7h7l2 2h9v10a1 1 0 0 1-1 1H4a1 1 0 0 1-1-1zM5 4h6l2 2h6",
    verify: "M12 2 4 5v6q0 7 8 11 8-4 8-11V5zM8.5 11.5l2.5 2.6 4.8-5",
    reports: "M3 3v18h18M8 16v-5m5 5V5m5 11V8",
    kinds: "M3 3h7v7H3zM14 3h7v7h-7zM3 14h7v7H3zM14 14h7v7h-7z",
    rules: "M7 3h13v18H7a3 3 0 0 1-3-3V6a3 3 0 0 1 3-3zM4 18a3 3 0 0 1 3-3h13M9 8h6",
    certificates: "M15 14v7l-3-2-3 2v-7M19 9A7 7 0 1 1 5 9a7 7 0 0 1 14 0ZM9.5 9l1.5 1.5 3.5-3.5",
    scripts: "M7 7l-5 5 5 5m10-10 5 5-5 5M14 4l-4 16",
    people: "M13 8a4 4 0 1 1-8 0 4 4 0 0 1 8 0ZM2 20a7 6 0 0 1 14 0m1-15a3 3 0 0 1 0 6m1 4q4 1 4 5",
    parties: "M9 8V5H3v14H1m2 0h20M9 19V9l6-5 6 5v10M13 12h.1m3.9 0h.1M13 15h.1m3.9 0h.1",
    automation: "M3 3h7v6H3zM14 15h7v6h-7zM7 9v6q0 3 3 3h4M14 6h4q2 0 2 2v2m-3-2 3 3 3-3",
    node: "M3 3h18v6H3zM3 12h18v6H3zM6 6h1m-1 9h1m5 3v3m-5 0h10",
    settings: "M3 6h9m4 0h5M3 12h4m4 0h10M3 18h11m4 0h3M16 6a2 2 0 1 1-4 0 2 2 0 0 1 4 0ZM11 12a2 2 0 1 1-4 0 2 2 0 0 1 4 0ZM18 18a2 2 0 1 1-4 0 2 2 0 0 1 4 0Z",
    language: "M22 12a10 10 0 1 1-20 0 10 10 0 0 1 20 0ZM2 12h20M12 2q-8 10 0 20 8-10 0-20Z",
    logout: "M10 4H4v16h6M9 12h12m-5-5 5 5-5 5",
    search: "M18 10.5a7.5 7.5 0 1 1-15 0 7.5 7.5 0 0 1 15 0ZM16 16l5 5",
    arrow: "M5 12h14m-6-6 6 6-6 6",
    next: "M9 6l6 6-6 6",
    plus: "M5 12h14M12 5v14",
    menu: "M3 6h18M3 12h18M3 18h18",
    pane: "M3 4h18v16H3zM9 4v16",
    expand: "M3 4h18v16H3zM3 7h18",
    restore: "M7 8V3h14v13h-4M3 8h14v13H3zM3 11h14",
    close: "M6 6l12 12M6 18 18 6",
    check: "M4 12l5 5L20 6",
    key: "M14 9a6 6 0 1 1-3.5-5.45A6 6 0 0 1 14 9ZM13 12l8 8m-5-5 3-3m0 6 2-2M7 8h.1",
    file: "M5 3h9l5 5v13H5zM14 3v6h5m-10 4h6m-6 4h4",
    instances: "M3 7l9-5 9 5v10l-9 5-9-5zM3 7l9 5 9-5m-9 5v10",
    inbox: "M2 13l4-9h12l4 9v7H2zM2 13h6l2 3h4l2-3h6",
    backup: "M3 11a9 9 0 1 1 2 7M3 5v6h6m3-4v6l4 2",
    refresh: "M3 10a9 9 0 0 1 16-4l2 2m0-6v6h-6m6 6a9 9 0 0 1-16 4l-2-2m0 6v-6h6",
    upload: "M4 15v5h16v-5m-8 0V3m-5 5 5-5 5 5",
    copy: "M8 8h12v13H8zM4 16H3V3h12v1",
};

function drawing(tag, attributes) {
    const shape = document.createElementNS("http://www.w3.org/2000/svg", tag);
    for (const [name, value] of Object.entries(attributes)) shape.setAttribute(name, value);
    return shape;
}

export function icon(name) {
    const svg = drawing("svg", { class: "icon", viewBox: "0 0 24 24", "aria-hidden": "true" });
    svg.append(drawing("path", { d: paths[name] }));
    return svg;
}

// A two-tone tab folder for each branch of the navigation.
export function folder() {
    const svg = drawing("svg", { class: "folder", viewBox: "0 0 18 16", "aria-hidden": "true" });
    svg.append(drawing("path", { d: "M1 13V2h6l2 2h6v9z", fill: "var(--folder)", stroke: "currentColor" }),
               drawing("path", { d: "M1 14l2-8h14l-2 8z", fill: "var(--folder)", stroke: "currentColor" }),
               drawing("path", { d: "M4 7h12", stroke: "var(--light)" }));
    return svg;
}

export function status(text) {
    document.getElementById("status").textContent = text;
}

export function problem(message) {
    return el("div", { class: "error", role: "alert" },
              el("strong", { text: t("error.title") }), el("p", { text: message }));
}

export function field(id, label, hint, attributes = {}) {
    const input = el("input", { id, "aria-describedby": `${id}-hint`, ...attributes });
    return [el("div", { class: "field" }, el("label", { for: id, text: label }), input,
               el("span", { id: `${id}-hint`, class: "hint", text: hint })), input];
}

/// A message for the next screen only.
export function flash() {
    const message = state.flash;
    state.flash = null;
    return message ? el("p", { class: "notice", role: "status", text: message }) : null;
}

export function readProblem(error, message, again) {
    const denied = error?.status === 403;
    const box = problem(denied ? t("work.denied") : message);
    if (!denied) {
        const retry = el("button", { type: "button", text: t("work.retry") });
        retry.addEventListener("click", () => {
            retry.disabled = true;
            again();
        });
        box.append(retry);
    }
    return box;
}

export function table(caption, columns, rows, workKey) {
    if (rows.length === 0) {
        return [el("h2", { text: caption }), el("p", { text: t("things.none") })];
    }
    const head = el("tr", {}, columns.map(([key]) => el("th", { scope: "col", text: t(key) })));
    const body = rows.map((row) =>
        el("tr", { "data-work-item": workKey && workTarget(workKey(row)) },
           columns.map(([key, cell]) => {
            const value = cell(row);
            if (value instanceof Node) {
                return el("td", { "data-label": t(key) }, value);
            }
            return el("td", { "data-label": t(key), class: value.id ? "id" : null,
                              text: value.text ?? value });
        })));
    return [el("table", {}, el("caption", { text: caption }), el("thead", {}, head),
               el("tbody", {}, body))];
}

export const short = (id) => ({ id: true, text: `${id.slice(0, 12)}...` });

/// A file's size in the reader's units.
export function sizeText(bytes) {
    const format = (n, unit) => t(unit, { n: new Intl.NumberFormat(state.language,
                                                                     { maximumFractionDigits: 1 })
                                                 .format(n) });
    if (bytes < 1024) {
        return format(bytes, "size.bytes");
    }
    if (bytes < 1024 * 1024) {
        return format(bytes / 1024, "size.kib");
    }
    return format(bytes / (1024 * 1024), "size.mib");
}

export const yesNo = (value) => t(value ? "value.yes" : "value.no");

/// The browser's offset from UTC, as reports take it (+08:00).
export function utcOffset() {
    const minutes = -new Date().getTimezoneOffset();
    const abs = Math.abs(minutes);
    return `${minutes < 0 ? "-" : "+"}${String(Math.floor(abs / 60)).padStart(2, "0")}:${String(abs % 60).padStart(2, "0")}`;
}

export const isoText = (iso) => (iso ? timeText(new Date(iso).getTime()) : "");

export const timeText = (ms) => new Intl.DateTimeFormat(state.language, { dateStyle: "medium", timeStyle: "short" })
    .format(new Date(ms));
