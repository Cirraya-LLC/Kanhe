// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Cirraya

// The structure of a rules sheet, draft storage and its editable form.

import { el } from "./elements.js";
import { LANGUAGES, RULES_DRAFT, state, store, stored, t } from "./session.js";

/// The rules sheet's shape, which the form follows. Each key holds a piece
/// of Bo text as written (names, types, values, conditions, in any
/// language), a piece that may stay empty, a yes or no, a choice, a list, or
/// a group of its own; `rules.CONTEXT.KEY` is its label in the catalogs (a
/// list's items `.item`, its button `.add`, a hint `.hint`). The compiler
/// checks the source the sheet writes, so the page checks nothing but what
/// is missing.
const OUTCOMES = ["done", "fails", "expires"];
const piece = { kind: "piece" };
const maybe = { kind: "maybe" };
const yes = { kind: "yes" };

/// A whole number from 1: how many approvals a line asks.
const wholeNumber = { kind: "count" };
const choice = (values, optional = false) => ({ kind: "choice", values, optional });
const listOf = (of) => ({ kind: "list", of });
const group = (context, keys) => ({ kind: "group", context, keys });

const ASSIGN = group("assign", [["name", piece], ["value", piece]]);
const REQUEST = group("request", [["kind", piece], ["to", maybe], ["with", listOf(ASSIGN)],
                                  ["within", piece]]);
const EFFECTS = [["from", listOf(piece), "effects"], ["to_state", maybe, "effects"],
                 ["set", listOf(ASSIGN), "effects"], ["requests", listOf(REQUEST), "effects"]];
const SHEET = group("sheet", [
    ["contract", piece],
    ["parties", listOf(piece)],
    ["thing", group("thing", [
        ["word", piece], ["name", piece],
        ["fields", listOf(group("field", [["name", piece], ["type", piece], ["default", maybe]]))],
    ])],
    ["actions", listOf(group("action", [
        ["action", piece], ["by", maybe], ["to", maybe],
        ["inputs", listOf(group("input", [["name", piece], ["type", piece]]))],
        ["requires", listOf(piece)], ["consent_of", listOf(piece)], ["in_person", yes],
        ["in_person_over", maybe],
        // Requirements of approvals: how many people of the home, of whom,
        // in person or not, within how long, above what (Bo).
        ["approvals", listOf(group("approval", [["count", wholeNumber], ["by", maybe], ["in_person", yes],
                                                ["within", piece], ["guard", maybe]]))],
        ["agents_propose", yes], ["agents_approve", yes], ...EFFECTS,
    ]))],
    ["rules", listOf(group("rule", [["when", piece], ["do", listOf(piece)], ...EFFECTS]))],
    ["answers", listOf(group("answer", [["kind", piece], ["outcome", choice(OUTCOMES)],
                                        ["do", listOf(piece)], ...EFFECTS]))],
    ["tests", listOf(group("test", [
        ["name", maybe],
        ["steps", listOf(group("step", [
            ["party", piece], ["action", piece], ["outcome", choice(OUTCOMES, true)],
            ["args", listOf(piece)], ["to", maybe], ["by", maybe], ["with", listOf(ASSIGN)],
            ["expect", maybe],
        ]))],
    ]))],
]);

export const RULES_INPUT = 256 * 1024;

/// The editor's draft, kept in this tab (sessionStorage) so that a reload
/// does not lose it.
export function saveDraft(draft) {
    store(sessionStorage, RULES_DRAFT, JSON.stringify({
        sheet: sheetToSend(draft.sheet), source: draft.source, view: draft.view,
        language: draft.language, name: draft.name ?? null,
    }));
}

export function loadDraft() {
    try {
        const saved = JSON.parse(stored(sessionStorage, RULES_DRAFT) ?? "null");
        if (saved === null || typeof saved !== "object" || typeof saved.source !== "string") {
            return null;
        }
        return { sheet: openedSheet(saved.sheet ?? {}), source: saved.source,
                 view: saved.view === "text" ? "text" : "form", problems: [], packs: undefined,
                 language: LANGUAGES.includes(saved.language) ? saved.language : state.language,
                 name: typeof saved.name === "string" ? saved.name : undefined };
    } catch {
        return null;
    }
}
export const mayWriteRules = () => state.who.role === "owner" || state.who.role === "admin";

function blank(desc) {
    switch (desc.kind) {
    case "piece":
        return "";
    case "maybe":
        return null;
    case "yes":
        return false;
    case "count":
        return 1;
    case "choice":
        return desc.optional ? null : desc.values[0];
    case "list":
        return [];
    default:
        return Object.fromEntries(desc.keys.map(([key, d]) => [key, blank(d)]));
    }
}

/// A sheet read from the compiler or a file, every key the form shows filled in.
function filled(desc, value) {
    switch (desc.kind) {
    case "list":
        return Array.isArray(value) ? value.map((v) => filled(desc.of, v)) : [];
    case "group": {
        const object = value !== null && typeof value === "object" ? value : {};
        return Object.fromEntries(desc.keys.map(([key, d]) => [key, filled(d, object[key])]));
    }
    case "yes":
        return value === true;
    case "count":
        return Number.isInteger(value) && value > 0 ? value : 1;
    case "piece":
        return typeof value === "string" ? value : "";
    default:
        return typeof value === "string" ? value : blank(desc);
    }
}

export function openedSheet(value) {
    const sheet = { packs: Array.isArray(value.packs) ? [...value.packs] : [],
                    ...filled(SHEET, value) };
    if (sheet.thing.word === "") {
        sheet.thing.word = "thing";
    }
    return sheet;
}

export function newSheet() {
    return openedSheet({ parties: [""] });
}

/// What the compiler gets: pieces without spaces at either end, empty
/// optional pieces left out, and no kind block when the kind has no name
/// and no fields.
function sendable(desc, value) {
    switch (desc.kind) {
    case "piece":
        return value.trim();
    case "maybe": {
        const text = (value ?? "").trim();
        return text === "" ? null : text;
    }
    case "list":
        return value.map((v) => sendable(desc.of, v));
    case "group":
        return Object.fromEntries(desc.keys.map(([key, d]) => [key, sendable(d, value[key])]));
    default:
        return value;
    }
}

export function sheetToSend(sheet) {
    const out = { sheet: 1, kind: "rules", packs: sheet.packs, ...sendable(SHEET, sheet) };
    if (out.thing.name === "" && out.thing.fields.length === 0) {
        out.thing = null;
    }
    return out;
}

/// The pieces left empty that must be filled in.
export function missingPieces(sheet) {
    const out = [];
    const walk = (desc, value, path) => {
        if (desc.kind === "piece" && value.trim() === "") {
            out.push({ path, message: t("rules.required") });
        } else if (desc.kind === "list") {
            value.forEach((v, i) => walk(desc.of, v, `${path}/${i}`));
        } else if (desc.kind === "group") {
            desc.keys.forEach(([key, d]) => walk(d, value[key], `${path}/${key}`));
        }
    };
    const kind = sheetToSend(sheet).thing !== null;
    for (const [key, d] of SHEET.keys) {
        if (key !== "thing" || kind) {
            walk(d, sheet[key], `/${key}`);
        }
    }
    return out;
}

/// A sheet path in the reader's words: "Action 1 › Condition 2".
function placeOf(path) {
    const names = [];
    let desc = SHEET;
    let labelKey = null;
    const parts = (path ?? "").split("/").slice(1);
    for (let i = 0; i < parts.length; i++) {
        if (desc.kind === "group") {
            const entry = desc.keys.find(([key]) => key === parts[i]);
            if (!entry) {
                if (parts[i] === "packs") {
                    names.push(t("rules.packs"));
                }
                break;
            }
            labelKey = `rules.${entry[2] ?? desc.context}.${parts[i]}`;
            desc = entry[1];
            if (desc.kind !== "list" || i === parts.length - 1) {
                names.push(t(labelKey));
            }
        } else if (desc.kind === "list") {
            names.push(t(`${labelKey}.item`, { n: Number(parts[i]) + 1 }));
            desc = desc.of;
        } else {
            break;
        }
    }
    return names.join(" › ");
}

function hintOf(labelKey, id) {
    const key = `${labelKey}.hint`;
    return state.english[key] === undefined ? null
                                             : el("span", { id, class: "hint", text: t(key) });
}

/// The form for one key of a group (or one item of a list): its inputs
/// write into the sheet as the person types; adding or removing an item
/// draws the form again, focused on `path`.
function formPart(desc, holder, key, path, labelKey, redraw) {
    const value = holder[key];
    const id = `rules${path.replace(/\//g, "-")}`;
    switch (desc.kind) {
    case "piece":
    case "maybe": {
        const hint = hintOf(labelKey, `${id}-hint`);
        const input = el("input", { id, value: value ?? "", spellcheck: "false",
                                    autocomplete: "off", maxlength: 4096,
                                    "aria-describedby": hint ? `${id}-hint` : null });
        input.addEventListener("input", () => {
            holder[key] = input.value;
        });
        return el("div", { class: "field", "data-path": path },
                  el("label", { for: id, text: t(labelKey) }), input, hint);
    }
    case "yes": {
        const box = el("input", { type: "checkbox", id, checked: value });
        box.addEventListener("change", () => {
            holder[key] = box.checked;
        });
        return el("label", { class: "check", "data-path": path }, box, " ", t(labelKey));
    }
    case "count": {
        const hint = hintOf(labelKey, `${id}-hint`);
        const input = el("input", { id, type: "number", min: 1, max: 16, value: String(value),
                                    inputmode: "numeric", "aria-describedby": hint ? `${id}-hint` : null });
        input.addEventListener("input", () => {
            const n = Number(input.value);
            holder[key] = Number.isInteger(n) && n > 0 ? n : 1;
        });
        return el("div", { class: "field", "data-path": path },
                  el("label", { for: id, text: t(labelKey) }), input, hint);
    }
    case "choice": {
        const select = el("select", { id },
                          desc.optional ? el("option", { value: "", text: t("rules.outcome.none") })
                                        : null,
                          desc.values.map((v) => el("option", { value: v, selected: value === v,
                                                                text: t(`rules.outcome.${v}`) })));
        select.addEventListener("change", () => {
            holder[key] = select.value === "" ? null : select.value;
        });
        return el("div", { class: "field", "data-path": path },
                  el("label", { for: id, text: t(labelKey) }), select);
    }
    case "list": {
        const items = value.map((item, i) => {
            const itemPath = `${path}/${i}`;
            const name = t(`${labelKey}.item`, { n: i + 1 });
            const remove = el("button", { type: "button", class: "remove", text: t("rules.remove"),
                                          "aria-label": t("rules.remove_label", { what: name }) });
            remove.addEventListener("click", () => {
                value.splice(i, 1);
                redraw(path);
            });
            if (desc.of.kind === "group") {
                return groupPart(desc.of, item, itemPath, name, redraw, remove);
            }
            const input = el("input", { id: `rules${itemPath.replace(/\//g, "-")}`, value: item,
                                        spellcheck: "false", autocomplete: "off", maxlength: 4096,
                                        "aria-label": name });
            input.addEventListener("input", () => {
                value[i] = input.value;
            });
            return el("div", { class: "item", "data-path": itemPath }, input, remove);
        });
        const add = el("button", { type: "button", class: "add", text: t(`${labelKey}.add`) });
        add.addEventListener("click", () => {
            value.push(blank(desc.of));
            redraw(`${path}/${value.length - 1}`);
        });
        return el("fieldset", { class: "list", "data-path": path },
                  el("legend", { text: t(labelKey) }), hintOf(labelKey), items, add);
    }
    default:
        return groupPart(desc, value, path, t(labelKey), redraw);
    }
}

function groupPart(desc, value, path, legend, redraw, extra = null) {
    return el("fieldset", { class: "group", "data-path": path }, el("legend", { text: legend }),
              desc.keys.map(([key, d, context]) =>
                  formPart(d, value, key, `${path}/${key}`, `rules.${context ?? desc.context}.${key}`,
                           redraw)),
              extra);
}

/// The packs, as boxes to tick: a pack's words mean something only where
/// its box is ticked.
function packsPart(draft) {
    const boxes = (draft.packs ?? []).map((pack) => {
        const box = el("input", { type: "checkbox", checked: draft.sheet.packs.includes(pack.id) });
        box.addEventListener("change", () => {
            const others = draft.sheet.packs.filter((id) => id !== pack.id);
            draft.sheet.packs = box.checked ? [...others, pack.id] : others;
        });
        return el("label", { class: "check" }, box, " ",
                  t("rules.pack", { name: pack.name ?? pack.id, words: pack.words }));
    });
    return el("fieldset", { class: "list", "data-path": "/packs" },
              el("legend", { text: t("rules.packs") }),
              el("p", { class: "hint", text: t("rules.packs_hint") }), boxes);
}

/// Each problem shown on the part of the form it belongs to (or on the
/// nearest part that holds it).
function markProblems(area, problems) {
    problems.forEach((problem, n) => {
        let path = problem.path ?? "";
        let target = null;
        while (path !== "") {
            target = area.querySelector(`[data-path="${CSS.escape(path)}"]`);
            if (target) {
                break;
            }
            path = path.slice(0, path.lastIndexOf("/"));
        }
        if (!target) {
            return;
        }
        const id = `rules-problem-${n}`;
        const note = el("p", { id, class: problem.severity === "warning" ? "problem warning" : "problem",
                               text: t(problem.severity === "warning" ? "rules.warning" : "rules.error",
                                       { message: problem.message }) });
        const legend = target.querySelector(":scope > legend");
        if (legend) {
            legend.after(note);
        } else {
            target.append(note);
        }
        const input = target.querySelector(":scope > input, :scope > select, :scope > label > input");
        if (input) {
            input.setAttribute("aria-invalid", "true");
            const described = input.getAttribute("aria-describedby");
            input.setAttribute("aria-describedby", described ? `${described} ${id}` : id);
        }
    });
}

/// The sheet's form, drawn again whenever an item comes or goes (its
/// problems then forgotten: their places have moved).
export function sheetForm(draft, moved) {
    const area = el("div", { class: "rules-form" });
    const redraw = (focus) => {
        draft.problems = [];
        moved();
        draw(focus);
    };
    const draw = (focus) => {
        const sheet = draft.sheet;
        area.replaceChildren(packsPart(draft),
                             ...SHEET.keys.map(([key, d]) =>
                                 formPart(d, sheet, key, `/${key}`, `rules.sheet.${key}`, redraw)));
        markProblems(area, draft.problems);
        if (focus) {
            const target = area.querySelector(`[data-path="${CSS.escape(focus)}"]`);
            const control = target?.querySelector("input, select") ?? target;
            const list = focus.match(/\/\d+$/) ? null : target?.querySelector(":scope > button.add");
            (list ?? control)?.focus();
        }
    };
    draw();
    area.redraw = () => draw();
    return area;
}

/// A problem in the list above the results: where (a place in the form, or
/// a line of the text), and a button that goes there.
export function problemsPanel(problems, go) {
    if (problems.length === 0) {
        return null;
    }
    const errors = problems.some((p) => p.severity !== "warning");
    return el("div", { class: errors ? "error" : "notice", role: "alert" },
              el("strong", { text: t("rules.problems", { n: problems.length }) }),
              el("ul", {}, problems.map((p) => {
                  const where = p.line ? t("rules.at_line", { line: p.line, message: p.message })
                      : p.path ? t("rules.at_place", { place: placeOf(p.path), message: p.message })
                      : p.message;
                  const button = el("button", { type: "button", class: "link", text: where });
                  button.addEventListener("click", () => go(p));
                  return el("li", { class: p.severity === "warning" ? null : "bad" }, button);
              })));
}

/// The compiler's problems in the page's terms.
export const problemsOf = (diagnostics, withLines) => (diagnostics ?? []).map((d) => ({
    path: d.path ?? null, severity: d.severity, message: d.message,
    line: withLines && d.span?.line > 0 ? d.span.line : null,
}));

export function languageName(language) {
    return document.querySelector(`#language option[value="${language}"]`)?.textContent ?? language;
}

export function slug(text) {
    return text.trim().toLowerCase().replace(/[^\p{L}\p{N}]+/gu, "-").replace(/^-|-$/g, "") || "rules";
}
