// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Cirraya

// Manage document kinds. The registration screen also offers the kind form.

import { api } from "./api.js";
import { el, field, icon, problem } from "./elements.js";
import { encodingOf, encodingText } from "./ranges.js";
import { state, t } from "./session.js";
import { focusSection, navigation, route, show } from "./shell.js";

/// A kind's record type, suggested from its name (the user may change it):
/// the name in lower case, spaces as dashes, version 1.
function kindType(name) {
    const slug = name.trim().toLowerCase().replace(/\s+/g, "-");
    return slug ? `${slug}/1` : "";
}

export async function kindsScreen() {
    const visit = navigation;
    const listed = await api("GET", "kinds");
    const create = listed.may_change && listed.kinds.length
        ? el("button", { type: "button", class: "primary" }, icon("plus"), t("register.define")) : null;
    create?.addEventListener("click", () => {
        focusSection(document.getElementById("kind-new"));
        document.getElementById("kind-name").focus({ preventScroll: true });
    });
    const cards = el("div", { class: "templates" });
    const parts = [el("div", { class: "page-head" }, el("h1", { text: t("kinds.title") }), create),
                   el("p", { class: "hint", text: t("kinds.hint") }),
                   listed.kinds.length ? cards : el("p", { text: t("kinds.none") })];
    for (const kind of listed.kinds) {
        const fields = el("ul", {}, kind.fields.map((f) => el("li", {
            text: t(f.private ? "kinds.field_private" : "kinds.field_public",
                    { name: f.label || f.name, type: t(`field.${f.type}`) }) +
                  (f.required ? t("kinds.required") : "") +
                  (f.provable ? t("kinds.provable_mark", { encoding: encodingText(encodingOf(f.provable)) }) : ""),
        })));
        const section = el("section", { class: "kind", "aria-labelledby": `kind-${kind.type}` },
                           el("h2", { id: `kind-${kind.type}`, text: kind.name }),
                           el("p", { class: "id", text: kind.type }),
                           kind.description ? el("p", { text: kind.description }) : null,
                           fields, el("p", { text: t(`kinds.files.${kind.files}`) }),
                           kind.printed?.length
                               ? el("p", { text: t("kinds.printed_list", { fields: kind.printed.join(", ") }) })
                               : null,
                           kind.answers?.length
                               ? el("p", { text: t("kinds.answers_list", { fields: kind.answers.join(", ") }) })
                               : null);
        const actions = el("div", { class: "actions" });
        if (state.who.role !== "viewer") {
            actions.append(el("a", { href: `#/new?kind=${encodeURIComponent(kind.type)}`,
                                     "aria-label": t("kinds.use_label", { name: kind.name }) },
                              t("kinds.use"), icon("arrow")));
        }
        if (listed.may_change) {
            const remove = el("button", { type: "button", text: t("kinds.remove"),
                                          "aria-label": t("kinds.remove_label", { name: kind.name }) });
            remove.addEventListener("click", async () => {
                await api("POST", "kinds", { remove: kind.type });
                route();
            });
            actions.append(remove);
        }
        if (actions.childElementCount) section.append(actions);
        cards.append(section);
    }
    if (listed.may_change) {
        parts.push(kindForm());
    }
    if (visit !== navigation) return;
    show(...parts);
}

/// The form that defines a kind: a name, its fields, and its files.
export function kindForm() {
    const [nameField, name] = field("kind-name", t("kinds.name"), t("kinds.name_hint"),
                                    { maxlength: 64 });
    const [typeField, type] = field("kind-type", t("kinds.type"), t("kinds.type_hint"),
                                    { maxlength: 128, spellcheck: "false" });
    let typed = false;
    type.addEventListener("input", () => { typed = true; });
    name.addEventListener("input", () => {
        if (!typed) {
            type.value = kindType(name.value);
        }
    });
    const rows = el("div", { class: "kind-fields" });
    let count = 0;
    const addRow = () => {
        count += 1;
        const n = count;
        const label = el("input", { id: `kind-field-${n}`, maxlength: 64,
                                    "aria-label": t("kinds.field_name", { n }) });
        const kindOf = el("select", { "aria-label": t("kinds.field_type", { n }) },
                          ["text", "number", "date", "yes-no"].map((v) =>
                              el("option", { value: v, text: t(`field.${v}`) })));
        const secret = el("input", { type: "checkbox", checked: true });
        const required = el("input", { type: "checkbox" });
        const printed = el("input", { type: "checkbox" });
        const answers = el("input", { type: "checkbox" });
        // A private number or date may be provable later without being
        // shown (v0.22): off by default; a number's decimal places, and its
        // currency if it is an amount of money.
        const provable = el("input", { type: "checkbox" });
        const places = el("input", { type: "number", min: 0, max: 18, value: 0, inputmode: "numeric",
                                     "aria-label": t("kinds.provable_places", { n }) });
        const currency = el("input", { type: "text", maxlength: 3, size: 4, spellcheck: "false",
                                       autocapitalize: "characters", placeholder: "HKD",
                                       "aria-label": t("kinds.provable_currency", { n }) });
        const numberPart = el("span", { class: "provable-number" },
                              el("label", {}, t("kinds.provable_places_label"), " ", places), " ",
                              el("label", {}, t("kinds.provable_currency_label"), " ", currency));
        const provablePart = el("span", {},
                                el("label", { class: "check" }, provable, " ", t("kinds.provable")),
                                numberPart);
        const redraw = () => {
            const kind = kindOf.value;
            provablePart.hidden = kind !== "number" && kind !== "date";
            if (provablePart.hidden) {
                provable.checked = false;
            }
            numberPart.hidden = kind !== "number" || !provable.checked;
        };
        kindOf.addEventListener("change", redraw);
        provable.addEventListener("change", () => {
            // What is proven without being shown is never public.
            if (provable.checked) {
                secret.checked = true;
            }
            redraw();
        });
        secret.addEventListener("change", () => {
            if (!secret.checked) {
                provable.checked = false;
                redraw();
            }
        });
        redraw();
        const row = el("fieldset", { class: "kind-field" },
                       el("legend", { text: t("kinds.field", { n }) }),
                       el("label", { for: `kind-field-${n}`, text: t("kinds.field_label") }), label,
                       kindOf,
                       el("label", { class: "check" }, secret, " ", t("kinds.private")),
                       el("label", { class: "check" }, required, " ", t("kinds.required_box")),
                       el("label", { class: "check" }, printed, " ", t("kinds.printed")),
                       el("label", { class: "check" }, answers, " ", t("kinds.answers")),
                       provablePart);
        const encoding = () => {
            if (!provable.checked || provablePart.hidden) {
                return null;
            }
            if (kindOf.value === "date") {
                return "date";
            }
            const scale = Math.max(0, Math.trunc(Number(places.value) || 0));
            const code = currency.value.trim().toUpperCase();
            return code ? `money:${code}:${scale}` : scale ? `number:${scale}` : "number";
        };
        row.read = () => ({ name: label.value.trim(), type: kindOf.value, private: secret.checked,
                            required: required.checked, printed: printed.checked,
                            answers: answers.checked, provable: encoding() });
        rows.append(row);
        label.focus();
    };
    const more = el("button", { type: "button", text: t("kinds.add_field") });
    more.addEventListener("click", addRow);
    const files = el("select", { id: "kind-files" },
                     ["optional", "required", "none"].map((v) =>
                         el("option", { value: v, text: t(`kinds.files.${v}`) })));
    const keep = el("input", { type: "checkbox", id: "kind-keep", checked: true });
    const notice = el("div");
    const save = el("button", { type: "submit", class: "primary", text: t("kinds.save") });
    const form = el("form", { novalidate: true, "aria-labelledby": "kind-new" },
                    el("h2", { id: "kind-new", text: t("kinds.new") }), nameField, typeField, rows,
                    more,
                    el("div", { class: "field" }, el("label", { for: "kind-files", text: t("kinds.files_label") }), files),
                    el("label", { class: "check" }, keep, " ", t("kinds.keep")), notice, save);
    addRow();
    form.addEventListener("submit", async (event) => {
        event.preventDefault();
        const fields = [...rows.children].map((r) => r.read()).filter((f) => f.name);
        try {
            await api("POST", "kinds", {
                sheet: 1, kind: "document", type: type.value.trim(), name: name.value.trim(),
                fields: fields.map((f) => ({ name: f.name, label: f.name, type: f.type,
                                             private: f.private, required: f.required,
                                             ...(f.provable ? { provable: f.provable } : {}) })),
                files: files.value, keep_files: keep.checked,
                ...(fields.some((f) => f.printed)
                    ? { printed: fields.filter((f) => f.printed).map((f) => f.name) } : {}),
                ...(fields.some((f) => f.answers)
                    ? { answers: fields.filter((f) => f.answers).map((f) => f.name) } : {}),
            });
            route();
        } catch (error) {
            notice.replaceChildren(problem(t("error.server", { message: error.message })));
        }
    });
    return form;
}
