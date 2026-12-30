// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Cirraya

// Prepare, review and submit contract calls, including approval of a proposal.

import { api } from "./api.js";
import { el, field, problem, status, timeText } from "./elements.js";
import { saveDownload } from "./files.js";
import { state, t } from "./session.js";
import { backButton, navigation, route, show } from "./shell.js";
import { approveScreen } from "./signing.js";

/// A value a call takes, as an input of the form: drawn by its type (the
/// compiler's encoded type, with its words in the reader's language), read
/// back as the compiler takes it (a text as typed, yes or no, a ledger id, a
/// list one item a line, anything else written as Bo writes it).
function valueInput(input, id, ledger, choices, receipt) {
    const type = input.type;
    const hintId = `${id}-hint`;
    const label = el("label", { for: id, text: input.optional ? t("thing.optional", { name: input.label })
                                                             : input.label });
    const hint = el("span", { id: hintId, class: "hint",
                              text: input.initial ? t("thing.type_default", { type: input.type_text,
                                                                               initial: input.initial })
                                                  : input.type_text });
    let control;
    let read;
    if (type === "yes_no") {
        control = el("select", { id, "aria-describedby": hintId },
                     input.optional ? el("option", { value: "", text: "" }) : null,
                     el("option", { value: "yes", text: t("value.yes") }),
                     el("option", { value: "no", text: t("value.no") }));
        read = () => (control.value === "" ? undefined : control.value === "yes");
    } else if (type === "party") {
        const other = el("input", { id: `${id}-other`, spellcheck: "false", autocomplete: "off",
                                    maxlength: 64, "aria-label": t("thing.ledger_id", { name: input.label }),
                                    placeholder: t("thing.ledger_id_hint") });
        control = el("select", { id, "aria-describedby": hintId },
                     input.optional ? el("option", { value: "", text: "" }) : null,
                     el("option", { value: ledger.id, text: t("thing.this_ledger", { name: ledger.name }) }),
                     el("option", { value: "other", text: t("thing.other_ledger") }));
        other.hidden = true;
        control.addEventListener("change", () => {
            other.hidden = control.value !== "other";
        });
        read = () => (control.value === "" ? undefined
            : control.value === "other" ? other.value.trim().toLowerCase() : control.value);
        return { element: el("div", { class: "field", "data-name": input.name }, label, control, other, hint),
                 read, name: input.name };
    } else if (type.startsWith("list ")) {
        control = el("textarea", { id, rows: 3, spellcheck: "false", "aria-describedby": hintId });
        read = () => {
            const items = control.value.split("\n").map((l) => l.trim()).filter((l) => l !== "");
            return input.optional && items.length === 0 ? undefined : items;
        };
        hint.textContent = t("thing.list_hint", { type: input.type_text });
    } else {
        control = el("input", { id, type: type === "date" ? "date" : "text", spellcheck: "false",
                                autocomplete: "off", maxlength: 1000, "aria-describedby": hintId,
                                placeholder: type === "text" ? null : t(`thing.example.${type.split(" ")[0]}`) });
        read = () => (control.value.trim() === "" && input.optional ? undefined
            : type === "text" ? control.value : control.value.trim());
    }
    if (receipt && input.name === "reference_id" && type === "text") control.value = receipt;
    const element = el("div", { class: "field", "data-name": input.name }, label, control, hint);
    return { element, read: choices?.bind(input, control, element, read) ?? read, name: input.name };
}

/// The values of a call's inputs, by name (those left out are not sent).
function valuesOf(inputs) {
    const values = {};
    for (const i of inputs) {
        const v = i.read();
        if (v !== undefined) {
            values[i.name] = v;
        }
    }
    return values;
}

/// Why a call is not prepared, on the inputs it names and in a notice: the
/// values that do not go in, the consents it waits for, or the contract's
/// refusal.
export function callProblem(error, form, notice, ask = null) {
    for (const p of form.querySelectorAll(".problem")) {
        p.remove();
    }
    const answer = error.answer ?? {};
    if (Array.isArray(answer.problems) && answer.problems.length > 0) {
        for (const p of answer.problems) {
            const name = String(p.name ?? "").split("/")[0];
            const target = form.querySelector(`[data-name="${CSS.escape(name)}"]`);
            const message = t(`thing.problem.${p.code}`, { type: p.type_text ?? "" });
            if (target) {
                const details = target.closest("details");
                if (details) details.open = true;
                target.append(el("p", { class: "problem", text: t("rules.error", { message }) }));
            }
        }
        notice.replaceChildren(problem(t("thing.values_problem")));
        return;
    }
    const run = answer.dry_run;
    if (run?.verdict === "needs") {
        notice.replaceChildren(problem(t("thing.needs_consent", {
            ledgers: run.needs.map((l) => `${l.slice(0, 12)}...`).join(", "),
        })), ask ? askByFile(ask) : null);
        return;
    }
    if (run?.verdict === "refuse") {
        notice.replaceChildren(problem(t("thing.refused", { reason: run.reason })));
        return;
    }
    if (error.status === 409) {
        const refresh = el("button", { type: "button", text: t("work.refresh") });
        refresh.addEventListener("click", () => route());
        notice.replaceChildren(problem(t("error.server", { message: error.message })), refresh);
        return;
    }
    notice.replaceChildren(problem(error.status === 423 ? t("keys.locked")
                                                        : t("error.server", { message: error.message })));
}

// Check the destination against the one selected on this page before
// comparing the server's description with the signed bytes in Wasm.
export async function reviewCall(intent, origin, { instance = intent.instance, inputs = [] } = {}) {
    const visit = navigation;
    const prepared = await api("POST", "prepare", { ...intent, language: state.language });
    if (visit !== navigation || !origin.isConnected) return;
    const s = prepared.summary;
    const answer = intent.action === "request.answer";
    const action = intent.action === "contract.approve" ? "approve" : intent.function;
    if (s?.type !== "contract-call" || (s.contract ?? null) !== (intent.contract ?? null) ||
        (s.instance ?? null) !== (instance ?? null) || (s.head ?? null) !== (intent.expected_head ?? null) ||
        (s.reference ?? null) !== (intent.reference ?? null) ||
        (s.request ?? null) !== (intent.request ?? null) ||
        (answer ? s.status !== ["", "done", "failed", "expired"].indexOf(intent.status) : s.function !== action)) {
        show(el("h1", { text: t("approve.title") }), problem(t("approve.mismatch")), backButton(t("nav.things")));
        return;
    }
    // These values have a direct representation in the signed arguments.
    // Localized quantities and amounts still need the reader's review.
    const picked = ({ name, type, place }) => place !== "role" && intent.values?.[name] !== undefined &&
        (type === "text" && (name.endsWith("_record") || name === "reference_id") ||
            type === "person" || type.startsWith("list ") && type.split(" ").includes("person"));
    const selections = intent.action === "contract.approve"
        ? { function: intent.function, arguments: intent.arguments }
        : Object.fromEntries(inputs.filter(picked).map(({ name }) => [name, intent.values[name]]));
    await approveScreen(prepared, undefined, null, selections);
}

/// A form for one call: its inputs, then Prepare, which runs it on the
/// ledger's state and, if the contract takes it, opens the approval.
export function callForm(call, intent, ledger, idPrefix, choices, receipt) {
    const inputs = call.inputs.map((input, n) => valueInput(input, `${idPrefix}-${n}`, ledger, choices, receipt));
    const notice = el("div");
    const prepare = el("button", { type: "submit", class: "primary", text: t("act.prepare") });
    const form = el("form", { novalidate: true, class: "call" });
    let reference;
    const defaults = el("details", {}, el("summary", { text: t("case.defaults") }));
    const template = call.kind === "create" && ["next_action", "next_role"].every((name) =>
        call.inputs.some((i) => i.name === name)) && call.inputs.some((i) => i.name.endsWith("_record"));
    if (call.kind === "create") {
        const [row, ref] = field("case-reference", t("case.reference"), t(template ? "case.required" : "case.refHint"),
            { spellcheck: "false", autocomplete: "off", maxlength: 1024, required: template });
        reference = ref;
        ref.addEventListener("input", () => choices.change(ref.value.trim()));
        form.append(row, choices.tools);
    }
    inputs.forEach((input, i) => {
        const target = template && call.inputs[i].optional ? defaults : form;
        target.append(input.element);
    });
    if (defaults.childElementCount > 1) form.append(defaults);
    form.append(notice, prepare);
    const values = () => {
        const args = { ...intent, values: valuesOf(inputs) };
        if (reference?.value.trim()) args.reference = reference.value.trim();
        return args;
    };
    form.addEventListener("submit", async (event) => {
        event.preventDefault();
        prepare.disabled = true;
        status(t("status.working"));
        try {
            if (template && !reference.value.trim()) {
                notice.replaceChildren(problem(t("case.required")));
                reference.focus();
                return;
            }
            await reviewCall(values(), form, { inputs: choices ? call.inputs : [] });
        } catch (error) {
            callProblem(error, form, notice, intent.action === "contract.call" ? values : null);
        } finally {
            prepare.disabled = false;
            status("");
        }
    });
    return form;
}

/// Asking for the consents a call waits for, by file: a note, then the
/// proposal file to send by any channel.
function askByFile(intentOf) {
    const id = `ask-note-${Math.random().toString(36).slice(2, 8)}`;
    const [noteField, note] = field(id, t("exchange.note"), t("exchange.note_hint"), { maxlength: 1000 });
    const made = el("div", { role: "status" });
    const button = el("button", { type: "button", class: "primary", text: t("exchange.ask") });
    button.addEventListener("click", async () => {
        button.disabled = true;
        status(t("status.working"));
        try {
            const name = await saveDownload("exchange/proposal", {
                method: "POST", headers: { "Content-Type": "application/json" },
                body: JSON.stringify({ ...intentOf(), note: note.value.trim(), language: state.language }),
            }, "proposal.kanhe");
            made.replaceChildren(el("p", { class: "notice", text: t("exchange.proposal_made", { name }) }));
        } catch (error) {
            made.replaceChildren(problem(t("error.server", { message: error.message })));
        } finally {
            button.disabled = false;
            status("");
        }
    });
    // Online: this ledger's registrar holds the call, and records it once
    // the consents come in from the other ledgers.
    const online = el("button", { type: "button", text: t("exchange.propose") });
    online.addEventListener("click", async () => {
        online.disabled = true;
        status(t("status.working"));
        try {
            const held = await api("POST", "exchange/propose", { ...intentOf(), language: state.language });
            made.replaceChildren(el("p", { class: "notice", text: t("exchange.proposed", {
                until: timeText(held.until), call: String(held.call ?? "").slice(0, 12),
            }) }));
        } catch (error) {
            made.replaceChildren(problem(error.status === 501 || error.status === 503
                ? t("exchange.no_registrar") : t("error.server", { message: error.message })));
        } finally {
            online.disabled = false;
            status("");
        }
    });
    return el("section", { class: "kind", "aria-label": t("exchange.ask") },
              el("p", { text: t("exchange.ask_intro") }), noteField,
              el("div", { class: "toolbar" }, button, online), made);
}

/// Prepares the person's own `approve` of a contract's proposal, then the
/// confirmation, as any call (Bo).
export async function approveProposal(p, notice) {
    try {
        await reviewCall({
            action: "contract.approve", instance: p.instance, function: p.function,
            arguments: p.arguments_cbor, expected_head: p.head,
        }, notice);
    } catch (error) {
        callProblem(error, el("form"), notice);
    }
}
