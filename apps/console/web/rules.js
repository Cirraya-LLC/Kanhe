// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Cirraya

// List and retire rules, then edit, check and deploy a new version.

import { ApiError, api } from "./api.js";
import { el, field, icon, problem, short, status, table } from "./elements.js";
import { saveText } from "./files.js";
import {
    RULES_INPUT, languageName, loadDraft, mayWriteRules, missingPieces, newSheet, openedSheet,
    problemsOf, problemsPanel, saveDraft, sheetForm, sheetToSend, slug,
} from "./rule-sheet.js";
import { LANGUAGES, state, t } from "./session.js";
import { backButton, navigation, show } from "./shell.js";
import { keysNotice, passkeyProblem } from "./sign-in.js";
import { approveScreen } from "./signing.js";

/// The rules on this ledger, and retiring them.
export async function rulesScreen() {
    const visit = navigation;
    const listed = await api("GET", "rules");
    const writes = mayWriteRules();
    const rows = table(t("rules.deployed"), [
        ["column.name", (c) => c.name ?? short(c.id).text],
        ["column.functions", (c) => c.functions.join(", ")],
        ["column.instances", (c) => String(c.instances)],
        ["thing.entry", (c) => String(c.index)],
        ["column.state", (c) => t(c.retired ? "value.retired" : "value.active")],
        ["column.id", (c) => short(c.id)],
        ...(state.who.role !== "viewer" ? [["column.actions", (c) => {
            if (c.retired) {
                return t("value.none");
            }
            const name = c.name ?? short(c.id).text;
            const create = el("a", { href: `#/create/${c.id}`, class: "button",
                                     text: t("thing.create"),
                                     "aria-label": t("thing.create_label", { name }) });
            if (!writes) {
                return create;
            }
            const button = el("button", { type: "button", text: t("rules.retire"),
                                          "aria-label": t("rules.retire_label", { name }) });
            button.addEventListener("click", () => retireScreen(c));
            return el("div", { class: "toolbar" }, create, button);
        }]] : []),
    ], listed.contracts);
    if (visit !== navigation) return;
    show(keysNotice(),
         el("div", { class: "page-head" }, el("h1", { text: t("rules.title") }),
            writes ? el("a", { href: "#/rules/new", class: "button" }, icon("plus"), t("rules.write")) : null),
         el("p", { class: "hint", text: t("rules.hint") }),
         el("section", { class: "panel" }, rows));
}

function retireScreen(contract) {
    const name = contract.name ?? short(contract.id).text;
    const [reasonField, reason] = field("retire-reason", t("rules.retire_reason"),
                                        t("rules.retire_reason_hint"), { maxlength: 200 });
    const notice = el("div");
    const form = el("form", { novalidate: true }, reasonField, notice,
                    el("button", { type: "submit", class: "primary", text: t("act.prepare") }),
                    " ", backButton(t("approve.cancel")));
    form.addEventListener("submit", async (event) => {
        event.preventDefault();
        try {
            await approveScreen(await api("POST", "prepare", {
                action: "contract.retire", contract: contract.id, reason: reason.value.trim(),
            }));
        } catch (error) {
            notice.replaceChildren(problem(error.status === 423 ? t("keys.locked")
                                                                : passkeyProblem(error)));
        }
    });
    show(el("h1", { text: t("rules.retire_title", { name }) }),
         el("p", { text: t("rules.retire_intro") }), el("p", { class: "id", text: contract.id }), form);
}

/// The rules editor: the form and the Bo text are two views of the same
/// rules; the compiler, in the console, checks, explains, and tests them,
/// and a deploy is approved with a passkey. The draft lives as long as the
/// page.
export async function rulesEditor() {
    const visit = navigation;
    if (!mayWriteRules()) {
        if (visit !== navigation) return;
        show(el("h1", { text: t("rules.editor_title") }), el("p", { text: t("rules.read_only") }));
        return;
    }
    const draft = state.rules ??= loadDraft() ?? { sheet: newSheet(), source: "", view: "form",
                                                   problems: [], packs: undefined,
                                                   language: state.language };
    if (draft.packs === undefined) {
        try {
            draft.packs = (await api("GET", "rules/packs")).packs.filter((p) => p.id !== "core");
        } catch (error) {
            if (error instanceof ApiError && error.status === 501) {
                if (visit !== navigation) return;
                show(el("h1", { text: t("rules.editor_title") }),
                     el("p", { text: t("rules.no_compiler") }));
                return;
            }
            throw error;
        }
    }
    const view = el("div");
    const problems = el("div");
    const results = el("div", { "aria-live": "polite" });
    let form = null;
    let text = null;

    const formButton = el("button", { type: "button", text: t("rules.view_form") });
    const textButton = el("button", { type: "button", text: t("rules.view_text") });
    const actions = ["check", "explain", "test", "deploy"].map((what) =>
        el("button", { type: "button", class: what === "deploy" ? "primary" : null,
                       text: t(`rules.${what}`) }));
    const [check, explain, test, deploy] = actions;
    const opener = el("input", { id: "rules-open", type: "file", accept: ".bo,.json,text/plain,application/json",
                                 "aria-describedby": "rules-open-hint" });
    const download = el("button", { type: "button", text: t("rules.download") });
    const buttons = [formButton, textButton, ...actions, download, opener];

    const goTo = (p) => {
        if (draft.view === "text" && p.line && text) {
            const lines = text.value.split("\n");
            const start = lines.slice(0, p.line - 1).reduce((n, l) => n + l.length + 1, 0);
            text.focus();
            text.setSelectionRange(start, start + (lines[p.line - 1]?.length ?? 0));
            return;
        }
        let path = p.path ?? "";
        while (path !== "" && form) {
            const target = form.querySelector(`[data-path="${CSS.escape(path)}"]`);
            if (target) {
                (target.querySelector("input, select, button") ?? target).focus();
                return;
            }
            path = path.slice(0, path.lastIndexOf("/"));
        }
    };
    const setProblems = (list) => {
        draft.problems = list;
        problems.replaceChildren(problemsPanel(list, goTo) ?? "");
        if (form) {
            form.redraw();
        }
    };

    const drawView = () => {
        saveDraft(draft);
        formButton.setAttribute("aria-pressed", String(draft.view === "form"));
        textButton.setAttribute("aria-pressed", String(draft.view === "text"));
        if (draft.view === "form") {
            text = null;
            form = sheetForm(draft, () => problems.replaceChildren());
            view.replaceChildren(form);
            return;
        }
        form = null;
        text = el("textarea", { id: "rules-source", class: "source", rows: 24, spellcheck: "false",
                                autocomplete: "off", wrap: "off", "aria-describedby": "rules-source-hint" });
        text.value = draft.source;
        text.addEventListener("input", () => {
            draft.source = text.value;
        });
        const language = el("select", { id: "rules-language" },
                            LANGUAGES.map((l) => el("option", { value: l, lang: l, text: languageName(l),
                                                                selected: l === draft.language })));
        language.addEventListener("change", () => busy(async () => {
            const answer = await api("POST", "rules/fmt", { source: text.value, language: language.value });
            if (answer.ok) {
                draft.language = language.value;
                draft.source = answer.source;
                text.value = answer.source;
                setProblems([]);
            } else {
                language.value = draft.language;
                setProblems(problemsOf(answer.diagnostics, true));
            }
        }));
        view.replaceChildren(
            el("div", { class: "field wide" }, el("label", { for: "rules-source", text: t("rules.source") }),
               text, el("span", { id: "rules-source-hint", class: "hint", text: t("rules.source_hint") })),
            el("div", { class: "field" }, el("label", { for: "rules-language", text: t("rules.write_in") }),
               language));
    };

    let working = false;
    async function busy(work) {
        if (working) {
            return;
        }
        working = true;
        buttons.forEach((b) => { b.disabled = true; });
        status(t("status.working"));
        try {
            await work();
        } catch (error) {
            results.replaceChildren(problem(
                error.status === 423 ? t("keys.locked")
                    : error.status === 501 ? t("rules.no_compiler")
                    : t("error.server", { message: error.message })));
        } finally {
            working = false;
            buttons.forEach((b) => { b.disabled = false; });
            status("");
        }
    }

    /// The source the form writes, checked, with each problem on its field;
    /// null if it does not check.
    const fromForm = async () => {
        const missing = missingPieces(draft.sheet);
        if (missing.length > 0) {
            setProblems(missing);
            return null;
        }
        const answer = await api("POST", "rules/form", { sheet: sheetToSend(draft.sheet),
                                                        language: state.language });
        if (answer.source === undefined) {
            setProblems([{ path: answer.path, message: answer.error }]);
            return null;
        }
        draft.language = state.language;
        setProblems(problemsOf(answer.diagnostics, false));
        return answer;
    };
    /// The source in either view, checked; null if it does not check.
    const checkedSource = async () => {
        if (draft.view === "form") {
            const answer = await fromForm();
            return answer?.ok ? answer.source : null;
        }
        draft.source = text.value;
        const answer = await api("POST", "rules/check", { source: draft.source, language: state.language });
        setProblems(problemsOf(answer.diagnostics, true));
        return answer.ok ? draft.source : null;
    };

    formButton.addEventListener("click", () => busy(async () => {
        if (draft.view === "form") {
            return;
        }
        draft.source = text.value;
        const answer = await api("POST", "rules/from", { source: draft.source });
        if (!answer.fits) {
            setProblems([{ severity: "warning", line: answer.line ?? null,
                           message: t("rules.unfit", { reason: answer.reason }) },
                         ...problemsOf(answer.diagnostics, true)]);
            return;
        }
        draft.sheet = openedSheet(answer.sheet);
        draft.view = "form";
        setProblems([]);
        drawView();
    }));
    textButton.addEventListener("click", () => busy(async () => {
        if (draft.view === "text") {
            return;
        }
        const answer = await fromForm();
        if (answer === null) {
            return;
        }
        draft.source = answer.source;
        draft.view = "text";
        // The lines' problems, now that the lines show.
        setProblems(problemsOf(answer.diagnostics, true));
        drawView();
    }));
    check.addEventListener("click", () => busy(async () => {
        results.replaceChildren();
        if (await checkedSource() !== null && draft.problems.length === 0) {
            results.replaceChildren(el("p", { class: "notice", role: "status", text: t("rules.no_problems") }));
        }
    }));
    explain.addEventListener("click", () => busy(async () => {
        results.replaceChildren();
        const source = await checkedSource();
        if (source === null) {
            return;
        }
        // One at a time: the console runs one compiler per session.
        const columns = [];
        for (const language of LANGUAGES) {
            const answer = await api("POST", "rules/explain", { source, language });
            columns.push(el("article", { class: "explained", lang: language },
                            el("h3", { text: languageName(language) }),
                            el("pre", { text: answer.text ?? "" })));
        }
        results.replaceChildren(el("h2", { text: t("rules.explain_title") }),
                                el("p", { class: "hint", text: t("rules.explain_hint") }),
                                el("div", { class: "explained-all" }, columns));
    }));
    test.addEventListener("click", () => busy(async () => {
        results.replaceChildren();
        const source = await checkedSource();
        if (source === null) {
            return;
        }
        const answer = await api("POST", "rules/test", { source, language: state.language });
        if (!answer.built) {
            setProblems(problemsOf(answer.diagnostics, draft.view === "text"));
            return;
        }
        const tests = answer.tests ?? [];
        results.replaceChildren(
            el("h2", { text: t("rules.tests_title") }),
            el("p", { role: "status", class: answer.failed > 0 ? "error" : "notice",
                      text: tests.length === 0 ? t("rules.no_tests")
                                               : t("rules.tests_summary", { passed: answer.passed,
                                                                            total: answer.total }) }),
            tests.length === 0 ? null : el("ul", {}, tests.map((x, i) => el("li", {
                class: x.passed ? null : "bad",
                text: t(x.passed ? "rules.test_passed" : "rules.test_failed",
                        { name: x.name ?? t("rules.test_unnamed", { n: i + 1 }) }),
            }))),
            tests.length === 0 ? null : el("details", {}, el("summary", { text: t("rules.test_steps") }),
                                           el("pre", { text: answer.text ?? "" })));
    }));
    deploy.addEventListener("click", () => busy(async () => {
        results.replaceChildren();
        const source = await checkedSource();
        if (source === null) {
            return;
        }
        await approveScreen(await api("POST", "prepare", { action: "contract.deploy", source }));
    }));
    download.addEventListener("click", () => {
        const name = slug(draft.sheet.contract || draft.name || "");
        if (draft.view === "form") {
            saveText(`${JSON.stringify(sheetToSend(draft.sheet), null, 2)}\n`, `${name}.json`,
                     "application/json");
        } else {
            saveText(text.value, `${name}.bo`, "text/plain");
        }
    });
    opener.addEventListener("change", () => busy(async () => {
        const file = opener.files[0];
        opener.value = "";
        if (!file) {
            return;
        }
        if (file.size > RULES_INPUT) {
            throw new ApiError(413, t("rules.too_large", { name: file.name }));
        }
        const content = await file.text();
        draft.name = file.name.replace(/\.[^.]*$/, "");
        results.replaceChildren();
        if (file.name.endsWith(".json")) {
            let parsed = null;
            try {
                parsed = JSON.parse(content);
            } catch {
                // Not JSON: said below.
            }
            if (parsed?.kind !== "rules") {
                throw new ApiError(400, t("rules.not_a_sheet", { name: file.name }));
            }
            draft.sheet = openedSheet(parsed);
            draft.view = "form";
            setProblems([]);
            drawView();
            return;
        }
        // A source opens in the form if it fits, and as text if not.
        draft.source = content;
        const answer = await api("POST", "rules/from", { source: content });
        if (answer.fits) {
            draft.sheet = openedSheet(answer.sheet);
            draft.view = "form";
            setProblems([]);
        } else {
            draft.view = "text";
            draft.sheet = newSheet();
            setProblems([{ severity: "warning", line: answer.line ?? null,
                           message: t("rules.unfit", { reason: answer.reason }) },
                         ...problemsOf(answer.diagnostics, true)]);
        }
        drawView();
    }));

    drawView();
    problems.replaceChildren(problemsPanel(draft.problems, goTo) ?? "");
    // Every change kept in this tab: typing, ticking, adding, removing.
    for (const type of ["input", "change"]) {
        view.addEventListener(type, () => saveDraft(draft));
    }
    view.addEventListener("click", () => setTimeout(() => saveDraft(draft)));
    for (const b of buttons) {
        b.addEventListener("click", () => setTimeout(() => saveDraft(draft)));
    }
    if (visit !== navigation) return;
    show(keysNotice(), el("h1", { text: t("rules.editor_title") }),
         el("p", { class: "hint", text: t("rules.editor_intro") }),
         el("div", { class: "toolbar", role: "group", "aria-label": t("rules.view") },
            formButton, textButton),
         el("div", { class: "field" },
            el("label", { for: "rules-open", text: t("rules.open") }), opener,
            el("span", { id: "rules-open-hint", class: "hint", text: t("rules.open_hint") })),
         view, problems,
         el("div", { class: "toolbar" }, ...actions, download),
         results);
}
