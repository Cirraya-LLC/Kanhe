// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Cirraya

// Register and configure executors and agents.

import { api, fromBase64url } from "./api.js";
import { el, field, flash, problem, table, timeText } from "./elements.js";
import { saveBytes } from "./files.js";
import { approvalRuleEditor, machineWords } from "./permissions.js";
import { t } from "./session.js";
import { goButton, navigation, show, showSections } from "./shell.js";
import { TAKEN, approveScreen } from "./signing.js";

export async function automationScreen() {
    const visit = navigation;
    const listed = await api("GET", "automation");
    const notice = el("div", { role: "status" });
    const parts = [flash(), el("h1", { text: t("automation.title") }),
                   el("p", { class: "hint", text: t("automation.intro") })];
    parts.push(...table(t("automation.requests"), [
        ["automation.kind", (r) => r.kind],
        ["automation.thing", (r) => el("a", { href: `#/instance/${r.instance}`, text: `${r.instance.slice(0, 12)}...` })],
        ["automation.deadline", (r) => timeText(r.deadline) + (r.overdue ? ` (${t("automation.overdue")})` : "")],
    ], listed.requests));
    parts.push(el("h2", { text: t("automation.keeper") }),
               el("p", { class: "hint", text: t(listed.locked ? "automation.keeper_locked" : "automation.keeper_runs") }),
               listed.scan !== "complete" ? problem(t("work.scanIncomplete")) : null,
               listed.due.length
                   ? el("ul", {}, listed.due.map((d) => el("li", {}, t(d.kind === "rule" ? "automation.due_rule" : "automation.due_expiry",
                                                                        { function: d.function ?? "", request: (d.request ?? "").slice(0, 12) }),
                                                               " ", el("a", { href: `#/instance/${d.instance}`, text: t("automation.open_thing") }))))
                   : listed.scan === "complete" && !listed.refused.length ? el("p", { text: t("automation.nothing_due") }) : null);
    if (listed.refused.length) {
        parts.push(el("h3", { text: t("work.refused") }),
                   el("ul", {}, listed.refused.map((r) => el("li", {},
                       el("a", { href: `#/instance/${r.instance}`, text: r.function }),
                       " · ", r.reason || t("work.checkRule")))));
    }
    if (!listed.may_change) {
        if (visit !== navigation) return;
        showSections(...parts);
        return;
    }
    parts.push(...table(t("automation.machines"), [
        ["column.name", (m) => m.name],
        ["automation.kind", (m) => t(m.kind === "agent" ? "automation.agent" : "automation.device")],
        ["automation.responsible", (m) => m.responsible ?? ""],
        ["people.may", (m) => (m.delegations.length ? m.delegations.map((d) => machineWords(d, listed)).join(" | ")
                                                    : t("value.none"))],
        ["column.actions", (m) => el("span", {}, m.delegations.filter((d) => !d.revoked).map((d) => {
            const withdraw = el("button", { type: "button", text: t("people.withdraw"),
                                            "aria-label": t("people.withdraw_label", { name: m.name }) });
            withdraw.addEventListener("click", async () => {
                try {
                    const prepared = await api("POST", "prepare", { action: "delegation.revoke", delegation: d.id,
                                                                     reason: t("people.withdraw_reason") });
                    await approveScreen(prepared, new Map(), async () => el("p", { class: "notice",
                        text: t("people.withdrawn", { name: m.name }) }));
                } catch (error) {
                    notice.replaceChildren(problem(t("error.server", { message: error.message })));
                }
            });
            return withdraw;
        }))],
    ], listed.machines));
    // Machines whose key waits here, their delegation now on the ledger
    // (after its approvals): their key, once.
    if (listed.set_up?.length) {
        parts.push(el("h2", { text: t("automation.set_up_title") }),
                   el("p", { class: "hint", text: t("automation.set_up_hint") }),
                   el("ul", {}, listed.set_up.map((m) => {
                       const go = el("button", { type: "button", class: "primary", text: t("automation.set_up"),
                                                 "aria-label": t("automation.set_up_label", { name: m.name }) });
                       go.addEventListener("click", () => machineSetupScreen(m.actor, m.delegation, m.name, m.agent));
                       return el("li", {}, `${m.name} `, go);
                   })));
    }
    parts.push(notice);
    if (listed.role === "owner") parts.push(executorForm(listed), agentForm(listed));
    if (visit !== navigation) return;
    showSections(...parts);
}

/// Adds a machine in two taps (its actor, then its delegation), then hands
/// out its key once.
async function addMachine(register, delegate, name, agent, notice) {
    try {
        // The second step goes with the first: if the registration has to
        // wait for approvals, the console takes it by itself once it is
        // registered, and the machine is set up from this screen then.
        const prepared = await api("POST", "prepare", { ...register, then: delegate });
        prepared.progress = { index: 1, of: 2 };
        await approveScreen(prepared, new Map(), async (done) => {
            const second = await api("POST", "prepare", { ...delegate, actor: done.statement_id, name });
            second.progress = { index: 2, of: 2 };
            await approveScreen(second, new Map(), async (granted) => {
                machineSetupScreen(done.statement_id, granted.statement_id, name, agent);
                return TAKEN;
            });
            return TAKEN;
        });
    } catch (error) {
        notice.replaceChildren(problem(t("error.server", { message: error.message })));
    }
}

function executorForm(listed) {
    const [nameField, name] = field("executor-name", t("column.name"), t("automation.name_hint"), { maxlength: 64 });
    const contract = el("select", { id: "executor-contract" },
                        listed.contracts.map((c) => el("option", { value: c.id, text: c.name ?? `${c.id.slice(0, 12)}...` })));
    const [kindsField, kinds] = field("executor-kinds", t("automation.answers"), t("automation.kinds_hint"));
    const [functionsField, functions] = field("executor-functions", t("automation.functions"), t("automation.functions_hint"));
    const notice = el("div", { role: "status" });
    const add = el("button", { type: "submit", class: "primary", text: t("automation.add_executor") });
    const form = el("form", { novalidate: true }, nameField,
                    el("div", { class: "field" }, el("label", { for: "executor-contract", text: t("column.contract") }), contract),
                    kindsField, functionsField, notice, add);
    form.addEventListener("submit", async (event) => {
        event.preventDefault();
        const list = (input) => input.value.split(",").map((x) => x.trim()).filter((x) => x);
        const chosen = listed.contracts.find((c) => c.id === contract.value);
        const fns = list(functions).length ? list(functions)
            : chosen?.functions.includes("result") ? ["result"] : [];
        await addMachine({ action: "machine.register", name: name.value.trim() },
                         { action: "machine.delegate", contract: contract.value, kinds: list(kinds), functions: fns },
                         name.value.trim(), false, notice);
    });
    return el("section", {}, el("h2", { text: t("automation.add_executor") }),
              el("p", { class: "hint", text: t("automation.executor_intro") }),
              listed.contracts.length ? form : el("p", { text: t("automation.no_rules") }));
}

function agentForm(listed) {
    const [nameField, name] = field("agent-name", t("column.name"), t("automation.name_hint"), { maxlength: 64 });
    const [modelField, model] = field("agent-model", t("automation.model"), t("automation.model_hint"), { maxlength: 128 });
    const [versionField, version] = field("agent-version", t("automation.model_version"), "", { maxlength: 128 });
    const responsible = el("select", { id: "agent-responsible" },
                           listed.people.map((p) => el("option", { value: p.name, text: p.name })));
    const box = (key) => {
        const input = el("input", { type: "checkbox", id: `agent-may-${key}`, checked: key === "register" || key === "act" });
        return [key, input, el("div", {}, el("label", { for: `agent-may-${key}` }, input, " ", t(`people.may.${key}`)))];
    };
    const words = ["register", "endorse", "revoke", "act"].map(box);
    const approvals = approvalRuleEditor(listed.people.filter((p) => p.may_approve)
        .map((p) => ({ id: p.actor, name: p.name, kind: 1 })), true);
    const notice = el("div", { role: "status" });
    const add = el("button", { type: "submit", class: "primary", text: t("automation.add_agent") });
    const form = el("form", { novalidate: true }, nameField, modelField, versionField,
                    el("div", { class: "field" }, el("label", { for: "agent-responsible", text: t("automation.responsible") }), responsible),
                    el("fieldset", {}, el("legend", { text: t("people.what_they_may") }), words.map(([, , v]) => v)),
                    approvals.view, notice, add);
    form.addEventListener("submit", async (event) => {
        event.preventDefault();
        const may = Object.fromEntries(words.map(([k, input]) => [k, input.checked]));
        if (!approvals.addTo(may, notice)) return;
        await addMachine({ action: "machine.register", name: name.value.trim(), agent: true, model: model.value.trim(),
                           model_version: version.value.trim(), responsible: responsible.value },
                         { action: "machine.delegate", may }, name.value.trim(), true, notice);
    });
    return el("section", {}, el("h2", { text: t("automation.add_agent") }),
              el("p", { class: "hint", text: t("automation.agent_intro") }),
              listed.people.length ? form : el("p", { text: t("automation.no_people") }));
}

/// The machine's key, once, encrypted with a passphrase typed here; its API
/// token; and how to run it.
function machineSetupScreen(actor, delegation, name, agent) {
    const [passField, pass] = field("machine-passphrase", t("automation.passphrase"), t("automation.passphrase_hint"),
                                    { type: "password", minlength: 8, autocomplete: "new-password" });
    const result = el("div", { role: "status" });
    const get = el("button", { type: "submit", class: "primary", text: t("automation.get_key") });
    const form = el("form", { novalidate: true }, passField, get);
    form.addEventListener("submit", async (event) => {
        event.preventDefault();
        try {
            const setup = await api("POST", "automation/setup", { actor, delegation, passphrase: pass.value });
            form.remove();
            const save = el("button", { type: "button", class: "primary", text: t("automation.save_key", { file: setup.key_file }) });
            save.addEventListener("click", () => saveBytes(new Uint8Array(fromBase64url(setup.key)), setup.key_file));
            const shown = (label, value, rows = 3) => {
                const area = el("textarea", { readonly: true, rows, class: "id", "aria-label": label });
                area.value = value;
                return [el("p", { text: label }), area];
            };
            const parts = [el("p", { class: "notice", text: t("automation.once") }), save,
                           ...shown(t("automation.token_for", { name: setup.token_name }), setup.token, 2)];
            if (setup.config) {
                const saveConfig = el("button", { type: "button", text: t("automation.save_config", { file: `${name}.json` }) });
                saveConfig.addEventListener("click", () => saveBytes(new TextEncoder().encode(setup.config), `${name}.json`));
                parts.push(...shown(t("automation.config"), setup.config, 6), saveConfig,
                           ...shown(t("automation.command"), setup.command, 3),
                           el("p", { class: "hint", text: t("automation.connectors_hint") }));
            } else {
                const disclose = el("input", { type: "checkbox", id: "agent-show-approval-fields" });
                const [label, config] = shown(t("automation.mcp"), JSON.stringify(setup.mcp, null, 2), 10);
                disclose.addEventListener("change", () => {
                    const startup = structuredClone(setup.mcp);
                    if (disclose.checked) startup.mcpServers.kanhe.args.push("--show-approval-fields");
                    config.value = JSON.stringify(startup, null, 2);
                });
                parts.push(el("label", {}, disclose, " ", t("approvals.disclose")),
                           el("p", { class: "hint", text: t("approvals.disclose_hint") }), label, config,
                           el("p", { class: "hint", text: t("automation.mcp_hint") }));
            }
            result.replaceChildren(...parts, goButton(t("nav.automation"), "#/automation"));
        } catch (error) {
            result.replaceChildren(problem(t("error.server", { message: error.message })));
        }
    });
    show(el("h1", { text: t("automation.setup_title", { name }) }),
         el("p", { class: "hint", text: t(agent ? "automation.setup_agent" : "automation.setup_executor") }),
         form, result);
}
