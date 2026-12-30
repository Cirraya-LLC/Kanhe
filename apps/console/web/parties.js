// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Cirraya

// Trusted parties, witnesses and relay configuration.

import { documentsView } from "./access.js";
import { api } from "./api.js";
import { el, field, flash, problem, short, status, table, yesNo } from "./elements.js";
import { codeView } from "./exchange.js";
import { state, t } from "./session.js";
import { navigation, route, showSections } from "./shell.js";

/// The parties this console works with: inviting one, accepting an
/// invitation (which invites back), and the parties connected.
export async function partiesScreen() {
    const visit = navigation;
    const [listed, access, witnesses, relay] = await Promise.all([
        api("GET", "parties"), api("GET", "access"), api("GET", "witnesses"), api("GET", "relay")]);
    const parts = [flash(), el("h1", { text: t("parties.title") }), el("p", { class: "hint", text: t("parties.intro") }),
                   el("p", { text: t("parties.our_fingerprint", { fingerprint: listed.fingerprint }) })];
    // Witnessing: the size each side last cosigned of the other's ledger.
    const cosigned = (w) => (!w ? t("value.none")
        : w.size ? t("parties.cosigned_size", { size: w.size }) : t("parties.not_yet"));
    parts.push(...table(t("parties.connected"), [
        ["column.name", (p) => p.name],
        ["parties.fingerprint", (p) => p.fingerprint],
        ["parties.online", (p) => yesNo(p.online)],
        ["parties.witnesses_us", (p) => cosigned(p.witnesses_us)],
        ["parties.we_witness", (p) => cosigned(p.we_witness)],
        ["column.id", (p) => short(p.ledger)],
    ], listed.peers));
    for (const p of listed.peers) {
        if (p.we_witness?.refused) {
            parts.push(problem(t("parties.refused", { name: p.name, message: p.we_witness.refused })));
        }
        if (p.witnesses_us?.problem) {
            parts.push(el("p", { class: "hint", text: t("parties.not_cosigned", {
                name: p.name, message: p.witnesses_us.problem }) }));
        }
    }
    if (listed.waiting.length) {
        parts.push(el("p", { class: "hint", text: t("parties.waiting_answer", { names: listed.waiting.join(", ") }) }));
    }
    parts.push(...documentsView(access, listed.peers.filter((p) => p.online)));
    parts.push(...witnessesView(witnesses), ...relayView(relay));
    if (!listed.may_change) {
        if (visit !== navigation) return;
        showSections(...parts);
        return;
    }
    // Invite: a name, then the code to send them.
    const [nameField, name] = field("party-name", t("parties.name"), t("parties.name_hint"), { maxlength: 64 });
    const invited = el("div", { role: "status" });
    const invite = el("button", { type: "submit", class: "primary", text: t("parties.invite") });
    const inviteForm = el("form", { novalidate: true }, nameField, invite, invited);
    inviteForm.addEventListener("submit", async (event) => {
        event.preventDefault();
        try {
            const made = await api("POST", "parties", { invite: name.value.trim() });
            invited.replaceChildren(codeView(made.code, t("parties.code_for", { name: made.name }),
                                             made.fingerprint));
        } catch (error) {
            invited.replaceChildren(problem(t("error.server", { message: error.message })));
        }
    });
    // Accept: their code and what to call them; an answer code to send back.
    const code = el("textarea", { id: "party-code", rows: 3, spellcheck: "false", "aria-describedby": "party-code-hint" });
    const [acceptNameField, acceptName] = field("party-accept-name", t("parties.name"), t("parties.accept_name_hint"), { maxlength: 64 });
    const accepted = el("div", { role: "status" });
    const accept = el("button", { type: "submit", class: "primary", text: t("parties.accept") });
    const acceptForm = el("form", { novalidate: true },
                          el("div", { class: "field" }, el("label", { for: "party-code", text: t("parties.code") }), code,
                             el("span", { id: "party-code-hint", class: "hint", text: t("parties.code_hint") })),
                          acceptNameField, accept, accepted);
    acceptForm.addEventListener("submit", async (event) => {
        event.preventDefault();
        try {
            const done = await api("POST", "parties", { accept: code.value.trim(), name: acceptName.value.trim() });
            accepted.replaceChildren(el("p", { class: "notice", text: t("parties.accepted", {
                name: done.name, organization: done.organization, fingerprint: done.fingerprint,
            }) }), done.reply ? codeView(done.reply, t("parties.reply_for", { name: done.name }), listed.fingerprint)
                              : null);
        } catch (error) {
            accepted.replaceChildren(problem(t("error.server", { message: error.message })));
        }
    });
    parts.push(el("h2", { text: t("parties.invite_title") }), inviteForm,
               el("h2", { text: t("parties.accept_title") }), acceptForm);
    if (visit !== navigation) return;
    showSections(...parts);
}

/// The public witnesses this ledger asks to cosign its checkpoints: who,
/// what they cosigned, and, for an owner or admin, asking another (one
/// this build knows, or any by its URL and key) and stopping one.
function witnessesView(listed) {
    const parts = [el("h2", { text: t("witnesses.title") }),
                   el("p", { class: "hint", text: t("witnesses.intro") })];
    const said = el("div", { role: "status" });
    const ask = async (body, button) => {
        button.disabled = true;
        status(t("status.working"));
        try {
            const added = await api("POST", "witnesses", body);
            state.flash = t("witnesses.added", added);
            route();
        } catch (error) {
            said.replaceChildren(problem(t("error.server", { message: error.message })));
        } finally {
            button.disabled = false;
            status("");
        }
    };
    if (listed.witnesses.length === 0) {
        parts.push(el("p", { text: t("witnesses.none") }));
    } else {
        parts.push(...table(t("witnesses.used"), [
            ["column.name", (w) => w.name],
            ["parties.fingerprint", (w) => w.fingerprint],
            ["parties.witnesses_us", (w) => (w.cosigned ? t("parties.cosigned_size", { size: w.cosigned.size })
                                                         : t("parties.not_yet"))],
            ["witnesses.stop", (w) => {
                if (!listed.may_change) {
                    return t("value.none");
                }
                const stop = el("button", { type: "button", text: t("witnesses.stop"),
                                            "aria-label": t("witnesses.stop_label", { name: w.name }) });
                stop.addEventListener("click", async () => {
                    stop.disabled = true;
                    try {
                        await api("POST", "witnesses", { remove: w.name });
                        state.flash = t("witnesses.stopped", { name: w.name });
                        route();
                    } catch (error) {
                        said.replaceChildren(problem(t("error.server", { message: error.message })));
                        stop.disabled = false;
                    }
                });
                return stop;
            }],
        ], listed.witnesses));
        for (const w of listed.witnesses) {
            if (w.problem) {
                parts.push(el("p", { class: "hint", text: t("parties.not_cosigned", {
                    name: w.name, message: w.problem }) }));
            }
        }
    }
    if (!listed.may_change) {
        return parts;
    }
    // Known ones are offered, never chosen for the person.
    for (const w of listed.known) {
        const use = el("button", { type: "button", text: t("witnesses.use", { name: w.name }) });
        use.addEventListener("click", () => ask({ url: w.url, key: w.key }, use));
        parts.push(el("p", {}, use, " ", el("span", { class: "hint", text: t("witnesses.known_key", {
            fingerprint: w.fingerprint }) })));
    }
    const [urlField, url] = field("witness-url", t("witnesses.url"), t("witnesses.url_hint"),
                                  { type: "url", placeholder: "https://" });
    const [keyField, key] = field("witness-key", t("witnesses.key"), t("witnesses.key_hint"),
                                  { spellcheck: "false" });
    const add = el("button", { type: "submit", text: t("witnesses.add") });
    const form = el("form", { novalidate: true }, urlField, keyField, add, said);
    form.addEventListener("submit", (event) => {
        event.preventDefault();
        ask({ url: url.value.trim(), key: key.value.trim() }, add);
    });
    parts.push(el("h3", { text: t("witnesses.add_title") }), form);
    return parts;
}

/// How parties reach this console: directly, or through a relay (the
/// server of a public witness it asks), for a console on a laptop.
function relayView(relay) {
    const parts = [el("h2", { text: t("relay.title") }), el("p", { class: "hint", text: t("relay.intro") })];
    const said = el("div", { role: "status" });
    if (relay.relay) {
        parts.push(el("p", { text: t("relay.through", { url: relay.relay.url }) }));
    } else {
        parts.push(el("p", { text: t("relay.direct") }));
    }
    if (relay.problem) {
        parts.push(el("p", { class: "problem warning", text: t("relay.problem", { message: relay.problem }) }));
    }
    if (!relay.may_change) {
        return parts;
    }
    const post = async (body, button, done) => {
        button.disabled = true;
        status(t("status.working"));
        try {
            const answer = await api("POST", "relay", body);
            state.flash = done(answer);
            route();
        } catch (error) {
            said.replaceChildren(problem(t("error.server", { message: error.message })));
            button.disabled = false;
        } finally {
            status("");
        }
    };
    for (const c of relay.candidates) {
        const use = el("button", { type: "button", text: t("relay.use", { name: c.name }) });
        use.addEventListener("click", () => post({ use: c.url }, use,
                                                 () => t("relay.used", { name: c.name })));
        parts.push(el("p", {}, use));
    }
    if (relay.candidates.length === 0 && !relay.relay) {
        parts.push(el("p", { class: "hint", text: t("relay.none_possible") }));
    }
    if (relay.relay) {
        const stop = el("button", { type: "button", text: t("relay.stop") });
        stop.addEventListener("click", () => post({ stop: true }, stop, () => t("relay.stopped")));
        parts.push(el("p", {}, stop));
    }
    parts.push(said);
    return parts;
}
