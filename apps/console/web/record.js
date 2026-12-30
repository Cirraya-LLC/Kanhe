// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Cirraya

// A single record, its sources and the proof actions that return to it.

import { api, fromBase64url } from "./api.js";
import { el, field, problem, short, sizeText, status, timeText } from "./elements.js";
import { saveBytes, saveDownload, uploadFile } from "./files.js";
import { conditionRows, encodingText, provableList, rangeLine } from "./ranges.js";
import { recordStateText, sourceStatus } from "./record-text.js";
import { state, t } from "./session.js";
import { backButton, navigation, show } from "./shell.js";
import { keysNotice } from "./sign-in.js";
import { actScreen, approveScreen } from "./signing.js";

export async function thingScreen(id) {
    const visit = navigation;
    const thing = await api("GET", `records/${id}`);
    const facts = el("dl", { class: "facts" });
    const fact = (key, value, attributes = {}) => {
        facts.append(el("dt", { text: t(key) }), el("dd", { text: String(value), ...attributes }));
    };
    fact("column.type", thing.type);
    fact("column.state", recordStateText(thing.revoked ? "revoked" : thing.state));
    fact("column.registrant", thing.registrant.name ?? short(thing.registrant.id).text);
    fact("thing.entry", thing.index);
    fact("column.id", thing.id, { class: "id" });
    for (const [name, value] of Object.entries(thing.metadata)) {
        fact("thing.public", `${name}: ${value}`);
    }
    const parts = [keysNotice(), el("h1", { text: thing.kind ?? thing.type })];
    const latest = thing.versions[thing.versions.length - 1];
    if (thing.superseded_by) {
        parts.push(el("div", { class: "notice replaced", role: "status" },
                      el("p", { text: t("thing.superseded", { index: thing.superseded_index }) }),
                      el("p", {}, el("a", { href: `#/thing/${latest.id}`, text: t("thing.open_latest") }))));
    }
    if (thing.supersedes) {
        fact("register.replaces", thing.supersedes, { class: "id" });
    }
    parts.push(facts);
    if (thing.claim) {
        // A claim (v0.14): what it confirms, and whether it still stands.
        const c = thing.claim;
        const claim = el("dl", { class: "facts" });
        const line = (key, value) => claim.append(el("dt", { text: t(key) }), el("dd", {}, value));
        line("claim.confirms", c.text);
        line("claim.answer", t(c.holds ? "claim.holds" : "claim.does_not_hold"));
        if (c.subject) line("claim.subject", c.subject);
        line("claim.as_of", timeText(c.as_of));
        if (c.until) line("claim.until", timeText(c.until));
        line("claim.status", t(`claim.status.${c.status.replace(" ", "_")}`));
        line("claim.source", el("a", { href: `#/thing/${c.source}`, text: c.source_type ?? c.source }));
        parts.push(el("h2", { text: t("claim.title") }), claim);
    }
    parts.push(...madeFromView(thing));
    if (thing.versions.length > 1) {
        parts.push(el("h2", { text: t("thing.versions_title") }),
                   el("ol", { class: "versions" }, thing.versions.map((v, n) => {
                       const line = t("thing.version_line", { n: n + 1, type: v.type, index: v.index }) +
                           (v.revoked ? t("thing.version_revoked") : "");
                       return el("li", {}, v.current ? el("strong", { text: line + t("thing.version_this") })
                                                     : el("a", { href: `#/thing/${v.id}`, text: line }));
                   })));
    }
    parts.push(el("h2", { text: t("thing.private_title") }));
    if (!thing.private.allowed) {
        parts.push(el("p", { class: "hint", text: t("thing.private_hidden") }));
    } else if (thing.private.locked) {
        parts.push(el("p", { class: "hint", text: t("thing.private_locked") }));
    } else if (thing.private.fields === null) {
        parts.push(el("p", { class: "hint", text: t("thing.private_elsewhere") }));
    } else {
        const fields = el("dl", { class: "facts" });
        for (const f of thing.private.fields) {
            fields.append(el("dt", { text: f.name }), el("dd", { text: f.value }));
        }
        parts.push(fields);
    }
    // Values that can be proven without showing them (v0.22): proven from
    // here, or by the holder they belong to, given their openings.
    if ((thing.provable ?? []).length > 0) {
        const provable = el("p", { text: t("ranges.provable_line", { list: provableList(thing.provable) }) });
        const buttons = el("p", { class: "actions" });
        if (thing.may_prove && !thing.private.locked) {
            const prove = el("button", { type: "button", text: t("prove.button") });
            prove.addEventListener("click", () => proveScreen(thing));
            buttons.append(prove);
        }
        if (thing.may_hand_out && !thing.private.locked) {
            const hand = el("button", { type: "button", text: t("openings.button") });
            hand.addEventListener("click", () => openingsScreen(thing));
            buttons.append(buttons.children.length ? " " : "", hand);
        }
        parts.push(el("h2", { text: t("ranges.title") }), provable,
                   el("p", { class: "hint", text: t("ranges.thing_hint") }),
                   buttons.children.length ? buttons : null);
    }
    parts.push(el("h2", { text: t("thing.files_title") }));
    if (thing.files.length === 0) {
        parts.push(el("p", { text: t("thing.no_files") }));
    }
    const notice = el("div");
    for (const f of thing.files) {
        const line = el("p", { text: `${f.name}, ${sizeText(f.size)} ` });
        if (f.kept && thing.private.allowed && !thing.private.locked) {
            const save = el("button", { type: "button", text: t("thing.download"),
                                        "aria-label": t("thing.download_label", { name: f.name }) });
            save.addEventListener("click", async () => {
                try {
                    await saveDownload(`records/${thing.id}/files/${f.index}`, {}, f.name);
                } catch (error) {
                    notice.replaceChildren(problem(t("error.server", { message: error.message })));
                }
            });
            line.append(save);
        } else if (!f.kept) {
            line.append(t("thing.not_kept"));
        }
        parts.push(line);
    }
    parts.push(notice, el("h2", { text: t("thing.endorsements_title") }));
    if (thing.endorsements.length === 0) {
        parts.push(el("p", { text: t("things.none") }));
    } else {
        parts.push(el("ul", {}, thing.endorsements.map((e) => el("li", {
            text: t("thing.endorsed", { name: e.actor.name ?? short(e.actor.id).text, role: e.role }),
        }))));
    }
    const actions = el("p", { class: "actions" });
    const share = el("button", { type: "button", class: "primary", text: t("share.button") });
    share.addEventListener("click", () => shareScreen(thing));
    actions.append(share);
    const script = thing.type === SCRIPT_TYPE;
    if (script) {
        // A script's approval: its page shows its files, checks them, and
        // withdraws it.
        actions.append(" ", el("a", { href: `#/script/${thing.id}`, class: "button", text: t("scripts.open") }));
    }
    if (state.who.role !== "viewer" && !thing.revoked && !script) {
        const act = el("button", { type: "button", text: t("act.button"),
                                   "aria-label": t("act.label", { type: thing.type }) });
        act.addEventListener("click", () => actScreen({ id: thing.id, type: thing.type }));
        actions.append(" ", act);
    }
    if (state.who.role !== "viewer" && !thing.superseded_by && !thing.claim && !script) {
        actions.append(" ", el("a", { href: `#/new/${thing.id}`, class: "button",
                                      text: t("thing.new_version") }));
    }
    if (state.who.role !== "viewer" && thing.may_claim) {
        const confirm = el("button", { type: "button", text: t("claim.button") });
        confirm.addEventListener("click", () => claimScreen(thing));
        actions.append(" ", confirm);
    }
    parts.push(actions);
    if (visit !== navigation) return;
    show(...parts);
}

/// A script's approval on the ledger (v0.18).
const SCRIPT_TYPE = "kanhe.script/1";

/// Where a record came from (v0.18): the script that made it and the
/// records it was made from, each as it stood when this one was made and
/// as it stands now, with a warning when one was revoked or replaced since.
/// A source on another ledger shows what the proof kept here says of it.
function madeFromView(thing) {
    const made = thing.made_from;
    if (!made || (!made.script && made.sources.length === 0)) {
        return [];
    }
    const parts = [el("h2", { text: t("made.title") })];
    if (made.stale) {
        parts.push(el("div", { class: "notice replaced", role: "status" }, el("p", { text: t("made.stale") })));
    }
    const facts = el("dl", { class: "facts" });
    if (made.script) {
        const s = made.script;
        const dd = s.name
            ? el("dd", { class: s.status === "withdrawn" ? "bad" : null },
                 el("a", { href: `#/script/${s.id}`, text: `${s.name} ${s.version}` }), " ",
                 t("made.script_line", { person: s.approved_by.name ?? short(s.approved_by.id).text,
                                         time: timeText(s.approved_at) }),
                 s.status === "withdrawn"
                     ? t("made.script_withdrawn", { time: s.withdrawn_at ? timeText(s.withdrawn_at) : "" })
                     : t("made.script_still"))
            : el("dd", { class: "id", text: s.id });
        facts.append(el("dt", { text: t("made.by_script") }), dd);
    }
    for (const s of made.sources) {
        facts.append(el("dt", { text: t("made.source") }), sourceView(thing, s));
    }
    parts.push(facts);
    return parts;
}

function sourceView(thing, s) {
    const changed = s.now === "revoked" || s.now === "replaced";
    const now = sourceStatus(s.now) + (s.changed_at ? t("made.on", { time: timeText(s.changed_at) }) : "");
    const dd = el("dd", { class: changed ? "bad" : null });
    if (s.local) {
        dd.append(el("a", { href: `#/thing/${s.record}`, text: s.kind ?? s.type ?? short(s.record).text }), " ",
                  s.type === null ? t("made.local_unknown")
                                  : t("made.local_line", { then: sourceStatus(s.at_record), now }));
        if (s.replaced_by) {
            dd.append(" ", el("a", { href: `#/thing/${s.replaced_by}`, text: t("made.open_newer") }));
        }
        return dd;
    }
    const ledger = s.organization ?? s.party ?? short(s.ledger).text;
    dd.append(s.type !== null
        ? t("made.remote_line", { type: s.type, ledger, then: sourceStatus(s.at_record), now,
                                  time: timeText(s.as_of) })
        : t(s.proof_kept ? "made.remote_bad_proof" : "made.remote_no_proof",
            { ledger, problem: s.proof_problem ?? "" }),
              " ", el("span", { class: "id", text: `${s.record.slice(0, 12)}...` }));
    if (state.who.role !== "viewer" && thing.private.allowed) {
        dd.append(" ", keepProofInput(thing, s));
    }
    return dd;
}

/// Keeps the proof of a source on another ledger (its ledger's evidence of
/// it, as a file) with the record, in place of the one before: the
/// record's proof then carries it, and its page reads the source from it.
function keepProofInput(thing, s) {
    const label = t(s.proof_kept ? "made.replace_proof" : "made.keep_proof", { id: s.record.slice(0, 12) });
    const input = el("input", { type: "file", accept: ".cbor,application/cbor", "aria-label": label });
    const out = el("span", { role: "status" });
    input.addEventListener("change", async () => {
        const file = input.files[0];
        if (!file) {
            return;
        }
        try {
            const upload = await uploadFile(file);
            await api("POST", `records/${thing.id}/source-proofs`, { upload });
            await thingScreen(thing.id);
        } catch (error) {
            out.replaceChildren(problem(t("error.server", { message: error.message })));
        }
    });
    return el("span", {}, el("label", {}, label, " ", input), out);
}

function claimScreen(thing) {
    const { rows, more, read } = conditionRows((thing.private.fields ?? []).map((f) => f.name));
    const [subjectField, subject] = field("claim-subject", t("claim.subject"), t("claim.subject_hint"),
                                          { maxlength: 256 });
    const [untilField, until] = field("claim-until", t("claim.until"), t("claim.until_hint"), { type: "date" });
    const allowNo = el("input", { type: "checkbox", id: "claim-allow-no" });
    const notice = el("div", { role: "status" });
    const prepare = el("button", { type: "submit", class: "primary", text: t("act.prepare") });
    const form = el("form", { novalidate: true }, rows, more,
                    el("p", { class: "hint", text: t("claim.value_hint") }),
                    subjectField, untilField,
                    el("label", { class: "check" }, allowNo, " ", t("claim.allow_no")), notice, prepare);
    form.addEventListener("submit", async (event) => {
        event.preventDefault();
        try {
            const prepared = await api("POST", "prepare", {
                action: "claim.issue", record: thing.id, conditions: read(), subject: subject.value.trim(),
                until: until.value ? Date.parse(`${until.value}T23:59:59Z`) : null,
                allow_no: allowNo.checked,
            });
            await approveScreen(prepared);
        } catch (error) {
            notice.replaceChildren(problem(t("error.server", { message: error.message })));
        }
    });
    show(el("h1", { text: t("claim.title_new") }), el("p", { class: "hint", text: t("claim.intro") }),
         el("p", { class: "id", text: thing.id }), form, backButton(t("nav.things")));
}

/// Proving that values lie within bounds without showing them (v0.22),
/// from the console's vault: for each provable value, at least, at most,
/// or between bounds written as people write them; and the relying party's
/// challenge, if it gave one. The console makes the proof file, verifies it,
/// and offers it; the page shows what it proves.
function proveScreen(thing) {
    const rows = thing.provable.map((p, i) => {
        const id = `prove-${i}`;
        const how = el("select", { id: `${id}-how`, "aria-label": t("prove.how", { field: p.field }) },
                       ["none", "at_least", "at_most", "between"].map((v) =>
                           el("option", { value: v, text: t(`prove.how.${v}`) })));
        const type = p.encoding.type === "date" ? "date" : "text";
        const low = el("input", { id: `${id}-low`, type, maxlength: 64, inputmode: type === "text" ? "decimal" : null,
                                  "aria-label": t("prove.low", { field: p.field }) });
        const high = el("input", { id: `${id}-high`, type, maxlength: 64, inputmode: type === "text" ? "decimal" : null,
                                   "aria-label": t("prove.high", { field: p.field }) });
        const and = el("span", { text: t("prove.and") });
        const redraw = () => {
            low.hidden = !["at_least", "between"].includes(how.value);
            high.hidden = !["at_most", "between"].includes(how.value);
            and.hidden = how.value !== "between";
        };
        how.addEventListener("change", redraw);
        redraw();
        const row = el("fieldset", { class: "kind-field" },
                       el("legend", { text: t("ranges.provable_item", { field: p.field, encoding: encodingText(p.encoding) }) }),
                       how, " ", low, " ", and, " ", high,
                       p.encoding.type !== "date"
                           ? el("p", { class: "hint", text: t(p.encoding.type === "money" ? "prove.money_hint" : "prove.number_hint", {
                               currency: p.encoding.currency ?? "", scale: p.encoding.scale }) })
                           : null);
        row.read = () => (how.value === "none" ? null : {
            field: p.field,
            at_least: low.hidden ? null : low.value.trim(),
            at_most: high.hidden ? null : high.value.trim(),
        });
        return row;
    });
    const [challengeField, challenge] = field("prove-challenge", t("prove.challenge"), t("prove.challenge_hint"),
                                              { spellcheck: "false", maxlength: 128, autocomplete: "off" });
    const notice = el("div", { role: "status", "aria-live": "polite" });
    const make = el("button", { type: "submit", class: "primary", text: t("prove.make") });
    const form = el("form", { novalidate: true }, ...rows, challengeField, notice, make, " ",
                    (() => {
                        const back = el("button", { type: "button", text: t("approve.cancel") });
                        back.addEventListener("click", () => thingScreen(thing.id));
                        return back;
                    })());
    form.addEventListener("submit", async (event) => {
        event.preventDefault();
        const ranges = rows.map((r) => r.read()).filter((r) => r);
        if (ranges.length === 0) {
            notice.replaceChildren(problem(t("prove.nothing")));
            return;
        }
        const code = challenge.value.trim().toLowerCase();
        if (code && !/^([0-9a-f]{2}){1,64}$/.test(code)) {
            notice.replaceChildren(problem(t("verify.challenge_bad")));
            return;
        }
        make.disabled = true;
        status(t("prove.working"));
        notice.replaceChildren(el("p", { text: t("prove.working") }));
        try {
            const proved = await api("POST", "prove", { record: thing.id, ranges, context: code || null });
            saveBytes(fromBase64url(proved.file), proved.name);
            notice.replaceChildren(
                el("p", { class: "notice", id: "prove-done", text: t("prove.done", { name: proved.name }) }),
                el("ul", { class: "ranges" }, proved.range_proofs.map((p) => rangeLine(p, code))),
                el("p", { class: "hint", text: t(code ? "prove.send_challenge" : "prove.send") }));
        } catch (error) {
            const known = ["not_within", "bad_bounds", "bad_challenge", "no_provable", "unsupported"];
            const why = error.answer?.error?.code;
            notice.replaceChildren(problem(known.includes(why)
                ? t(`prove.${why}`, { message: error.message })
                : error.status === 423 ? t("keys.locked") : t("error.server", { message: error.message })));
        } finally {
            make.disabled = false;
            status("");
        }
    });
    show(el("h1", { text: t("prove.title") }), el("p", { class: "id", text: `${thing.kind ?? thing.type} ${thing.id}` }),
         el("p", { text: t("prove.intro") }), form);
}

/// Letting the holder prove (v0.22): the record's openings as a file, for
/// the person the values belong to, after a warning that it holds them.
function openingsScreen(thing) {
    const boxes = thing.provable.map((p) => el("input", { type: "checkbox", value: p.field, checked: true }));
    const values = el("fieldset", {}, el("legend", { text: t("openings.which") }),
                      ...thing.provable.map((p, i) => el("label", { class: "check" }, boxes[i], " ",
                          t("ranges.provable_item", { field: p.field, encoding: encodingText(p.encoding) }))));
    const understood = el("input", { type: "checkbox", id: "openings-understood" });
    const notice = el("div", { role: "status", "aria-live": "polite" });
    const save = el("button", { type: "submit", class: "primary", text: t("openings.save") });
    const form = el("form", { novalidate: true }, values,
                    el("div", { class: "error", role: "note" }, el("strong", { text: t("openings.warning_title") }),
                       el("p", { text: t("openings.warning") })),
                    el("label", { class: "check" }, understood, " ", t("openings.understood")),
                    notice, save, " ",
                    (() => {
                        const back = el("button", { type: "button", text: t("approve.cancel") });
                        back.addEventListener("click", () => thingScreen(thing.id));
                        return back;
                    })());
    form.addEventListener("submit", async (event) => {
        event.preventDefault();
        const fields = boxes.filter((b) => b.checked).map((b) => b.value);
        if (!understood.checked) {
            notice.replaceChildren(problem(t("openings.confirm_first")));
            return;
        }
        if (fields.length === 0) {
            notice.replaceChildren(problem(t("openings.none_chosen")));
            return;
        }
        save.disabled = true;
        try {
            const saved = await saveDownload(`records/${thing.id}/openings`, {
                method: "POST", headers: { "Content-Type": "application/json" },
                body: JSON.stringify({ fields }),
            }, "openings.kanheopenings");
            notice.replaceChildren(el("p", { class: "notice", id: "openings-done", text: t("openings.done", { name: saved }) }),
                                   el("p", { class: "hint", text: t("openings.then") }));
        } catch (error) {
            notice.replaceChildren(problem(error.status === 423 ? t("keys.locked")
                                                                : t("error.server", { message: error.message })));
        } finally {
            save.disabled = false;
        }
    });
    show(el("h1", { text: t("openings.title") }), el("p", { class: "id", text: `${thing.kind ?? thing.type} ${thing.id}` }),
         el("p", { text: t("openings.intro") }), form);
}

/// Sharing proof: the fields to disclose and whether to open the files;
/// the proof as a file, and the files to send along.
function shareScreen(thing) {
    const boxes = [];
    const fields = el("fieldset", {}, el("legend", { text: t("share.disclose") }));
    const readable = thing.private.allowed && Array.isArray(thing.private.fields);
    if (readable) {
        for (const f of thing.private.fields) {
            const box = el("input", { type: "checkbox", value: f.name });
            boxes.push(box);
            fields.append(el("label", { class: "check" }, box, " ", f.name));
        }
    } else {
        fields.append(el("p", { class: "hint", text: t("share.nothing_private") }));
    }
    const filesBox = el("input", { type: "checkbox", checked: thing.files.length > 0 && readable });
    const files = thing.files.length > 0 && readable
        ? el("label", { class: "check" }, filesBox, " ", t("share.files")) : null;
    const notice = el("div");
    const after = el("div");
    const make = el("button", { type: "submit", class: "primary", text: t("share.make") });
    const form = el("form", { novalidate: true }, fields, files, notice, make, " ",
                    (() => {
                        const back = el("button", { type: "button", text: t("approve.cancel") });
                        back.addEventListener("click", () => thingScreen(thing.id));
                        return back;
                    })());
    form.addEventListener("submit", async (event) => {
        event.preventDefault();
        make.disabled = true;
        status(t("status.working"));
        try {
            const disclose = boxes.filter((b) => b.checked).map((b) => b.value);
            const withFiles = !!files && filesBox.checked;
            const saved = await saveDownload("proof", {
                method: "POST", headers: { "Content-Type": "application/json" },
                body: JSON.stringify({ record: thing.id, disclose, files: withFiles }),
            }, "proof.cbor");
            const sendAlong = withFiles ? thing.files.filter((f) => f.kept).map((f) => {
                const save = el("button", { type: "button",
                                            text: t("thing.download_label", { name: f.name }) });
                save.addEventListener("click", () =>
                    saveDownload(`records/${thing.id}/files/${f.index}`, {}, f.name));
                return el("p", {}, save);
            }) : [];
            after.replaceChildren(el("p", { role: "status", text: t("share.made", { name: saved }) }),
                                  el("p", { text: t(withFiles ? "share.send_files" : "share.send") }),
                                  ...sendAlong);
        } catch (error) {
            notice.replaceChildren(problem(error.status === 423 ? t("keys.locked")
                                                                : t("error.server", { message: error.message })));
        } finally {
            make.disabled = false;
            status("");
        }
    });
    show(el("h1", { text: t("share.title") }), el("p", { class: "id", text: `${thing.type} ${thing.id}` }),
         el("p", { text: t("share.intro") }), form, after);
}
