// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Cirraya

// Load the browser verifier on demand. Compare its decoded statements
// with what the person is being asked to approve.

import { fromBase64url } from "./api.js";
import { t } from "./session.js";

/// The core, compiled to WebAssembly and served by the console, decodes what a
/// passkey is about to approve and computes its challenge here; without it
/// (a console built without Emscripten), the page says so.
let checker;

export async function loadChecker() {
    if (checker !== undefined) {
        return checker;
    }
    try {
        const { default: create } = await import("./wasm/kanhe-console.mjs");
        const module = await create();
        const call = (name, bytes, ...rest) => {
            const pointer = module._malloc(Math.max(bytes.length, 1));
            module.HEAPU8.set(bytes, pointer);
            const pointers = [pointer];
            const args = rest.map((r) => {
                if (r instanceof Uint8Array) {
                    const p = module._malloc(Math.max(r.length, 1));
                    module.HEAPU8.set(r, p);
                    pointers.push(p);
                    return [p, r.length];
                }
                return [r];
            }).flat();
            const out = module[name](pointer, bytes.length, ...args);
            const text = module.UTF8ToString(out);
            module._kanhe_free(out);
            pointers.forEach((p) => module._free(p));
            return JSON.parse(text);
        };
        checker = {
            describe: (payload) => call("_kanhe_describe_payload", payload),
            challenge: (payload, kid, hash) =>
                call("_kanhe_presence_challenge", payload, kid, hash),
            // Someone else's statement, waiting for approvals: its id from
            // its signed bytes, what it says, and the fields shown with it.
            statementId: (signedStatement, fields, hash) =>
                call("_kanhe_statement_id", signedStatement, fields, hash),
            approvalChallenge: (payload, kid, hash) =>
                call("_kanhe_approval_challenge", payload, kid, hash),
            // A proof file, with the files it may check, the ledger it
            // should come from, and a challenge its range proofs must carry
            // (hex, or empty for none).
            verify: (proof, files, ledger, challenge = "", policy = null) => {
                module._kanhe_proof_reset();
                for (const [name, content] of files) {
                    const label = new TextEncoder().encode(name);
                    const n = module._malloc(Math.max(label.length, 1));
                    const d = module._malloc(Math.max(content.length, 1));
                    module.HEAPU8.set(label, n);
                    module.HEAPU8.set(content, d);
                    module._kanhe_proof_attachment(n, label.length, d, content.length);
                    module._free(n);
                    module._free(d);
                }
                if (challenge) {
                    const hex = new TextEncoder().encode(challenge);
                    const h = module._malloc(Math.max(hex.length, 1));
                    module.HEAPU8.set(hex, h);
                    const taken = module._kanhe_proof_range_context(h, hex.length);
                    module._free(h);
                    if (taken !== 0) {
                        return { verified: false, error: t("verify.challenge_bad") };
                    }
                }
                return call("_kanhe_proof_verify", proof, new TextEncoder().encode(ledger),
                            ...(policy ? [policy] : [0, 0]));
            },
            fieldRoot: (request) => call("_kanhe_field_root",
                                         new TextEncoder().encode(JSON.stringify(request))),
            commitment: (content, salt, hash) =>
                call("_kanhe_attachment_commitment", content, salt, hash),
            digest: (content, hash) => call("_kanhe_digest", content, hash),
        };
    } catch {
        checker = null;
    }
    return checker;
}

/// What the page decoded itself agrees with what the console described.
export function agrees(decoded, summary) {
    return decoded.ok && decoded.type === summary.type && decoded.record === summary.record &&
           (decoded.contract ?? null) === (summary.contract ?? null) &&
           (decoded.role ?? null) === (summary.role ?? null) &&
           (decoded.reason ?? null) === (summary.reason ?? null);
}

/// A call's bytes are the call the page shows: its function, what it acts
/// on, at which head, with which arguments (as the compiler built them), an
/// answer's request and status, and no consents.
export function callAgrees(decoded, summary, selections = {}) {
    const same = (key) => (decoded[key] ?? null) === (summary[key] ?? null);
    return decoded.ok && decoded.type === "contract-call" &&
           decoded.consents === (summary.consents ?? 0) &&
           Object.entries(selections).every(([k, value]) => Object.hasOwn(decoded.selections ?? {}, k) &&
               canonical(decoded.selections[k]) === canonical(value)) &&
           ["function", "contract", "instance", "head", "arguments", "request", "status", "reference"].every(same);
}

/// A deploy's bytes carry the code the console built: its size and digest
/// computed here from the bytes, its name, its language, and its functions.
export function deployAgrees(decoded, summary) {
    return decoded.ok && decoded.type === "contract-deploy" &&
           (decoded.name ?? null) === (summary.name ?? null) &&
           decoded.language === summary.language && decoded.code_size === summary.code_size &&
           decoded.code_sha256 === summary.code_sha256 &&
           JSON.stringify(decoded.functions) === JSON.stringify(summary.functions);
}

/// A registration's bytes commit to what the page shows: the fields' root
/// from the values and salts shown, the public metadata, and each file's
/// commitment from the file this page uploaded.
export function registrationAgrees(check, decoded, prepared, files) {
    const summary = prepared.summary;
    if (!decoded.ok || decoded.type !== "record-register" ||
        decoded.record_type !== summary.record_type ||
        decoded.field_count !== summary.fields.length ||
        (decoded.supersedes ?? null) !== (summary.supersedes ?? null) ||
        JSON.stringify(decoded.metadata ?? {}) !==
            JSON.stringify(Object.fromEntries(Object.entries(summary.metadata).sort()))) {
        return false;
    }
    const root = check.fieldRoot({ hash: prepared.hash, fields: summary.fields });
    if (!root.ok || root.root !== decoded.field_root) {
        return false;
    }
    // A consent's terms are the proposal's the page showed.
    if (Boolean(decoded.consent) !== Boolean(summary.consent) ||
        (summary.consent && !["ledger", "instance", "function", "arguments", "head", "until"]
            .every((k) => decoded.consent[k] === summary.consent[k]))) {
        return false;
    }
    // A claim's terms are the ones the page showed (v0.14).
    if (Boolean(decoded.claim) !== Boolean(summary.claim) ||
        (summary.claim && canonical(decoded.claim) !== canonical(summary.claim))) {
        return false;
    }
    // An access record's terms are the ones the page showed.
    if (!sameTerms(decoded.access, summary.access)) {
        return false;
    }
    // The records it was made from, and a script's approval: the files'
    // digests this page computed (v0.18).
    const named = (summary.sources ?? []).map(({ ledger, record }) => ({ ledger, record }));
    if (canonical(decoded.sources ?? []) !== canonical(named) ||
        Boolean(decoded.script_approval) !== Boolean(summary.script_approval) ||
        (summary.script_approval && canonical(decoded.script_approval) !== canonical(summary.script_approval))) {
        return false;
    }
    // Its provable values (v0.22): each commitment computed here from the
    // value shown and its opening.
    if (!provableAgrees(check, decoded, summary)) {
        return false;
    }
    if (decoded.attachments.length !== summary.files.length) {
        return false;
    }
    return summary.files.every((f, i) => {
        const a = decoded.attachments[i];
        const content = files.get(f.upload);
        if (!content || a.name !== f.name || a.size !== f.size || a.media_type !== f.media_type) {
            return false;
        }
        const own = check.commitment(content, new Uint8Array(fromBase64url(f.salt)), prepared.hash);
        return own.ok && own.commitment === a.commitment;
    });
}

/// A registration's provable values, by field and encoding only.
const provableNames = (list) => canonical((list ?? []).map(({ field, encoding }) => ({ field, encoding })));

/// A value as its encoding reads it (spec v0.22, section 6), as a BigInt:
/// a date as its days from 1970-01-01; a number or an amount times
/// 10^scale. Null if it does not read: then the page refuses.
function provableX(encoding, value) {
    const text = String(value).trim();
    if (encoding.type === "date") {
        const m = /^(\d{4})-(\d{2})-(\d{2})$/.exec(text);
        if (!m) {
            return null;
        }
        const [y, month, d] = [Number(m[1]), Number(m[2]), Number(m[3])];
        const leap = (y % 4 === 0 && y % 100 !== 0) || y % 400 === 0;
        const length = [31, leap ? 29 : 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31][month - 1];
        if (y < 1 || !length || d < 1 || d > length) {
            return null;
        }
        // Days from the civil date, in the proleptic Gregorian calendar.
        const yy = month <= 2 ? y - 1 : y;
        const era = Math.floor(yy / 400);
        const yoe = yy - era * 400;
        const doy = Math.floor((153 * (month > 2 ? month - 3 : month + 9) + 2) / 5) + d - 1;
        const doe = yoe * 365 + Math.floor(yoe / 4) - Math.floor(yoe / 100) + doy;
        return BigInt(era * 146097 + doe - 719468);
    }
    let rest = text;
    if (encoding.type === "money") {
        const prefix = /^([A-Z]{3})\s+(.*)$/.exec(rest);
        if (prefix) {
            if (prefix[1] !== encoding.currency) {
                return null;
            }
            rest = prefix[2].trim();
        }
    }
    rest = rest.replace(/,/g, "");
    const scale = encoding.scale ?? 0;
    const m = /^(-?)(\d+)(?:\.(\d+))?$/.exec(rest);
    if (!m || (m[3] ?? "").length > scale) {
        return null;
    }
    const magnitude = BigInt(m[2] + (m[3] ?? "").padEnd(scale, "0"));
    const x = m[1] ? -magnitude : magnitude;
    if (x < -(1n << 63n) || x > (1n << 63n) - 1n) {
        return null;
    }
    return x;
}

/// The provable values in a registration's bytes are those the console
/// describes, each committing to the value shown: SHA-256("Kanhe range v1"
/// || salt || x + 2^63 as 8 bytes, big-endian), on every ledger.
function provableAgrees(check, decoded, summary) {
    const provable = decoded.provable ?? [];
    const openings = summary.openings ?? [];
    if (provableNames(provable) !== provableNames(summary.provable) ||
        openings.length !== provable.length) {
        return false;
    }
    return provable.every((p, i) => {
        const opening = openings[i];
        const shown = (summary.fields ?? []).find((f) => f.name === p.field);
        if (!opening || typeof opening.salt !== "string" || typeof opening.x !== "string" ||
            !shown || shown.text === false) {
            return false;
        }
        const salt = new Uint8Array(fromBase64url(opening.salt));
        let openedX;
        try {
            openedX = BigInt(opening.x);
        } catch {
            return false;
        }
        const x = provableX(p.encoding, shown.value);
        if (opening.field !== p.field || x === null || x !== openedX || salt.length !== 32) {
            return false;
        }
        const message = new Uint8Array(14 + 32 + 8);
        message.set(new TextEncoder().encode("Kanhe range v1"));
        message.set(salt, 14);
        let v = BigInt.asUintN(64, x + (1n << 63n));
        for (let k = 7; k >= 0; k--) {
            message[46 + k] = Number(v & 0xffn);
            v >>= 8n;
        }
        const own = check.digest(message, -16);
        return own.ok && own.digest === p.commitment;
    });
}

/// The fields of each people statement that its bytes must hold as shown.
export const PEOPLE_KEYS = {
    "actor-register": ["kind", "display_name", "key", "responsible", "model"],
    "actor-set-presence": ["subject", "credentials"],
    // The page shows the plain-language permissions as well as the scope.
    // Both must agree with the grant that the device decoded.
    "delegation-grant": ["grantee", "scope", "may"],
    "delegation-revoke": ["delegation", "reason"],
};

/// A value as text with its objects' keys in order, whichever order its
/// writer kept them in (the WASM keeps the order it wrote, the console sorts).
export function canonical(value) {
    const sorted = (v) => (Array.isArray(v) ? v.map(sorted)
        : v !== null && typeof v === "object"
            ? Object.fromEntries(Object.keys(v).sort().map((k) => [k, sorted(v[k])])) : v);
    return JSON.stringify(sorted(value ?? null));
}

export function peopleAgrees(decoded, summary) {
    return decoded.ok && decoded.type === summary.type &&
           PEOPLE_KEYS[summary.type].every((k) => canonical(decoded[k]) === canonical(summary[k]));
}

/// Two sets of terms, key by key (both absent counts as the same).
function sameTerms(a, b) {
    if (!a || !b) {
        return !a && !b;
    }
    const keys = new Set([...Object.keys(a), ...Object.keys(b)]);
    return [...keys].every((k) => canonical(a[k]) === canonical(b[k]));
}

/// The fields of other statements that their bytes must hold as shown.
export const HELD_KEYS = {
    "actor-rotate-key": ["subject", "key", "algorithm"],
    "actor-revoke": ["subject", "reason"],
    "ledger-rotate-log-key": ["key", "algorithm"],
    "ledger-set-guardians": ["guardians", "guarded"],
    "record-transition": ["record", "from_state", "to_state"],
};

/// A held registration's bytes are the one the console describes: its
/// type, field count, version, metadata or terms, sources, provable values
/// (recomputed from the shown fields and their openings when fields are
/// shown), and its files by name, size, and type (the files themselves are
/// not here to check).
function heldRegistrationAgrees(check, decoded, summary, shownFields) {
    const named = (summary.sources ?? []).map(({ ledger, record }) => ({ ledger, record }));
    const same = (key) => Boolean(decoded[key]) === Boolean(summary[key]) &&
        (!summary[key] || canonical(decoded[key]) === canonical(summary[key]));
    const consent = Boolean(decoded.consent) === Boolean(summary.consent) &&
        (!summary.consent || ["ledger", "instance", "function", "arguments", "head", "until"]
            .every((k) => decoded.consent[k] === summary.consent[k]));
    const files = summary.files ?? [];
    const provable = (decoded.provable ?? []).length > 0 && shownFields
        ? provableAgrees(check, decoded, { ...summary, fields: shownFields })
        : !(summary.openings ?? []).length &&
          provableNames(decoded.provable) === provableNames(summary.provable);
    return decoded.record_type === summary.record_type && decoded.field_count === summary.field_count &&
        Boolean(shownFields) === Boolean(summary.fields_shown) &&
        (decoded.supersedes ?? null) === (summary.supersedes ?? null) &&
        canonical(decoded.metadata ?? {}) === canonical(summary.metadata ?? {}) &&
        canonical(decoded.sources ?? []) === canonical(named) &&
        sameTerms(decoded.access, summary.access) && consent && same("claim") && same("script_approval") &&
        provable &&
        decoded.attachments.length === files.length &&
        files.every((f, i) => decoded.attachments[i].name === f.name && decoded.attachments[i].size === f.size &&
                               decoded.attachments[i].media_type === f.media_type);
}

/// What this page decoded of someone else's statement agrees with what the
/// console says of it.
export function heldAgrees(check, decoded, summary, shownFields) {
    if (!decoded.ok || decoded.type !== summary.type ||
        (decoded.script ?? null) !== (summary.script ?? null)) {
        return false;
    }
    if (summary.type === "record-register") {
        return heldRegistrationAgrees(check, decoded, summary, shownFields);
    }
    if (summary.type === "contract-deploy") {
        return deployAgrees(decoded, summary);
    }
    if (summary.type === "contract-call") {
        return callAgrees(decoded, summary);
    }
    if (PEOPLE_KEYS[summary.type]) {
        return peopleAgrees(decoded, summary);
    }
    if (HELD_KEYS[summary.type]) {
        return HELD_KEYS[summary.type].every((k) => canonical(decoded[k]) === canonical(summary[k]));
    }
    return agrees(decoded, summary);
}
