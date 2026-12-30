// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Cirraya

// Language, identity and the current tab's view preferences. A successful
// session lookup must precede restoration of the signed-in user's filters.

export const LANGUAGES = ["en", "zh-Hant-HK", "zh-Hans-CN"];
export const SESSION = "kanhe.session";
const LANGUAGE = "kanhe.language";
export const FILTERS = "kanhe.filters";
export const RULES_DRAFT = "kanhe.rules";

export const state = {
    language: "en", text: {}, who: null, firstRun: false,
    defaultLanguage: null, flash: null,
};

export function t(key, values = {}) {
    const template = state.text[key] ?? key;
    return template.replace(/\{(\w+)\}/g, (_, name) => String(values[name] ?? ""));
}

export function stored(storage, key) {
    try {
        return storage.getItem(key);
    } catch {
        return null;
    }
}

export function store(storage, key, value) {
    try {
        if (value === null) {
            storage.removeItem(key);
        } else {
            storage.setItem(key, value);
        }
    } catch {
        // Private browsing: the page still works, it only forgets.
    }
}

function preferredLanguage() {
    const saved = stored(localStorage, LANGUAGE);
    if (LANGUAGES.includes(saved)) {
        return saved;
    }
    // The console's own choice (Settings), then the browser's.
    if (LANGUAGES.includes(state.defaultLanguage)) {
        return state.defaultLanguage;
    }
    for (const tag of navigator.languages ?? []) {
        const lower = tag.toLowerCase();
        if (/^zh-(hant|hk|tw|mo)/.test(lower)) {
            return "zh-Hant-HK";
        }
        if (lower.startsWith("zh")) {
            return "zh-Hans-CN";
        }
        if (lower.startsWith("en")) {
            return "en";
        }
    }
    return "en";
}

async function catalog(language) {
    try {
        const response = await fetch(`i18n/${language}.json`, { credentials: "omit" });
        if (!response.ok) return null;
        const text = await response.json();
        return typeof text?.["app.name"] === "string" ? text : null;
    } catch {
        return null;
    }
}

// Start the likely catalog alongside the settings read. Saved choices take
// precedence over the server default, then the browser's preferred language.
// The embedded catalogs have the same keys, checked by console_web.py.
export async function loadPreferences(settings) {
    const initial = preferredLanguage();
    const first = catalog(initial);
    const begun = await settings;
    if (begun) {
        state.firstRun = begun.first_run;
        state.defaultLanguage = begun.language;
    }
    const read = (language) => language === initial ? first : catalog(language);
    let language = preferredLanguage();
    let text = await read(language);
    if (!text && language !== "en") {
        // A transient failure must not overwrite the saved preference.
        language = "en";
        text = await read(language);
    }
    if (!text) return false;
    applyLanguage(language, text);
    return true;
}

// An earlier request can finish after a second choice, or while an owner is
// saving the one-time recovery sheet. Neither may replace the current page.
let languageRequest = 0;

export async function setLanguage(language) {
    const request = ++languageRequest;
    const selector = document.getElementById("language");
    const text = await catalog(language);
    if (request !== languageRequest) return false;
    if (!text || selector.disabled) {
        selector.value = state.language;
        if (!text && !selector.disabled) {
            document.getElementById("status").textContent = t("language.loadFailed");
        }
        return false;
    }
    store(localStorage, LANGUAGE, language);
    applyLanguage(language, text);
    return true;
}

function applyLanguage(language, text) {
    state.text = text;
    state.language = language;
    document.documentElement.lang = language;
    document.getElementById("language").value = language;
    for (const element of document.querySelectorAll("[data-text]")) {
        element.textContent = t(element.dataset.text);
    }
    for (const element of document.querySelectorAll("[data-label]")) {
        element.setAttribute("aria-label", t(element.dataset.label));
    }
    document.getElementById("jump-query").placeholder = t("jump.search");
    document.getElementById("sign-out").title = t("session.sign_out");
    document.title = t("app.name");
}

export function workTarget(key) {
    return state.work?.target === location.hash && state.work.selected === key;
}

// Only applied filters survive a reload of this tab. Restore them after
// authenticating, never from a URL, a different account or a previous login.
export function restoreFilters() {
    state.filters = {};
    try {
        const saved = JSON.parse(stored(sessionStorage, FILTERS));
        if (saved?.user === state.who.user && saved.role === state.who.role) {
            for (const [key, value] of Object.entries(saved.fields)) {
                const field = ["kind", "text", "since", "until", "contract", "status", "reference",
                               "work", "source"].includes(key);
                if ((key === "old" && typeof value === "boolean") ||
                    (field && typeof value === "string" && value.length <= (key === "reference" ? 1024 : 512))) {
                    state.filters[key] = value;
                }
            }
            return;
        }
    } catch {
        // Ignore an incomplete or obsolete entry.
    }
    store(sessionStorage, FILTERS, null);
}

export function saveFilters() {
    const { user, role } = state.who;
    store(sessionStorage, FILTERS, JSON.stringify({ user, role, fields: state.filters }));
}
