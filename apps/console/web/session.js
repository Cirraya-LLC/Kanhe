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
    language: "en", text: {}, english: {}, who: null, firstRun: false,
    defaultLanguage: null, flash: null,
};

export function t(key, values = {}) {
    const template = state.text[key] ?? state.english[key] ?? key;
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

export function preferredLanguage() {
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

export async function catalog(language) {
    const response = await fetch(`i18n/${language}.json`, { credentials: "omit" });
    if (!response.ok) {
        throw new Error(`no catalog for ${language}`);
    }
    return response.json();
}

// An earlier request can finish after a second choice, or while an owner is
// saving the one-time recovery sheet. Neither may replace the current page.
let languageRequest = 0;

export async function setLanguage(language, remember = true) {
    const request = ++languageRequest;
    const selector = document.getElementById("language");
    let text;
    try {
        text = language === "en" ? state.english : await catalog(language);
    } catch {
        if (request !== languageRequest) return false;
        selector.value = state.language;
        if (remember) {
            document.getElementById("status").textContent = t("language.loadFailed");
            return false;
        }
        // Keep the saved preference. This visit can still start in English.
        language = "en";
        text = state.english;
    }
    if (request !== languageRequest) return false;
    if (selector.disabled) {
        selector.value = state.language;
        return false;
    }
    state.text = text;
    state.language = language;
    document.documentElement.lang = language;
    if (remember) {
        store(localStorage, LANGUAGE, language);
    }
    selector.value = language;
    for (const element of document.querySelectorAll("[data-text]")) {
        element.textContent = t(element.dataset.text);
    }
    for (const element of document.querySelectorAll("[data-label]")) {
        element.setAttribute("aria-label", t(element.dataset.label));
    }
    document.getElementById("jump-query").placeholder = t("jump.search");
    document.getElementById("sign-out").title = t("session.sign_out");
    document.title = t("app.name");
    return true;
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
