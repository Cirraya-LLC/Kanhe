// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Cirraya

// JSON requests and byte conversion shared by screens and the browser checker.

import { SESSION, stored } from "./session.js";

export class ApiError extends Error {
    /// `answer`: the console's whole answer (its problems, a dry run).
    constructor(status, message, answer = {}) {
        super(message);
        this.status = status;
        this.answer = answer;
        this.code = answer.error?.code;
    }
}

export async function api(method, path, body, signal) {
    const headers = {};
    const token = stored(sessionStorage, SESSION);
    if (token) {
        headers.Authorization = `Bearer ${token}`;
    }
    if (body !== undefined) {
        headers["Content-Type"] = "application/json";
    }
    const response = await fetch(`api/${path}`, {
        method,
        signal,
        headers,
        body: body === undefined ? undefined : JSON.stringify(body),
        credentials: "omit",
        cache: "no-store",
    });
    const answer = await response.json().catch(() => ({}));
    if (!response.ok) {
        throw new ApiError(response.status, answer?.error?.message ?? String(response.status), answer);
    }
    return answer;
}

// Bound the wait for a single panel. Only read requests may run in
// parallel with loading a screen. Never replay the preceding action.
export async function timedRead(path) {
    const controller = new AbortController();
    const timeout = setTimeout(() => controller.abort(), 20000);
    try {
        return await api("GET", path, undefined, controller.signal);
    } finally {
        clearTimeout(timeout);
    }
}

export function fromBase64url(text) {
    const base64 = text.replace(/-/g, "+").replace(/_/g, "/");
    const binary = atob(base64 + "=".repeat((4 - (base64.length % 4)) % 4));
    return Uint8Array.from(binary, (c) => c.charCodeAt(0)).buffer;
}

export function toBase64url(buffer) {
    let binary = "";
    for (const byte of new Uint8Array(buffer)) {
        binary += String.fromCharCode(byte);
    }
    return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}
