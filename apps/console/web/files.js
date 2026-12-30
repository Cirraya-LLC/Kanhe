// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Cirraya

// Authenticated file transfers and browser downloads.

import { ApiError } from "./api.js";
import { el } from "./elements.js";
import { SESSION, stored } from "./session.js";

/// Uploads a file for a registration; its upload id.
export async function uploadFile(file) {
    const headers = { "Content-Type": "application/octet-stream" };
    const token = stored(sessionStorage, SESSION);
    if (token) {
        headers.Authorization = `Bearer ${token}`;
    }
    const response = await fetch(`api/uploads?name=${encodeURIComponent(file.name)}`, {
        method: "POST", headers, body: file, credentials: "omit", cache: "no-store",
    });
    const answer = await response.json().catch(() => ({}));
    if (!response.ok) {
        throw new ApiError(response.status, answer?.error?.message ?? String(response.status));
    }
    return answer.upload;
}

/// The session token stays in a header, never in a download URL.
async function downloadBlob(path, options) {
    const headers = { ...(options.headers ?? {}) };
    const token = stored(sessionStorage, SESSION);
    if (token) {
        headers.Authorization = `Bearer ${token}`;
    }
    const response = await fetch(`api/${path}`, { ...options, headers, credentials: "omit",
                                                 cache: "no-store" });
    if (!response.ok) {
        const answer = await response.json().catch(() => ({}));
        throw new ApiError(response.status, answer?.error?.message ?? String(response.status));
    }
    const disposition = response.headers.get("Content-Disposition") ?? "";
    const named = disposition.match(/filename\*=UTF-8''(.+)$/);
    return { blob: await response.blob(), name: named ? decodeURIComponent(named[1]) : null };
}

export function saveBlob(blob, name) {
    const url = URL.createObjectURL(blob);
    const link = el("a", { href: url, download: name });
    document.body.append(link);
    link.click();
    link.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
    return name;
}

export async function saveDownload(path, options, fallback) {
    const file = await downloadBlob(path, options);
    return saveBlob(file.blob, file.name ?? fallback);
}

export async function proofBlob(body) {
    const result = await downloadBlob("proof", {
        method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body),
    });
    return result.blob;
}

/// A file to save, from bytes the page holds.
export function saveBytes(bytes, name) {
    const url = URL.createObjectURL(new Blob([bytes]));
    const link = el("a", { href: url, download: name });
    document.body.append(link);
    link.click();
    link.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
}

/// Saves text as a file in the browser.
export function saveText(text, name, type) {
    const url = URL.createObjectURL(new Blob([text], { type }));
    const link = el("a", { href: url, download: name });
    document.body.append(link);
    link.click();
    link.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
}

/// Fetches a file of the console's with the session's token, as a blob.
export async function fetchBlob(path) {
    return (await downloadBlob(path, {})).blob;
}
