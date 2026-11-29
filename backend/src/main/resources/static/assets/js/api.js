/**
 * api.js - Centralized HTTP Fetch Wrapper with CSRF & Error Handling
 */
import { showToast } from "./ui.js";

function getCookie(name) {
    const value = `; ${document.cookie}`;
    const parts = value.split(`; ${name}=`);
    if (parts.length === 2) return parts.pop().split(";").shift();
    return null;
}

export async function getCsrfToken() {
    let token = getCookie("XSRF-TOKEN");
    if (!token) {
        try {
            const resp = await fetch("/api/auth/csrf");
            if (resp.ok) {
                const data = await resp.json();
                token = data.token;
            }
        } catch (e) {
            console.warn("Unable to fetch CSRF fallback", e);
        }
    }
    return token || "";
}

export async function apiRequest(path, options = {}) {
    const headers = { ...options.headers };
    const method = (options.method || "GET").toUpperCase();

    // Attach CSRF token on mutating requests
    if (["POST", "PUT", "PATCH", "DELETE"].includes(method)) {
        const csrfToken = await getCsrfToken();
        if (csrfToken) {
            headers["X-XSRF-TOKEN"] = csrfToken;
        }
    }

    if (!headers["Content-Type"] && !(options.body instanceof FormData)) {
        headers["Content-Type"] = "application/json";
    }

    try {
        const response = await fetch(path, {
            ...options,
            headers
        });

        if (response.status === 401) {
            window.location.hash = "#/login";
            throw new Error("Session expired or unauthenticated");
        }

        if (!response.ok) {
            let errorMsg = `HTTP Error ${response.status}`;
            try {
                const errData = await response.json();
                errorMsg = errData.message || errData.error || errorMsg;
            } catch (ignored) {}
            showToast("Request Failed", errorMsg, "error");
            throw new Error(errorMsg);
        }

        if (response.status === 204) {
            return null;
        }

        const contentType = response.headers.get("content-type");
        if (contentType && contentType.includes("application/json")) {
            return await response.json();
        }

        return await response.text();
    } catch (err) {
        throw err;
    }
}

// Alias for pages importing apiFetch
export const apiFetch = apiRequest;

