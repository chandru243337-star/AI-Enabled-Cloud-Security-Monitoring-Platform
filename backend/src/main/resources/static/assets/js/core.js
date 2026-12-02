/**
 * core.js - Consolidated SPA UI Utilities, CSRF-Aware Fetch Wrapper & Auth State
 * Strict security rule: User and API data must ONLY be rendered via textContent/DOM APIs.
 */

// ============================================================================
// UI & DOM Helpers
// ============================================================================

export function el(tag, attrs = {}, ...children) {
    const element = document.createElement(tag);

    for (const [key, val] of Object.entries(attrs || {})) {
        if (key.startsWith("on") && typeof val === "function") {
            const eventName = key.substring(2).toLowerCase();
            element.addEventListener(eventName, val);
        } else if (key === "className" || key === "class") {
            element.className = val;
        } else if (key === "dataset" && typeof val === "object") {
            Object.assign(element.dataset, val);
        } else if (val !== null && val !== undefined) {
            element.setAttribute(key, val);
        }
    }

    for (const child of children.flat()) {
        if (child === null || child === undefined) continue;
        if (typeof child === "string" || typeof child === "number") {
            element.appendChild(document.createTextNode(String(child)));
        } else if (child instanceof Node) {
            element.appendChild(child);
        }
    }

    return element;
}

export function dom(tag, cls, text) {
    const n = document.createElement(tag);
    if (cls) n.className = cls;
    if (text !== undefined && text !== null) n.textContent = text;
    return n;
}

export function createBadge(text, className = "bg-secondary") {
    return el("span", { class: `badge ${className}` }, text);
}

export function createSeverityBadge(severity) {
    const sev = (severity || "INFO").toUpperCase();
    return el("span", { class: `badge badge-severity-${sev}` }, sev);
}

export function createProvenanceBadge(provenance) {
    const prov = (provenance || "SAMPLE").toUpperCase();
    const label = prov === "AWS" ? "AWS (read-only)" : prov === "SAMPLE" ? "SAMPLE / SIMULATED" : prov;
    return el("span", { class: `badge badge-provenance-${prov}` }, label);
}

export function showToast(title, message, type = "info") {
    const container = document.getElementById("toast-container");
    if (!container) return;

    const bgClass = type === "error" ? "bg-danger text-white" :
                    type === "success" ? "bg-success text-white" : "bg-dark text-light";

    const toastEl = el("div", { class: `toast align-items-center border-0 mb-2 ${bgClass}`, role: "alert", "aria-live": "assertive", "aria-atomic": "true" },
        el("div", { class: "d-flex" },
            el("div", { class: "toast-body" },
                el("strong", {}, title + ": "),
                message
            ),
            el("button", {
                type: "button",
                class: "btn-close btn-close-white me-2 m-auto",
                "data-bs-dismiss": "toast",
                "aria-label": "Close"
            })
        )
    );

    container.appendChild(toastEl);
    if (window.bootstrap && window.bootstrap.Toast) {
        const bsToast = new window.bootstrap.Toast(toastEl, { delay: 4000 });
        bsToast.show();
        toastEl.addEventListener("hidden.bs.toast", () => toastEl.remove());
    } else {
        setTimeout(() => toastEl.remove(), 4000);
    }
}

export function showLoading(container, text = "Loading data...") {
    container.replaceChildren(
        el("div", { class: "text-center my-5 py-5" },
            el("div", { class: "spinner-border text-primary", role: "status" },
                el("span", { class: "visually-hidden" }, "Loading...")
            ),
            el("div", { class: "mt-3 text-muted small" }, text)
        )
    );
}

export function showEmpty(container, message = "No records found.") {
    container.replaceChildren(
        el("div", { class: "placeholder-card my-4" },
            el("div", { class: "fs-2 text-muted mb-2" }, "📭"),
            el("h5", { class: "text-light" }, "No Data Available"),
            el("p", { class: "text-muted mb-0 small" }, message)
        )
    );
}

export function showError(container, message = "An error occurred while loading this view.") {
    container.replaceChildren(
        el("div", { class: "alert alert-danger my-4 d-flex align-items-center gap-2" },
            el("span", { class: "fs-4" }, "⚠️"),
            el("div", {},
                el("strong", {}, "Error: "),
                message
            )
        )
    );
}

// ============================================================================
// HTTP Fetch Wrapper & CSRF Handling
// ============================================================================

function getCookie(name) {
    const value = `; ${document.cookie}`;
    const parts = value.split(`; ${name}=`);
    if (parts.length === 2) return parts.pop().split(";").shift();
    return null;
}

// Cache the in-flight CSRF promise to prevent duplicate fetches in concurrent calls
let csrfPromise = null;

async function fetchCsrf() {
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

export async function getCsrfToken() {
    if (!csrfPromise) {
        csrfPromise = fetchCsrf().finally(() => { csrfPromise = null; });
    }
    return csrfPromise;
}

// Suppress duplicate 401 redirects + toasts when session expires
let sessionExpired = false;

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

    const response = await fetch(path, {
        ...options,
        headers
    });

    if (response.status === 401) {
        if (!sessionExpired) {
            sessionExpired = true;
            window.location.hash = "#/login";
        }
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
}

export function resetSessionState() {
    sessionExpired = false;
}

export const apiFetch = apiRequest;

// ============================================================================
// Client-Side Authentication State Manager
// ============================================================================

let currentUser = null;

export async function checkAuth() {
    try {
        const user = await apiRequest("/api/auth/me");
        currentUser = user;
        updateAuthUI(user);
        return user;
    } catch (e) {
        currentUser = null;
        updateAuthUI(null);
        return null;
    }
}

export function getCurrentUser() {
    return currentUser;
}

export async function login(username, password) {
    const user = await apiRequest("/api/auth/login", {
        method: "POST",
        body: JSON.stringify({ username, password })
    });
    currentUser = user;
    updateAuthUI(user);
    showToast("Success", `Welcome back, ${user.username}!`, "success");
    return user;
}

export async function register(username, email, password) {
    const user = await apiRequest("/api/auth/register", {
        method: "POST",
        body: JSON.stringify({ username, email, password })
    });
    showToast("Registration Complete", "Account created successfully. Please log in.", "success");
    return user;
}

export async function logout() {
    try {
        await apiRequest("/api/auth/logout", { method: "POST" });
    } finally {
        currentUser = null;
        updateAuthUI(null);
        showToast("Signed Out", "You have been logged out.", "info");
        window.location.hash = "#/login";
    }
}

function updateAuthUI(user) {
    const userDisplay = document.getElementById("user-display");
    const currentUsername = document.getElementById("current-username");
    const currentRoleBadge = document.getElementById("current-role-badge");
    const btnLogout = document.getElementById("btn-logout");
    const authButtons = document.getElementById("auth-buttons");

    if (user) {
        if (userDisplay) userDisplay.classList.remove("d-none");
        if (currentUsername) currentUsername.textContent = user.username;
        if (currentRoleBadge) {
            currentRoleBadge.textContent = user.role;
            currentRoleBadge.className = `badge ms-1 ${user.role === "ADMIN" ? "bg-danger" : "bg-info text-dark"}`;
        }
        if (btnLogout) btnLogout.classList.remove("d-none");
        if (authButtons) authButtons.classList.add("d-none");
    } else {
        if (userDisplay) userDisplay.classList.add("d-none");
        if (btnLogout) btnLogout.classList.add("d-none");
        if (authButtons) authButtons.classList.remove("d-none");
    }
}
